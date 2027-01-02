#!/usr/bin/env node
// Stand-alone Broker. Runs (optionally) as a dedicated uid.
// cfgonly:
//   The key path comes ONLY from the config file `guard-broker.json` in the Broker's working directory.
//   - The location is not passed at all: no argv, no env. The launcher sets the working directory
//     (e.g. systemd WorkingDirectory=/var/lib/guard-broker). /proc/<pid>/cwd is guarded like /proc/<pid>/environ
//     (ptrace access: same uid only; with the nondumpable preload, not even that).
//   - The working directory must be owned by this uid with no group/other bits; the file is opened with O_NOFOLLOW
//     and must be a regular file owned by this uid, mode 0600, at most 4 KiB, holding {"evidence_key_path":"/abs/key"}.
//   - The env routes IMMUNE_GUARD_EVIDENCE_KEY_PATH and IMMUNE_GUARD_BROKER_CONFIG are removed: if either is set
//     (any value, even empty) the Broker refuses to start before it reads any config or key.
//   - --evidence-key-path and --config are refused (they would put a path in /proc/<pid>/cmdline).
// Never accepts a key value, never puts key bytes in argv/env/logs, never returns raw HMAC.
// IPC: a Unix socket. Operations: health (key_id only), compare (constant-time match bool), quit.
// HMAC is computed only in this process.: the Broker checks no-core / non-dumpable itself (see below).
// sockhard (P4 D(b) enumeration, tightening only):
//   - --socket-mode accepts only 0600 (default) or 0660; anything wider is refused before any config or key is read;
//   - the socket's parent directory must be a real directory (no symlink) owned by this uid or root, not group/other
//     writable (so nobody else can replace the socket path), checked before the key is read;
//   - umask 0177 before listen, so the socket is 0600 from bind (no window at the umask mode before chmod); a failed
//     chmod stops the Broker instead of serving at the bind mode;
//   - compare (the only keyed answer) is limited to the domains the Guard uses and to COMPARE_MAX answers per
//     connection (the connection is closed after that), so the socket is not an unbounded guess oracle;
//   - a connection error (peer reset) is handled per connection and no longer ends the Broker process.
// brokerhmac: the Guard no longer reads K; it asks this Broker for every HMAC.
//   - --serve-guard enables op guard_hmac {domain, raw} -> {mac} (and guard_hmac_many {domain, raws[<=65536]} -> {macs}): HMAC(K, domain, raw) for the Guard's evidence domains
//     only (GUARD_DOMAINS; anything else BAD_DOMAIN). Without --serve-guard it stays HMAC_NOT_EXPORTED as in. The key
//     itself is never returned (health still gives key_id only); hmac / mac / digest stay HMAC_NOT_EXPORTED.
//   - no core / not dumpable, checked by the Broker itself before any config or key is read (not left to the launcher):
//     RLIMIT_CORE soft and hard must be 0 (/proc/self/limits) and the process must be non-dumpable (/proc/self is then
//     owned by root). If not, and --preload /abs/libset-nondumpable.so is given, the Broker re-executes itself in place
//     (process.execve, same pid) with that preload, whose constructor sets RLIMIT_CORE 0/0 and PR_SET_DUMPABLE 0; after
//     that (or without --preload) a miss stops the Broker with BROKER_DUMPABLE (rc 2). The preload must be a regular
//     file owned by this uid or root and not group/other writable.
//   - --exit-on-stdin-eof: the Broker stops when its stdin closes (a test parent that dies does not leave it running).
//   - one request line is at most 8 MiB (longer: BAD_JSON and the connection is closed).
// discord: optional Discord Webhook connector (src/webhook-broker.mjs). The Webhook URL is held
//   ONLY by this process: guard-broker.json may carry "webhook":{dest_id, url_path, mode, observe_until?, trial_expires_at,
//   test_loopback_only, ...}; url_path names a 0600 file owned by this uid (same placement rules as the key). Nothing about
//   the URL is accepted from argv or env, and no answer / log / error carries it (codes and HMAC(K,url)[:16] only).
//   A webhook config that fails (bad URL; in test mode anything but a literal loopback http target) stops the Broker at
//   startup (rc 2, code only). Ops: webhook_health / webhook_send (keyed: allowed peer uids only), webhook_resolve /
//   webhook_unknown / owner_compare (OWNER ONLY: the connecting peer uid must equal this Broker's uid).
//   --ready-file /abs/file: removed at startup, written atomically (0644, no secret: pid, socket, key_id, webhook health)
//   only after the socket listens with its final mode; removed at shutdown. An outside supervisor waits for it.
// asyncpeer: the SO_PEERCRED helper runs ASYNCHRONOUSLY (spawn +
//   2000 ms kill timer) instead of execFileSync, so a slow / stuck helper no longer stops the event loop for every other
//   connection. Lines of a connection whose peer uid is not settled yet are HELD in arrival order (same 8 MiB bound as one
//   line: over it -> BAD_JSON + close) and answered, in order, once the uid is settled, under the SAME allow / deny rules.
//   Helper failure / non-zero exit / bad output / timeout -> uid unknown -> every keyed answer denied (PEER_UID_UNKNOWN),
//   exactly as before. A closed connection (or a half-closed one with nothing held) kills its pending helper and drops its
//   buffer; a half-closed one WITH held lines gets them answered once the uid settles (<= 2000 ms), then is ended.
//   Metrics (stderr, one JSON object per line, never a raw value, MAC, key, path or uid): {broker_metric:'slow_request',
//   op,domain?,n,ms,queued_ms} when handling one request took >= --metrics-slow-ms (default 100) or it waited that long;
//   {broker_metric:'peer_uid',result,ms,held} when the uid took >= that long or could not be read; {broker_metric:
//   'loop_lag',ms} when the event loop was stalled >= --metrics-lag-ms (default 200; 100 ms tick, unref'd timer).
import {createServer,connect as netConnect} from 'node:net';
import {spawn} from 'node:child_process';
import {parseArgs} from 'node:util';
import {chmodSync,existsSync,unlinkSync,openSync,writeSync,fstatSync,lstatSync,readSync,closeSync,readFileSync,constants as FS} from 'node:fs';
import {isAbsolute,normalize,dirname} from 'node:path';
import {timingSafeEqual} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {loadEvidenceKey,EVIDENCE_KEY_ENV} from '../src/evidence-key.mjs';
import {socketPathMax,darwinCoreZero,darwinProcStart} from '../src/platform.mjs';
import {parseWebhookConfig,createWebhookService,legacyWebhookSendAllowed,WEBHOOK_JOURNAL_FILE} from '../src/webhook-broker.mjs';
import {createActuatorEngine,ACTUATOR_JOURNAL} from '../src/actuate.mjs';
import {BROKER_SAFETY_KEYS,parseBrokerSafety,resolveGateSettings} from '../src/security/broker-safety-config.mjs';
import {workspaceIfc,ifcPinOf,openActuateIfc} from '../src/security/ifc-taint.mjs';
import {createInFlightLimit} from '../src/security/backpressure.mjs';
import {parseKillSwitchConfig,brokerKillSwitchDirs,checkKillSwitchAll} from '../src/security/kill-switch-wiring.mjs';
import {parseBrokerIdentity,tenantResolver,checkGateTenant} from '../src/security/tenant-isolation.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {actuatorConfig} from '../src/actuators/config.mjs';
import {createDelegationStore} from '../src/delegation-store.mjs';
import {withScratchUmask} from '../src/sshsig.mjs';
import {buildApprovalVerifier} from '../src/approval-config.mjs';
import {createAnchorPolicy} from '../src/anchor/policy.mjs';
import {buildTier2Sinks,buildWitnessSink} from '../src/anchor/config.mjs';
import {createGrantVerifier} from '../src/grant.mjs';
import {createNotifyHook} from '../src/notify-hook.mjs';
import {writeFileSync,renameSync} from 'node:fs';
import {createHash as policyHash} from 'node:crypto';
import {join as pjoin} from 'node:path';

function die(code,msg){process.stderr.write(msg+'\n');process.exit(code);}
const REMOVED_ENV=[EVIDENCE_KEY_ENV,'IMMUNE_GUARD_BROKER_CONFIG'];
for(const k of REMOVED_ENV)if(Object.prototype.hasOwnProperty.call(process.env,k))
  die(2,'BROKER_ENV_ROUTE_REMOVED: '+k+' is set; the key path is read only from ./guard-broker.json (0600) in the working directory');
if(process.argv.slice(2).some(a=>/^--(evidence-key-path|config)(=|$)/.test(a)))
  die(2,'BROKER_KEY_PATH_ARGV_REMOVED: the key path is read only from ./guard-broker.json (0600) in the working directory');
const CONFIG_NAME='guard-broker.json';
if(process.argv.slice(2).length===1&&['--version','-v','-V'].includes(process.argv[2])){const pkg=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8'));process.stdout.write(String(pkg.version)+'\n');process.exit(0);}
const {values}=parseArgs({options:{
  socket:{type:'string'},
  'socket-mode':{type:'string',default:'0600'},
  'serve-guard':{type:'boolean',default:false},
  preload:{type:'string'},
  'exit-on-stdin-eof':{type:'boolean',default:false},
  'peercred-helper':{type:'string'},   // abs path to the SO_PEERCRED helper (compiled src/broker-peercred.c)
  'ready-file':{type:'string'},   // absolute path; written only when ready (see header)
  'metrics-slow-ms':{type:'string',default:'100'},   // slow request / slow peer-uid threshold (stderr JSON)
  'metrics-lag-ms':{type:'string',default:'200'},    // event-loop stall threshold (stderr JSON)
  help:{type:'boolean',short:'h'},
},allowPositionals:false,strict:true});
if(values.help){
  process.stdout.write('Usage: (cwd = Broker-owned 0700 dir holding guard-broker.json 0600) guard-broker --socket /abs/sock\n');
  process.exit(0);
}
const uid=typeof process.getuid==='function'?process.getuid():null;
const msOpt=(n)=>{const raw=String(values[n]);if(!/^[0-9]{1,5}$/.test(raw)||+raw<1||+raw>60000)die(2,'BROKER_METRICS: --'+n+' must be an integer 1..60000');return +raw;};
const SLOW_MS=msOpt('metrics-slow-ms'),LAG_MS=msOpt('metrics-lag-ms');
// no core, not dumpable — checked here, before any config or key is read
const REEXEC_ENV='IMMUNE_GUARD_BROKER_NODUMP_REEXEC';
function coreZero(){
  let t;try{t=readFileSync('/proc/self/limits','utf8');}catch{return false;}
  const l=t.split('\n').find(x=>x.startsWith('Max core file size'));if(!l)return false;
  const f=l.slice('Max core file size'.length).trim().split(/\s+/);return f[0]==='0'&&f[1]==='0';
}
function nonDumpable(){
  if(uid===null||uid===0)return false;   // cannot tell from /proc ownership (and a root Broker is not a supported setup)
  try{return lstatSync('/proc/self/environ').uid===0;}catch{return false;}
}
if(process.platform==='darwin'){
  // macOS light profile: validate --preload dylib hygiene when passed, and enforce RLIMIT_CORE=0 via POSIX ulimit re-exec
  // (macOS has no prctl(PR_SET_DUMPABLE) and SIP/Hardened Runtime may strip DYLD_INSERT_LIBRARIES).
  const so=values.preload;
  if(typeof so==='string'&&so){
    if(!isAbsolute(so)||normalize(so)!==so)die(2,'BROKER_PRELOAD: need an absolute path (normalised: no ".." or "//")');
    let st;try{st=lstatSync(so);}catch(e){die(2,'BROKER_PRELOAD: '+(e.code??'MISSING'));}
    if(st.isSymbolicLink()||!st.isFile())die(2,'BROKER_PRELOAD: not a regular file');
    if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_PRELOAD: not owned by the Broker uid or root');
    if(st.mode&0o022)die(2,'BROKER_PRELOAD: group/other writable');
  }
  if(!darwinCoreZero()){
    if(process.env[REEXEC_ENV]==='1')die(2,'BROKER_DUMPABLE: RLIMIT_CORE not 0 on darwin after ulimit re-exec');
    if(typeof process.execve!=='function')die(2,'BROKER_NODE_TOO_OLD: this Broker needs process.execve (Node >= 22.15.0 or >= 23.11.0); running '+process.version+'.');
    const env={...process.env,[REEXEC_ENV]:'1'};
    try{process.execve('/bin/sh',['/bin/sh','-c','ulimit -c 0 && exec "$@"','--',process.execPath,...process.execArgv,...process.argv.slice(1)],env);}
    catch(e){die(2,'BROKER_DUMPABLE: re-exec failed '+(e.code??''));}
  }
}else if(!(coreZero()&&nonDumpable())){
  if(process.env[REEXEC_ENV]==='1')die(2,'BROKER_DUMPABLE: still dumpable or RLIMIT_CORE not 0 after the preload');
  // onboarding: process.execve exists from Node v22.15.0 / v23.11.0; on older Node the re-exec below used to fail with a bare "re-exec failed"
  if(typeof process.execve!=='function')die(2,'BROKER_NODE_TOO_OLD: this Broker needs process.execve (Node >= 22.15.0 or >= 23.11.0); running '+process.version+'. Upgrade Node, or start the Broker already non-dumpable with the preload');
  const so=values.preload;
  if(typeof so!=='string'||!so)die(2,'BROKER_DUMPABLE: RLIMIT_CORE must be 0 and the process non-dumpable; pass --preload /abs/libset-nondumpable.so (or start with it preloaded)');
  if(!isAbsolute(so)||normalize(so)!==so)die(2,'BROKER_PRELOAD: need an absolute path (normalised: no ".." or "//")');
  {let st;try{st=lstatSync(so);}catch(e){die(2,'BROKER_PRELOAD: '+(e.code??'MISSING'));}
    if(st.isSymbolicLink()||!st.isFile())die(2,'BROKER_PRELOAD: not a regular file');
    if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_PRELOAD: not owned by the Broker uid or root');
    if(st.mode&0o022)die(2,'BROKER_PRELOAD: group/other writable');}
  const env={...process.env,LD_PRELOAD:so,[REEXEC_ENV]:'1'};
  try{process.execve(process.execPath,[process.execPath,...process.execArgv,...process.argv.slice(1)],env);}
  catch(e){die(2,'BROKER_DUMPABLE: re-exec failed '+(e.code??''));}
}
// every top-level key readConfig() below reads. Anything else in guard-broker.json refuses the start (BROKER_CONFIG_UNKNOWN_KEY).
const CONFIG_KEYS=new Set(['evidence_key_path','webhook','allowed_uids','delegations_path','agents','actuators','actuator_manifest','approval','guard_host_uids','guard_uids','guard_uid_enabled','prepare_rate','logged_push_uids','anchor','grants','notify','kill_switch','identity','dlp','approval_ux','cumulative_budget','ifc','gate_safety']);
// keys that only make sense at the top level; inside actuators[kind] no actuator reads them (checked: src/actuators/*), so they are refused there
const BROKER_ONLY_KEYS=new Set(['prepare_rate','guard_host_uids','guard_uids','guard_uid_enabled','allowed_uids','evidence_key_path','delegations_path','logged_push_uids','anchor','grants','notify','actuator_manifest','kill_switch','identity','dlp','approval_ux','cumulative_budget','ifc','gate_safety']);
function readConfig(){
  let dfd;try{dfd=openSync('.',FS.O_RDONLY|FS.O_DIRECTORY);}catch(e){die(2,'BROKER_CONFIG_DIR: '+(e.code??'OPEN_FAILED'));}
  try{const d=fstatSync(dfd);if(!d.isDirectory())die(2,'BROKER_CONFIG_DIR: not a directory');
    if(uid!==null&&d.uid!==uid)die(2,'BROKER_CONFIG_DIR: not owned by the Broker uid');
    if(d.mode&0o077)die(2,'BROKER_CONFIG_DIR: group/other bits set');}finally{try{closeSync(dfd);}catch{}}
  let fd;try{fd=openSync(CONFIG_NAME,FS.O_RDONLY|FS.O_NOFOLLOW);}catch(e){die(2,'BROKER_CONFIG: '+(e.code??'OPEN_FAILED'));}
  try{
    const st=fstatSync(fd);
    if(!st.isFile())die(2,'BROKER_CONFIG: not a regular file');
    if(uid!==null&&st.uid!==uid)die(2,'BROKER_CONFIG: not owned by the Broker uid');
    if((st.mode&0o777)!==0o600)die(2,'BROKER_CONFIG: mode must be 0600');
    if(st.size>4096)die(2,'BROKER_CONFIG: too large');
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(!r)break;n+=r;}
    let j;try{j=JSON.parse(b.subarray(0,n).toString('utf8'));}catch{die(2,'BROKER_CONFIG: bad JSON');}
    // fail closed on a key this Broker does not know. A misspelt or misplaced setting used to be ignored without a
    // word (for example prepare_rate inside actuators[kind], where it has no effect). Only the key NAME is reported (sanitised, capped).
    if(j!==null&&typeof j==='object'&&!Array.isArray(j)){
      const nm=(k)=>/^[A-Za-z0-9_.-]{1,40}$/.test(k)?k:'?';
      const unknown=Object.keys(j).filter((k)=>!CONFIG_KEYS.has(k));
      if(unknown.length)die(2,'BROKER_CONFIG_UNKNOWN_KEY: '+unknown.slice(0,5).map(nm).join(', ')+' (not a guard-broker.json key)');
      if(j.actuators&&typeof j.actuators==='object'&&!Array.isArray(j.actuators))for(const [kind,c] of Object.entries(j.actuators))
        if(c&&typeof c==='object'&&!Array.isArray(c)){const m=Object.keys(c).filter((k)=>BROKER_ONLY_KEYS.has(k));
          if(m.length)die(2,'BROKER_CONFIG_MISPLACED_KEY: '+m.slice(0,5).map(nm).join(', ')+' is a Broker-level key; it has no effect inside actuators['+nm(kind)+'] (put it at the top level)');}
    }
    return {keyPath:j&&typeof j.evidence_key_path==='string'?j.evidence_key_path:null,webhook:j&&j.webhook!==undefined?j.webhook:undefined,
      allowedUids:(j&&Array.isArray(j.allowed_uids))?j.allowed_uids.filter(x=>Number.isInteger(x)&&x>=0):[],
      // common actuator (all optional; absent = the Broker behaves as before): delegations_path (absolute, Broker-owned 0600
      // file), agents {"agent:id":[uid,...]} (which peer uid may speak for which agent id), actuators {"op.kind":{...}}.
      delegationsPath:j&&j.delegations_path!==undefined?j.delegations_path:undefined,agents:j&&j.agents!==undefined?j.agents:undefined,actuators:j&&j.actuators!==undefined?j.actuators:undefined,actuatorManifest:j&&j.actuator_manifest!==undefined?j.actuator_manifest:undefined,
      // owner-card signature check for actuate: {mode:'test'|'prod', allowed_signers, krl, test_signers?, founder_pin? XOR deployment_profile?, sig_dir? (scratch dir for ssh-keygen -Y verify; default the OS tmp dir)} -> src/approval-config.mjs buildApprovalVerifier (same as the Guard's card)
      approval:j&&j.approval!==undefined?j.approval:undefined,
      // peer uids of the Guard HOST process (not the agent): guard_host_uids. Honoured ONLY with guard_uid_enabled:true (: off by
      // default). The legacy key guard_uids is parsed so a leftover + enabled can be refused (not honoured).
      guardHostUids:j&&j.guard_host_uids!==undefined?j.guard_host_uids:undefined,guardUids:j&&j.guard_uids!==undefined?j.guard_uids:undefined,guardUidEnabled:j&&j.guard_uid_enabled===true,
      // actuate_prepare rate limit {window_ms, max} per agent + op_kind + target (default 10 per 60 s; bad -> PREPARE_RATE_BAD at start)
      prepareRate:j&&j.prepare_rate!==undefined?j.prepare_rate:undefined,
      // peer uids (typically the MCP shell, guard-mcp, under its own uid) whose git.push without an owner-signed statement may take the
      // logged path (git.push logged_refs). Default [] = none. It never skips the owner signature for anything else.
      loggedPushUids:j&&j.logged_push_uids!==undefined?j.logged_push_uids:undefined,
      // journal anchors (src/anchor/): {require:'off'|'high_risk'|'all', timeout_ms?, logged_max_unanchored?, logged_max_age_ms?,
      // witness?:{dir:'/abs/dir', key_path:'/abs/key', id?}, witness_socket?:{path, key_id, id?, timeout_ms?}, git?:{work, branch?, bare | remote...}}.
      // Absent = Tier 1 (the local tail anchor) only, as before.
      anchor:j&&j.anchor!==undefined?j.anchor:undefined,
      // budgeted grants (src/grant.mjs): {owner_signers:'/abs', krl:'/abs', principal, sig_dir?}. Absent = no grant can be registered.
      // sig_dir defaults to approval.sig_dir, else the socket directory (never the system temporary directory); both owner files are read once at start.
      grants:j&&j.grants!==undefined?j.grants:undefined,
      // metadata-only notification hook (src/notify-hook.mjs): {command:'/abs/executable', timeout_ms?, format?:'json'|'otlp'}. Absent = no notifications.
      notify:j&&j.notify!==undefined?j.notify:undefined,
      // kill switch (src/security/kill-switch-wiring.mjs): {dir?, required?, witness_path?}; absent = the workspace's or this directory's kill-switch
      killSwitch:j&&j.kill_switch!==undefined?j.kill_switch:undefined,
      // server-side tenant mapping for tenant-scoped kill switches: {tenant?, agent_tenants?}
      identity:j&&j.identity!==undefined?j.identity:undefined,
    // actuate safety settings (src/security/broker-safety-config.mjs); only those present, so other configs keep their settings record
    ...(j&&BROKER_SAFETY_KEYS.some((k)=>j[k]!==undefined)?{safety:Object.fromEntries(BROKER_SAFETY_KEYS.filter((k)=>j[k]!==undefined).map((k)=>[k,j[k]]))}:{})};
  }finally{try{closeSync(fd);}catch{}}
}
// onboarding: ONE Broker per state directory (its cwd, which also holds webhook-journal.jsonl) and per socket path.
// Before this, a second start silently unlinked the first Broker's socket (and ready file): the first kept running,
// unreachable but still holding the key and webhook URL and answering open connections with its old config, and
// stopping it later deleted the NEW Broker's socket. Now: ./guard-broker.lock (pid + process start time, O_EXCL) and a
// connect probe of the socket path; a second Broker refuses to start (exit 2, BROKER_ALREADY_RUNNING). A lock or socket
// left by a dead Broker (kill -9, power loss) is reclaimed. Unknown / unreadable state refuses to start (fail closed).
const LOCK_NAME='guard-broker.lock';
function procStart(pid){if(process.platform==='darwin')return darwinProcStart(pid);try{const t=readFileSync('/proc/'+pid+'/stat','utf8');return t.slice(t.lastIndexOf(')')+2).split(' ')[19]??null;}catch{return null;}}
function acquireLock(){
  {let dfd;try{dfd=openSync('.',FS.O_RDONLY|FS.O_DIRECTORY);}catch(e){die(2,'BROKER_CONFIG_DIR: '+(e.code??'OPEN_FAILED'));}
   try{const d=fstatSync(dfd);if(uid!==null&&d.uid!==uid)die(2,'BROKER_CONFIG_DIR: not owned by the Broker uid');
     if(d.mode&0o077)die(2,'BROKER_CONFIG_DIR: group/other bits set');}finally{try{closeSync(dfd);}catch{}}}
  for(let attempt=0;attempt<2;attempt++){
    try{const fd=openSync(LOCK_NAME,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);
      try{writeSync(fd,process.pid+' '+(procStart(process.pid)??'?')+'\n');}finally{closeSync(fd);}
      process.on('exit',()=>{try{if(readFileSync(LOCK_NAME,'utf8').startsWith(process.pid+' '))unlinkSync(LOCK_NAME);}catch{}});
      return;}
    catch(e){
      if(e.code!=='EEXIST')die(2,'BROKER_LOCK: '+(e.code??'OPEN_FAILED'));
      let txt='';try{txt=readFileSync(LOCK_NAME,'utf8');}catch(e2){if(e2.code==='ENOENT')continue;die(2,'BROKER_LOCK: '+(e2.code??'READ_FAILED'));}
      const m=/^(\d{1,10}) (\S+)\n?$/.exec(txt);
      if(!m)die(2,'BROKER_LOCK: ./'+LOCK_NAME+' is unreadable; remove it only if no Broker is running in this directory');
      const opid=Number(m[1]);let alive=false;
      try{process.kill(opid,0);alive=true;}catch(e3){alive=e3.code==='EPERM';}
      if(alive&&(m[2]==='?'||procStart(opid)===m[2]))die(2,'BROKER_ALREADY_RUNNING: another Broker (pid '+opid+') holds ./'+LOCK_NAME+' in this state directory');
      try{unlinkSync(LOCK_NAME);}catch(e4){if(e4.code!=='ENOENT')die(2,'BROKER_LOCK: '+(e4.code??'STALE_UNLINK_FAILED'));}   // dead owner: reclaim, then retry once
    }}
  die(2,'BROKER_LOCK: could not acquire ./'+LOCK_NAME);
}
// socket path: refuse a live listener or a non-socket; remove only a stale socket (nobody accepts connections on it)
async function claimSocketPath(p){
  let st;try{st=lstatSync(p);}catch(e){if(e.code==='ENOENT')return;die(2,'BROKER_SOCKET: '+(e.code??'LSTAT_FAILED'));}
  if(!st.isSocket())die(2,'BROKER_SOCKET: '+p+' exists and is not a socket; refusing to remove it');
  const r=await new Promise((res)=>{const c=netConnect(p);const t=setTimeout(()=>{c.destroy();res('TIMEOUT');},1500);
    c.on('connect',()=>{clearTimeout(t);c.destroy();res('LIVE');});c.on('error',(e)=>{clearTimeout(t);res(e.code??'ERROR');});});
  if(r==='LIVE'||r==='TIMEOUT')die(2,'BROKER_ALREADY_RUNNING: a Broker is already listening on '+p+(r==='TIMEOUT'?' (it did not answer a connect within 1.5 s; not removing its socket)':''));
  if(r!=='ECONNREFUSED')die(2,'BROKER_SOCKET: existing socket not reclaimable ('+r+')');
  try{unlinkSync(p);}catch(e){if(e.code!=='ENOENT')die(2,'BROKER_SOCKET: '+(e.code??'STALE_UNLINK_FAILED'));}
}
acquireLock();   // before the ready file is touched: a refused second Broker must not erase the first one's ready file
// the ready file is removed before anything else, so a stale one never signals this start
const READY_FILE=(()=>{const f=values['ready-file'];if(f===undefined)return null;
  if(typeof f!=='string'||!isAbsolute(f)||normalize(f)!==f)die(2,'BROKER_READY_FILE: need an absolute path');
  let st;try{st=lstatSync(dirname(f));}catch(e){die(2,'BROKER_READY_FILE_DIR: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isDirectory())die(2,'BROKER_READY_FILE_DIR: not a directory');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_READY_FILE_DIR: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_READY_FILE_DIR: group/other writable');
  try{unlinkSync(f);}catch(e){if(e.code!=='ENOENT')die(2,'BROKER_READY_FILE: '+(e.code??'UNLINK_FAILED'));}
  return f;})();
const CFG=readConfig();
let WEBHOOK_CFG=null;
if(CFG.webhook!==undefined){try{WEBHOOK_CFG=parseWebhookConfig(CFG.webhook);}catch(e){die(2,'BROKER_WEBHOOK: '+(e.code??'WEBHOOK_CONFIG_BAD'));}}
const keyPath=CFG.keyPath;
// the common actuator settings are checked here, before the key is read (codes only)
const ACT_ON=CFG.delegationsPath!==undefined||CFG.agents!==undefined||CFG.actuators!==undefined||CFG.actuatorManifest!==undefined;
const AGENTS=new Map();
let APPROVAL_VERIFIER=null,APPROVAL_MODE=null;
if(CFG.approval!==undefined){const a=CFG.approval;
  if(!a||typeof a!=='object'||Array.isArray(a)||(a.mode!=='test'&&a.mode!=='prod'))die(2,'BROKER_APPROVAL: approval.mode must be test or prod');
  try{APPROVAL_VERIFIER=buildApprovalVerifier(a,a.sig_dir);APPROVAL_MODE=a.mode;   // src/approval-config.mjs (also used by tools/verify-actuate-record.mjs); approval.deployment_profile = ONE absolute path, optional
    // The Broker runs with umask 0177 (socket 0600 from bind), which would make the verifier's mkdtemp scratch dir 0600 (no x) and every
    // verification fail closed. The synchronous part of the verifier (mkdtemp + writing the signature file) runs under umask 077; restored at once.
    APPROVAL_VERIFIER=withScratchUmask(APPROVAL_VERIFIER,0o077);}   // same umask handling, but the copy keeps the verifier's brand (the principal is read from it)
  catch(e){die(2,'BROKER_APPROVAL: '+(e.code??'VERIFIER_CONFIG_BAD'));}}
let GRANT_VERIFIER=null,NOTIFY=null;
if(CFG.grants!==undefined){const g=CFG.grants;
  if(!g||typeof g!=='object'||Array.isArray(g)||Object.keys(g).some((k)=>!['owner_signers','krl','principal','sig_dir'].includes(k)))die(2,'BROKER_GRANTS: GRANT_CONFIG_BAD (grants takes owner_signers, krl, principal and sig_dir)');
  // scratch for the signature check: grants.sig_dir, else approval.sig_dir, else the (private, checked) socket directory; never the system temp dir
  const gsd=g.sig_dir??(CFG.approval&&typeof CFG.approval==='object'&&typeof CFG.approval.sig_dir==='string'?CFG.approval.sig_dir:(typeof values.socket==='string'&&isAbsolute(values.socket)?dirname(values.socket):undefined));
  let gv;try{gv=createGrantVerifier({ownerSigners:g.owner_signers,krl:g.krl,principal:g.principal,sigDir:gsd});}catch(e){die(2,'BROKER_GRANTS: '+(typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:'GRANT_CONFIG_BAD'));}
  GRANT_VERIFIER=gv;}   // its scratch directory is set to 0700 explicitly, so the Broker's umask 0177 does not affect it
if(CFG.notify!==undefined){try{NOTIFY=createNotifyHook(CFG.notify);}catch(e){die(2,'BROKER_NOTIFY: '+(typeof e?.code==='string'?e.code:'NOTIFY_CONFIG_BAD'));}}
if((GRANT_VERIFIER||NOTIFY)&&!ACT_ON)die(2,'BROKER_ACTUATORS: grants and notify need the actuator settings (delegations_path, agents, actuators)');
if(ACT_ON){
  if(typeof CFG.delegationsPath!=='string'||!isAbsolute(CFG.delegationsPath)||normalize(CFG.delegationsPath)!==CFG.delegationsPath)die(2,'BROKER_ACTUATORS: delegations_path must be an absolute normalised path');
  if(!CFG.agents||typeof CFG.agents!=='object'||Array.isArray(CFG.agents))die(2,'BROKER_ACTUATORS: agents must be {"agent:id":[uid,...]}');
  for(const [a,u] of Object.entries(CFG.agents)){if(!/^[A-Za-z0-9._:@+-]{1,128}$/.test(a)||!Array.isArray(u)||!u.length||!u.every(x=>Number.isInteger(x)&&x>=0))die(2,'BROKER_ACTUATORS: agents must be {"agent:id":[uid,...]}');AGENTS.set(a,new Set(u));}
  if(CFG.guardUidEnabled===true){
    if(CFG.guardUids!==undefined&&CFG.guardHostUids!==undefined)die(2,'BROKER_ACTUATORS: GUARD_HOST_UIDS_CONFLICT (both guard_host_uids and legacy guard_uids are set)');
    if(CFG.guardUids!==undefined&&CFG.guardHostUids===undefined)die(2,'BROKER_ACTUATORS: GUARD_HOST_UIDS_LEGACY (guard_uids is not honoured; use guard_host_uids)');
    if(!Array.isArray(CFG.guardHostUids)||!CFG.guardHostUids.every((x)=>Number.isInteger(x)&&x>=0))die(2,'BROKER_ACTUATORS: GUARD_HOST_UIDS_BAD (guard_host_uids must be [uid,...])');
    if(CFG.guardHostUids.length===0)die(2,'BROKER_ACTUATORS: GUARD_HOST_UIDS_EMPTY (guard_uid_enabled:true needs at least one Guard host uid in guard_host_uids)');   // 21
    const me=process.getuid();
    if(!Number.isInteger(me))die(2,'BROKER_ACTUATORS: GUARD_HOST_UID_INDISTINGUISHABLE (cannot tell the Broker uid from a host uid)');
    const hosts=new Set(CFG.guardHostUids);
    if(hosts.has(me))die(2,'BROKER_ACTUATORS: GUARD_HOST_UID_IS_BROKER (guard_host_uids contains the Broker uid; guard-uid needs a separate Guard host uid)');
    for(const [a,u] of AGENTS)for(const x of u)if(hosts.has(x))die(2,'BROKER_ACTUATORS: GUARD_HOST_UID_OVERLAPS_AGENT (guard_host_uids overlaps agents['+JSON.stringify(a)+'])');
  }else if(CFG.guardHostUids!==undefined&&(!Array.isArray(CFG.guardHostUids)||!CFG.guardHostUids.every((x)=>Number.isInteger(x)&&x>=0)))die(2,'BROKER_ACTUATORS: GUARD_HOST_UIDS_BAD (guard_host_uids must be [uid,...])');
  if(CFG.actuators!==undefined&&(!CFG.actuators||typeof CFG.actuators!=='object'||Array.isArray(CFG.actuators)))die(2,'BROKER_ACTUATORS: actuators must be an object');
  if(CFG.actuatorManifest!==undefined&&typeof CFG.actuatorManifest!=='string')die(2,'BROKER_ACTUATORS: ACTUATOR_MANIFEST_PATH_BAD');
  if(CFG.loggedPushUids!==undefined&&(!Array.isArray(CFG.loggedPushUids)||CFG.loggedPushUids.length>64||!CFG.loggedPushUids.every((x)=>Number.isInteger(x)&&x>=0)))die(2,'BROKER_ACTUATORS: LOGGED_PUSH_UIDS_BAD (logged_push_uids must be [uid,...])');
}
let KSCFG,IDENTITY;
try{KSCFG=parseKillSwitchConfig(CFG.killSwitch);}catch(e){die(2,'BROKER_KILL_SWITCH: '+(e.code??'KILL_SWITCH_CONFIG_BAD'));}
try{IDENTITY=parseBrokerIdentity(CFG.identity,AGENTS);}catch(e){die(2,'BROKER_IDENTITY: '+(e.code??'IDENTITY_CONFIG_BAD'));}
let SAFETY;try{SAFETY=parseBrokerSafety(CFG.safety);}catch(e){die(2,'BROKER_SAFETY_CONFIG_BAD: '+(e.detail??'safety'));}
let KSDIRS;try{KSDIRS=brokerKillSwitchDirs(process.cwd(),KSCFG);}catch(e){die(2,'BROKER_KILL_SWITCH: '+(e.code??'KILL_SWITCH_CONFIG_BAD'));}
// peercred: answer HMAC / compare only for connecting-peer uids in the
// allow-list from guard-broker.json ('allowed_uids'). DEFAULT (absent / empty) => deny all keyed answers (health
// still gives key_id only). If the peer uid cannot be determined => deny. The uid is read, once per connection, by a
// stand-alone helper (src/broker-peercred.c) that getsockopt(SO_PEERCRED)s the accepted fd (fd 3): the kernel captured
// the peer's uid at connect() time (race-free, not spoofable short of CAP_SETUID). No Node native addon, no npm dep,
// no privilege. Without a valid --peercred-helper the Broker cannot verify the peer and denies every keyed answer.
const ALLOWED_UIDS=new Set(CFG.allowedUids);
const sockPath=values.socket;
if(typeof keyPath!=='string'||!keyPath||!isAbsolute(keyPath)||normalize(keyPath)!==keyPath)
  die(2,'BROKER_KEY_PATH: guard-broker.json must name an absolute evidence_key_path; a key value is not accepted');
if(typeof sockPath!=='string'||!sockPath||!isAbsolute(sockPath)||normalize(sockPath)!==sockPath)
  die(2,'BROKER_SOCKET: need an absolute --socket path (normalised: no ".." or "//")');
// onboarding: a Unix socket path must fit sockaddr_un.sun_path (107 bytes + NUL on Linux). Longer paths used to end in an unhandled
// `listen EINVAL` stack trace; refuse up front with a code instead (same exit code, still before any config or key is read).
{const sm=socketPathMax();if(Buffer.byteLength(sockPath)>sm)die(2,'BROKER_SOCKET: path too long ('+Buffer.byteLength(sockPath)+' bytes; the Unix-socket limit is '+sm+'). Use a shorter --socket path');}
// refuse obviously-wrong argv (a 64-hex "path" used as a value)
if(/^[0-9a-fA-F]{64}$/.test(keyPath))die(2,'BROKER_KEY_PATH: a key value is not accepted');
// socket mode and socket directory are checked before the key is read
const SOCK_MODE=(()=>{const raw=String(values['socket-mode']??'0600');if(raw!=='0600'&&raw!=='600'&&raw!=='0660'&&raw!=='660')die(2,'BROKER_SOCKET_MODE: only 0600 or 0660');return parseInt(raw,8);})();
{let st;try{st=lstatSync(dirname(sockPath));}catch(e){die(2,'BROKER_SOCKET_DIR: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isDirectory())die(2,'BROKER_SOCKET_DIR: not a directory');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_SOCKET_DIR: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_SOCKET_DIR: group/other writable');}
const PEERCRED_HELPER=(()=>{const h=values['peercred-helper'];if(typeof h!=='string'||!h)return null;
  if(!isAbsolute(h)||normalize(h)!==h)die(2,'BROKER_PEERCRED_HELPER: need an absolute path');
  let st;try{st=lstatSync(h);}catch(e){die(2,'BROKER_PEERCRED_HELPER: '+(e.code??'MISSING'));}
  if(st.isSymbolicLink()||!st.isFile())die(2,'BROKER_PEERCRED_HELPER: not a regular file');
  if(uid!==null&&st.uid!==uid&&st.uid!==0)die(2,'BROKER_PEERCRED_HELPER: not owned by the Broker uid or root');
  if(st.mode&0o022)die(2,'BROKER_PEERCRED_HELPER: group/other writable');
  if(!(st.mode&0o100))die(2,'BROKER_PEERCRED_HELPER: not executable by owner');
  return h;})();
const KEYED_OPS=new Set(['guard_hmac','guard_hmac_many','compare','webhook_health','webhook_send','actuate']);   // + actuate (allowed peer uids; the delegation decides)
const OWNER_OPS=new Set(['quit','webhook_resolve','webhook_unknown','owner_compare','actuate_pending','actuate_approve','actuate_reject','actuate_resolve','actuate_verify',
  'actuate_approve_batch','actuate_grant_add','actuate_grant_list','actuate_grant_revoke']);   // batch approval and grants: the owner only, never an agent peer   // peer uid must be this Broker's own uid.: + quit (was unauthenticated: any local process could stop the Broker)
const OWNER_COMPARE_DOMAINS=new Set(['screensha']);   // the only answers gated by peer uid
// read the connecting peer's uid once, from the accepted socket's fd, via SO_PEERCRED. null = cannot determine -> deny.
// asynchronous. The helper gets its own copy of the accepted fd at spawn (fd 3), so a later fd-number reuse cannot
// point it at another socket. done(uid|null, result) is called at most once; the returned cancel() kills the helper and
// suppresses done (connection closed first).
const PEER_TIMEOUT_MS=2000,PEER_OUT_MAX=256;
const PEERCRED_ENV=Object.freeze({});   // empty allowlist: see spawn in peerUid()
function peerUid(c,done){
  if(!PEERCRED_HELPER){done(null,'no-helper');return ()=>{};}
  const fd=c&&c._handle&&typeof c._handle.fd==='number'&&c._handle.fd>=0?c._handle.fd:null;
  if(fd===null){done(null,'no-fd');return ()=>{};}
  let child=null,timer=null,fin=false,out='';
  const end=()=>{fin=true;if(timer){clearTimeout(timer);timer=null;}if(child&&child.exitCode===null&&child.signalCode===null)try{child.kill('SIGKILL');}catch{}};
  const finish=(u,why)=>{if(fin)return;end();done(u,why);};
  // The helper (src/broker-peercred.c) uses no environment: only getsockopt(fd 3, SO_PEERCRED) and printf. Its env is an empty
  // allowlist so nothing of the Broker's process.env (GIT_*, SSH_*, proxies, XDG_*, LD_*, or any other variable) is inherited.
  // (Node spawn without `env` inherits the parent; with env:{} the child environ is empty.) Timeout (PEER_TIMEOUT_MS) and
  // fail-closed (null uid on any failure) are unchanged.
  try{child=spawn(PEERCRED_HELPER,[],{stdio:['ignore','pipe','ignore',fd],env:PEERCRED_ENV});}catch{finish(null,'spawn');return ()=>{};}
  child.on('error',()=>finish(null,'error'));
  if(!child.stdout){finish(null,'spawn');return ()=>{};}   // B1: EMFILE/ENFILE spawn returns a child with no stdio (error follows): fail closed, never a TypeError
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',(d)=>{out+=d;if(out.length>PEER_OUT_MAX)finish(null,'bad-output');});
  child.on('close',(code)=>{if(code!==0)return finish(null,'exit');
    const parts=out.trim().split(/\s+/);const u=parts.length>=2?Number(parts[1]):NaN;finish(Number.isInteger(u)&&u>=0?u:null,Number.isInteger(u)&&u>=0?'ok':'bad-output');});
  timer=setTimeout(()=>finish(null,'timeout'),PEER_TIMEOUT_MS);
  return ()=>{if(!fin)end();};
}
// metrics: fixed vocabularies only (an unknown op / domain is never echoed)
const METRIC_OPS=new Set(['health','guard_hmac','guard_hmac_many','compare','quit','hmac','mac','digest','webhook_health','webhook_send','webhook_resolve','webhook_unknown','owner_compare','actuate','actuate_prepare','actuate_status','actuate_pending','actuate_approve','actuate_reject','actuate_resolve','actuate_verify','actuate_approve_batch','actuate_grant_add','actuate_grant_list','actuate_grant_revoke']);   // webhook / owner ops (fixed names)
const metric=(o)=>{try{process.stderr.write(JSON.stringify(o)+'\n');}catch{}};
const COMPARE_DOMAINS=new Set(['secval','secorigin','destid','dest','actionfp','bodyint','decisionfp','hex','newnum','outtok','policy','resendfp','runid','srcpath','srcseal']);
const COMPARE_MAX=1024;
// every domain src/guard.mjs keys evidence under (guard_hmac answers only these)
const GUARD_DOMAINS=new Set(['dest','destid','actionfp','decisionfp','srcpath','srcseal','runid','outtok','newnum','secval','secorigin',
  'stmtsha','sigsha','scopefp','bodyint','autodedupe','policy','pinsfp','resendfp','hex','guardself','denybody','denytok','screensha']);   // keyed digest of the exact approval-screen bytes   // seesaw: keyed fps of human-denied bodies / their confidential-traced tokens (survive a restart)   // keyed self-fp of the FULL guard id (identity match; alias is display only)
const SERVE_GUARD=values['serve-guard']===true;
const GUARD_BATCH_MAX=65536;
const MAX_LINE=8<<20;

let EVK;
try{EVK=loadEvidenceKey(keyPath);}catch(e){die(1,e.code??String(e.message??e));}
// journal anchors: the Tier 1 local tail anchor is always on; "anchor" adds the policy and an optional Tier 2 witness sink.
// Fail closed at start: a bad policy, a required anchor without a sink, an unreadable witness key -> exit 2 (BROKER_ANCHOR: <code>).
let ANCHOR_POLICY=null;
if(CFG.anchor!==undefined){const a=CFG.anchor;
  if(!a||typeof a!=='object'||Array.isArray(a))die(2,'BROKER_ANCHOR: ANCHOR_CONFIG_BAD (anchor must be an object)');
  if(!ACT_ON)die(2,'BROKER_ANCHOR: ANCHOR_CONFIG_BAD (anchor needs the actuator settings: delegations_path, agents, actuators)');
  const {witness,witness_socket,git,...pol}=a;const sinks=[];
  if(witness!==undefined){try{sinks.push(buildWitnessSink(witness));}catch(e){die(2,'BROKER_ANCHOR: '+(typeof e?.code==='string'?e.code:'ANCHOR_SINK_BAD')+(typeof e?.detail==='string'?' ('+e.detail+')':''));}}
  // the witness daemon over its socket and the anchor repository (src/anchor/config.mjs); checked here, before anything is served
  try{sinks.push(...buildTier2Sinks({witness_socket,git}));}catch(e){die(2,'BROKER_ANCHOR: '+(typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:'ANCHOR_CONFIG_BAD')+(typeof e?.detail==='string'?' ('+e.detail+'; use a shorter path)':''));}
  try{ANCHOR_POLICY=createAnchorPolicy({sinks,config:pol});}catch(e){die(2,'BROKER_ANCHOR: '+(typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:'ANCHOR_CONFIG_BAD'));}
}
let WEBHOOK=null;
if(WEBHOOK_CFG){WEBHOOK=createWebhookService(WEBHOOK_CFG,{hmac:EVK.hmac,journalFile:pjoin(process.cwd(),WEBHOOK_JOURNAL_FILE)});
  const h=WEBHOOK.health();if(!h.ready)die(2,'BROKER_WEBHOOK: '+h.refusal);}
// the common actuator layer. On when the config names delegations/agents/actuators; discord.post uses the webhook above.
let ENGINE=null;
if(ACT_ON){let acts;try{acts=await loadActuators(undefined,CFG.actuatorManifest!==undefined?{manifestPath:CFG.actuatorManifest}:undefined);}catch(e){die(2,'BROKER_ACTUATORS: '+(e.code??'LOAD_FAILED'));}
  // per-operation config checks that must hold before the Broker serves anything (git.push branch policy: logged_refs / protected_refs)
  for(const [k,m] of acts)if(m.policy&&typeof m.policy.checkConfig==='function'){let r;try{r=m.policy.checkConfig({config:actuatorConfig(k,CFG.actuators?.[k]??null)});}catch{r={ok:false,code:'ACTUATOR_CONFIG_CHECK_FAILED'};}
    if(!r||r.ok!==true)die(2,'BROKER_ACTUATORS: '+k+' '+(r&&typeof r.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(r.code)?r.code:'ACTUATOR_CONFIG_BAD'));}
  // the settings the journal records at start (policy-change broker-settings): one sha256 per setting and per actuator's resolved
  // settings, never the values themselves (a setting may hold a secret or a private path)
  const settingSha=(v)=>{try{return policyHash('sha256').update(JSON.stringify(v===undefined?null:v)).digest('hex');}catch{return 'unreadable';}};
  const POLICY_SETTINGS={};for(const [k,v] of Object.entries(CFG))if(typeof v!=='function')POLICY_SETTINGS['broker.'+k]=settingSha(v);
  for(const k of acts.keys()){let ac;try{ac=actuatorConfig(k,CFG.actuators?.[k]??null);}catch{ac='unreadable';}POLICY_SETTINGS['actuator.'+k]=settingSha(ac);}
  let IFCS;try{const w=workspaceIfc(process.cwd(),{broker:SAFETY.ifc});try{checkGateTenant(w,CFG.identity);}catch(e){die(2,'BROKER_IDENTITY: '+e.code);}if(CFG.safety?.gate_safety!==undefined)resolveGateSettings(w.gate??{},{...CFG.safety,...(CFG.killSwitch?{kill_switch:CFG.killSwitch}:{})});IFCS=openActuateIfc(process.cwd(),SAFETY.ifc,SAFETY.dlp,w);const ip=ifcPinOf(w);if(ip)POLICY_SETTINGS['broker.ifc_in_force']=settingSha(ip);}catch(e){die(2,(e.code??'IFC_CONFIG_BAD')+': '+(e.detail??'ifc'));}
  ENGINE=createActuatorEngine({ifcStore:IFCS,policySettings:POLICY_SETTINGS,killSwitchDir:KSDIRS.primary,killSwitchAlsoDirs:KSDIRS.others,killSwitchWitnessPath:KSDIRS.witnessPath,killSwitchRequired:KSDIRS.required,...IDENTITY,dir:process.cwd(),...SAFETY,actuators:acts,ctxFor:(k)=>({config:actuatorConfig(k,CFG.actuators?.[k]??null),webhook:WEBHOOK}),journalFile:pjoin(process.cwd(),ACTUATOR_JOURNAL),hmac:EVK.hmac,
    delegations:createDelegationStore(CFG.delegationsPath),agents:AGENTS,guardHostUids:CFG.guardHostUids,guardUidEnabled:CFG.guardUidEnabled===true,loggedPushUids:CFG.loggedPushUids,selfUid:process.getuid(),verifier:APPROVAL_VERIFIER??undefined,approvalMode:APPROVAL_MODE??undefined,prepareRate:CFG.prepareRate,...(ANCHOR_POLICY?{anchorPolicy:ANCHOR_POLICY}:{}),
    ...(GRANT_VERIFIER?{grantVerifier:GRANT_VERIFIER}:{}),...(NOTIFY?{notify:NOTIFY}:{})});
  if(!ENGINE.ok())die(2,'BROKER_ACTUATORS: '+ENGINE.code());
  // the Tier 2 start-up check (every witness record covered by the local journal) before the socket opens: a rollback stops the start
  if(ANCHOR_POLICY){const af=await ENGINE.anchorCheck();if(af)die(2,'BROKER_ANCHOR: '+af);}}

await claimSocketPath(sockPath);
// only the operations that can reach out are limited, so HMAC, health and status traffic keeps flowing under load
const inFlight=createInFlightLimit();const LIMITED_OPS=new Set(['actuate','actuate_prepare','webhook_send']);
const server=createServer({allowHalfOpen:true},(c)=>{   // half-open so lines held for the peer uid are still answered after the peer's end()
  c.setEncoding('utf8');
  c.on('error',()=>{});   // a peer reset (e.g. after COMPARE_BUDGET) must not end the Broker process
  // the peer uid settles asynchronously; peerAllowed / denyReason / isOwner are set in that callback and
  // nothing is answered before it. Every write goes through 's per-connection promise chain, so answers (sync ops and the
  // async webhook ops alike) leave in request order, and the end after a peer half-close is queued behind them.
  let pUid=null,peerAllowed=false,isOwner=false,denyReason='PEER_UID_UNKNOWN',settled=false,closed=false,peerEnded=false;
  let buf='';let compares=0;let heldSince=null;let chain=Promise.resolve();
  const t0=performance.now();
  const w=(o)=>{if(!closed)try{c.write(JSON.stringify(o)+'\n');}catch{}};
  const endQ=(s)=>{chain=chain.then(()=>{if(!closed)try{s===undefined?c.end():c.end(s);}catch{}});};
  const pump=()=>{
    if(!settled||closed)return;
    let i;
    while((i=buf.indexOf('\n'))>=0){
      const line=buf.slice(0,i);buf=buf.slice(i+1);
      if(!line.trim())continue;
      const tq=heldSince??performance.now();   // queued since: the first held byte (held lines) or now
      let req,out;
      try{req=JSON.parse(line);}catch{out={ok:false,error:'BAD_JSON'};chain=chain.then(()=>w(out));continue;}
      const id=req&&req.id;
      if(req&&KEYED_OPS.has(req.op)&&!peerAllowed){out={id,ok:false,error:denyReason};chain=chain.then(()=>w(out));continue;}   // keyed answers only for allowed peer uids
      if(req&&OWNER_OPS.has(req.op)&&!isOwner){out={id,ok:false,error:pUid===null?'PEER_UID_UNKNOWN':'OWNER_ONLY'};chain=chain.then(()=>w(out));continue;}
      if(req&&req.op==='compare'&&++compares>COMPARE_MAX){endQ(JSON.stringify({id,ok:false,error:'COMPARE_BUDGET'})+'\n');buf='';return;}
      // answers stay in request order (a webhook_send is async; the client sends one request at a time anyway)
      const counted=!!req&&LIMITED_OPS.has(req.op);
      if(counted&&!inFlight.take()){chain=chain.then(()=>w({id,ok:false,error:'BROKER_OVERLOADED'}));continue;}
      chain=chain.then(async()=>{const ts=performance.now();let o;try{o={id,ok:true,...(await handle(req,{uid:pUid}))};}catch(err){o={id,ok:false,error:err.code??'BROKER_ERROR'};}finally{if(counted)inFlight.release();}w(o);
        const ms=performance.now()-ts,queued=ts-tq;
        if(ms>=SLOW_MS||queued>=SLOW_MS){const op=req&&METRIC_OPS.has(req.op)?req.op:'other';const d=req&&typeof req.domain==='string'&&(GUARD_DOMAINS.has(req.domain)||COMPARE_DOMAINS.has(req.domain))?req.domain:undefined;
          metric({broker_metric:'slow_request',op,...(d?{domain:d}:{}),n:op==='guard_hmac_many'&&Array.isArray(req.raws)?req.raws.length:1,ms:Math.round(ms),queued_ms:Math.round(queued)});}});
    }
    heldSince=null;
    if(peerEnded)endQ();
  };
  // SO_PEERCRED uid of the connecting peer (null = undeterminable);: asynchronous, lines held until it settles
  const cancelPeer=peerUid(c,(u,result)=>{
    if(closed)return;
    pUid=u;peerAllowed=u!==null&&ALLOWED_UIDS.has(u);denyReason=u===null?'PEER_UID_UNKNOWN':'PEER_NOT_ALLOWED';
    isOwner=u!==null&&uid!==null&&u===uid;   // owner ops only from this Broker's own uid
    settled=true;
    const ms=performance.now()-t0;
    if((result!=='ok'&&result!=='no-helper')||ms>=SLOW_MS)metric({broker_metric:'peer_uid',result,ms:Math.round(ms),held:(buf.match(/\n/g)||[]).length});
    pump();
  });
  c.on('data',(chunk)=>{
    if(closed)return;
    if(!settled&&heldSince===null)heldSince=performance.now();
    buf+=chunk;
    if(buf.length>MAX_LINE){buf='';endQ(JSON.stringify({ok:false,error:'BAD_JSON'})+'\n');return;}   // same bound; while held it caps all held lines
    pump();
  });
  // the peer half-closed. Settled: end once the queued answers are written. Held lines: answer them
  // once the uid settles (bounded by the 2000 ms kill timer), then end. Nothing held: nothing to answer -> drop it, kill its helper.
  c.on('end',()=>{peerEnded=true;if(settled)endQ();else if(buf.indexOf('\n')<0){closed=true;buf='';cancelPeer();c.destroy();}});
  c.on('close',()=>{closed=true;buf='';cancelPeer();});
});
function handle(req,peer){
  const op=req&&req.op;
  // kidstrict: key_id stays 8 hex (emitted); key_id32 is the 128-bit commitment (first 32 hex of sha256(K)) the Guard
  // keeps in memory to full-match replayed 32-hex rows. It is NOT the key (unkeyed sha256 prefix, which.. wrote to every
  // row) and the Guard never writes it to evidence.
  if(op==='health')return {key_id:EVK.id,key_id32:EVK.id32,pid:process.pid,uid:process.getuid?.()??null};
  if(op==='guard_hmac'){
    if(!SERVE_GUARD){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
    const domain=req.domain;
    if(typeof domain!=='string'||!GUARD_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    if(typeof req.raw!=='string'){const e=Error('BAD_REQUEST');e.code='BAD_REQUEST';throw e;}
    return {mac:EVK.hmac(req.raw,domain)};
  }
  if(op==='guard_hmac_many'){   // a batch of the same answers (one round trip for a loop of Guard lookups)
    if(!SERVE_GUARD){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
    const domain=req.domain;
    if(typeof domain!=='string'||!GUARD_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    if(!Array.isArray(req.raws)||req.raws.length>GUARD_BATCH_MAX||!req.raws.every(x=>typeof x==='string')){const e=Error('BAD_REQUEST');e.code='BAD_REQUEST';throw e;}
    return {macs:req.raws.map(x=>EVK.hmac(x,domain))};
  }
  if(op==='hmac'||op==='mac'||op==='digest'){const e=Error('HMAC_NOT_EXPORTED');e.code='HMAC_NOT_EXPORTED';throw e;}
  if(op==='compare'){
    const domain=typeof req.domain==='string'?req.domain:'secval';
    if(!COMPARE_DOMAINS.has(domain)){const e=Error('BAD_DOMAIN');e.code='BAD_DOMAIN';throw e;}
    const raw=req.raw;const mac=req.mac;
    if(raw==null||typeof mac!=='string'||!/^[0-9a-f]{16,128}$/i.test(mac)){const e=Error('BAD_COMPARE');e.code='BAD_COMPARE';throw e;}
    const got=EVK.hmac(String(raw),domain);
    const a=Buffer.from(got,'hex'),b=Buffer.from(String(mac).toLowerCase(),'hex');
    const match=a.length===b.length&&timingSafeEqual(a,b);
    return {match:!!match};
  }
  if(op==='webhook_health'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return WEBHOOK.health();}
  if(op==='webhook_send'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}
    // the delegation-free legacy send is for the loopback tests and demos only. A real Discord target is
    // reached through 'actuate' (delegation required). Refused before anything is written or sent.
    if(!legacyWebhookSendAllowed(WEBHOOK_CFG))return {dest_id:WEBHOOK_CFG.destId,outcome:'NOT_SENT',code:'DELEGATION_REQUIRED'};
    const hookStop=()=>{const ks=checkKillSwitchAll(KSDIRS.primary,KSDIRS.others,{tenant:tenantResolver(IDENTITY)(undefined),op_kind:'discord.post',tool:'webhook_send'},{witnessPath:KSDIRS.witnessPath,requireInitialized:KSDIRS.required});
      return ks.blocked?ks.code:null;};
    {const code=hookStop();if(code)return {dest_id:WEBHOOK_CFG.destId,outcome:'NOT_SENT',code};}
    return WEBHOOK.send({dest_id:req.dest_id,content:req.content,attempt_id:req.attempt_id,files:req.files},hookStop);}   // a Promise: awaited by the loop
  if(op==='webhook_resolve'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return WEBHOOK.resolve(req);}
  if(op==='webhook_unknown'){if(!WEBHOOK){const e=Error('WEBHOOK_NOT_CONFIGURED');e.code='WEBHOOK_NOT_CONFIGURED';throw e;}return {unknown:WEBHOOK.unknown()};}
  if(op==='owner_compare'){   // the owner checks an exported approval-screen record against its keyed hash in evidence
    if(!OWNER_COMPARE_DOMAINS.has(req.domain)||typeof req.raw!=='string'||typeof req.mac!=='string'||!/^[0-9a-f]{16,128}$/i.test(req.mac)){const e=Error('BAD_COMPARE');e.code='BAD_COMPARE';throw e;}
    const a=Buffer.from(EVK.hmac(req.raw,req.domain),'hex'),b=Buffer.from(req.mac.toLowerCase(),'hex');
    return {match:a.length===b.length&&timingSafeEqual(a,b)};}
  // common actuator: agent requests (delegation required) and the owner's view / card / resolve / verify
  if(op&&op.startsWith('actuate')&&!ENGINE){const e=Error('ACTUATORS_NOT_CONFIGURED');e.code='ACTUATORS_NOT_CONFIGURED';throw e;}
  if(op==='actuate')return ENGINE.request(req,peer);
  if(op==='actuate_prepare')return ENGINE.prepare(req,peer);
  if(op==='actuate_status')return ENGINE.status(req,peer);   // hashes for the Guard's v1 statement; writes nothing
  if(op==='actuate_pending')return ENGINE.pending();
  if(op==='actuate_approve')return ENGINE.approve(req);
  if(op==='actuate_reject')return ENGINE.reject(req);
  if(op==='actuate_approve_batch')return ENGINE.approveBatch({request_ids:req.request_ids,sig:req.sig});
  if(op==='actuate_grant_add')return ENGINE.grantAdd({statement:req.statement,sig:req.sig,peer,cli:req.cli});
  if(op==='actuate_grant_list')return ENGINE.grantList();
  if(op==='actuate_grant_revoke')return ENGINE.grantRevoke({grant_id:req.grant_id,peer,cli:req.cli});
  if(op==='actuate_resolve')return ENGINE.resolve(req);
  if(op==='actuate_verify')return ENGINE.verify(req);
  // quit: answer, then stop the whole process shortly after (the answer is flushed first), like SIGTERM. server.close() alone kept
  // the Broker running while any other connection stayed open, and left the socket and ready files behind.
  if(op==='quit'){setTimeout(()=>shutdown(),100);return {bye:true};}
  const e=Error('UNKNOWN_OP');e.code='UNKNOWN_OP';throw e;
}
process.umask(0o177);
server.listen(sockPath,()=>{
  {let last=performance.now();const TICK=100;   // event-loop stall monitor (unref'd: never keeps the Broker alive)
    setInterval(()=>{const n=performance.now();const lag=n-last-TICK;last=n;if(lag>=LAG_MS)metric({broker_metric:'loop_lag',ms:Math.round(lag)});},TICK).unref();}
  try{chmodSync(sockPath,SOCK_MODE);}catch(e){try{server.close();unlinkSync(sockPath);}catch{}die(2,'BROKER_SOCKET_CHMOD: '+(e.code??'FAILED'));}
  if(READY_FILE){   // atomic (tmp in the same dir + rename), only now that the socket listens with its final mode
    const body=JSON.stringify({ready:true,pid:process.pid,socket:sockPath,key_id:EVK.id,socket_mode:SOCK_MODE.toString(8),webhook:WEBHOOK?WEBHOOK.health():null,...(ANCHOR_POLICY&&ENGINE?{anchor:ENGINE.anchor()}:{}),at:new Date().toISOString()})+'\n';
    const tmp=READY_FILE+'.'+process.pid+'.tmp';
    try{writeFileSync(tmp,body,{mode:0o644,flag:'wx'});renameSync(tmp,READY_FILE);}catch(e){try{unlinkSync(tmp);}catch{}try{server.close();unlinkSync(sockPath);}catch{}die(2,'BROKER_READY_FILE: '+(e.code??'WRITE_FAILED'));}
  }
  process.stdout.write('BROKER_READY key_id='+EVK.id+' socket='+sockPath+' pid='+process.pid+'\n');
});
const shutdown=()=>{try{server.close();}catch{}try{unlinkSync(sockPath);}catch{}if(READY_FILE)try{unlinkSync(READY_FILE);}catch{}process.exit(0);};
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
if(values['exit-on-stdin-eof']){process.stdin.on('end',shutdown);process.stdin.on('close',shutdown);process.stdin.on('error',shutdown);process.stdin.resume();}
