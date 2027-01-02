// IMMUNE Guard: the MCP gate commands of the "guard" command (src/cli/guard-cli.mjs dispatches here).
//   guard mcp wrap-config   --config FILE [--dir DIR] [--server NAME ...] [--owner-key FILE] [--force]
//   guard mcp unwrap-config --config FILE [--dir DIR] [--force]
//   guard pin mcp           [--dir DIR] [--server NAME ...] [--key FILE] [--decide SERVER/TOOL=LEVEL ...] [--accept-new] [--json]   (also: guard mcp pin)
//   guard pin http          [--dir DIR] (--executor MODULE | --no-executor) [--class SERVER/TOOL=LEVEL ...] [--arg-rules FILE] [--tools FILE] [--key FILE] [--decide SERVER/TOOL=LEVEL ...] [--accept-changed] [--follow-gate | --http-only] [--json]
//   guard mcp show          --card ID [--dir DIR]
//   guard mcp approve       --card ID [--dir DIR] [--key FILE] [--decide LEVEL] [--yes]
//   guard mcp deny          --card ID [--dir DIR] [--reason TEXT] [--yes]
//   guard mcp cards         [--dir DIR]
//   guard mcp serve         --server NAME [--dir DIR]                                   (what a wrapped client entry runs)
//   guard mcp memory-ledger [--dir DIR] [--server NAME ...] [--run ID] [--flagged] [--json]   (rc7: the memory write ledger, chain-checked)
// Everything stays in DIR/mcp-gate (0700; its config is gate.json) and the client config file named; no sudo, no network, nothing under /tmp.
// Symlinks are never followed for anything written here (the secrets directory, a secret file, the client file).
import {cardApprovalRefusal} from '../mcp/card-approval-check.mjs';
import {readFileSync,writeFileSync,existsSync,mkdirSync,renameSync,statSync,chmodSync,readdirSync,rmSync,lstatSync,openSync,writeSync,closeSync,fstatSync,fchmodSync,constants as FSC} from 'node:fs';
import {join,dirname,basename,resolve} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {checkChannelDir,readCredentials,httpLaunchBinding} from '../http/http-channel.mjs';
import {declaredOperationMatches,CALL_ARGS_LABEL} from '../security/approval-ux.mjs';
import {assertPolicy,describeWarning} from '../security/policy-verifier.mjs';
import {recordPinnedPolicy,listSnapshots,loadSnapshot} from '../security/policy-migration.mjs';
import {pinnedPolicySha256,gatePaths,policyWarnings,gateSource,loadGateConfig,loadPinDoc,loadAnyHttpPinDoc,gateInWorkspace,pinServer,pinEntry,pinDecision,pinFiles,pinPresent,gateSafety,PIN_POLICY,HTTP_PIN_FORMAT,serveGate,cardBytes,readCard,cardRecorded,GATE_FORMAT,saveDef,loadDef,readDenial,writeDenialFile,recordDeniedTarget} from '../mcp/generic-gate.mjs';
import {checkArgRules} from '../mcp/arg-policy.mjs';
import {GRANT_V2_NS} from '../grant.mjs';
import {ts,actor,journal,showCard,cardState} from './guard-mcp-cards.mjs';
import {toolDigests,serverDigest,upstreamSha256,upstreamEnv,sshSign,sshVerify,reviewText,REVIEW_MAX,NS_PIN,NS_CALL,PIN_FORMAT,SERVER_ID,policySha256,canon,sha256,DEFAULT_ENV_ALLOWLIST,classify,defDiff,defOf,stricter} from '../mcp/gate-core.mjs';
import {connectUpstream,listTools} from '../mcp/upstream-client.mjs';
import {safeMkdirSync} from '../safe-mkdir.mjs';
import {readLedger,flagged} from '../mcp/memory-ops.mjs';
import {readExecutor,httpToolDigests} from '../http/http-pin.mjs';
import {gateKillSwitchOf} from '../security/kill-switch-wiring.mjs';
import {openGateAnchor,resolveGateAnchorConfig,gateAnchorLaunch,pinGeneration,pinAnchorMismatch} from '../mcp/gate-anchor.mjs';
/** the anchor named by this invocation's launch flags */
let LAUNCH=null;
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const say=(s='')=>process.stdout.write(s+'\n');
/** a path as a shell word, so a printed command can be pasted as is */
const q=(s)=>/^[A-Za-z0-9_\/.,:@%+=-]+$/.test(String(s))?String(s):"'"+String(s).replace(/'/g,"'\\''")+"'";
export const PRINCIPAL='owner@guard.local';

function atomicWrite(p,data,mode){const t=join(dirname(p),'.'+basename(p)+'.guard-tmp-'+randomBytes(6).toString('hex'));
  writeFileSync(t,data,{mode,flag:'wx'});chmodSync(t,mode);renameSync(t,p);}
function ownerKeyFor(d,v){if(typeof v['owner-key']==='string')return resolve(v['owner-key']);
  try{const w=JSON.parse(readFileSync(join(d,'guard.json'),'utf8'));if(typeof w.owner_key==='string')return w.owner_key;}catch{}return null;}
/** create DIR/mcp-gate with a fail-closed config (only "*": "DENY") and the owner's signer file, unless it exists */
export function ensureGate(d,v,E){const P=gatePaths(d);
  if(existsSync(P.config)||(()=>{try{return lstatSync(P.config).isSymbolicLink();}catch{return false;}})()){try{return loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD',(e.detail?e.detail+'; ':'')+'check '+P.config);}}
  const key=ownerKeyFor(d,v);if(!key||!existsSync(key)||!existsSync(key+'.pub'))E('GUARD_OWNER_KEY_REQUIRED','pass --owner-key FILE (an SSH private key with its .pub next to it), or pass the --dir of the workspace guard init made (this run used '+d+'), or run guard init --dir '+q(d)+' first');
  const [kt,blob]=readFileSync(key+'.pub','utf8').trim().split(/\s+/);
  for(const x of [d,P.g])safeMkdirSync(x,{mode:0o700});chmodSync(P.g,0o700);
  atomicWrite(P.signers,PRINCIPAL+' namespaces="'+NS_PIN+','+NS_CALL+','+GRANT_V2_NS+'" '+kt+' '+blob+'\n',0o644);
  const cfg={format:GATE_FORMAT,principal:PRINCIPAL,owner_signers:P.signers,owner_key:key,card_ttl_s:900,call_timeout_ms:30000,upstreams:{},classes:{'*':'DENY'}};
  atomicWrite(P.config,JSON.stringify(cfg,null,2)+'\n',0o600);return loadGateConfig(d);}

// ---------------------------------------------------------------- wrap / unwrap
const isWrapped=(e)=>e&&Array.isArray(e.args)&&e.args.includes('serve')&&e.args.includes('--server')&&e.args.some((a)=>typeof a==='string'&&a.endsWith('/bin/guard.mjs'));
export function wrapConfig(d,v,ROOT,E){
  if(typeof v.config!=='string')E('GUARD_USAGE','guard mcp wrap-config --config FILE [--dir DIR] [--server NAME]');
  const file=resolve(v.config);let st;try{st=lstatSync(file);}catch{E('GUARD_MCP_CONFIG_MISSING','no file '+file);}
  if(!st.isFile())E('GUARD_MCP_CONFIG_BAD',file+' is not a regular file (a symlink is not followed)');
  const bytes=readFileSync(file);let j;try{j=JSON.parse(bytes.toString('utf8'));}catch{E('GUARD_MCP_CONFIG_BAD',file+' is not valid JSON');}
  const servers=j&&j.mcpServers&&typeof j.mcpServers==='object'&&!Array.isArray(j.mcpServers)?j.mcpServers:null;if(!servers)E('GUARD_MCP_CONFIG_BAD',file+' has no "mcpServers" object');
  const want=v.server&&v.server.length?v.server:null;
  const newRules=typeof v['arg-rules']==='string'?readRules(resolve(v['arg-rules']),E):null;
  const cfg=ensureGate(d,v,E);const P=gatePaths(d);
  if(LAUNCH){try{if(LAUNCH.off)openGateAnchor(d,P,LAUNCH);else resolveGateAnchorConfig(d,LAUNCH);}catch(e){E(e.code??'ANCHOR_CONFIG_BAD',e.detail??'check --anchor-config');}}
  safeMkdirSync(P.wrap,{mode:0o700});
  for(const x of [P.wrap,P.secrets]){let s0=null;try{s0=lstatSync(x);}catch{}
    if(!s0){mkdirSync(x,{mode:0o700});s0=lstatSync(x);}
    if(s0.isSymbolicLink())E('GUARD_MCP_SECRETS_SYMLINK',x+' is a symlink; it is not followed and nothing was changed. Remove it (guard mcp wrap-config creates a private directory)');
    if(!s0.isDirectory()||s0.uid!==process.getuid()||(s0.mode&0o077))E('GUARD_MCP_SECRETS_BAD',x+' must be a directory of this user with mode 0700; nothing was changed');}
  const tag=sha(file).slice(0,16);const backup=join(P.wrap,tag+'.guard-backup.json'),ledger=join(P.wrap,tag+'.ledger.json');
  if(existsSync(backup)&&!v.force)E('GUARD_MCP_BACKUP_EXISTS','a backup of '+file+' exists already ('+backup+'); run  guard mcp unwrap-config --config '+q(file)+' --dir '+q(d)+'  first, or pass --force to replace it');
  const chosen=[],skipped=[];
  for(const [name,e] of Object.entries(servers)){if(want&&!want.includes(name))continue;
    if(!SERVER_ID.test(name)){skipped.push([name,'name must be lower-case letters, digits, - or _ (at most 32)']);continue;}
    if(!e||typeof e!=='object'||typeof e.command!=='string'||e.url!==undefined||(e.type&&e.type!=='stdio')){skipped.push([name,'not a stdio server (remote servers are not wrapped yet)']);continue;}
    if(isWrapped(e)){skipped.push([name,'already wrapped']);continue;}
    chosen.push(name);}
  if(want)for(const n of want)if(!Object.hasOwn(servers,n))E('GUARD_MCP_SERVER_UNKNOWN','no server "'+n+'" in '+file);
  if(!chosen.length)E('GUARD_MCP_NOTHING_TO_WRAP','no stdio server to wrap in '+file+(skipped.length?' ('+skipped.map(([n,w])=>n+': '+w).join('; ')+')':''));
  // every secret file this run writes is checked before anything is written: an existing one must be a regular file, never a symlink
  for(const name of chosen){const e=servers[name];for(const k of Object.keys(e.env&&typeof e.env==='object'?e.env:{})){const f=join(P.secrets,name+'.'+k);let s1=null;try{s1=lstatSync(f);}catch{}
    if(s1&&s1.isSymbolicLink())E('GUARD_MCP_SECRETS_SYMLINK',f+' is a symlink; it is not followed and nothing was changed. Remove it and run wrap-config again');
    if(s1&&!s1.isFile())E('GUARD_MCP_SECRETS_BAD',f+' is not a regular file; nothing was changed');}}
  // 1. the backup first (byte for byte), and its digest in the ledger
  atomicWrite(backup,bytes,0o600);
  const raw=JSON.parse(bytes.toString('utf8'));const gc=JSON.parse(readFileSync(P.config,'utf8'));
  for(const name of chosen){const e=raw.mcpServers[name];
    // the entry's env values move into 0600 files in the gate (the client config keeps none); the gate hands them only to the upstream
    const env_files={};for(const [k,val] of Object.entries(e.env&&typeof e.env==='object'?e.env:{})){if(!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k)||typeof val!=='string')continue;
      const f=join(P.secrets,name+'.'+k);writeSecret(f,val+'\n',E);env_files[k]=f;}
    gc.upstreams[name]={command:e.command,args:Array.isArray(e.args)?e.args.map(String):[],...(typeof e.cwd==='string'&&e.cwd.startsWith('/')?{cwd:e.cwd}:{}),env_allowlist:[...DEFAULT_ENV_ALLOWLIST],env_files};
    const wrapped={command:process.execPath,args:[join(ROOT,'bin','guard.mjs'),'mcp','serve','--dir',d,'--server',name,...(LAUNCH?.config?['--anchor-config',LAUNCH.config]:LAUNCH?.off?['--no-anchor']:[])]};
    for(const [k,val] of Object.entries(e))if(!['command','args','env','cwd','type','envFile'].includes(k))wrapped[k]=val;   // keep client-only keys (e.g. disabled, timeout)
    raw.mcpServers[name]=wrapped;}
  if(typeof v['arg-rules']==='string'){
    gc.arg_rules=newRules;
  } else if(gc.arg_rules!==undefined){
    try{gc.arg_rules=checkArgRules(gc.arg_rules);}catch(e){E(e?.code??'MCP_ARG_POLICY_BAD',e?.detail??String(e?.message??e));}
  }
  if(!gc.classes||gc.classes['*']!=='DENY')gc.classes={...(gc.classes??{}),'*':'DENY'};
  verifyGate(gc,E);
  atomicWrite(P.config,JSON.stringify(gc,null,2)+'\n',0o600);
  const out=Buffer.from(JSON.stringify(raw,null,2)+'\n');
  atomicWrite(ledger,JSON.stringify({config:file,backup,backup_sha256:sha(bytes),wrapped_sha256:sha(out),wrapped:chosen,at:new Date().toISOString()},null,2)+'\n',0o600);
  // 2. the client file last, atomically, keeping its mode
  atomicWrite(file,out,st.mode&0o777);
  say('guard mcp wrap-config: '+chosen.length+' server(s) now start through the gate: '+chosen.join(', '));
  for(const [n,w] of skipped)say('  skipped '+n+': '+w);
  say('  backup      '+backup+'  (sha256 '+sha(bytes).slice(0,16)+'...; guard mcp unwrap-config --config '+q(file)+' --dir '+q(d)+'  restores it)');
  say('  gate config '+P.config+'  (every tool is refused until you classify it and pin it)');
  say('Next: set the levels in '+P.config+' ("classes": "<server>/<tool>": ALLOW | LOGGED | APPROVE | DENY), then  guard pin mcp --dir '+q(d));
  return 0;}
/** write a secret file without following a symlink (O_NOFOLLOW), as a regular 0600 file of this user */
function writeSecret(f,data,E){let fd;
  try{fd=openSync(f,FSC.O_WRONLY|FSC.O_CREAT|FSC.O_TRUNC|FSC.O_NOFOLLOW,0o600);}catch(e){E(e&&e.code==='ELOOP'?'GUARD_MCP_SECRETS_SYMLINK':'GUARD_MCP_SECRETS_BAD',f+(e&&e.code==='ELOOP'?' is a symlink; it is not followed':' cannot be written'));}
  try{const st=fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid())E('GUARD_MCP_SECRETS_BAD',f+' is not a regular file of this user');fchmodSync(fd,0o600);writeSync(fd,data);}
  finally{closeSync(fd);}}
export function unwrapConfig(d,v,E){if(typeof v.config!=='string')E('GUARD_USAGE','guard mcp unwrap-config --config FILE [--dir DIR] [--force]');
  const file=resolve(v.config);const P=gatePaths(d);const tag=sha(file).slice(0,16);const backup=join(P.wrap,tag+'.guard-backup.json'),ledger=join(P.wrap,tag+'.ledger.json');
  if(!existsSync(backup)||!existsSync(ledger))E('GUARD_MCP_BACKUP_MISSING','no backup of '+file+' in '+P.wrap+'; pass the same --dir that guard mcp wrap-config used (its output printed the full unwrap-config command)');
  const L=JSON.parse(readFileSync(ledger,'utf8'));const b=readFileSync(backup);
  if(L.config!==file||sha(b)!==L.backup_sha256)E('GUARD_MCP_BACKUP_TAMPERED','the backup does not match the digest recorded when it was made; nothing was changed');
  // a client file edited after wrap-config is not overwritten silently: those edits would be lost
  let cur=null,cst=null;try{cst=lstatSync(file);}catch{}
  if(cst&&!cst.isFile())E('GUARD_MCP_CONFIG_BAD',file+' is not a regular file (a symlink is not followed); nothing was changed');
  if(cst)cur=sha(readFileSync(file));
  if(cur!==null&&cur!==L.wrapped_sha256&&!v.force)E('GUARD_MCP_CONFIG_EDITED',file+' changed after guard mcp wrap-config (sha256 now '+cur.slice(0,16)+'..., written '+(typeof L.wrapped_sha256==='string'?L.wrapped_sha256.slice(0,16)+'...':'not recorded')+'); restoring the backup would lose those edits, so nothing was changed. Save the edits you want to keep, then run guard mcp unwrap-config --config '+file+' --force');
  let mode=0o644;if(cst)mode=cst.mode&0o777;
  atomicWrite(file,b,mode);if(sha(readFileSync(file))!==L.backup_sha256)E('GUARD_MCP_RESTORE_FAILED','the restored file differs from the backup');
  rmSync(ledger);rmSync(backup);
  say('guard mcp unwrap-config: '+file+' restored byte for byte (sha256 '+L.backup_sha256.slice(0,16)+'...)'+(cur!==null&&cur!==L.wrapped_sha256?'; the edits made after wrap-config were replaced (--force)':'')+'. The gate config in '+P.config+' is kept.');return 0;}

// ---------------------------------------------------------------- pin
function readRules(f,E){let t,r;try{t=readFileSync(f,'utf8');r=JSON.parse(t);}catch{E('MCP_ARG_POLICY_BAD','cannot parse --arg-rules file '+f);}
  try{assertPolicy(r,{raw:t,rulesOnly:true});return checkArgRules(r);}catch(e){E(e?.code??'MCP_ARG_POLICY_BAD',e?.detail??String(e?.message??e));}}
function verifyGate(gc,E){try{assertPolicy(gc);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD',(e.detail??'')+'; nothing was changed');}}
const policyReport=(cfg,drift)=>({policy:{warnings:policyWarnings(cfg),...(drift?{changes_since_last_pin:drift}:{})}});
function sayPolicy(cfg,drift){if(drift&&drift.length){say('  policy changes since the last pin:');for(const x of drift.slice(0,20))say('    '+reviewText(x.at+': '+x.kind));if(drift.length>20)say('    ... '+(drift.length-20)+' more (--json shows all)');}
  const w=policyWarnings(cfg);if(w.length){say('  policy warnings ('+w.length+'); the pin was made:');for(const x of w.slice(0,20))say('    '+reviewText(describeWarning(x)));if(w.length>20)say('    ... '+(w.length-20)+' more (--json shows all)');}}
const LEVELS=['ALLOW','LOGGED','APPROVE','DENY'];
/** --decide server/tool=LEVEL (repeatable) -> Map */
function parseDecide(list,E,flag='--decide'){const m=new Map();for(const x of list??[]){const r=/^([a-z0-9][a-z0-9_-]{0,31})\/([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})=(ALLOW|LOGGED|APPROVE|DENY)$/.exec(x);
  if(!r)E('GUARD_USAGE',flag+' takes server/tool=ALLOW|LOGGED|APPROVE|DENY (got '+x+')');m.set(r[1]+'/'+r[2],r[3]);}return m;}
/** the earlier pin, only when its signature checks out (else nothing of it is reused) */
/** the earlier pin and the generation the next one carries, above both the pin on disk and the one the external anchor holds */
async function pinBase(d,cfg,kind,E){const P=gatePaths(d);const r=kind==='http'?loadAnyHttpPinDoc(d,cfg):loadPinDoc(d,cfg,kind);
  const old=r.ok?r.doc:null;let anchor,next={generation:pinGeneration(old)+1,current:true};
  try{anchor=openGateAnchor(d,P,LAUNCH);if(anchor){await anchor.checkJournal();next=await anchor.nextPin(kind,r);}}
  catch(e){E(e?.code??'ANCHOR_EXTERNAL_UNAVAILABLE',(e?.detail?e.detail+'; ':'')+'the external anchor of broker/guard-broker.json did not confirm the state, so nothing was pinned');}
  try{gateKillSwitchOf(d,cfg);}catch(e){E(e?.code??'KILL_SWITCH_CONFIG_BAD',e?.detail??'check the kill switch settings of '+d);}
  return {old,anchor,generation:next.generation,current:next.current};}
function stampPin(man,base){man.generation=base.generation;delete man.anchor;if(base.anchor)man.anchor={...base.anchor.identity};return man;}
/** records the new pin with the external anchor; a failure leaves the written pin, which the next start anchors */
async function anchorPin(base,kind,man,signed,E){if(!base.anchor)return;const v=await base.anchor.verifyPin(kind,{ok:true,doc:man,sha256:sha(signed.bytes)});
  if(!v.ok)E(v.code,'the new pin (generation '+man.generation+') was written but the external anchor did not confirm it');}
/** signs a pin document with the owner key; the signature must verify against the owner signers it is checked with later */
function signPin(d,P,cfg,key,man,E){const bytes=Buffer.from(JSON.stringify(man,null,2)+'\n');let sig;try{sig=sshSign(key,NS_PIN,bytes);}catch{E('GUARD_PIN_SIGN_FAILED','check the owner key '+key+' (a passphrase prompt needs a terminal)');}
  if(!sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_PIN,bytes,sigText:sig,scratchDir:P.scratch}))E('GUARD_PIN_SIGN_FAILED','the key '+key+' is not an owner signer of '+P.config+'; nothing was pinned');
  return {bytes,sig};}
function writePin(P,kind,{bytes,sig}){const f=pinFiles(P,kind);atomicWrite(f.pin,bytes,0o600);atomicWrite(f.sig,sig,0o600);}
function saySafety(saf){say('  safety settings pinned with them (sha256 '+saf.sha256.slice(0,16)+'...); a change to any needs a new pin:');
  for(const [k,x] of Object.entries(saf.keys)){const s=reviewText(JSON.stringify(x));say('    '+reviewText(k)+': '+(s.length>300?s.slice(0,300)+' ... (--json shows all)':s));}}
/** the policy of one server as an earlier version's pin protected it: its class rules (plus "*"), memory settings and argument rules */
function earlierPolicyOf(src,n){const cls=Object.fromEntries(Object.entries(src.classes??{}).filter(([k])=>k==='*'||k.startsWith(n+'/')).sort(([a],[b])=>a<b?-1:1));
  const m=src.memory&&typeof src.memory==='object'?src.memory[n]:undefined;let ar=null;
  if(src.arg_rules&&typeof src.arg_rules==='object'&&!Array.isArray(src.arg_rules)){const ks=Object.keys(src.arg_rules).filter((k)=>k.startsWith(n+'/')).sort();if(ks.length){ar={};for(const k of ks)ar[k]=src.arg_rules[k];}}
  return !m&&!ar?cls:{classes:cls,...(m?{memory:m}:{}),...(ar?{arg_rules:ar}:{})};}
/** a kept policy snapshot whose policy for this server has the digest recorded in the earlier pin, or null */
function earlierPolicySnapshot(P,d,cfg,n,want){try{const safety=gateSafety(d,cfg).sha256;
    for(const s of listSnapshots(P)){const pol=loadSnapshot(P,s.id).policy;const h=policySha256(pol.classes??{},n,pol.memory,checkArgRules(pol.arg_rules));
      if(h===want||sha256(canon({format:PIN_POLICY,server_policy:h,safety}))===want)return pol;}}catch{}return null;}
/** added, removed and changed keys between two canonical policy values, as "path: kind" lines */
function policyDiffLines(a,b,at=''){const out=[];const obj=(x)=>x&&typeof x==='object'&&!Array.isArray(x);
  if(obj(a)&&obj(b)){for(const k of [...new Set([...Object.keys(a),...Object.keys(b)])].sort()){const p=at?at+'.'+k:k;
    if(!Object.hasOwn(a,k))out.push(p+': added '+reviewText(canon(b[k])));else if(!Object.hasOwn(b,k))out.push(p+': removed '+reviewText(canon(a[k])));else out.push(...policyDiffLines(a[k],b[k],p));}return out;}
  if(canon(a??null)!==canon(b??null))out.push((at||'(policy)')+': changed '+reviewText(canon(a??null))+' -> '+reviewText(canon(b??null)));
  return out;}
export async function pinMcp(d,v,E){const cfg=(()=>{try{return loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD','check '+gatePaths(d).config+' ('+(e.detail??'')+')');}})();
  const P=gatePaths(d);const names=v.server&&v.server.length?v.server:Object.keys(cfg.upstreams);
  if(!names.length)E('GUARD_MCP_NOTHING_TO_PIN','no upstream in '+P.config+' (guard mcp wrap-config adds them)');
  for(const n of names)if(!cfg.upstreams[n])E('GUARD_MCP_SERVER_UNKNOWN','no upstream "'+n+'" in '+P.config);
  const key=typeof v.key==='string'?resolve(v.key):cfg.owner_key;if(!key||!existsSync(key))E('GUARD_OWNER_KEY_REQUIRED','pass --key FILE (the owner\'s SSH private key)');
  const decide=parseDecide(v.decide,E);
  for(const k of decide.keys())if(!names.includes(k.split('/')[0]))E('GUARD_USAGE','--decide '+k+': that server is not pinned in this run');
  const loadedPin=loadPinDoc(d,cfg,'mcp');
  // a pin that is there but does not verify against the trusted owner key is never replaced silently
  if(!loadedPin.ok&&(existsSync(pinFiles(P,'mcp').pin)||existsSync(pinFiles(P,'mcp').sig))&&loadedPin.code!=='MCP_TOOL_NOT_PINNED')
    E(loadedPin.code==='MCP_PIN_SIGNATURE_INVALID'?'MCP_PIN_SIGNATURE_INVALID':loadedPin.code,'the existing MCP pin '+pinFiles(P,'mcp').pin+' does not verify against the trusted owner key ('+loadedPin.code+'); nothing was pinned. Check the pin and its signature, or remove both files and pin again');
  const base=await pinBase(d,cfg,'mcp',E);const old=base.old;const oldV2=!!old&&old.format===PIN_FORMAT&&base.current;
  // a pin written by an earlier version (0.7.0-rc1 and before) has no policy_format: its owner's decisions are kept on this re-sign
  const earlierPin=oldV2&&Object.values(old.servers??{}).some((e)=>e&&typeof e==='object'&&e.policy_format!==PIN_POLICY);
  const kept=[],dropped=[];
  // a rolled-back pin gives no level: every tool is decided again
  if(!base.current)process.stderr.write('MCP_PIN_ROLLED_BACK: the pin on disk is older than the anchored one; its decisions are not reused\n');
  // an earlier version's pin (or one whose signature fails) gives its tool digests at most; never a level
  const man={format:PIN_FORMAT,created_at:new Date().toISOString(),servers:{...(oldV2?old.servers:{})}};const report=[];const changes=[];
  for(const n of names){const spec=cfg.upstreams[n];let u;
    try{const e=upstreamEnv(spec);u=await connectUpstream(spec,{env:e.env,timeoutMs:cfg.call_timeout_ms});}catch(e){E(e.code??'MCP_UPSTREAM_UNAVAILABLE','the upstream "'+n+'" did not start or answer initialize');}
    let raw,tools;try{raw=await listTools(u);tools=toolDigests(raw);}catch(e){await u.close();E(e.code??'MCP_UPSTREAM_LIST_FAILED','the upstream "'+n+'" did not list its tools');}
    await u.close();
    for(const t of raw)saveDef(P,t);
    const prevE=old?.servers?.[n]??null;const prev=prevE?.tools??{};const prevDec=oldV2?(prevE?.decisions??{}):{};const first=!prevE;
    const decisions={};const detail={};const previous={};const prevPrev=oldV2?(prevE?.previous??{}):{};
    for(const [name,h] of Object.entries(tools)){const k=n+'/'+name;const cls=classify(cfg.classes,n,name).tier;let dcs;
      // the first pin of a server takes the owner's class table; a changed definition, an earlier format or a new tool (without --accept-new) is UNDECIDED
      const migrating=earlierPin&&prevE&&prevE.policy_format!==PIN_POLICY&&Object.hasOwn(prev,name);
      if(migrating&&decide.get(k)===undefined){
        const oldPol=typeof prevE.policy_sha256==='string'?prevE.policy_sha256:null;
        const nowPol=policySha256(cfg.classes,n,cfg.memory,cfg.arg_rules);
        // a pin this version wrote before its policy_format was removed carries the digest that also covers the safety settings
        const policySame=oldPol===nowPol||oldPol===pinnedPolicySha256(d,cfg,n);
        if(oldPol===null){dcs='DENY';dropped.push({tool:k,before:prev[name],after:h,before_decision:prevDec[name]??null,why:'the earlier pin records no policy hash, so its decisions are not kept; review the policy and decide each tool again'});}
        else if(prev[name]===h&&!policySame){dcs='DENY';
          const snap=earlierPolicySnapshot(P,d,cfg,n,oldPol);const cur=earlierPolicyOf(cfg,n);
          const lines=snap?policyDiffLines(earlierPolicyOf({...snap,arg_rules:checkArgRules(snap.arg_rules)},n),earlierPolicyOf({...gateSource(cfg),arg_rules:cfg.arg_rules,memory:cfg.memory},n)):[];
          dropped.push({tool:k,before:prev[name],after:h,before_decision:prevDec[name]??null,why:'the policy this pin protected changed (policy hash before '+oldPol.slice(0,16)+'..., now '+nowPol.slice(0,16)+'...)',
            policy_diff:snap?lines:null,current_policy:snap?null:cur});}
        else if(prev[name]===h&&LEVELS.includes(prevDec[name])){dcs=prevDec[name];kept.push(k+' = '+dcs+' (same tool definition hash and same policy)');}
        else{dcs='DENY';dropped.push({tool:k,before:prev[name],after:h,before_decision:prevDec[name]??null,why:prev[name]===h?'the earlier pin holds no decision for it':'the tool definition hash changed'});}
      }else
      dcs=pinDecision({chosen:decide.get(k),cls,fresh:first?cls:undefined,same:prev[name]===h?true:!Object.hasOwn(prev,name)&&!!v['accept-new'],prior:prev[name]===h?(oldV2?prevDec[name]:'UNDECIDED'):undefined});
      decisions[name]=dcs;
      // an UNDECIDED tool keeps the last definition the owner decided (digest and level), so its card can show what changed since then
      if(dcs==='UNDECIDED'){if(prevPrev[name])previous[name]=prevPrev[name];else if(Object.hasOwn(prev,name)&&prev[name]!==h)previous[name]={sha256:prev[name],decision:oldV2?(prevDec[name]??null):null};}
      const bd=Object.hasOwn(prev,name)?(oldV2?(prevDec[name]??'UNDECIDED'):null):null;
      if(prev[name]!==h||bd!==dcs){const df=prev[name]!==h?defDiff(Object.hasOwn(prev,name)?loadDef(P,prev[name]):null,defOf(raw.find((t)=>t.name===name))):{changed_fields:[],fields:{}};
        detail[name]=df;changes.push({tool:k,before_sha256:prev[name]??null,after_sha256:h,before_decision:bd,after_decision:dcs,changed_fields:df.changed_fields});}}
    for(const name of Object.keys(prev))if(!Object.hasOwn(tools,name))changes.push({tool:n+'/'+name,before_sha256:prev[name],after_sha256:null,before_decision:oldV2?(prevDec[name]??'UNDECIDED'):null,after_decision:null,changed_fields:[]});
    if(!base.current)for(const name of Object.keys(decisions))if(decide.get(n+'/'+name)===undefined&&decisions[name]!=='DENY')decisions[name]='UNDECIDED';
    for(const k of decide.keys())if(k.startsWith(n+'/')&&!Object.hasOwn(tools,k.slice(n.length+1)))E('GUARD_USAGE','--decide '+k+': the upstream does not list that tool');
    const diff={added:Object.keys(tools).filter((k)=>!(k in prev)),changed:Object.keys(tools).filter((k)=>k in prev&&prev[k]!==tools[k]),removed:Object.keys(prev).filter((k)=>!(k in tools))};
    man.servers[n]={...pinEntry(d,cfg,n,tools,decisions,{upstream_sha256:upstreamSha256(spec)}),...(Object.keys(previous).length?{previous}:{})};report.push({server:n,tools,decisions,diff,detail});}
  for(const k of Object.keys(man.servers))if(!cfg.upstreams[k])delete man.servers[k];
  const signed=signPin(d,P,cfg,key,stampPin(man,base),E),bytes=signed.bytes;
  journal(P,{event:'pin',actor:actor('guard pin mcp'),servers:names,pin_sha256:sha(bytes),earlier_pin:old?(oldV2?(earlierPin?'earlier-version':'signed'):'earlier-format'):'none',safety_sha256:gateSafety(d,cfg).sha256,changes,...(earlierPin?{kept_from_earlier_pin:kept,denied_from_earlier_pin:dropped}:{})},E);
  writePin(P,'mcp',signed);await anchorPin(base,'mcp',man,signed,E);
  const saf=gateSafety(d,cfg);const drift=recordPinnedPolicy(P,{pin_sha256:sha(bytes),kind:'mcp',cfg:gateSource(cfg)});
  if(v.json){say(JSON.stringify({ok:true,at:ts(),pin:P.pin,pin_sha256:sha(bytes),safety:{sha256:saf.sha256,settings:saf.keys},...policyReport(cfg,drift),servers:report.map((r)=>({server:r.server,tools:r.tools,decisions:r.decisions,...r.diff}))}));return 0;}
  say(ts()+'  guard pin mcp: signed '+P.pin+' (sha256 '+sha(bytes).slice(0,16)+'...)');
  if(earlierPin){say('  earlier version\'s pin: its signature verified against the trusted owner key');
    for(const x of kept)say('    kept '+reviewText(x));
    const shownPolicy=new Set();
    for(const x of dropped){const policyWhy=x.why.startsWith('the policy')||x.why.startsWith('the earlier pin records no policy');
      say('    DENY '+reviewText(x.tool)+': '+x.why+(policyWhy?'':' (before '+String(x.before).slice(0,16)+'..., now '+String(x.after).slice(0,16)+'...)')+'; decide again with guard pin mcp --decide '+reviewText(x.tool)+'=LEVEL');
      const srv=x.tool.slice(0,x.tool.indexOf('/'));
      if(x.why.startsWith('the policy')&&!shownPolicy.has(srv)){shownPolicy.add(srv);
        if(x.policy_diff){say('      policy changes for '+reviewText(srv)+' since the earlier pin:');for(const l of x.policy_diff.slice(0,40))say('        '+l);if(!x.policy_diff.length)say('        (no key differs in the kept snapshot; check gate.json)');}
        else{say('      the previous policy of '+reviewText(srv)+' cannot be reconstructed: this workspace keeps no policy snapshot of the earlier pin (0.7.0-rc1 never wrote policy-history), so no rule-level diff is available; the current policy for '+reviewText(srv)+' is:');
          for(const l of policyDiffLines({},x.current_policy).slice(0,40))say('        '+l.replace(': added ',': '));
          say('      review these rules, then decide each tool with guard pin mcp --decide server/tool=LEVEL');}}}
    if(kept.length)say('  to decide again: guard pin mcp --decide server/tool=ALLOW|LOGGED|APPROVE|DENY');}
  for(const r of report){say('  '+r.server+': '+Object.keys(r.tools).length+' tool(s)'+(r.diff.added.length?'; new: '+r.diff.added.join(', '):'')+(r.diff.changed.length?'; CHANGED: '+r.diff.changed.join(', '):'')+(r.diff.removed.length?'; gone: '+r.diff.removed.join(', '):''));
    for(const [t,h] of Object.entries(r.tools))say('    '+t.padEnd(28)+' '+h.slice(0,16)+'...  '+r.decisions[t]);
    for(const [t,df] of Object.entries(r.detail)){if(!df.changed_fields.length)continue;say('    changed '+t+': '+df.changed_fields.join(', '));
      for(const [f,x] of Object.entries(df.fields)){say('      --- '+f+' before: '+reviewText(x.before??'(none)'));say('      +++ '+f+' after:  '+reviewText(x.after??'(none)'));}}}
  saySafety(saf);sayPolicy(cfg,drift);
  if(report.some((r)=>Object.values(r.decisions).includes('UNDECIDED')))say('UNDECIDED tools get a card that shows their definition until you decide: guard pin mcp --decide server/tool=LEVEL, or guard mcp approve --card ID --decide LEVEL');
  say('Review the tool descriptions you pinned: a changed description or schema later makes that tool UNDECIDED (a card shows the change).');return 0;}

/** guard pin http: signs the HTTP policy together with the executor module's digest; no MCP upstream is needed */
export async function pinHttp(d,v,E){
  const classes=parseDecide(v.class,E,'--class');const decide=parseDecide(v.decide,E);
  if((v.executor===undefined)===(v['no-executor']!==true))E('GUARD_USAGE','guard pin http --dir DIR (--executor MODULE | --no-executor) [--class SERVER/TOOL=LEVEL ...]');
  const newRules=v['arg-rules']!==undefined?readRules(resolve(v['arg-rules']),E):null;
  let cfg=ensureGate(d,{...v,'owner-key':v['owner-key']??v.key},E);const P=gatePaths(d);
  const key=typeof v.key==='string'?resolve(v.key):typeof cfg.owner_key==='string'&&existsSync(cfg.owner_key)?cfg.owner_key:ownerKeyFor(d,v);
  if(!key||!existsSync(key))E('GUARD_OWNER_KEY_REQUIRED','pass --key FILE (the owner\'s SSH private key)');
  let ex=null;if(v.executor!==undefined){try{ex=readExecutor(resolve(v.executor));}catch(e){E(e.code??'HTTP_EXECUTOR_NOT_FOUND',e.detail??String(e.message));}}
  let launch=null;
  if(v['channel-dir']!==undefined||v['credentials-dir']!==undefined){
    if(v['credentials-dir']!==undefined&&!ex)E('HTTP_CREDENTIALS_BAD','--credentials-dir needs --executor MODULE');
    try{launch=httpLaunchBinding(v['channel-dir']!==undefined?checkChannelDir(v['channel-dir']):null,v['credentials-dir']!==undefined?readCredentials(v['credentials-dir']):null);}
    catch(e){E(e.code??'GUARD_USAGE',e.detail??String(e.message));}}
  const base=await pinBase(d,cfg,'http',E);const old=base.current?base.old:null;
  if(!base.current){process.stderr.write('MCP_PIN_ROLLED_BACK: the HTTP pin on disk is older than the anchored one; its decisions are not reused\n');
    if(!v['follow-gate']&&!v['http-only'])E('GUARD_HTTP_MODE_REQUIRED','the HTTP pin was rolled back; pass --follow-gate or --http-only');}
  // whether HTTP follows the gate pin is signed; only --http-only leaves that mode
  if(v['follow-gate']&&v['http-only'])E('GUARD_USAGE','pass --follow-gate or --http-only, not both');
  const here=gateInWorkspace(P,cfg);
  if(v['http-only']&&here)E('GUARD_HTTP_GATE_PRESENT','an MCP upstream is in '+P.config+' or a gate pin is at '+P.pin+'; remove both before --http-only, or pin without it to follow the gate pin');
  const was=old?(old.follows_gate_pin===true||old.follows_gate_pin===false?old.follows_gate_pin:null):pinPresent(P,'http')?null:false;
  if(!here&&was===null&&!v['follow-gate']&&!v['http-only'])E('GUARD_HTTP_MODE_REQUIRED','the earlier HTTP pin does not say whether HTTP follows the MCP gate pin; pass --follow-gate to require the gate pin or --http-only to rely on the HTTP pin alone; nothing was pinned');
  const follows=v['http-only']?false:!!(v['follow-gate']||here||was);
  let defs=null;if(v.tools!==undefined){try{defs=httpToolDigests(JSON.parse(readFileSync(resolve(v.tools),'utf8')));}catch(e){E('HTTP_TOOL_DEFS_BAD',e.detail??'cannot parse --tools file '+v.tools);}}
  if(classes.size||v['arg-rules']!==undefined){const gc=JSON.parse(readFileSync(P.config,'utf8'));
    gc.classes={...(gc.classes??{}),'*':'DENY'};for(const [k,l] of classes)gc.classes[k]=l;
    if(newRules)gc.arg_rules=newRules;
    verifyGate(gc,E);
    atomicWrite(P.config,JSON.stringify(gc,null,2)+'\n',0o600);
    try{cfg=loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD',(e.detail?e.detail+'; ':'')+'check '+P.config);}}
  if(!defs){const named={};for(const k of [...Object.keys(cfg.classes),...Object.keys(cfg.arg_rules??{})])if(k!=='*'&&!k.endsWith('*'))named[k]={};defs=httpToolDigests(named);}
  const servers=Object.keys(defs).sort();if(!servers.length)E('GUARD_HTTP_NOTHING_TO_PIN','name tools with --class SERVER/TOOL=LEVEL or --tools FILE, or list them in '+P.config+' "classes"');
  for(const k of decide.keys()){const i=k.indexOf('/'),s=k.slice(0,i),t=k.slice(i+1);if(!defs[s]||!Object.hasOwn(defs[s],t))E('GUARD_USAGE','--decide '+k+': that tool is not pinned in this run');}
  const exSha=ex?ex.sha256:null;
  const changed=!v['accept-changed']&&!!old&&old.executor_sha256!==exSha;
  const man={format:HTTP_PIN_FORMAT,created_at:new Date().toISOString(),executor_sha256:exSha,declared_tools:v.tools!==undefined,follows_gate_pin:follows,...(launch?{launch}:{}),servers:{}};const changes=[];
  for(const s of servers){const tools=defs[s];const prev=old?.servers?.[s];const decisions={};
    for(const [t,h] of Object.entries(tools)){const k=s+'/'+t;const cls=classify(cfg.classes,s,t).tier;const before=prev?.tools&&Object.hasOwn(prev.tools,t)?prev.tools[t]:null;const bd=before?(prev.decisions?.[t]??'UNDECIDED'):null;
      // other executor or definition: decide again
      const dcs=pinDecision({chosen:decide.get(k),cls,same:!changed&&(!before||before===h||!!v['accept-changed']),prior:v['accept-changed']?undefined:bd});
      decisions[t]=dcs;if(before!==h||bd!==dcs)changes.push({tool:k,before_sha256:before,after_sha256:h,before_decision:bd,after_decision:dcs});}
    if(!base.current)for(const t of Object.keys(decisions))if(decide.get(s+'/'+t)===undefined&&decisions[t]!=='DENY')decisions[t]='UNDECIDED';
    man.servers[s]=pinEntry(d,cfg,s,tools,decisions);}
  const signed=signPin(d,P,cfg,key,stampPin(man,base),E),bytes=signed.bytes;
  const saf=gateSafety(d,cfg);
  journal(P,{event:'pin-http',actor:actor('guard pin http'),servers,pin_sha256:sha(bytes),executor_sha256:exSha,earlier_executor_sha256:old?old.executor_sha256:null,follows_gate_pin:follows,safety_sha256:saf.sha256,changes},E);
  writePin(P,'http',signed);await anchorPin(base,'http',man,signed,E);
  const drift=recordPinnedPolicy(P,{pin_sha256:sha(bytes),kind:'http',cfg:gateSource(cfg)});
  const gate=follows?loadPinDoc(d,cfg):null;
  const held=[];if(gate)for(const s of servers){const ge=pinServer(d,cfg,gate,s);for(const t of Object.keys(defs[s])){const gd=ge.ok?ge.decisions[t]:null;
    const why=!ge.ok?ge.code:!gd?'MCP_TOOL_NOT_PINNED':gd==='DENY'?'MCP_TOOL_DENIED':gd==='UNDECIDED'?'HTTP_TOOL_UNDECIDED':stricter(gd,man.servers[s].decisions[t])!==man.servers[s].decisions[t]&&man.servers[s].decisions[t]!=='UNDECIDED'?gd:null;
    if(why&&man.servers[s].decisions[t]!=='DENY')held.push({tool:s+'/'+t,gate_pin:why});}}
  if(v.json){say(JSON.stringify({ok:true,at:ts(),pin:P.httpPin,pin_sha256:sha(bytes),executor:ex?.path??null,executor_sha256:exSha,follows_gate_pin:follows,safety:{sha256:saf.sha256,settings:saf.keys},...policyReport(cfg,drift),servers:servers.map((s)=>({server:s,tools:defs[s],decisions:man.servers[s].decisions})),...(gate?{gate_pin_limits:held}:{})}));return 0;}
  say(ts()+'  guard pin http: signed '+P.httpPin+' (sha256 '+sha(bytes).slice(0,16)+'...)');
  say('  executor  '+(ex?ex.path+'  sha256 '+exSha:'none (no action can be executed)'));
  if(old&&old.executor_sha256!==exSha)say('  executor CHANGED; it was '+(old.executor_sha256??'none'));
  for(const s of servers)for(const [t,dcs] of Object.entries(man.servers[s].decisions))say('    '+(s+'/'+t).padEnd(40)+' '+dcs);
  saySafety(saf);sayPolicy(cfg,drift);
  if(!gate)say('  mode      HTTP only (follows_gate_pin: false); adding an MCP upstream or gate pin later needs a new guard pin http'+(was===true?'; restart http-serve to apply this':''));
  if(gate){say('  mode      HTTP also obeys the MCP gate pin '+P.pin+' (follows_gate_pin: true); only --http-only ends this');for(const x of held)say('    '+reviewText(x.tool)+': limited by the gate pin ('+x.gate_pin+'); decide there with guard pin mcp');}
  if(servers.some((s)=>Object.values(man.servers[s].decisions).includes('UNDECIDED')))say('UNDECIDED tools are refused on HTTP: decide with --decide SERVER/TOOL=LEVEL, or review the change and run again with --accept-changed');
  return 0;}

// ---------------------------------------------------------------- cards
function cardFor(d,v,E,cmd){const cfg=(()=>{try{return loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD','check '+gatePaths(d).config);}})();const P=gatePaths(d);
  if(typeof v.card!=='string')E('GUARD_USAGE','guard mcp '+cmd+' --card ID [--dir DIR]');
  const c=readCard(P,v.card);if(!c)E('GUARD_MCP_CARD_UNKNOWN','no card '+v.card+' in '+P.cards+' (guard mcp cards lists them)');
  if(c.review&&(typeof c.review!=='object'||c.review.after_sha256!==c.tool_def_sha256))E('MCP_CARD_REVIEW_MISMATCH','the definition shown on this card is not the one the call is bound to, so it is not signed');
  // rc10.2 (L-26): a memory-write card whose ledger "card" row is missing (the gate stopped between the card's final name and the row) is not shown, signed or denied
  if(!cardRecorded(P,cfg,c))E('MCP_CARD_NOT_RECORDED','card '+c.card_id+' has no "card" row in the memory ledger '+P.memoryLedger+', so it is not shown, signed or denied; the agent asks again for a new card');
  return {cfg,P,c};}
/** guard mcp show --card ID: the whole card (definition change and arguments), nothing signed or changed */
export function show(d,v,E){const {cfg,P,c}=cardFor(d,v,E,'show');showCard(P,c,say,cfg);return 0;}
/** a new owner-signed pin with one tool's decision for exactly the definition the card shows */
async function decideFromCard(P,cfg,c,level,key,E){
  const t=loadDef(P,c.tool_def_sha256);if(!t)E('MCP_DEFINITION_NOT_KEPT','the definition this card shows is not kept in '+P.defs+'; decide with guard pin mcp --decide instead');
  const dir=dirname(P.g);const base=await pinBase(dir,cfg,'mcp',E);const m=base.old;if(!m)E('MCP_PIN_SIGNATURE_INVALID','the current pin does not verify; sign a new one with guard pin mcp');
  {const mm=!base.current?'MCP_PIN_ROLLED_BACK':pinAnchorMismatch(m,base.anchor);if(mm)E(mm,'the current pin does not agree with the external anchor; sign a new one with guard pin mcp');}
  if(m.format!==PIN_FORMAT||!m.servers?.[c.server])E('MCP_PIN_OUTDATED','the current pin '+P.pin+' has no entry for '+c.server+' in this format; run guard pin mcp');
  const e=m.servers[c.server];if(e.upstream_sha256!==c.upstream_sha256)E('MCP_PIN_STALE','the upstream start command changed since this card; run guard pin mcp');
  const before={sha:e.tools?.[c.tool]??null,decision:e.decisions?.[c.tool]??null};
  e.tools={...(e.tools??{}),[c.tool]:c.tool_def_sha256};e.decisions={...(e.decisions??{}),[c.tool]:level};if(e.previous){delete e.previous[c.tool];if(!Object.keys(e.previous).length)delete e.previous;}e.server_sha256=serverDigest(Object.fromEntries(Object.keys(e.tools).sort().map((k)=>[k,e.tools[k]])));
  m.created_at=new Date().toISOString();const signed=signPin(dir,P,cfg,key,stampPin(m,base),E),bytes=signed.bytes;
  journal(P,{event:'decide',actor:actor('guard mcp approve --decide'),card_id:c.card_id,tool:c.server+'/'+c.tool,before_sha256:before.sha,after_sha256:c.tool_def_sha256,before_decision:before.decision,after_decision:level,changed_fields:c.review?.changed_fields??[],pin_sha256:sha(bytes)},E);
  writePin(P,'mcp',signed);await anchorPin(base,'mcp',m,signed,E);
  say(ts()+'  decided '+reviewText(c.server)+'/'+reviewText(c.tool)+' = '+level+' for definition '+c.tool_def_sha256.slice(0,16)+'... (new pin sha256 '+sha(bytes).slice(0,16)+'...)');}
function denyCard(P,c,reason,cli){const f=join(P.denied,c.card_id);safeMkdirSync(P.denied,{mode:0o700});const act=actor(cli);
  writeDenialFile(P,f,JSON.stringify({card_id:c.card_id,at:ts(),reason:typeof reason==='string'?reason.slice(0,500):null,actor:act})+'\n');
  recordDeniedTarget(P,c,reason,act);}
export async function approve(d,v,E,{isTTY=process.stdin.isTTY===true,input=process.stdin}={}){const {cfg,P,c}=cardFor(d,v,E,'approve');
  if(v.decide!==undefined&&(v.decide.length!==1||!LEVELS.includes(v.decide[0])))E('GUARD_USAGE','guard mcp approve --card ID --decide ALLOW|LOGGED|APPROVE|DENY (once)');
  const level=v.decide?.[0]??null;if(level&&!c.review)E('GUARD_USAGE','--decide is for a card that shows a definition change (this card is for one call of a decided tool)');
  if(readDenial(P,c.card_id))E('GUARD_MCP_CARD_DENIED','this card was denied');
  if(existsSync(join(P.spent,c.card_id)))E('GUARD_MCP_CARD_USED','this card was used already');
  if(!(Date.parse(c.expires_at)>Date.now()))E('GUARD_MCP_CARD_EXPIRED','this card expired; the agent asks again for a new one');
  const key=typeof v.key==='string'?resolve(v.key):cfg.owner_key;if(!key||!existsSync(key))E('GUARD_OWNER_KEY_REQUIRED','pass --key FILE (the owner\'s SSH private key)');
  // the owner signs exactly the text shown: the complete arguments (and definition change), never a cut-down preview
  if(typeof c.preview!=='string'||c.preview.length>REVIEW_MAX)E('MCP_ARGS_TOO_LARGE_FOR_REVIEW','the arguments of this card cannot be shown in full (more than '+REVIEW_MAX+' characters), so it is not signed');
  if(sha(Buffer.from(c.preview,'utf8'))!==c.args_sha256)E('MCP_CARD_ARGS_MISMATCH','the argument text on this card does not match the digest of the call it would approve, so it is not signed');
  if(!declaredOperationMatches(c.declared_op,cfg.arg_rules?.[c.server+'/'+c.tool]??null))E('MCP_CARD_OPERATION_MISMATCH','the operation declared on this card is not the one in gate.json; nothing was signed');
  showCard(P,c,say,cfg);
  // on a terminal the owner answers after reading; anything but y / yes signs nothing (--yes skips the question). Without a terminal nothing
  // is signed unless --yes is given. guard mcp deny refuses a card; an unsigned card is never run and expires on its own.
  const what=level?(level==='DENY'?'decide DENY for this definition and deny this call':'approve this call once and decide '+level+' for this definition'):'approve this call once';
  if(!v.yes&&!isTTY){say(ts()+'  not signed: there is no terminal to ask on. Read the card above and run the same command with --yes to '+what+'; the card is still waiting (it expires at '+c.expires_at+')');return 1;}
  if(isTTY&&!v.yes){const ok=await askLine(what+' with the owner key? [y/N] ',input);if(!ok){say(ts()+'  not signed: the card is still waiting (it expires at '+c.expires_at+')');return 1;}}
  // right before signing: kill switch, denials and the pin that issued the card
  if(level!=='DENY'){const why=await cardApprovalRefusal(d,loadGateConfig(d),c);if(why)E(why,'card '+c.card_id+' cannot be approved now; nothing was signed');}
  if(level)await decideFromCard(P,cfg,c,level,key,E);
  if(level==='DENY'){denyCard(P,c,'decided DENY','guard mcp approve --decide');journal(P,{event:'card-deny',actor:actor('guard mcp approve --decide'),card_id:c.card_id,tool:c.server+'/'+c.tool},E);
    say(ts()+'  denied card '+c.card_id+' '+reviewText(c.server)+'/'+reviewText(c.tool)+' (nothing will be sent for it)');return 0;}
  let sig;try{sig=sshSign(key,NS_CALL,cardBytes(c));}catch{E('GUARD_MCP_SIGN_FAILED','check the owner key '+key);}
  journal(P,{event:'card-approve',actor:actor('guard mcp approve'),card_id:c.card_id,tool:c.server+'/'+c.tool,args_sha256:c.args_sha256,tool_def_sha256:c.tool_def_sha256,review:!!c.review},E);
  writeFileSync(join(P.cards,c.card_id+'.sig'),sig,{mode:0o600});say(ts()+'  signed card '+c.card_id+' '+reviewText(c.server)+'/'+reviewText(c.tool)+': the agent can now ask again with the same arguments (the card is used once)');return 0;}
/** guard mcp deny --card ID [--reason TEXT] [--yes]: shows the whole card, then refuses it (no key needed: a refusal widens nothing) */
export async function deny(d,v,E,{isTTY=process.stdin.isTTY===true,input=process.stdin}={}){const {cfg,P,c}=cardFor(d,v,E,'deny');
  if(readDenial(P,c.card_id))E('GUARD_MCP_CARD_DENIED','this card was denied already');
  if(existsSync(join(P.spent,c.card_id)))E('GUARD_MCP_CARD_USED','this card was used already; a used card cannot be denied');
  if(!(Date.parse(c.expires_at)>Date.now()))E('GUARD_MCP_CARD_EXPIRED','this card expired; nothing will run for it');
  showCard(P,c,say,cfg);
  if(!v.yes&&!isTTY){say(ts()+'  not denied: there is no terminal to ask on. Read the card above and run the same command with --yes to deny it; the card is still waiting');return 1;}
  if(isTTY&&!v.yes){const ok=await askLine('deny this card? [y/N] ',input);if(!ok){say(ts()+'  not denied: the card is still waiting (it expires at '+c.expires_at+')');return 1;}}
  try{denyCard(P,c,v.reason,'guard mcp deny');}catch{E('GUARD_MCP_CARD_DENIED','this card was denied already');}
  journal(P,{event:'card-deny',actor:actor('guard mcp deny'),card_id:c.card_id,tool:c.server+'/'+c.tool,args_sha256:c.args_sha256,reason:typeof v.reason==='string'?v.reason.slice(0,500):null},E);
  say(ts()+'  denied card '+c.card_id+' '+reviewText(c.server)+'/'+reviewText(c.tool)+': nothing is sent for it; the same call is refused until '+c.expires_at);return 0;}
function askLine(q,input){return new Promise((res)=>{process.stdout.write(q);let buf='';const done=(v)=>{input.off('data',on);input.off('end',onEnd);try{input.pause();}catch{}res(v);};
  const on=(x)=>{buf+=String(x);const i=buf.indexOf('\n');if(i>=0)done(/^y(es)?$/i.test(buf.slice(0,i).trim()));};const onEnd=()=>done(/^y(es)?$/i.test(buf.trim()));
  input.setEncoding?.('utf8');input.on('data',on);input.on('end',onEnd);input.resume?.();});}
export function cards(d,E){const P=gatePaths(d);const cfg=(()=>{try{return loadGateConfig(d);}catch{return null;}})();let n=0;say(ts()+'  cards in '+P.cards);for(const f of (existsSync(P.cards)?readdirSync(P.cards):[]).filter((x)=>/^[0-9a-f]{32}\.json$/.test(x)).sort()){const c=readCard(P,f.slice(0,32));if(!c)continue;
    if(!cfg||!cardRecorded(P,cfg,c)){say(c.card_id+'  '+'unrecorded'.padEnd(8)+reviewText(c.server)+'/'+reviewText(c.tool)+'  (no "card" row in the memory ledger, or the gate config cannot be read; not shown, not signed, not used)');n++;continue;}
    const state=cardState(P,c,cfg);
    const pv=reviewText(typeof c.preview==='string'?c.preview:'');
    say(c.card_id+'  '+state.padEnd(8)+reviewText(c.server)+'/'+reviewText(c.tool)+(c.review?'  [definition changed: '+(c.review.changed_fields??[]).join(',')+']':'')+'  '+CALL_ARGS_LABEL+': '+(pv.length>80?pv.slice(0,80)+' ... ('+pv.length+' characters; guard mcp show shows all of them)':pv));n++;}
  if(!n)say('no cards');return 0;}

/** guard mcp memory-ledger: the memory write ledger (DIR/mcp-gate/memory-ledger.jsonl), chain-checked, filtered; read only.
 *  A broken chain (an edited, removed or reordered line) stops with MCP_MEMORY_LEDGER_BROKEN and lists nothing. */
export function memoryLedger(d,v,E){const P=gatePaths(d);let text='';
  try{const st=lstatSync(P.memoryLedger);if(!st.isFile())E('MCP_MEMORY_LEDGER_BROKEN',P.memoryLedger+' is not a regular file (a symlink is not followed)');text=readFileSync(P.memoryLedger,'utf8');}
  catch(e){if(e&&e.code==='ENOENT'){if(v.json)say(JSON.stringify({ok:true,at:ts(),total:0,rows:[]}));else say(ts()+'  no memory ledger in '+P.g+' (no memory write went through the gate)');return 0;}throw e;}
  if(v.run!==undefined&&!/^[0-9a-f]{16}$/.test(v.run))E('GUARD_USAGE','--run takes the 16-hex run id of a gate run');
  const r=readLedger(text,{servers:v.server&&v.server.length?v.server:null,run:v.run??null,onlyFlagged:!!v.flagged});
  if(!r.ok)E('MCP_MEMORY_LEDGER_BROKEN','line '+r.bad_seq+' of '+P.memoryLedger+' does not follow from the line before (edited, removed or reordered); nothing is listed. Keep the file as it is for review');
  if(v.json){say(JSON.stringify({ok:true,at:ts(),total:r.total,rows:r.rows}));return 0;}
  say(ts()+'  memory ledger '+P.memoryLedger+': '+r.total+' row(s), chain OK; showing '+r.rows.length+(v.flagged?' flagged':''));
  for(const x of r.rows){const f=x.flags??{};const fl=[f.grant_id_shaped>0?'GRANT_ID_SHAPED x'+f.grant_id_shaped:null,f.grant_id_key?'GRANT_ID_KEY':null,...(Array.isArray(f.secret)?f.secret.map((s)=>'SECRET:'+s):[]),f.notice_spoof?'NOTICE_SPOOF':null,typeof f.scan_incomplete==='string'?'SCAN_INCOMPLETE:'+f.scan_incomplete:null].filter(Boolean);
    const cl=x.client?reviewText((x.client.name??'?')+'/'+(x.client.version??'?')):'client unknown';
    say(String(x.seq).padStart(5)+'  '+x.at+'  run '+x.run_id+'  '+cl+'  '+reviewText(x.server)+'/'+reviewText(x.tool)+'  '+x.tier+'  '+x.decision+(x.code?' '+x.code:'')+(fl.length?'  ['+fl.join(', ')+']':''));
    if(x.args!==undefined){const a=reviewText(JSON.stringify(x.args));say('       args '+(a.length>160?a.slice(0,160)+' ... ('+a.length+' characters; --json shows all)':a));}else say('       args not kept ('+x.args_omitted+'); sha256 '+x.args_sha256);}
  if(r.rows.some((x)=>flagged(x.flags)))say('Flagged rows: a grant_id must never be stored in memory; see docs/MEMORY-OPS.md for the hand clean-up (gate stopped, store backed up, ledger left as it is).');
  return 0;}

export async function main(sub,rest,ctx){const {parseArgs}=await import('node:util');const {E,wsDir,ROOT}=ctx;
  let p;try{p=parseArgs({args:rest,allowPositionals:false,options:{dir:{type:'string'},config:{type:'string'},server:{type:'string',multiple:true},'owner-key':{type:'string'},key:{type:'string'},
    card:{type:'string'},'arg-rules':{type:'string'},force:{type:'boolean'},json:{type:'boolean'},yes:{type:'boolean'},decide:{type:'string',multiple:true},'accept-new':{type:'boolean'},reason:{type:'string'},run:{type:'string'},flagged:{type:'boolean'},executor:{type:'string'},'no-executor':{type:'boolean'},'channel-dir':{type:'string'},'credentials-dir':{type:'string'},class:{type:'string',multiple:true},tools:{type:'string'},'accept-changed':{type:'boolean'},'follow-gate':{type:'boolean'},'http-only':{type:'boolean'},'anchor-config':{type:'string'},'no-anchor':{type:'boolean'}}});}catch(e){E('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
  const v=p.values;const d=wsDir(v);
  if((v['anchor-config']!==undefined||v['no-anchor'])&&!['wrap-config','pin','pin-http','approve','serve'].includes(sub))E('GUARD_USAGE','--anchor-config and --no-anchor belong to wrap-config, pin, approve and serve');
  try{LAUNCH=gateAnchorLaunch(v);}catch(e){E(e.code,e.detail);}
  if(sub!=='pin-http'&&(v['channel-dir']!==undefined||v['credentials-dir']!==undefined))E('GUARD_USAGE','--channel-dir and --credentials-dir belong to guard pin http');
  if(sub!=='pin-http'&&(v['follow-gate']||v['http-only']))E('GUARD_USAGE','--follow-gate and --http-only belong to guard pin http');
  switch(sub){
    case 'wrap-config':return wrapConfig(d,v,ROOT,E);
    case 'unwrap-config':return unwrapConfig(d,v,E);
    case 'pin':return pinMcp(d,v,E);
    case 'pin-http':return pinHttp(d,v,E);
    case 'approve':return await approve(d,v,E);
    case 'deny':return await deny(d,v,E);
    case 'show':return show(d,v,E);
    case 'cards':return cards(d,E);
    case 'memory-ledger':return memoryLedger(d,v,E);
    case 'serve':{if(!v.server||v.server.length!==1)E('GUARD_USAGE','guard mcp serve --server NAME [--dir DIR]');
      process.stderr.write('GUARD_WARNING: light profile (one OS user): the gate and its upstream run as this OS user; an agent with a shell as this same OS user can read the credential files, edit the Guard\'s own files and sign with a passphrase-less local owner key, so credentials are not isolated from it. Use the strict profile (a separate OS user) before adding production credentials. (guard doctor shows what this host offers)\n');
      try{await serveGate({dir:d,server:v.server[0],anchorLaunch:LAUNCH});}catch(e){if(e&&typeof e.code==='string')E(e.code,(e.detail?e.detail+'; ':'')+'check '+gatePaths(d).config);throw e;}return 0;}
    default:E('GUARD_USAGE','guard mcp wrap-config | unwrap-config | pin | show | approve | deny | cards | memory-ledger | serve');}}
