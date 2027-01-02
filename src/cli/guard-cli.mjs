// IMMUNE Guard: the "guard" command (bin/guard.mjs). One entry point for a first-time user:
//   guard init   create a ready-to-run workspace (owner key, signer files, Broker state, a signed charter, the MCP shell config with its
//                pins, a client config snippet, a local practice repository). No file needs editing by hand.
//   guard doctor offline self-check of the workspace (PASS / WARN / FAIL with one next step each); it never prints a key or a token.
//   guard try    one protected run end to end on the local practice repository: card -> owner signature -> push -> read-back -> journal check.
//   guard up     start the Broker for this workspace in the background (pid recorded inside the workspace); guard down stops exactly that pid.
//   guard anchor verify   check a Broker journal and its anchors (tools/guard-anchor.mjs).
//   guard harden  write the strict Broker config (a required Tier 2 anchor); guard doctor --profile strict checks its invariants.
// Everything stays inside the workspace directory and this machine: no sudo, no network, nothing under /tmp.
import { randomIdHex } from '../id-random.mjs';
import {spawn,spawnSync} from 'node:child_process';
import {accessSync,constants as FS,mkdirSync,writeFileSync,readFileSync,existsSync,chmodSync,rmSync,statSync,readdirSync,openSync,closeSync,realpathSync,lstatSync} from 'node:fs';
import {join,resolve,dirname,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes,createHash} from 'node:crypto';
import {checkMkdirTarget,safeMkdirSync,nearestExistingAncestor} from '../safe-mkdir.mjs';
import {initKillSwitch} from '../security/kill-switch.mjs';
import {actuatorConfig} from '../actuators/config.mjs';
import {parseBrokerSafety,resolveGateSettings} from '../security/broker-safety-config.mjs';
import {brokerKillSwitchDirs,parseKillSwitchConfig} from '../security/kill-switch-wiring.mjs';
import {parseBrokerIdentity,checkGateTenant} from '../security/tenant-isolation.mjs';
import {AGENT_SANDBOX_FILE,writeAgentSandboxMarker,agentSandboxRow} from './guard-agent-sandbox-cli.mjs';
import {DEFAULT_BWRAP_PATH,probeStrictSandbox} from '../security/strict-sandbox.mjs';
import {socketPathMax,helperSpec,formatCcFailure,checkSupportedOs,checkProfilePlatform,isSupportedPlatform,checkWslDrvFs,checkPosixModeEnforced} from '../platform.mjs';
export const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..','..');
const PKG=JSON.parse(readFileSync(join(ROOT,'package.json'),'utf8'));
export const VERSION=PKG.version;
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const SOCK_MAX=socketPathMax();
const AGENT='agent:local';
const MAIN='refs/heads/main';
const TOOLS=['git_push_commits'];
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',LC_ALL:'C',GIT_AUTHOR_NAME:'Guard Try',GIT_AUTHOR_EMAIL:'try@guard.invalid',
  GIT_COMMITTER_NAME:'Guard Try',GIT_COMMITTER_EMAIL:'try@guard.invalid'};

export const LAYER1_NOTICE=[
  'Boundary of the light profile (one OS user):',
  '  - every card still needs the owner\'s SSH signature, and the Broker checks it before anything runs;',
  '  - but a program running as this same OS user with a shell (your agent included) can read the Broker\'s files and any credential',
  '    the Broker holds. The light profile does NOT isolate credentials from such an agent.',
  '  - Before you add production credentials (real GitHub / Slack tokens), switch to the strict profile, where the Broker runs as its',
  '    own OS user:  guard init --profile strict --broker-user <name>  (see docs/MCP-QUICKSTART.md, "Light and strict profiles").',
  '  - Docker Desktop on macOS is not an isolation boundary for this purpose; use Linux with separate OS users.'].join('\n');

class CliError extends Error{constructor(code,next){super(code);this.code=code;this.next=next;}}
const fail=(code,next)=>{throw new CliError(code,next);};
const say=(s='')=>process.stdout.write(s+'\n');
function put(p,data,mode){writeFileSync(p,data,{mode});chmodSync(p,mode);return p;}
// strict workspaces: every existing folder above the workspace must belong to this user, the Broker user (when it exists) or root, and must
// not be writable by group or others; checked before anything is created (null: no such check, the light profile)
let TRUST=null;
function dir(p,mode=0o700){
  try{safeMkdirSync(p,{mode},TRUST?{trustedUids:TRUST}:{});}
  catch(e){const c=e&&e.code;
    if(c==='PATH_UNTRUSTED')fail('GUARD_DIR_UNTRUSTED','a folder above '+p+' is not safe for a strict workspace ('+String(e.detail).slice(0,300)+'); nothing was created. Pass --dir under a folder only you control (for example under $HOME)');
    if(c==='PATH_CHANGED')fail('GUARD_DIR_CHANGED','a folder above '+p+' was replaced while it was being created; '+(Array.isArray(e.leftover)&&e.leftover.length?'these empty folders made by this step could not be removed: '+e.leftover.join(', '):'the folders made by this step were removed')+'. Check who else can write there, then run the same command again');
    throw e;}
  chmodSync(p,mode);return p;}
function defaultDir(){const st=process.env.XDG_STATE_HOME&&isAbsolute(process.env.XDG_STATE_HOME)?process.env.XDG_STATE_HOME:process.env.HOME?join(process.env.HOME,'.local','state'):null;
  if(!st)fail('GUARD_DIR_REQUIRED','pass --dir /abs/path/for/the/workspace');return join(st,'immune-guard');}
function sharedTemp(p){let r=p;for(let d=p;;d=dirname(d)){if(existsSync(d)){try{r=join(realpathSync(d),p.slice(d.length));}catch{}break;}if(d===dirname(d))break;}
  return ['/tmp','/var/tmp','/dev/shm','/private/tmp','/private/var/tmp'].some((t)=>r===t||r.startsWith(t+'/'));}
function wsDir(v){const raw=v.dir??defaultDir();const d=resolve(raw);if(sharedTemp(d))fail('GUARD_DIR_SHARED_TEMP','choose a private directory, not under /tmp, /var/tmp or /dev/shm');
  try{checkMkdirTarget(raw);}catch(e){fail(e.code==='PATH_PSEUDO_FS'?'GUARD_DIR_PSEUDO_FS':'GUARD_DIR_BAD',e.code==='PATH_PSEUDO_FS'?'choose a normal directory, not under /proc or /sys (for example under $HOME)':e.code==='PATH_AMBIGUOUS'?'pass --dir without ".." after a symbolic link (use the real path of the directory)':'pass --dir with a valid absolute path');}
  return d;}
function sshKeygen(args,input){return spawnSync('/usr/bin/ssh-keygen',args,{input,encoding:input===undefined?'utf8':undefined,stdio:['pipe','pipe','pipe']});}
function git(args,o={}){const r=spawnSync('/usr/bin/git',args,{env:GENV,input:o.input,encoding:'utf8',cwd:o.cwd??'/'});
  if(r.status!==0){const sub=args.find((a)=>!a.startsWith('-'))??'git';const why=(String(r.stderr??'').trim()||String(r.stdout??'').trim()||(r.error?String(r.error.code??r.error.message):'exit status '+r.status)).split('\n')[0];
    fail('GUARD_GIT_FAILED','git '+sub+' failed: '+why+' (check that git works: git --version)');}
  return r.stdout.trim();}
const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
function fingerprint(pub){const blob=pub.trim().split(/\s+/)[1];return 'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'');}
export function readWorkspace(d){const f=join(d,'guard.json');if(!existsSync(f))fail('GUARD_NOT_INITIALISED','run  guard init --dir '+d);
  let w;try{w=JSON.parse(readFileSync(f,'utf8'));}catch{fail('GUARD_WORKSPACE_BAD','the file '+f+' is not valid JSON; run guard init in a new directory');}
  if(!w||w.format!=='immune-guard-workspace-v1')fail('GUARD_WORKSPACE_BAD','run guard init in a new directory');return w;}
export function paths(d){return {d,owner:join(d,'owner'),broker:join(d,'broker'),run:join(d,'run'),bin:join(d,'bin'),charter:join(d,'charter'),mcp:join(d,'mcp'),client:join(d,'client'),
  sandbox:join(d,'sandbox'),tryRun:join(d,'try-run'),sock:join(d,'run','broker.sock'),ready:join(d,'run','broker.ready'),pid:join(d,'run','broker.pid'),log:join(d,'run','broker.log')};}
function buildHelpers(P){const spec=helperSpec(P.bin);const out={so:spec.libPath,pc:spec.pcPath};
  for(const [o,args,src] of [[out.so,spec.libFlags,'set-nondumpable.c'],[out.pc,spec.pcFlags,'broker-peercred.c']]){
    const r=spawnSync('cc',[...args,'-o',o,join(ROOT,'src',src)],{encoding:'utf8',env:{...process.env,TMPDIR:P.bin}});
    if(r.error||r.status!==0)fail('GUARD_CC_FAILED',formatCcFailure({src,args,outPath:o,result:r}));chmodSync(o,0o755);}
  return out;}

// ---------------------------------------------------------------- init
export function init(v){
  {const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}
  const d=wsDir(v);
  {const wsl=checkWslDrvFs(d);if(!wsl.ok)fail(wsl.code,wsl.next);}
  const profile=v.profile??'light';if(profile!=='light'&&profile!=='strict')fail('GUARD_USAGE','--profile must be light or strict');
  {const pp=checkProfilePlatform(profile);if(!pp.ok)fail(pp.code,pp.next);}
  const client=v.client??'generic';if(!['claude','cursor','generic'].includes(client))fail('GUARD_USAGE','--client must be claude, cursor or generic');
  if(profile==='strict'&&!(typeof v['broker-user']==='string'&&/^[a-z_][a-z0-9_-]{0,31}$/.test(v['broker-user'])))fail('GUARD_USAGE','the strict profile needs --broker-user <name> (the OS user the Broker will run as)');
  // the agent user (optional): the OS user the agent and the MCP shell run as. The owner must never run guard init as that user.
  const agentUser=v['agent-user'];
  if(agentUser!==undefined&&(profile!=='strict'||typeof agentUser!=='string'||!/^[a-z_][a-z0-9_-]{0,31}$/.test(agentUser)))fail('GUARD_USAGE','--agent-user <name> needs the strict profile and a valid user name');
  if(agentUser!==undefined){if(agentUser===v['broker-user'])fail('GUARD_USAGE','the agent user and the Broker user must be different OS users');
    const a=spawnSync('/usr/bin/id',['-u','--',agentUser],{encoding:'utf8'});const au=a.status===0&&/^[0-9]+$/.test(String(a.stdout).trim())?Number(String(a.stdout).trim()):null;
    if(au!==null&&au===process.getuid())fail('GUARD_RUNNING_AS_AGENT','guard init --profile strict is running as the agent user '+agentUser+' (uid '+au+'); nothing was created. Run it as the owner, not as the user the agent runs as');}
  if(v['agent-sandbox']){if(profile!=='strict')fail('GUARD_USAGE','--agent-sandbox needs the strict profile');
    const sb=probeStrictSandbox();if(!sb.ok)fail(sb.code,sb.reason+'; nothing was created. Install bubblewrap at '+DEFAULT_BWRAP_PATH+' and allow unprivileged user namespaces, or leave out --agent-sandbox');}
  if(existsSync(d)&&readdirSync(d).length)fail('GUARD_DIR_NOT_EMPTY','pass --dir with a new or empty directory (guard doctor --dir '+d+' checks an existing workspace)');
  const P=paths(d);if(Buffer.byteLength(P.sock)>SOCK_MAX)fail('GUARD_DIR_TOO_LONG','the Broker socket path would exceed '+SOCK_MAX+' bytes on '+process.platform+'; pass a shorter --dir');
  for(const [what,ok] of [['ssh-keygen',existsSync('/usr/bin/ssh-keygen')],['git',existsSync('/usr/bin/git')]])if(!ok)fail('GUARD_PREREQ_MISSING',what+' is required (install it, then run guard init again)');
  const existed=existsSync(d);
  {const a=nearestExistingAncestor(d);try{accessSync(a,FS.W_OK|FS.X_OK);}catch{fail('GUARD_DIR_NOT_WRITABLE',a+' is not writable by this user, so '+d+' cannot be created there; pass --dir under a directory you can write (for example under $HOME)');}}
  if(profile==='strict'){TRUST=[process.getuid()];const b=spawnSync('/usr/bin/id',['-u','--',v['broker-user']],{encoding:'utf8'});if(b.status===0&&/^[0-9]+$/.test(String(b.stdout).trim()))TRUST.push(Number(String(b.stdout).trim()));}
  try{return initSteps(v,d,P,profile,client);}
  catch(e){
    // nothing half-made is left behind: guard init removes what it created (the whole directory when it created it, otherwise only
    // the entries it added to the empty directory it was given), so running it again after the fix just works
    let cleaned=false;try{if(!existed)rmSync(d,{recursive:true,force:true});else for(const n of readdirSync(d))rmSync(join(d,n),{recursive:true,force:true});cleaned=true;}catch{}
    if(e instanceof CliError)fail(e.code,e.next+(cleaned?' (guard init removed the partly created workspace, so the same command can be run again)':' (remove '+d+' before running guard init again)'));
    throw e;}
  finally{TRUST=null;}
}
function initSteps(v,d,P,profile,client){
  dir(d);
  {const pm=checkPosixModeEnforced(d,lstatSync(d).mode);if(!pm.ok)fail(pm.code,pm.next);}
  for(const p of [P.owner,P.broker,P.run,P.bin,P.charter,P.mcp,P.client,P.sandbox,join(P.broker,'sig'),join(P.broker,'actuator-config'),join(P.mcp,'state'),join(P.mcp,'sig')])dir(p);
  // owner key: the given one (its .pub must exist), or a new ed25519 key in owner/ (no passphrase: fine for practice, see the notice)
  let key,generated=false;
  if(v['owner-key']!==undefined){key=resolve(v['owner-key']);if(!existsSync(key)||!existsSync(key+'.pub'))fail('GUARD_OWNER_KEY_BAD','--owner-key must name a private key file with its .pub next to it');}
  else{key=join(P.owner,'owner_ed25519');if(sshKeygen(['-q','-t','ed25519','-N','','-C','immune-guard-owner','-f',key]).status!==0)fail('GUARD_KEYGEN_FAILED','check that ssh-keygen works');generated=true;}
  const pub=readFileSync(key+'.pub','utf8').trim();const [kt,blob]=pub.split(/\s+/);
  // the Broker's approval signer list (this Broker runs its non-root verifier: one principal, the approval namespace only)
  put(join(P.owner,'allowed_signers'),'test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="'+day(-1)+'",valid-before="'+day(366)+'" '+kt+' '+blob+'\n',0o644);
  // the charter signer list (task namespace), used by guard doctor to check the charter signature
  put(join(P.owner,'charter_signers'),'owner@guard.local namespaces="immune-guard-task-v1" '+kt+' '+blob+'\n',0o644);
  // the grant signer list (grant v1 and v2 namespaces only): guard grant issue signs with the owner key, the Broker checks it against this file
  put(join(P.owner,'grant_signers'),'owner@guard.local namespaces="immune-guard-grant-v1,immune-guard-grant-v2" '+kt+' '+blob+'\n',0o644);
  if(sshKeygen(['-q','-k','-f',join(P.owner,'krl')]).status!==0)fail('GUARD_KEYGEN_FAILED','check that ssh-keygen works');chmodSync(join(P.owner,'krl'),0o644);
  // the MCP shell's owner-clear signer profile (a random principal of the required form); light: the files live here, owned by this user
  const principal='owner-'+randomBytes(16).toString('hex')+'@deploy.invalid';
  if(profile==='light'){put(join(P.owner,'clear_signers'),principal+' namespaces="immune-guard-mcp-clear-v1" '+kt+' '+blob+'\n',0o644);
    put(join(P.owner,'signer-profile'),'profile v1\nprincipal '+principal+'\npin '+fingerprint(pub)+'\n',0o644);}
  // a local practice repository (bare, fast-forward only) with one commit on main
  const bare=join(P.sandbox,'remote.git');git(['init','-q','--bare',bare]);git(['--git-dir='+bare,'config','receive.denyNonFastForwards','true']);git(['--git-dir='+bare,'symbolic-ref','HEAD',MAIN]);
  const b0=git(['--git-dir='+bare,'hash-object','-w','--stdin'],{input:'Practice repository for guard try.\n'});const t0=git(['--git-dir='+bare,'mktree'],{input:'100644 blob '+b0+'\tREADME.md\n'});
  git(['--git-dir='+bare,'update-ref',MAIN,git(['--git-dir='+bare,'commit-tree',t0,'-m','initial'])]);
  // Broker state
  put(join(P.broker,'evidence-hmac.key'),randomBytes(32),0o600);
  put(join(P.broker,'actuator-config','git.push_commits.json'),JSON.stringify({bare,work:join(P.broker,'git-work.git'),refs:[MAIN],ref_patterns:['refs/heads/feature/*'],logged_refs:[]},null,2)+'\n',0o600);
  const exp=new Date(Date.now()+90*86400000).toISOString();
  const DEL={v:1,delegator:'owner:local',agent:AGENT,op_kind:'git.push_commits',target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'},conditions:[{fact:'files',cmp:'le',value:2000}],expires_at:exp,approval:'pre'};
  put(join(P.broker,'delegations.json'),JSON.stringify([DEL])+'\n',0o600);
  const brokerCfg={evidence_key_path:join(P.broker,'evidence-hmac.key'),allowed_uids:[process.getuid()],delegations_path:join(P.broker,'delegations.json'),
    agents:{[AGENT]:[process.getuid()]},actuators:{'git.push_commits':{}},guard_uids:[],
    approval:{mode:'test',allowed_signers:join(P.owner,'allowed_signers'),krl:join(P.owner,'krl'),sig_dir:join(P.broker,'sig')},
    grants:{owner_signers:join(P.owner,'grant_signers'),krl:join(P.owner,'krl'),principal:'owner@guard.local',sig_dir:join(P.broker,'sig')}};
  // the kill switch, with this owner key pinned as the only key that may release it (strict: inside the Broker's own directory)
  const ksDir=profile==='strict'?join(P.broker,'kill-switch'):join(d,'kill-switch');
  initKillSwitch(ksDir,{owner:{publicKey:kt+' '+blob}});
  brokerCfg.kill_switch={dir:ksDir,required:true};
  put(join(P.broker,'guard-broker.json'),JSON.stringify(brokerCfg),0o600);
  const helpers=buildHelpers(P);
  // the owner-signed charter
  const ch=spawnSync(process.execPath,[join(ROOT,'tools','guard-charter.mjs'),'init','--dir',P.charter,'--id','local','--profile',profile,'--broker-socket',P.sock,'--agent',AGENT,
    '--delegation','git.push_commits='+delegationShaOf(DEL),'--tools',[...TOOLS,'answer'].join(','),'--expires-at',exp,'--purpose','Local workspace charter'],{encoding:'utf8'});
  if(ch.status!==0)fail('GUARD_CHARTER_FAILED','run guard init again in a new directory ('+String(ch.stdout).trim()+')');
  const cs=spawnSync(process.execPath,[join(ROOT,'tools','guard-charter.mjs'),'sign','--dir',P.charter,'--key',key],{encoding:'utf8',stdio:['inherit','pipe','inherit']});
  if(cs.status!==0)fail('GUARD_CHARTER_SIGN_FAILED','check the owner key (a passphrase prompt needs a terminal)');
  if(profile==='light'){   // the light shell (local signer mode) starts from MANIFEST.local.sig
    const cl=spawnSync(process.execPath,[join(ROOT,'tools','guard-charter.mjs'),'sign','--dir',P.charter,'--key',key,'--local'],{encoding:'utf8',stdio:['inherit','pipe','inherit']});
    if(cl.status!==0)fail('GUARD_CHARTER_SIGN_FAILED','check the owner key (a passphrase prompt needs a terminal)');}
  // MCP shell config (pins computed here) + client snippet
  const mcpCfg=mcpConfig(P,profile,delegationShaOf(DEL),principal);put(join(P.mcp,'guard-mcp.json'),JSON.stringify(mcpCfg,null,2)+'\n',0o600);
  const snippet=clientSnippet(client,P);put(join(P.client,snippet.file),snippet.text,0o644);
  const w={format:'immune-guard-workspace-v1',version:VERSION,profile,created_at:new Date().toISOString(),install_root:ROOT,owner_key:key,owner_key_generated:generated,
    owner_fingerprint:fingerprint(pub),agent:AGENT,charter_id:'local',client,...(profile==='strict'?{broker_user:v['broker-user'],...(typeof v['agent-user']==='string'?{agent_user:v['agent-user']}:{}),...(v['agent-sandbox']?{agent_sandbox:true}:{})}:{}),
    broker:{dir:P.broker,socket:P.sock},sandbox:bare,helpers,delegation_sha:delegationShaOf(DEL),tool_table_pin:mcpCfg.tool_table_pin};
  put(join(d,'guard.json'),JSON.stringify(w,null,2)+'\n',0o600);
  if(w.agent_sandbox)writeAgentSandboxMarker(d,w);
  say('guard init '+VERSION+' (profile: '+profile+')');
  say('  workspace         '+d+'  (0700)');
  say('  owner key         '+(generated?key+'  (new, no passphrase: for practice; use --owner-key for your own key)':key)+'  '+w.owner_fingerprint);
  say('  Broker            '+P.broker+'  (evidence key, git.push_commits on the practice repository, 1 delegation)');
  say('  charter           '+P.charter+'  (signed by the owner key, expires '+exp.slice(0,10)+')');
  say('  MCP shell config  '+join(P.mcp,'guard-mcp.json')+'  (tool table pin '+mcpCfg.tool_table_pin.slice(0,12)+'...)');
  say('  client snippet    '+join(P.client,snippet.file)+'  ('+client+'; nothing outside the workspace was changed)');
  say('  practice repo     '+bare);
  say('');say(profile==='light'?LAYER1_NOTICE:strictSteps(w,P));say('');
  say('Next: node bin/guard.mjs try --dir '+d+'   (add --yes in non-TTY shells; then: node bin/guard.mjs doctor --dir '+d+')');
  say('MCP client: start the Broker with  node bin/guard.mjs up --dir '+d+'  and add '+join(P.client,snippet.file)+' to your client'+(profile==='light'?'':' (after the strict-profile steps above)')+'.');
  return 0;
}
function delegationShaOf(d){return sha(Buffer.from(canonJson(d)));}
let canonJson=(o)=>JSON.stringify(o);
export async function loadCanon(){const m=await import('../delegation.mjs');delegationShaOf=(d)=>m.delegationSha(d);}
// light: a one-user config (profile "light": signer files in the workspace, local signer mode) that guard-mcp starts as-is once the Broker
// runs (guard up). strict: the root-owned production layout (/etc/immune-guard signer files), installed by the owner as root.
function mcpConfig(P,profile,delSha,principal){const light=profile==='light';return {version:1,...(light?{profile:'light'}:{}),expose:[...TOOLS],tool_table_pin:pinOf([...TOOLS]),guard_host_uids:[],guard_uid_enabled:false,
  block_store_path:join(P.mcp,'state','block-store.jsonl'),nonce_store_path:join(P.mcp,'state','nonce-store.jsonl'),lock_path:join(P.run,'shell.lock'),
  owner_clear:light?{namespace:'immune-guard-mcp-clear-v1',principal,allowed_signers:join(P.owner,'clear_signers'),profile:join(P.owner,'signer-profile'),krl:join(P.owner,'krl')}
    :{namespace:'immune-guard-mcp-clear-v1',principal,allowed_signers:'/etc/immune-guard/allowed_signers',profile:'/etc/immune-guard/signer-profile',krl:'/etc/immune-guard/revoked.krl'},
  approval_receiver:{socket_path:join(P.run,'approve.sock'),journal_path:join(P.mcp,'state','approval-journal.jsonl')},
  guard_wiring:{s4_dir:ROOT,s4_src_sha256:s4PinOf(),host_module:join(ROOT,'src','mcp','prod-host.mjs'),
    host_options:{profile,broker_socket:P.sock,agent:AGENT,delegations:{'git.push_commits':delSha},charter_dir:P.charter,charter_id:'local',
      ...(light?{signer_mode:'local',signer:{allowed_signers:join(P.owner,'allowed_signers'),krl:join(P.owner,'krl'),deployment_profile:join(P.owner,'signer-profile'),sig_dir:join(P.mcp,'sig')}}
        :{signer:{allowed_signers:'/etc/immune-guard/allowed_signers',krl:'/etc/immune-guard/revoked.krl',test_signers:'/etc/immune-guard/test_signers',deployment_profile:'/etc/immune-guard/signer-profile',sig_dir:join(P.mcp,'sig')}}),
      labels:join(ROOT,'config','labels.default.json')}}};}
let pinOf=()=>null,legacyPinOf=()=>null,s4PinOf=()=>null,loadMcpConfig=()=>({ok:false,code:'NOT_LOADED'});
export async function loadPins(){const t=await import('../mcp/tool-table.mjs');const g=await import('../mcp/guard-wiring.mjs');const cf=await import('../mcp/config.mjs');loadMcpConfig=(p)=>cf.loadConfigForStartup(p);
  pinOf=(e,eg)=>t.computeListSha256(e,eg);legacyPinOf=(e)=>{try{return t.legacyListSha256(e);}catch{return null;}};s4PinOf=()=>{try{return g.s4SrcPin(ROOT,{rootUid:0});}catch{try{return g.s4SrcPin(ROOT,{rootUid:process.getuid()});}catch{return '0'.repeat(64);}}};}
// The client config names the absolute path of the Node binary that ran guard init (process.execPath), not the bare name "node":
// macOS GUI apps (Cursor.app, Claude Desktop) and Claude Code started from them do not inherit a shell PATH with Homebrew / nvm / fnm / volta.
function clientSnippet(client,P){const args=[join(ROOT,'bin','guard-mcp.mjs'),join(P.mcp,'guard-mcp.json')];
  if(client==='claude')return {file:'claude-code.txt',text:'# Claude Code: run this once in your project directory\nclaude mcp add orimusu-broker -- '+JSON.stringify(process.execPath)+' '+args.map((a)=>JSON.stringify(a)).join(' ')+'\n'};
  const j=JSON.stringify({mcpServers:{'orimusu-broker':{command:process.execPath,args}}},null,2)+'\n';
  return client==='cursor'?{file:'cursor-mcp.json',text:j}:{file:'mcp-client.json',text:j};}
function strictSteps(w,P){const u=w.broker_user;return ['Strict profile: the Broker must run as its own OS user ('+u+'). guard init does not run anything as root.',
  'Review and run these steps yourself as root (they are printed, not executed):',
  '  useradd --system --home-dir '+P.broker+' --shell /usr/sbin/nologin '+u,
  '  chown -R '+u+':'+u+' '+P.broker+' '+P.run+'   # the Broker state and socket directory belong to '+u,
  '  chmod 0710 '+P.d+' '+P.owner+'   # the Broker user and the agent pass through by the group (no listing, no writing); the owner keeps these folders; o+x is not needed when the Broker user and the agent user share the workspace group',
  ...(typeof w.agent_user==='string'?['  chgrp "$(id -gn '+w.agent_user+')" '+P.run+' && chmod 2750 '+P.run+'   # the agent ('+w.agent_user+') may reach the Broker socket; only '+u+' writes there']:[]),
  '  runuser -u '+u+' -- node '+join(ROOT,'tools','guard-broker.mjs')+' --socket '+P.sock+(typeof w.agent_user==='string'?' --socket-mode 0660':'')+' --serve-guard --preload '+w.helpers.so+' --peercred-helper '+w.helpers.pc,
  'Check the layout as the Broker user:  runuser -u '+u+' -- node '+join(ROOT,'bin','guard.mjs')+' doctor --profile strict --dir '+P.d,
  'Then install the MCP shell root-owned as described in docs/MCP-QUICKSTART.md and '+(w.agent_sandbox?'start the agent as below.':'point your client at it.'),
  ...(w.agent_sandbox?['Agent sandbox (opt-in): start the agent'+(w.agent_user?' as '+w.agent_user:' as the user the agent runs as')+' with:',
    '  node '+join(ROOT,'bin','guard.mjs')+' agent-sandbox run --dir '+P.d+' --work <agent folder> -- <agent command>',
    '  Inside, GUARD_BROKER_SOCKET names the Broker socket. There is no network unless --network is given. The agent user must be able to read '+join(P.d,AGENT_SANDBOX_FILE)+'.',]:[]),
  'Until then, guard doctor reports the posture honestly.'].join('\n');}

// ---------------------------------------------------------------- isolation probes (read-only)
// The strict profile isolates the Broker by running it as its own OS user. useradd and runuser, which its printed root steps use, are only looked up.
// No sudo, no package manager, nothing installed.
// bwrap (used by the optional guard agent-sandbox) and unshare are reported; they are run once with a no-op command inside new unprivileged namespaces (nothing is mounted or written outside them);
// podman is only looked up, never run (running it would create per-user state).
const findExe=(n)=>{for(const p of String(process.env.PATH||'/usr/local/bin:/usr/bin:/bin').split(':').filter((x)=>x.startsWith('/'))){const f=join(p,n);try{const s=statSync(f);if(s.isFile()&&(s.mode&0o111))return f;}catch{}}return null;};
const readSys=(f)=>{try{return readFileSync(f,'utf8').trim();}catch{return null;}};
export function isolationProbes(){
  const run=(cmd,args)=>{const r=spawnSync(cmd,args,{encoding:'utf8',timeout:5000,stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin'}});
    return {works:r.status===0,detail:r.status===0?'ok':(String(r.stderr||'').trim().split('\n')[0]||(r.error?String(r.error.code||r.error.message):'exit '+r.status)).slice(0,160)};};
  const bw=findExe('bwrap'),us=findExe('unshare'),pm=findExe('podman');const t=existsSync('/bin/true')?'/bin/true':'/usr/bin/true';
  const out={user_namespaces:{max_user_namespaces:readSys('/proc/sys/user/max_user_namespaces'),apparmor_restrict_unprivileged_userns:readSys('/proc/sys/kernel/apparmor_restrict_unprivileged_userns'),unprivileged_userns_clone:readSys('/proc/sys/kernel/unprivileged_userns_clone')},
    bwrap:{path:bw,...(bw?run(bw,['--ro-bind','/','/','--dev','/dev','--proc','/proc','--unshare-all','--die-with-parent','--',t]):{works:false,detail:'not installed'})},
    unshare:{path:us,...(us?run(us,['--user','--map-root-user','--pid','--net','--fork','--',t]):{works:false,detail:'not installed'})},
    podman:{path:pm,works:null,detail:pm?'installed (not run by guard doctor)':'not installed'}};
  const sys=(n)=>findExe(n)??['/usr/sbin','/sbin','/usr/bin','/bin'].map((d)=>join(d,n)).find((f)=>{try{const s=statSync(f);return s.isFile()&&!!(s.mode&0o111);}catch{return false;}})??null;
  out.method='separate-os-user';out.os_users={useradd:sys('useradd'),runuser:sys('runuser')};
  out.no_network_sandbox=!!(out.bwrap.works||out.unshare.works);out.sandbox_used=false;return out;}
function isolationRows(add,probe,w=null){
  if(process.platform==='darwin'){
    add('INFO','isolation (macOS)','--profile strict isolates the Broker with a separate OS user and is Linux-only; macOS supports --profile light for local evaluation/development');
    return;}
  const os=probe.os_users,missing=Object.entries(os).filter(([,x])=>!x).map(([k])=>k);
  add(missing.length?'WARN':'INFO','strict profile readiness',missing.length?'the strict profile runs the Broker as its own OS user; not found here: '+missing.join(', ')+', which the printed root steps use':
    'the strict profile runs the Broker as its own OS user (--broker-user); useradd and runuser, used by the printed root steps, are present. This host check does not set anything up',
    missing.length?'install the missing shadow-utils or util-linux tool as the host owner before the strict-profile steps':'guard init --profile strict --broker-user <name>');
  const unused='not used by guard init --profile strict or by any guard command; optional for your own sandboxing';
  {const x=probe.bwrap;const state=x.path?x.path+(x.works?' works without root':' present but the probe failed: '+x.detail):'not installed';
    if(w&&w.agent_sandbox===true){probe.sandbox_used=true;add('INFO','isolation: bwrap',state+' (used by guard agent-sandbox, which this workspace turned on)');}
    else add('INFO','isolation: bwrap',state+' (not used by guard init --profile strict by default; '+DEFAULT_BWRAP_PATH+' is used when the optional --agent-sandbox is chosen)');}
  for(const n of ['unshare']){const x=probe[n];add('INFO','isolation: '+n,(x.path?x.path+(x.works?' works without root':' present but the probe failed: '+x.detail):'not installed')+' ('+unused+')');}
  const p=probe.podman;add('INFO','isolation: podman',(p.path?p.path+' (not run by doctor)':'not installed')+' ('+unused+')');}

// ---------------------------------------------------------------- doctor
export async function doctor(v){{const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}const d=wsDir(v);const rows=[];const add=(st,name,msg,next)=>rows.push({st,name,msg,next});
  {const wsl=checkWslDrvFs(d);if(!wsl.ok)add('FAIL','WSL2 filesystem',d+' is on Windows-mounted DrvFs (/mnt/<drive>/), which does not reliably enforce POSIX 0600/0700',wsl.next);}
  const [a,b]=process.versions.node.split('.').map(Number);add(a>22||(a===22&&b>=15)?'PASS':'FAIL','node',process.version+' (>= 22.15 needed)','install Node 22.15 or newer');
  add(isSupportedPlatform()?'PASS':'FAIL','platform',process.platform==='darwin'?'darwin (light profile supported for local evaluation; strict OS-user isolation requires Linux)':process.platform,'ORIMUSU Broker supports Linux (light and strict) and macOS (light only)');
  add(existsSync('/usr/bin/ssh-keygen')?'PASS':'FAIL','ssh-keygen','/usr/bin/ssh-keygen','install the OpenSSH client tools');
  add(existsSync('/usr/bin/git')?'PASS':'FAIL','git','/usr/bin/git','install git');
  let w=null,wErr=null;try{w=readWorkspace(d);}catch(e){wErr=e;}
  const probe=isolationProbes();isolationRows(add,probe,w);v.__probe=probe;
  if(wErr){add('FAIL','workspace',wErr.code,wErr.next);return report(rows,null,v);}
  add('PASS','workspace',d+' (profile '+w.profile+', created '+String(w.created_at).slice(0,10)+')');
  if(w.profile==='strict'){const [st,msg,next]=agentSandboxRow(d,w);add(st,'agent sandbox',msg,next);}
  const P=paths(d);
  const st=statSync(d);add((st.mode&0o077)===0&&st.uid===process.getuid()?'PASS':'FAIL','workspace permissions',((st.mode&0o777).toString(8)),'chmod 700 '+d);
  if(w.profile==='light')add('WARN','parent folders','one OS user: the folders above this workspace belong to this user (or root), and anything running as this user can replace them. guard init made the workspace level by level through open directories, which stops a swapped link, but with one user the ownership of the parent folders cannot be guaranteed','use the strict profile (a separate Broker user) so the parent folders can be checked');
  for(const [name,f,mode] of [['evidence key',join(P.broker,'evidence-hmac.key'),0o600],['Broker config',join(P.broker,'guard-broker.json'),0o600]]){
    let s=null;try{s=lstatSync(f);}catch{}add(s&&s.isFile()&&(s.mode&0o777)===mode&&s.uid===process.getuid()?'PASS':'FAIL',name,s?(s.isSymbolicLink()?f+' is a symbolic link (not followed)':(s.mode&0o777).toString(8)):'missing','run guard init in a new directory');}
  try{const c=JSON.parse(readFileSync(join(P.broker,'guard-broker.json'),'utf8'));add(c.approval&&c.agents&&c.actuators&&c.actuators['git.push_commits']?'PASS':'FAIL','Broker config content','approval, agents, git.push_commits','run guard init in a new directory');}
  catch{add('FAIL','Broker config content','unreadable','run guard init in a new directory');}
  // charter signature (task namespace) and binding
  {const man=join(P.charter,'MANIFEST.json'),sg=join(P.charter,'MANIFEST.sig');let ok=false;
   if(existsSync(man)&&existsSync(sg)){const r=spawnSync('/usr/bin/ssh-keygen',['-Y','verify','-f',join(P.owner,'charter_signers'),'-I','owner@guard.local','-n','immune-guard-task-v1','-s',sg],{input:readFileSync(man)});ok=r.status===0;}
   let bound=false,expOk=false;if(ok){try{const m=JSON.parse(readFileSync(man,'utf8'));const t=readFileSync(join(P.charter,'tasks','local.json'));bound=m.files.length===1&&m.files[0].sha256===sha(t);
     const s=JSON.parse(t.toString('utf8')).structured;expOk=Date.parse(s['charter.expires_at'])>Date.now()&&s['charter.broker_socket']===P.sock&&s['charter.profile']===w.profile;}catch{}}
   add(ok&&bound&&expOk?'PASS':'FAIL','charter',ok?(bound?(expOk?'signed by the owner key, bound to this workspace':'expired or bound elsewhere'):'task file differs from the signed manifest'):'signature does not verify','sign it again: node tools/guard-charter.mjs sign --dir '+P.charter+' --key <owner key>');}
  // pins
  try{const c=JSON.parse(readFileSync(join(P.mcp,'guard-mcp.json'),'utf8'));
    let extraGated;
    if(typeof c.actuator_manifest==='string'&&c.actuator_manifest){const {loadMcpManifestTools}=await import('../mcp/manifest-tools.mjs');extraGated=(await loadMcpManifestTools(c.actuator_manifest)).extraGated;}
    const want=pinOf(c.expose,extraGated);add(c.tool_table_pin===want?'PASS':'FAIL','tool table pin',c.tool_table_pin===want?'matches the exposed tools':(!extraGated&&c.tool_table_pin===legacyPinOf(c.expose))?'made by an earlier version (names and input schemas only)':'differs',
      c.tool_table_pin!==want&&!extraGated&&c.tool_table_pin===legacyPinOf(c.expose)?'replace tool_table_pin in '+join(P.mcp,'guard-mcp.json')+' with the output of  guard pin tool-list '+(Array.isArray(c.expose)?c.expose.join(' '):'<expose names>'):'run guard init in a new directory');
    const s4=s4PinOf();add(c.guard_wiring&&c.guard_wiring.s4_src_sha256===s4?'PASS':'WARN','install pin',c.guard_wiring&&c.guard_wiring.s4_src_sha256===s4?'matches this install':'this install changed since guard init','expected after an upgrade or when the workspace was made by a Broker in another directory; no command updates it in an existing workspace (guard init refuses a non-empty directory). See README "Compatibility and protocol identifiers", or create a new workspace with guard init --dir NEW_DIR');}
  catch{add('FAIL','MCP shell config','unreadable','run guard init in a new directory');}
  add(existsSync(w.helpers?.so??'')&&existsSync(w.helpers?.pc??'')?'PASS':'FAIL','Broker helpers','built','run guard init again (needs cc)');
  // Broker process
  {const pid=readPid(P);add('PASS','Broker',pid?'running (pid '+pid+', guard down to stop)':'not running (guard up starts it; guard try does not need it)');}
  // anchor / journal
  {const j=join(P.broker,'actuator-journal.jsonl');const jt=join(P.tryRun,'actuator-journal.jsonl');const f=existsSync(j)?j:existsSync(jt)?jt:null;
   if(!f)add('PASS','journal','none yet (guard try writes one)');
   else{const r=spawnSync(process.execPath,[join(ROOT,'tools','guard-anchor.mjs'),'verify','--journal',f,'--key',join(P.broker,'evidence-hmac.key'),'--json'],{encoding:'utf8'});
     let o=null;try{o=JSON.parse(r.stdout);}catch{}add(o&&o.ok?'PASS':'FAIL','journal and anchor',o?(o.ok?'chain and local anchor OK ('+(o.lines??0)+' lines, '+(f===j?'Broker':'guard try')+')':o.code):'no answer','run guard anchor verify --dir '+d+' for details');}}
  await (await import('./guard-journal-cli.mjs')).doctorGateJournal(d,add);
  // isolation posture: the honest line
  if(w.profile==='light')add('WARN','isolation','light profile: one OS user. The owner signature is enforced, but credentials are NOT isolated from an agent that runs as this user with a shell.',
    'before production credentials: guard init --profile strict --broker-user <name>');
  else{let other=false;try{other=lstatSync(P.broker).uid!==process.getuid();}catch{}
    add(other?'PASS':'WARN','isolation',other?'strict profile: the Broker state belongs to another OS user':'strict profile chosen, but the Broker state still belongs to this user','run the root steps that guard init printed');}
  if(w.profile==='light'){const r=loadMcpConfig(join(P.mcp,'guard-mcp.json'));
    add(r.ok?'PASS':'FAIL','MCP shell config',r.ok?'loads as-is (light profile; start the Broker with guard up before your MCP client connects)':String(r.code),r.ok?'':'guard-mcp --explain '+String(r.code)+'; or run guard init in a new directory');}
  else add('WARN','MCP shell (production)','strict profile: install it root-owned with the signer files under /etc/immune-guard (docs/MCP-QUICKSTART.md)','run the root steps that guard init printed');
  return report(rows,w,v);}
function report(rows,w,v){
  if(v.json){say(JSON.stringify({ok:!rows.some((r)=>r.st==='FAIL'),profile:w?w.profile:null,checks:rows,...(v.__probe?{isolation:v.__probe}:{})}));return rows.some((r)=>r.st==='FAIL')?1:0;}
  say('guard doctor '+VERSION);for(const r of rows)say('  '+r.st.padEnd(5)+' '+r.name.padEnd(24)+' '+r.msg+(r.st!=='PASS'&&r.next?'\n        next: '+r.next:''));
  if(w&&w.profile==='light'){say('');say(LAYER1_NOTICE);}
  const f=rows.filter((r)=>r.st==='FAIL').length,wn=rows.filter((r)=>r.st==='WARN').length;say('');say('result: '+(f?'FAIL':'OK')+' ('+f+' fail, '+wn+' warn)');return f?1:0;}

// ---------------------------------------------------------------- try
/** the Broker's actuate safety settings for the practice engine: its own state directory, never the Broker's witness anchors */
function trySafety(s,dir){const drop=(o)=>{if(!o)return o;const {witness_path,witnessPath,...rest}=o;return rest;};
  return {dir,...(s.ifc?{ifc:s.ifc}:{}),...(s.dlp?{dlp:drop(s.dlp)}:{}),...(s.approvalUx?{approvalUx:{...s.approvalUx,...(s.approvalUx.cooldown?{cooldown:drop(s.approvalUx.cooldown)}:{})}}:{}),...(s.cumulativeBudget?{cumulativeBudget:drop(s.cumulativeBudget)}:{})};}
export async function tryRun(v){{const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}const d=wsDir(v);const w=readWorkspace(d);const P=paths(d);const T0=Date.now();
  const step=(n,m)=>say('['+((Date.now()-T0)/1000).toFixed(1)+'s] '+n+' '+m);
  const [{createActuatorEngine},A,{loadEvidenceKey},{createSshVerifier},{buildStatement},{declaredBind,bindSha256},{delegationSha}]=await Promise.all([
    import('../actuate.mjs'),import('../actuators/git-push-commits.mjs'),import('../evidence-key.mjs'),import('../sshsig.mjs'),import('../approval.mjs'),import('../actuate-approval.mjs'),import('../delegation.mjs')]);
  // the journal (and its anchor) from earlier runs is kept and extended; only this run's scratch is cleared
  dir(P.tryRun);for(const x of ['agent','broker-work.git','push.bundle','sig'])rmSync(join(P.tryRun,x),{recursive:true,force:true});
  const runTag=new Date().toISOString()+' '+randomBytes(3).toString('hex');   // every run pushes new content, so a second run has something to commit
  const acfg=actuatorConfig('git.push_commits',null,P.broker);if(!acfg)fail('GUARD_ACTUATOR_CONFIG_BAD','check '+join(P.broker,'actuator-config','git.push_commits.json')+': a regular file owned by this user, mode 0600, holding one JSON object');
  const cfg={...acfg,work:join(P.tryRun,'broker-work.git')};
  const dels=JSON.parse(readFileSync(join(P.broker,'delegations.json'),'utf8'));const del=dels[0];
  const evk=loadEvidenceKey(join(P.broker,'evidence-hmac.key'));
  const verifier=createSshVerifier({mode:'test',allowedSigners:join(P.owner,'allowed_signers'),krl:join(P.owner,'krl'),sigDir:dir(join(P.tryRun,'sig'))});
  const journal=join(P.tryRun,'actuator-journal.jsonl');
  let ksc,ident,safety,rid;try{const bc=JSON.parse(readFileSync(join(P.broker,'guard-broker.json'),'utf8'));rid=bc.identity;ksc=parseKillSwitchConfig(bc.kill_switch);ident=parseBrokerIdentity(bc.identity,new Set(Object.keys(bc.agents??{})));safety=parseBrokerSafety(bc);}
  catch(e){fail(e.code??'GUARD_BROKER_CONFIG_BAD','check '+join(P.broker,'guard-broker.json'));}
  const IFC=await import('../security/ifc-taint.mjs');let ifcStore;
  try{const iw=IFC.workspaceIfc(P.broker);checkGateTenant(iw,rid);resolveGateSettings(iw.gate??{},iw.broker);ifcStore=new IFC.IfcStore(join(P.tryRun,'ifc'),iw.config,{dlp:safety.dlp?{...safety.dlp}:{}});}catch(e){fail(e.code??'IFC_CONFIG_BAD',e.detail??'ifc');}
  let ksd;try{ksd=brokerKillSwitchDirs(P.broker,ksc);}catch(e){fail(e.code??'KILL_SWITCH_CONFIG_BAD',e.detail??'kill switch');}
  const engine=createActuatorEngine({killSwitchDir:ksd.primary,killSwitchAlsoDirs:ksd.others,killSwitchWitnessPath:ksd.witnessPath,killSwitchRequired:ksd.required,...ident,...trySafety(safety,P.tryRun),ifcStore,actuators:new Map([['git.push_commits',A]]),ctxFor:()=>({config:cfg}),journalFile:journal,hmac:evk.hmac,
    delegations:{get:(s)=>s===delegationSha(del)?del:null},agents:new Map([[AGENT,new Set([process.getuid()])]]),approvalMode:'test',verifier});
  const ask=(args,proof)=>engine.request({request_id:randomIdHex(16),agent:AGENT,op_kind:'git.push_commits',delegation_sha:delegationSha(del),args,...(proof?{proof}:{})},{uid:process.getuid()});
  say('guard try '+VERSION+' (profile '+w.profile+'): one protected push to the local practice repository; nothing leaves this machine');
  // 1. the agent side: a clone, two commits (three files, one dotfile), a bundle
  const agent=join(P.tryRun,'agent');git(['clone','-q','--no-tags',cfg.bare,agent]);const gi=(...a)=>git(['-C',agent,...a]);
  const tip=gi('rev-parse','origin/main');gi('checkout','-q','--detach',tip);
  const files=[[{'src/hello.txt':'hello from guard try ('+runTag+')\n','.config/tool.json':JSON.stringify({enabled:true,run:runTag})+'\n'},'Add hello and tool config'],[{'README.md':'Practice repository for guard try.\nUpdated by guard try ('+runTag+').\n'},'Update README']];
  for(const [fs,msg] of files){for(const [p,c] of Object.entries(fs)){mkdirSync(dirname(join(agent,p)),{recursive:true});writeFileSync(join(agent,p),c);gi('add','--',p);}gi('commit','-q','-m',msg);}
  const head=gi('rev-parse','HEAD');gi('update-ref','refs/heads/try-bundle',head);const bf=join(P.tryRun,'push.bundle');gi('bundle','create','-q',bf,'refs/heads/try-bundle','^'+tip);
  const args={ref:MAIN,new_sha:head,bundle:readFileSync(bf).toString('base64')};
  step('1.','agent made 2 commits (3 files) on main and asks to push them');
  // 2. no signature: a card, nothing pushed
  const r0=await ask(args);if(r0.reason==='KILL_SWITCH_ACTIVE'||r0.reason==='KILL_SWITCH_STATE_CORRUPT')fail(r0.reason,'the workspace kill switch stops execution; see guard kill-switch status --dir '+d);if(r0.after_hours)fail(r0.reason,'broker/guard-broker.json approval_ux.after_hours stops this operation at this hour');if(r0.verdict!=='DENIED'||r0.reason!=='IFC_PROOF_REQUIRED')fail('GUARD_TRY_UNEXPECTED','unexpected answer without a card: '+([r0.verdict,r0.reason,...(Array.isArray(r0.reasons)?r0.reasons:[])].filter(Boolean).join(' ')||'no verdict'));
  const rt=await A.resolveTarget({request_id:'card',op_kind:'git.push_commits',agent:AGENT,args},{config:cfg});if(!rt.ok)fail('GUARD_TRY_UNEXPECTED',rt.code);
  step('2.','no owner signature -> card (nothing pushed). The card the owner sees:');
  for(const l of rt.plan.body.content.split('\n').slice(0,14))say('      | '+l);
  // 3. the owner signs the card
  // without a terminal there is nobody to ask: refuse unless --yes says to sign without asking
  if(!process.stdin.isTTY&&!v.yes){step('3.','no terminal to ask on: nothing signed or pushed. Run guard try in a terminal to be asked, or pass --yes to sign the practice card without asking');return finishTry(P,journal,T0,false);}
  if(process.stdin.isTTY&&!v.yes){const ok=await askYes('   approve this card with the owner key? [y/N] ');if(!ok){step('3.','declined by the owner: nothing pushed');return finishTry(P,journal,T0,false);}}
  const now=Date.now();const bind=declaredBind(rt.plan);
  const statement=buildStatement({kind:'approve',guard:'guard-try',epoch:1,op:'git_push_commits',nonce:randomBytes(16).toString('hex'),fp:'local',labels:{c:'public',i:'high'},recipient:{id:rt.plan.target_id},
    purpose:{text:'guard try'},reasons:[],issued_at:new Date(now).toISOString(),expires_at:new Date(now+300000).toISOString(),policy:'local',env:'E-C',preview:{files:[],text:rt.plan.body.content},
    bind_sha256:bindSha256(bind),op_kind:'git.push_commits'}).bytes;
  const sg=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',w.owner_key,'-n','immune-guard-test-v1','-q'],{input:statement,stdio:['pipe','pipe','inherit']});
  if(sg.status!==0)fail('GUARD_TRY_SIGN_FAILED','check the owner key '+w.owner_key);
  const proof={statement:statement.toString('utf8'),sig:sg.stdout.toString()};
  step('3.','owner signed the card with '+w.owner_fingerprint);
  // 4. the signed card runs exactly once
  const r1=await ask(args,proof);
  const remote=git(['--git-dir='+cfg.bare,'rev-parse',MAIN]);
  if(r1.verdict!=='ADMITTED'||r1.outcome!=='DELIVERED'||remote!==head)fail('GUARD_TRY_FAILED','the signed push did not complete: '+([r1.verdict,r1.outcome,r1.reason,...(Array.isArray(r1.reasons)?r1.reasons:[])].filter(Boolean).join(' ')||'no verdict')+(remote!==head?' (practice repository main is '+remote.slice(0,12)+', expected '+head.slice(0,12)+')':''));
  step('4.','EXECUTED: main is now '+head.slice(0,12)+' (read back: '+(r1.verify??'n/a')+')');
  const r2=await ask(args,proof);step('5.','the same card again -> '+r2.verdict+' '+(r2.reason??'')+' (a card is used once)');
  const r3=await A.resolveTarget({request_id:'force',op_kind:'git.push_commits',agent:AGENT,args:{...args,force:true}},{config:cfg});step('6.','a force push -> '+(r3.ok?'UNEXPECTED':'refused before any card: '+r3.code));
  return finishTry(P,journal,T0,true);}
function finishTry(P,journal,T0,pushed){
  const r=spawnSync(process.execPath,[join(ROOT,'tools','guard-anchor.mjs'),'verify','--journal',journal,'--key',join(P.broker,'evidence-hmac.key'),'--json'],{encoding:'utf8'});
  let o=null;try{o=JSON.parse(r.stdout);}catch{}
  for(const x of ['agent','broker-work.git','push.bundle','sig'])rmSync(join(P.tryRun,x),{recursive:true,force:true});
  say('['+((Date.now()-T0)/1000).toFixed(1)+'s] 7. journal check: '+(o&&o.ok?'OK (HMAC chain and local anchor, '+(o.lines??0)+' lines)':'FAILED '+(o?o.code:'')));
  say('');say('Done in '+((Date.now()-T0)/1000).toFixed(1)+'s. Journal kept at '+journal+' (guard anchor verify --dir '+P.d+'); no process left running.');
  return o&&o.ok&&pushed?0:1;}
function askYes(q){return new Promise((res)=>{process.stdout.write(q);process.stdin.setEncoding('utf8');process.stdin.once('data',(x)=>{process.stdin.pause();res(/^y(es)?$/i.test(String(x).trim()));});});}

// ---------------------------------------------------------------- up / down
function readPid(P){if(!existsSync(P.pid))return null;const pid=Number(readFileSync(P.pid,'utf8').trim());if(!Number.isInteger(pid)||pid<2)return null;
  // the Broker makes itself non-dumpable, so /proc/<pid>/cwd is not readable; its command line (world-readable) must name this
  // workspace's socket, so a recycled pid of another program is never signalled
  if(process.platform==='darwin'){
    try{const r=spawnSync('/bin/ps',['-p',String(pid),'-o','args='],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
      if(r.status!==0)return null;const cmd=String(r.stdout||'').trim();
      if(!cmd.includes('/tools/guard-broker.mjs')||!cmd.includes('--socket '+P.sock))return null;}catch{return null;}
  }else{
    try{const a=readFileSync('/proc/'+pid+'/cmdline','utf8').split('\0');if(!a.some((x)=>x.endsWith('/tools/guard-broker.mjs'))||a[a.indexOf('--socket')+1]!==P.sock)return null;}catch{return null;}
  }
  return alive(pid)?pid:null;}
export async function up(v){{const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}const d=wsDir(v);const w=readWorkspace(d);const P=paths(d);
  if(readPid(P))fail('GUARD_ALREADY_UP','the Broker is already running (guard down --dir '+d+' stops it)');
  rmSync(P.ready,{force:true});
  if(w.profile==='light'){process.stderr.write('GUARD_WARNING: light profile (one OS user): the Broker runs as this OS user; an agent with a shell as this same OS user can read the credential files, edit the Guard\'s own files and sign with a passphrase-less local owner key, so credentials are not isolated from it. Use the strict profile (a separate OS user) before adding production credentials.\n');say(LAYER1_NOTICE);}
  const log=openSync(P.log,'a',0o600);
  const child=spawn(process.execPath,[join(ROOT,'tools','guard-broker.mjs'),'--socket',P.sock,'--serve-guard','--preload',w.helpers.so,'--peercred-helper',w.helpers.pc,'--ready-file',P.ready],
    {cwd:P.broker,detached:true,stdio:['ignore',log,log],env:{...process.env,TMPDIR:P.run}});
  closeSync(log);child.unref();
  const t=Date.now();while(!existsSync(P.ready)){if(child.exitCode!==null||Date.now()-t>15000){try{if(child.exitCode===null)process.kill(child.pid,'SIGKILL');}catch{}
    fail('GUARD_BROKER_START_FAILED','see '+P.log+' for the Broker code');}await new Promise((r)=>setTimeout(r,25));}
  put(P.pid,String(child.pid)+'\n',0o600);
  say('Broker running: pid '+child.pid+', socket '+P.sock+' (stop with: guard down --dir '+d+')');return 0;}
export async function down(v){{const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}const d=wsDir(v);readWorkspace(d);const P=paths(d);const pid=readPid(P);
  if(!pid){rmSync(P.pid,{force:true});say('Broker not running (nothing to stop)');return 0;}
  process.kill(pid,'SIGTERM');const t=Date.now();
  while(Date.now()-t<5000){if(!alive(pid))break;await new Promise((r)=>setTimeout(r,25));}
  if(alive(pid)){process.kill(pid,'SIGKILL');const t2=Date.now();while(alive(pid)&&Date.now()-t2<2000)await new Promise((r)=>setTimeout(r,25));}
  rmSync(P.pid,{force:true});rmSync(P.ready,{force:true});rmSync(P.sock,{force:true});say('Broker stopped (pid '+pid+')');return 0;}
function alive(pid){
  if(process.platform==='darwin'){
    try{const r=spawnSync('/bin/ps',['-p',String(pid),'-o','stat='],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
      const st=r.status===0?String(r.stdout||'').trim():'';return st.length>0&&!st.startsWith('Z');}catch{return false;}
  }
  try{const s=readFileSync('/proc/'+pid+'/stat','utf8');return s.slice(s.lastIndexOf(')')+2,s.lastIndexOf(')')+3)!=='Z';}catch{return false;}}

// ---------------------------------------------------------------- anchor
export function anchor(rest,v){const args=[...rest];
  if(!args.includes('--journal')){const d=wsDir(v);readWorkspace(d);const P=paths(d);const j=join(P.broker,'actuator-journal.jsonl');const jt=join(P.tryRun,'actuator-journal.jsonl');
    const f=existsSync(j)?j:jt;args.push('--journal',f,'--key',join(P.broker,'evidence-hmac.key'));}
  const r=spawnSync(process.execPath,[join(ROOT,'tools','guard-anchor.mjs'),...args],{stdio:'inherit'});return r.status??1;}

// ---------------------------------------------------------------- main
export const HELP='guard '+'<command> [options]  (ORIMUSU Broker '+VERSION+')\n\n'+
'  guard init   [--dir DIR] [--profile light|strict] [--broker-user NAME] [--agent-user NAME] [--agent-sandbox] [--client claude|cursor|generic] [--owner-key FILE]\n'+
'               create a ready-to-run workspace (default DIR: $XDG_STATE_HOME/immune-guard or ~/.local/state/immune-guard)\n'+
'  guard agent-sandbox enable|disable [--dir DIR]   turn the optional agent sandbox of a strict workspace on or off (workspace owner)\n'+
'  guard agent-sandbox run [--dir DIR] --work DIR [--ro PATH]... [--env NAME]... [--network] -- COMMAND [ARGS...]\n'+
'               start the agent inside a bwrap sandbox that sees only DIR and one way to the Broker\n'+
'  guard doctor [--dir DIR] [--json]     offline self-check: PASS / WARN / FAIL, with one next step each\n'+
'  guard doctor --profile strict [--dir DIR] [--json]   the strict invariants: required Tier 2 anchor reachable, signer and secret files,\n'+
'               no group/world-writable directory, socket or hook, every logged_* list empty, no test-only override\n'+
'  guard harden [--dir DIR] (--witness-socket PATH --witness-key-id ID) and/or (--git-anchor-bare PATH | --git-anchor-remote URL --git-anchor-token FILE)\n'+
'               [--git-anchor-branch REF] [--require high_risk|all] [--apply] [--force]   write the strict Broker config (Tier 2 anchor required)\n'+
'  guard try    [--dir DIR] [--yes]      one protected push to the local practice repository (card -> owner signature -> push -> journal check); runs in this process with its own journal, not through guard up\n'+
'  guard up     [--dir DIR]              start the Broker for this workspace (pid kept in DIR/run)\n'+
'  guard down   [--dir DIR]              stop the Broker that guard up started\n'+
'  guard evidence export --out BUNDLE [--only JOURNAL,...] [--dir DIR] | verify --from BUNDLE --pubkey FILE   redacted, signed copy of the journals\n'+
'  guard anchor verify [--dir DIR | --journal FILE --key FILE] [--json]   check a journal and its anchors\n'+
'  guard add --list | <op> --dir DIR [--target PATTERN] [--key FILE] [--expires-days N] [--json]\n'+
'               enable a built-in operation in a workspace (delegation, guard-mcp.json pin, and re-signed charter; no manual JSON edits)\n'+
'  guard approve [--dir DIR] [--key FILE] [--socket PATH]\n'+
'               unified interactive approval watch for guard-mcp and guard mcp serve (y approve / n reject / s show / q quit; requires a TTY)\n'+
'  guard approve --web [--dir DIR] [--key FILE] [--socket PATH] [--port PORT] [--open] [--no-native-notify]\n'+
'               local loopback Web approval UI (127.0.0.1, ephemeral or fixed --port, optional --open browser launch, OS notifications unless --no-native-notify)\n'+
'  guard approve [--dir DIR] --list | <card-id> | --batch ID,ID,... | --deny <card-id> | --interactive\n'+
'               the Broker\'s owner cards: approve one, approve up to 10 of one kind with one signature, refuse, or go through them one by one\n'+
'  guard grant issue --op KIND --target PATTERN --uses N [--ttl 2h] [--per-window SECONDS:MAX] [--max-bytes N]\n'+
'               [--budget-metric M --budget-unit U --max-total N --max-per-op N [--budget-window SECONDS:MAX_AMOUNT] [--allow-high-risk]] [--parent GRANT_ID] [--dir DIR]\n'+
'               one owner signature for N runs of one operation kind on matching targets until the expiry (never for authority-widening\n'+
'               kinds or protected refs; --json prints the new grant_id for a script);  guard grant list [--json]  |  guard grant revoke <grant-id>\n'+
'  guard delegation sha [--manifest FILE | --broker-config FILE] FILE  |  guard delegation sha --dir DIR\n'+
'               print the id of each delegation record in a file or in a workspace\n'+
'  guard journal policy [--dir DIR] [--json]   the policy changes the Broker journaled (delegations file, settings at start, grants), chain-checked\n'+
'  guard journal gate [--dir DIR] [--json]     verify the HMAC journal of the MCP gate and the HTTP surface\n'+
'  guard mcp wrap-config --config FILE [--dir DIR] [--server NAME] [--owner-key FILE] [--force]\n'+
'               put the stdio MCP servers of an existing client config behind the gate (a byte-exact backup is kept; policy in DIR/mcp-gate/gate.json)\n'+
'  guard mcp unwrap-config --config FILE [--dir DIR] [--force]   restore that client config from its backup (--force: even if edited after wrapping)\n'+
'  guard pin mcp [--dir DIR] [--server NAME] [--key FILE] [--decide SERVER/TOOL=LEVEL ...] [--accept-new] [--json]\n'+
'  guard pin http [--dir DIR] (--executor MODULE | --no-executor) [--channel-dir DIR] [--credentials-dir DIR] [--class SERVER/TOOL=LEVEL ...] [--arg-rules FILE] [--tools FILE] [--key FILE] [--decide SERVER/TOOL=LEVEL ...] [--accept-changed] [--follow-gate | --http-only] [--json]\n'+
'               sign the upstream tool definitions, the level decided for each definition, and the policy (owner key); a new or changed\n'+
'               definition is UNDECIDED until decided (--decide), and a level is never carried over to a changed definition\n'+
'  guard pin tool-list [--manifest FILE] TOOL [TOOL ...]  |  guard pin s4-tree DIR [--owner-uid UID]\n'+
'               print tool_table_pin or guard_wiring.s4_src_sha256 for a guard-mcp config (docs/MCP-QUICKSTART.md)\n'+
'  guard mcp approve --card ID [--dir DIR] [--key FILE] [--yes] [--decide LEVEL]   sign one card (on a terminal it asks first; without one it needs --yes);\n'+
'               on a review card --decide also records the level for the new definition;  guard mcp cards [--dir DIR] lists them\n'+
'  guard mcp show --card ID [--dir DIR]   the whole card: tool, arguments and, on a review card, the definition before and after\n'+
'  guard mcp deny --card ID [--dir DIR] [--reason TEXT] [--yes]   refuse one card (nothing is sent; the same call stays refused until the card expires)\n'+
'  guard mcp serve --server NAME [--dir DIR] [--anchor-config FILE | --no-anchor]   the gate itself (what a wrapped client entry runs)\n'+
'  guard mcp memory-ledger [--dir DIR] [--server NAME] [--run ID] [--flagged] [--json]   the memory write ledger of "memory" servers,\n'+
'               chain-checked (flags: grant_id-shaped values, credentials refused, notice spoofing); read only (docs/MEMORY-OPS.md)\n'+
'  guard http-serve [--dir DIR] [--host 127.0.0.1] [--port PORT] [--token-file FILE] [--channel-dir DIR] [--executor MODULE] [--credentials-dir DIR] [--profile light|strict] [--anchor-config FILE | --no-anchor] [--json]\n'+
'               start the loopback-only local HTTP API surface (256-bit per-start Bearer token, shared Broker trust boundary; docs/HTTP-SDK.md)\n'+
'  guard http-relay --channel-dir DIR [--wait SECONDS] [--json]\n'+
'               reach a http-serve --channel-dir on this side\'s 127.0.0.1 (for a separate container)\n'+
'  guard remote-approve [--dir DIR] [--host HOST] [--port PORT] [--tls-cert FILE --tls-key FILE [--tls-ca FILE]] [--trust-proxy-https] [--json]\n'+
'               start the hardened Remote Approval server (mandatory HTTPS/mTLS or trusted-proxy HTTPS on non-loopback, sshsig-only approval; docs/REMOTE-APPROVAL.md)\n'+
'  guard deploy (check-strict --config FILE | init-systemd [--dry-run] [--render DIR] | init-docker [--dry-run] [--render DIR]) [--json]\n'+
'               strict-profile fail-closed preflight auditor and unprivileged dry-run/render deployment kit (docs/STRICT-DEPLOY.md)\n'+
  '  guard presets list [--json] | init <name> [--out FILE] [--force]\n'+
'               list or copy a built-in argument-policy preset (github-pr-guard, outbound-allowlist, refund-cap; docs/PRESETS.md)\n'+
'  guard ifc status | release --scope SERVER/TOOL|OP_KIND [--labels L,..] [--auto] | clear [--dir DIR]\n'+
'  guard backup create --out BACKUP | verify --from BACKUP --pubkey FILE | restore --from BACKUP [--recover] | compact (--out BACKUP | --dry-run) [--dir DIR]\n'+
'               signed backup of the journals and state; restore never moves spent cards, keys, grants or budget back (docs/V09-OPERATIONS.md)\n'+
'  guard kill-switch (init|engage|status|verify|release) [options]\n'+
'               unified fail-closed emergency kill switch (global|tenant|agent|tool) with owner-signed release (docs/WAVE1-SAFETY.md)\n'+
'  guard policy (draft|replay|enforce|verify|explain|diff|snapshot|history|drift|rollback) [options]\n'+
'               Shadow/dry-run log -> policy draft -> CI replay -> safe Enforce promotion (docs/WAVE2-ADOPTION.md)\n'+
'  guard --help | --version\n\n'+
'First run:  node bin/guard.mjs init --dir ~/guard-ws  &&  node bin/guard.mjs try --dir ~/guard-ws  &&  node bin/guard.mjs doctor --dir ~/guard-ws\n'+
'No sudo and no network. The light profile is one OS user; see "guard init" output for what that does and does not protect.\n';
export async function main(argv){
  const {parseArgs}=await import('node:util');
  if(argv.length===0||argv[0]==='--help'||argv[0]==='-h'||argv[0]==='help'){say(HELP);return argv.length===0?2:0;}
  if(argv[0]==='--version'||argv[0]==='-v'){say('guard '+VERSION);return 0;}
  const cmd=argv[0];const rest=argv.slice(1);
  // "guard <command> --help" prints the command list (rc 0) for every command, before any option is checked or a workspace is needed
  if(cmd==='agent-sandbox'){const cut=rest.indexOf('--');if((cut<0?rest:rest.slice(0,cut)).some((a)=>a==='--help'||a==='-h')){say(HELP);return 0;}}
  if(rest.some((a)=>a==='--help'||a==='-h')&&['init','doctor','try','up','down','anchor','add','approve','grant','harden','mcp','pin','delegation','journal','http-serve','http-relay','remote-approve','deploy','presets','kill-switch','backup','evidence'].includes(cmd)){say(HELP);return 0;}
  try{{const os=checkSupportedOs();if(!os.ok)fail(os.code,os.next);}await loadCanon();await loadPins();
    if(cmd==='agent-sandbox'){const m=await import('./guard-agent-sandbox-cli.mjs');return await m.agentSandboxCmd(rest,{fail,say,wsDir,readWorkspace,paths});}
    if(cmd==='http-relay'){const m=await import('./guard-http-cli.mjs');return await m.httpRelayCmd(rest,{fail,say});}
    if(cmd==='http-serve'){const m=await import('./guard-http-cli.mjs');return await m.httpServeCmd(rest,{fail,say,wsDir,VERSION});}
    if(cmd==='remote-approve'){const m=await import('./guard-remote-cli.mjs');return await m.remoteApproveCmd(rest,{fail,say,wsDir,VERSION});}
    if(cmd==='deploy'){const m=await import('./guard-deploy-cli.mjs');return await m.deployCmd(rest,{fail,say,wsDir,VERSION});}
    if(cmd==='presets'){const m=await import('./guard-presets-cli.mjs');return await m.presetsCmd(rest,{fail,say,ROOT});}
    if(cmd==='ifc'){const m=await import('./guard-ifc-cli.mjs');return await m.ifcCmd(rest,{fail,say,wsDir});}
    if(cmd==='evidence'){const m=await import('./guard-journal-cli.mjs');return await m.evidenceCmd(rest,{fail,say,wsDir});}
    if(cmd==='backup'){const m=await import('./guard-backup-cli.mjs');return await m.backupCmd(rest,{fail,say,wsDir});}
    if(cmd==='kill-switch'){const m=await import('./guard-kill-switch-cli.mjs');return await m.killSwitchCmd(rest,{fail,say,wsDir});}
    if(cmd==='policy'){const m=await import('./guard-policy-cli.mjs');return await m.policyMain(rest,{wsDir});}
    if(cmd==='delegation'){const m=await import('./guard-delegation-cli.mjs');return m.delegationCmd(rest,{fail,say,wsDir,readWorkspace,paths});}
    if(cmd==='pin'&&(rest[0]==='tool-list'||rest[0]==='s4-tree')){const m=await import('./guard-pin-cli.mjs');return await m.pinValueCmd(rest[0],rest.slice(1),{fail,say});}
    if(cmd==='pin'&&rest[0]==='http'){const m=await import('./guard-mcp-cli.mjs');return await m.main('pin-http',rest.slice(1),{E:fail,wsDir,ROOT});}
    if(cmd==='mcp'||(cmd==='pin'&&rest[0]==='mcp')){const m=await import('./guard-mcp-cli.mjs');const sub=cmd==='pin'?'pin':rest[0];
      return await m.main(sub,rest.slice(1),{E:fail,wsDir,ROOT});}
    if(cmd==='add'){const m=await import('./guard-add-cli.mjs');
      let p;try{p=parseArgs({args:rest,allowPositionals:true,options:{list:{type:'boolean'},dir:{type:'string'},target:{type:'string'},key:{type:'string'},'expires-days':{type:'string'},json:{type:'boolean'}}});}catch(e){fail('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
      return await m.addCmd(p.values,p.positionals,{fail,say,ROOT,wsDir,readWorkspace,paths});}
    if(cmd==='approve'||cmd==='grant'){const m=await import('./guard-approve-cli.mjs');
      const opts=cmd==='approve'?{dir:{type:'string'},key:{type:'string'},socket:{type:'string'},port:{type:'string'},watch:{type:'boolean'},web:{type:'boolean'},open:{type:'boolean'},'no-native-notify':{type:'boolean'},list:{type:'boolean'},json:{type:'boolean'},batch:{type:'string'},deny:{type:'string'},interactive:{type:'boolean',short:'i'}}
        :{dir:{type:'string'},key:{type:'string'},json:{type:'boolean'},op:{type:'string'},target:{type:'string'},'target-kind':{type:'string'},uses:{type:'string'},ttl:{type:'string'},'per-window':{type:'string'},'max-bytes':{type:'string'},agent:{type:'string'},parent:{type:'string'},'budget-metric':{type:'string'},'budget-unit':{type:'string'},'max-total':{type:'string'},'max-per-op':{type:'string'},'budget-window':{type:'string'},'allow-high-risk':{type:'boolean'}};
      const args=cmd==='grant'?rest.slice(1):rest;
      let p;try{p=parseArgs({args,allowPositionals:true,options:opts});}catch(e){fail('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
      const deps={fail,say,wsDir,readWorkspace,paths};
      return cmd==='approve'?await m.approveCmd(p.values,p.positionals,deps):await m.grantCmd(rest[0],p.values,p.positionals,deps);}
    if(cmd==='harden'){const pp=checkProfilePlatform('strict');if(!pp.ok)fail(pp.code,pp.next);const m=await import('./guard-harden-cli.mjs');let p;
      try{p=parseArgs({args:rest,allowPositionals:false,options:{dir:{type:'string'},'witness-socket':{type:'string'},'witness-key-id':{type:'string'},'git-anchor-bare':{type:'string'},
        'git-anchor-remote':{type:'string'},'git-anchor-token':{type:'string'},'git-anchor-branch':{type:'string'},require:{type:'string'},apply:{type:'boolean'},force:{type:'boolean'}}});}
      catch(e){fail('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
      return await m.harden(p.values,{fail,say,wsDir,readWorkspace,paths});}
    if(cmd==='journal'){if(rest[0]!=='policy'&&rest[0]!=='gate')fail('GUARD_USAGE','guard journal policy|gate [--dir DIR] [--json]');let p;
      try{p=parseArgs({args:rest.slice(1),allowPositionals:false,options:{dir:{type:'string'},json:{type:'boolean'}}});}catch(e){fail('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
      const m=await import('./guard-journal-cli.mjs');return rest[0]==='gate'?await m.journalGate(p.values,{fail,say,wsDir}):m.journalPolicy(p.values,{fail,say,wsDir,readWorkspace,paths,ROOT});}
    if(cmd==='anchor'){if(rest[0]!=='verify')fail('GUARD_USAGE','guard anchor verify [--dir DIR] [--json]');
      const di=rest.indexOf('--dir');let v={};const pass=[...rest];if(di>=0){v={dir:rest[di+1]};pass.splice(di,2);}return anchor(pass,v);}
    let p;try{p=parseArgs({args:rest,allowPositionals:false,options:{dir:{type:'string'},profile:{type:'string'},client:{type:'string'},'owner-key':{type:'string'},'broker-user':{type:'string'},'agent-user':{type:'string'},'agent-sandbox':{type:'boolean'},json:{type:'boolean'},yes:{type:'boolean'},help:{type:'boolean'}}});}
    catch(e){fail('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
    const v=p.values;if(v.help){say(HELP);return 0;}if(v['agent-sandbox']!==undefined&&cmd!=='init')fail('GUARD_USAGE','--agent-sandbox is an option of guard init');
    switch(cmd){case 'init':return init(v);
      case 'doctor':if(v.profile!==undefined&&v.profile!=='light'&&v.profile!=='strict')fail('GUARD_USAGE','--profile must be light or strict');
        if(v.profile==='strict'){const pp=checkProfilePlatform('strict');if(!pp.ok)fail(pp.code,pp.next);}
        return v.profile==='strict'?await (await import('./guard-harden-cli.mjs')).doctorStrict(v,{say,wsDir,readWorkspace,paths,report}):await doctor(v);
      case 'try':return await tryRun(v);case 'up':return await up(v);case 'down':return await down(v);
      default:fail('GUARD_USAGE','unknown command "'+cmd+'"; guard --help lists the commands');}}
  catch(e){if(e instanceof CliError){process.stderr.write('guard: '+e.code+'\nNext step: '+e.next+'\n');return 2;}
    if(e&&['EACCES','EPERM','EROFS'].includes(e.code)){process.stderr.write('guard: GUARD_PERMISSION_DENIED '+e.code+(typeof e.path==='string'?' '+e.path:'')+'\nNext step: this user cannot write there; use a directory you own (for example under $HOME) or fix its permissions\n');return 2;}
    if(e&&e.code==='PATH_PSEUDO_FS'){process.stderr.write('guard: GUARD_DIR_PSEUDO_FS '+e.path+'\nNext step: choose a normal directory, not under /proc or /sys\n');return 2;}
    if(e&&e.code==='SAFETY_CONFIG_CONFLICT'){process.stderr.write('guard: SAFETY_CONFIG_CONFLICT\nNext step: '+(e.detail||'keep the setting in only one of gate.json and guard-broker.json gate_safety')+'\n');return 2;}
    if(e&&e.code==='IDENTITY_TENANT_CONFLICT'){process.stderr.write('guard: IDENTITY_TENANT_CONFLICT\nNext step: '+(e.detail?e.detail+'; ':'')+'set them to the same tenant, or remove tenant from gate.json to use the Broker\'s\n');return 2;}
    const why=e&&typeof e.code==='string'&&e.code?e.code:String(e&&e.message?e.message:e).split('\n')[0].slice(0,200)||'unknown error';
    process.stderr.write('guard: GUARD_INTERNAL_ERROR '+why+'\nNext step: run guard doctor; if it repeats, report the line above\n');return 2;}
}
