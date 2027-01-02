// guard harden / guard doctor --profile strict: the strict profile of a workspace.
//   guard harden [--dir DIR] (--witness-socket PATH --witness-key-id ID) and/or (--git-anchor-bare PATH | --git-anchor-remote URL --git-anchor-token FILE)
//                [--git-anchor-branch REF] [--require high_risk|all] [--apply] [--force]
//     writes DIR/broker/guard-broker.strict.json (0600): the workspace's Broker config with a required Tier 2 anchor (the witness daemon
//     and/or the anchor repository), no logged-path uids, and nothing else changed. Every Tier 2 sink is built (and so checked) first.
//     --apply also puts it in place as guard-broker.json, keeping the previous file as guard-broker.light.json. Nothing runs as root.
//     No file is read or written through a symlink (the config files, their .tmp siblings and the backup are checked first).
//   guard doctor --profile strict [--dir DIR] [--json]
//     checks the ACTIVE Broker config (guard-broker.json; an unapplied guard-broker.strict.json never counts) for the strict invariants, each PASS / WARN / FAIL with one next step: the anchor requirement, every Tier 2 sink reachable and
//     consistent (the witness answers with the pinned key id; the anchor repository's history holds), the owner signer files, the
//     secret files (0600 / 0400, the Broker user), no group- or world-writable directory, socket or hook, the folders above the
//     workspace and the signer folders (root or the owner, not writable by group or others), every logged_* list empty, no test-only
//     override. Run it as the Broker user (accepted when guard.json declares a separate agent user) or as root. Exit 1 on any FAIL.
//     Values (keys, tokens) are never printed.
import {spawnSync} from 'node:child_process';
import {readFileSync,existsSync,lstatSync,readdirSync,openSync,writeSync,fsyncSync,fchmodSync,fstatSync,closeSync,renameSync,unlinkSync,constants as FSC} from 'node:fs';
import {join,isAbsolute,normalize,dirname} from 'node:path';
import {agentSandboxRow} from './guard-agent-sandbox-cli.mjs';
import {buildTier2Sinks} from '../anchor/config.mjs';
import {actuatorConfig} from '../actuators/config.mjs';
const STRICT='guard-broker.strict.json',LIGHT_BACKUP='guard-broker.light.json';
const abs=(p)=>typeof p==='string'&&isAbsolute(p)&&normalize(p)===p;
// ---------------------------------------------------------------- files without following symlinks
// Every config file this command reads or writes lives directly in the Broker directory. The directory must be a real directory (not a
// symlink) and not group/other writable; a config path, its ".tmp" sibling or a backup path that is a symlink (or anything but a regular
// file) is refused before anything is written, so a planted link can never redirect a write. New contents go to "<name>.tmp", created with
// O_CREAT|O_EXCL|O_NOFOLLOW (0600), synced, then renamed over the name (rename replaces a directory entry and never follows a link).
const unsafe=(code,next)=>Object.assign(Error(code),{code,next});
function brokerDirOk(dir){let s;try{s=lstatSync(dir);}catch{throw unsafe('GUARD_HARDEN_PATH_UNSAFE','the Broker directory '+dir+' is missing');}
  if(s.isSymbolicLink()||!s.isDirectory()||(s.mode&0o022))throw unsafe('GUARD_HARDEN_PATH_UNSAFE','the Broker directory '+dir+' must be a real directory, not group/other writable');}
/** null when absent; throws when present and not a regular file (a symlink included) */
function regularOrAbsent(f){let s;try{s=lstatSync(f);}catch(e){if(e&&e.code==='ENOENT')return null;throw unsafe('GUARD_HARDEN_PATH_UNSAFE','cannot inspect '+f);}
  if(s.isSymbolicLink()||!s.isFile())throw unsafe('GUARD_HARDEN_PATH_UNSAFE',f+' is a symlink or not a regular file; remove it and run again');return s;}
/** read a regular file without following a symlink */
function readNoFollow(f){regularOrAbsent(f);const fd=openSync(f,FSC.O_RDONLY|FSC.O_NOFOLLOW);try{if(!fstatSync(fd).isFile())throw unsafe('GUARD_HARDEN_PATH_UNSAFE',f+' is not a regular file');return readFileSync(fd,'utf8');}finally{closeSync(fd);}}
/** write text to f (0600) through f.tmp: never follows a symlink at f.tmp or f */
function writeNoFollow(f,text){brokerDirOk(dirname(f));const tmp=f+'.tmp';regularOrAbsent(f);
  if(regularOrAbsent(tmp))unlinkSync(tmp);   // a stale regular leftover only; a symlink was refused above
  const fd=openSync(tmp,FSC.O_WRONLY|FSC.O_CREAT|FSC.O_EXCL|FSC.O_NOFOLLOW,0o600);
  try{fchmodSync(fd,0o600);const b=Buffer.from(text,'utf8');let o=0;while(o<b.length)o+=writeSync(fd,b,o,b.length-o);fsyncSync(fd);}
  catch(e){closeSync(fd);try{unlinkSync(tmp);}catch{}throw e;}
  closeSync(fd);
  regularOrAbsent(f);renameSync(tmp,f);}
/** the Tier 2 part of the anchor config from the harden options */
function tier2Of(v,P,fail){const a={};
  if(v['witness-socket']!==undefined||v['witness-key-id']!==undefined){
    if(!abs(v['witness-socket'])||typeof v['witness-key-id']!=='string'||!/^[0-9a-f]{32}$/.test(v['witness-key-id']))fail('GUARD_USAGE','--witness-socket needs an absolute path and --witness-key-id the 32-hex id that guard-anchor-witness init printed');
    a.witness_socket={path:v['witness-socket'],key_id:v['witness-key-id'],timeout_ms:10000};}
  const bare=v['git-anchor-bare'],remote=v['git-anchor-remote'];
  if(bare!==undefined&&remote!==undefined)fail('GUARD_USAGE','pass --git-anchor-bare or --git-anchor-remote, not both');
  const branch=v['git-anchor-branch']??'refs/heads/anchors';
  if(bare!==undefined){if(!abs(bare))fail('GUARD_USAGE','--git-anchor-bare needs an absolute path');a.git={work:join(P.broker,'anchor-work.git'),branch,bare,step_timeout_ms:15000};}
  if(remote!==undefined){let u;try{u=new URL(remote);}catch{fail('GUARD_USAGE','--git-anchor-remote must be https://host/owner/repo');}
    const repo=u.pathname.replace(/^\//,'');if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo))fail('GUARD_USAGE','--git-anchor-remote must be https://host/owner/repo (no user, query or fragment)');
    if(!abs(v['git-anchor-token']))fail('GUARD_USAGE','--git-anchor-remote needs --git-anchor-token /abs/token-file (0600, this user)');
    a.git={work:join(P.broker,'anchor-work.git'),branch,remote,allow_host:u.host,allow_repo:repo,token_path:v['git-anchor-token'],step_timeout_ms:15000};}
  if(!a.witness_socket&&!a.git)fail('GUARD_HARDEN_TIER2_REQUIRED','name at least one Tier 2 anchor: --witness-socket with --witness-key-id, or --git-anchor-bare / --git-anchor-remote');
  return a;}
export async function harden(v,{fail,say,wsDir,readWorkspace,paths}){
  const d=wsDir(v);readWorkspace(d);const P=paths(d);
  const req=v.require??'high_risk';if(req!=='high_risk'&&req!=='all')fail('GUARD_USAGE','--require must be high_risk or all');
  const cur=join(P.broker,'guard-broker.json'),out=join(P.broker,STRICT),light=join(P.broker,LIGHT_BACKUP);
  // nothing is read or written through a symlink: the Broker directory, every config path and its .tmp sibling are checked first
  try{brokerDirOk(P.broker);for(const f of [cur,out,light])for(const x of [f,f+'.tmp'])regularOrAbsent(x);}catch(e){fail(e.code??'GUARD_HARDEN_PATH_UNSAFE',e.next);}
  if(existsSync(out)&&!v.force)fail('GUARD_HARDEN_EXISTS','a strict config already exists ('+out+'); pass --force to write it again');
  let base,curText;try{curText=readNoFollow(cur);base=JSON.parse(existsSync(light)?readNoFollow(light):curText);}catch(e){if(e&&e.code==='GUARD_HARDEN_PATH_UNSAFE')fail(e.code,e.next);fail('GUARD_WORKSPACE_BAD','the Broker config is not readable; run guard init in a new directory');}
  const t2=tier2Of(v,P,fail);
  let sinks;try{sinks=buildTier2Sinks(t2);}catch(e){fail('GUARD_HARDEN_TIER2_BAD','the Tier 2 anchor settings were refused: '+(e&&e.code?e.code:'ANCHOR_CONFIG_BAD')+(e&&typeof e.detail==='string'?' ('+e.detail+'; use a shorter path)':''));}
  const {logged_push_uids,anchor,...rest}=base;
  const strict={...rest,anchor:{require:req,timeout_ms:60000,logged_max_unanchored:20,logged_max_age_ms:300000,...t2}};
  const strictText=JSON.stringify(strict,null,2)+'\n';
  try{writeNoFollow(out,strictText);}catch(e){fail(e.code==='GUARD_HARDEN_PATH_UNSAFE'?e.code:'GUARD_HARDEN_WRITE_FAILED',e.next??'check the Broker directory and run again');}
  say('guard harden: strict Broker config written: '+out+' (0600)');
  say('  anchor          require '+req+', Tier 2: '+sinks.map((s)=>s.id+' ('+s.kind+')').join(', '));
  say('  logged path     logged_push_uids removed; every logged_* list must stay empty (guard doctor --profile strict checks)');
  if(v.apply){try{if(!regularOrAbsent(light))writeNoFollow(light,curText);writeNoFollow(cur,strictText);}
    catch(e){fail(e.code==='GUARD_HARDEN_PATH_UNSAFE'?e.code:'GUARD_HARDEN_WRITE_FAILED',e.next??'check the Broker directory and run again');}
    say('  applied         '+cur+' (previous config kept as '+LIGHT_BACKUP+')');}
  else say('  not applied     guard harden ... --apply puts it in place (the previous config is kept)');
  say('Next: guard doctor --profile strict --dir '+d);
  return 0;}
// ---------------------------------------------------------------- doctor --profile strict
const mode=(s)=>(s.mode&0o777).toString(8);
/** the uid of a Broker user name, or null when there is no such user (only a plain account name is ever handed to id) */
export function brokerUidOf(name){if(typeof name!=='string'||!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name))return null;
  let r=null;try{r=spawnSync('/usr/bin/id',['-u','--',name],{encoding:'utf8'});}catch{}
  const t=r&&r.status===0?String(r.stdout).trim():'';return /^[0-9]+$/.test(t)?Number(t):null;}
// deps (optional, for tests): uid = the user running the check, idOf(name) = uid of a user name, lstat(path) = a no-follow stat
export async function doctorStrict(v,{say,wsDir,readWorkspace,paths,report,deps={}}){
  const d=wsDir(v);const rows=[];const add=(st,name,msg,next)=>rows.push({st,name,msg,next});
  let w;try{w=readWorkspace(d);add('PASS','workspace',d);}catch(e){add('FAIL','workspace',e.code,e.next);return report(rows,null,v);}
  const P=paths(d);const me=deps.uid??process.getuid();const lstat=deps.lstat??lstatSync;const idOf=deps.idOf??brokerUidOf;
  // who must own the Broker's files: the declared Broker user once it passed the checks below, otherwise (a light workspace) this user
  let expUid=me,expName=null;
  const ownerOk=(s)=>s.uid===expUid;
  const ownerMsg=(f,s)=>f+' is owned by uid '+s.uid+', but '+(expName?'the Broker user '+expName+' is uid '+expUid:'this user is uid '+expUid);
  const ownerNext=(f)=>expName?'the Broker user must own it: as root, chown '+expName+' '+f+' (or declare the user that really owns the Broker files)':'chown '+f+' to this user';
  // the strict profile means a separate OS user for the Broker. A light workspace (one OS user: Broker, MCP shell and agent share it) can
  // be hardened (a required Tier 2 anchor still helps), but it never passes as strict: an agent with a shell as this user can read the
  // Broker's files and sign with the local owner key.
  if(w.profile!=='strict')add('FAIL','separate OS user','this workspace uses the '+String(w.profile).slice(0,20)+' profile: the Broker, the MCP shell and the agent run as one OS user ('+me+'), and the owner signer files belong to that user',
    'for the strict profile create a new workspace with  guard init --profile strict --broker-user NAME  (it prints the root steps for a separate Broker user)');
  else{const buid=idOf(w.broker_user);
    // root is never the Broker user (it can read every user's files, so nothing separates it from an agent that gains root). The check may
    // run as the Broker user (in the strict layout only that user can read the Broker's config and reach its anchors), but only when guard.json
    // declares an agent user that exists and is another user, and the workspace belongs to a third user (the owner): otherwise the user
    // running the check could be the one the agent runs as.
    let asBroker=false;
    if(buid!==null&&buid!==0&&buid===me&&w.agent_user!==undefined){const au=idOf(w.agent_user);let wo=null;try{wo=lstat(d).uid;}catch{}
      asBroker=au!==null&&au!==me&&wo!==null&&wo!==me;}
    const bad=buid===null||buid===0||(buid===me&&!asBroker);
    add(bad?'FAIL':'PASS','separate OS user',buid===null?'the Broker user '+String(w.broker_user??'(none)').slice(0,32)+' does not exist':buid===0?'the Broker user is root (uid 0): use a dedicated unprivileged user':
      asBroker?'this check runs as the Broker user (uid '+me+'); the agent user and the workspace owner are other users':
      buid===me?'the Broker user is the user running this check ('+me+'), and guard.json does not declare a separate agent user (or the workspace belongs to the Broker user), so this could be the agent\'s own user':'Broker uid '+buid+', this user '+me,
      buid===me?'run the check as the Broker user only in a workspace made with  guard init --profile strict --broker-user NAME --agent-user AGENT  (owned by the owner), or run it as root':'create the Broker user with the root steps guard init --profile strict printed, and run the agent as another user');
    if(!bad){expUid=buid;expName=String(w.broker_user).slice(0,32);}}
  // the agent user (agent_user in guard.json, optional): this check must not run as it, and it is never the Broker user
  if(w.profile==='strict'){
    if(w.agent_user===undefined)add('WARN','agent user','guard.json declares no agent user, so this check cannot tell whether it runs as the user the agent runs as',
      'declare it in a new workspace:  guard init --profile strict --broker-user NAME --agent-user AGENT');
    else{const an=String(w.agent_user).slice(0,32);const au=idOf(w.agent_user);const same=au!==null&&au===me;const isBroker=au!==null&&expName!==null&&au===expUid;
      add(same||isBroker?'FAIL':au===null?'WARN':'PASS','agent user',same?'this check is running as the agent user '+an+' (uid '+au+'); files the agent can write cannot be trusted':isBroker?'the agent user '+an+' is the Broker user':au===null?'the agent user '+an+' does not exist yet':'agent user '+an+' (uid '+au+'), this check uid '+me,
        same?'run guard doctor as root or the Broker user, never as the agent user':isBroker?'run the agent as its own OS user, not as the Broker user':'');}}
  // owner-side files: guard.json and the owner signer files are written by the workspace owner (the user who ran guard init and owns the
  // workspace directory) and must belong to that user or root, never to the Broker user: a Broker that could rewrite its own declaration or
  // the list of keys it accepts could approve for itself. Broker-side files (its directory, config, keys, socket directory) belong to it.
  let wsOwner=null;try{wsOwner=lstat(d).uid;}catch{}
  const ownerSideOk=(s)=>(s.uid===0||s.uid===wsOwner)&&!(expName&&s.uid===expUid);
  const ownerSideMsg=(f,s)=>f+' is owned by uid '+s.uid+'; owner-side files belong to the workspace owner (uid '+wsOwner+') or root'+(expName?', never to the Broker user '+expName+' (uid '+expUid+')':'');
  if(w.profile==='strict'){const [st,msg,next]=agentSandboxRow(d,w,lstat);add(st,'agent sandbox',msg,next);}
  if(expName)add(wsOwner!==null&&wsOwner!==expUid?'PASS':'FAIL','workspace owner',wsOwner===null?'cannot inspect '+d:wsOwner===expUid?d+' belongs to the Broker user '+expName+'; the owner\'s files must not':'uid '+wsOwner+' (Broker uid '+expUid+')',
    'the workspace directory belongs to the owner who ran guard init; only broker/ and run/ belong to the Broker user');
  {const f=join(d,'guard.json');let s=null;try{s=lstat(f);}catch{}const reg=!!s&&s.isFile()&&!s.isSymbolicLink();
   add(reg&&!(s.mode&0o022)&&ownerSideOk(s)?'PASS':'FAIL','workspace file',!s?f+' missing':!reg?f+' is a symlink or not a regular file':(s.mode&0o022)?f+' is writable by group or others ('+mode(s)+')':ownerSideOk(s)?'guard.json uid '+s.uid+', '+mode(s):ownerSideMsg(f,s),
     reg&&!(s.mode&0o022)?'as root: chown the file to the owner who ran guard init: '+f:'chmod go-w '+f);}
  // the config the Broker actually starts with: guard-broker.json. A generated but unapplied guard-broker.strict.json never counts.
  const active=join(P.broker,'guard-broker.json');let cfg=null;
  let cfgErr=null;try{cfg=JSON.parse(readNoFollow(active));if(!cfg||typeof cfg!=='object'||Array.isArray(cfg))cfg=null;}catch(e){cfg=null;cfgErr=e&&e.code;}
  if(!cfg){
    // in the strict layout the Broker directory and its config belong to the Broker user (0700 / 0600): another user cannot read them, which
    // is the layout working, not a broken workspace; say who can run the check instead of suggesting a new workspace
    let denied=cfgErr==='EACCES';if(!denied)try{lstatSync(active);}catch(e){denied=!!e&&e.code==='EACCES';}
    if(denied)add('FAIL','strict config',active+' cannot be read by this user (uid '+me+'); in the strict layout only the Broker user can read the Broker\'s config',
      'run the check as the Broker user'+(expName?' (for example as root:  runuser -u '+expName+' -- node bin/guard.mjs doctor --profile strict --dir '+d+')':'')+', or as root');
    else add('FAIL','strict config','the active Broker config (guard-broker.json) is missing, unreadable or a symlink','guard init in a new directory, then guard harden --dir '+d+' ... --apply');
    return report(rows,w,v);}
  const req0=cfg.anchor&&typeof cfg.anchor==='object'?cfg.anchor.require:undefined;
  if(req0!=='high_risk'&&req0!=='all'){let pending=false;try{pending=!!regularOrAbsent(join(P.broker,STRICT));}catch{}
    add('FAIL','strict config','the active guard-broker.json does not require a Tier 2 anchor (anchor.require '+(req0===undefined?'missing':String(req0).slice(0,20))+')'+(pending?'; '+STRICT+' exists but is not applied':''),
      pending?'guard harden --dir '+d+' ... --apply --force (puts the strict config in place)':'guard harden --dir '+d+' --witness-socket ... --witness-key-id ... (or --git-anchor-...) --apply');
    return report(rows,w,v);}
  add('PASS','strict config','guard-broker.json (active)');
  // the Broker's own files must belong to the declared Broker user (the owner uid is read with lstat, no symlink followed); a declared user
  // that owns nothing here (nobody, daemon, ...) would otherwise look separate while the files still belong to someone else
  {let s=null;try{s=lstat(active);}catch{}const okMode=!!s&&s.isFile()&&!s.isSymbolicLink()&&!(s.mode&0o022);
   add(s&&okMode&&ownerOk(s)?'PASS':'FAIL','Broker config owner',!s?'missing':s.isSymbolicLink()?active+' is a symbolic link (not followed)':!okMode?mode(s)+' (must be a regular file, not group- or world-writable)':ownerOk(s)?'uid '+s.uid:ownerMsg(active,s),
     !s||!okMode?'chmod 600 '+active:ownerNext(active));}
  const a=cfg.anchor;
  add(['high_risk','all'].includes(a.require)?'PASS':'FAIL','anchor requirement','require '+a.require,'guard harden --dir '+d+' --require high_risk');
  let sinks=[];try{sinks=buildTier2Sinks(a);}catch(e){add('FAIL','Tier 2 anchor config',String(e&&e.code||'ANCHOR_CONFIG_BAD')+(e&&typeof e.detail==='string'?' ('+e.detail+')':''),'guard harden --dir '+d+' --force with corrected options');}
  if(!sinks.length&&a.witness===undefined)add('FAIL','Tier 2 anchor','none configured','guard harden --dir '+d+' --witness-socket ... or --git-anchor-...');
  for(const s of sinks){let tm=null;const h=await Promise.race([Promise.resolve().then(()=>s.health()).catch(()=>({ok:false,code:'ANCHOR_EXTERNAL_UNAVAILABLE'})),
      new Promise((r)=>{tm=setTimeout(()=>r({ok:false,code:'ANCHOR_EXTERNAL_TIMEOUT'}),30000);tm.unref?.();})]).finally(()=>clearTimeout(tm));   // the timer never outlives the check
    const ds=typeof s.describe==='function'?s.describe():{};
    add(h.ok?'PASS':'FAIL','Tier 2: '+s.id,h.ok?(s.kind+' reachable and consistent'+(ds.independent?'':' (same OS user: mechanics only)')):String(h.code),
      s.kind==='git'?'check the anchor repository and its token; a rolled-back or rewritten anchor branch needs the owner\'s review':'start the witness (guard-anchor-witness serve) and check its key id');
    if(h.ok&&!ds.independent)add('WARN','Tier 2 independence: '+s.id,'the '+(s.kind==='git'?'anchor repository is local':'witness runs as this OS user'),'run the witness as its own OS user and use a remote anchor repository');}
  // owner signer files
  for(const [name,f] of [['approval signers',cfg.approval?.allowed_signers],['approval revocation list',cfg.approval?.krl],['grant signers',cfg.grants?.owner_signers]]){
    if(f===undefined){if(name==='grant signers')add('WARN',name,'no grants configured');continue;}
    let s=null;try{s=lstat(f);}catch{}const nonEmpty=s&&s.isFile()&&(name.includes('revocation')||readFileSync(f,'utf8').split('\n').some((l)=>l.trim()&&!l.startsWith('#')));
    const own=!!s&&ownerSideOk(s);
    add(s&&!s.isSymbolicLink()&&s.isFile()&&!(s.mode&0o022)&&nonEmpty&&own?'PASS':'FAIL',name,!s?'missing':s.isSymbolicLink()?f+' is a symbolic link (not followed)':!own?ownerSideMsg(f,s):mode(s)+(nonEmpty?'':' (empty)'),
      !s||own?'the owner signer files must be regular, non-empty and writable only by their owner':'as root: chown the file to the owner or root ('+f+'); the Broker user must never own the keys it accepts');}
  // the folders holding the owner signer files: whoever can write there can replace the keys the Broker accepts
  {const dirs=[...new Set([cfg.approval?.allowed_signers,cfg.approval?.krl,cfg.grants?.owner_signers].filter((f)=>typeof f==='string').map((f)=>dirname(f)))];
   for(const f of dirs){let s=null;try{s=lstat(f);}catch{}const own=!!s&&ownerSideOk(s);
     add(s&&!s.isSymbolicLink()&&s.isDirectory()&&own&&!(s.mode&0o022)?'PASS':'FAIL','signer folder',!s?f+' missing':s.isSymbolicLink()||!s.isDirectory()?f+' is a symbolic link or not a directory':!own?ownerSideMsg(f,s):(s.mode&0o022)?f+' is writable by group or others ('+mode(s)+')':f+' uid '+s.uid+', '+mode(s),
       !s||s.isSymbolicLink()||!s.isDirectory()?'keep the signer files in a real directory owned by the owner or root':!own?'as root: chown the folder to the owner or root ('+f+')':'chmod go-w '+f);}}
  // secrets
  const secret=(name,f)=>{let s=null;try{s=lstat(f);}catch{}const m=s?s.mode&0o777:0;const reg=!!s&&s.isFile()&&!s.isSymbolicLink();
    add(reg&&ownerOk(s)&&(m===0o600||m===0o400)?'PASS':'FAIL',name,!s?'missing':s.isSymbolicLink()?f+' is a symbolic link (not followed)':reg&&!ownerOk(s)?ownerMsg(f,s):mode(s),reg&&!ownerOk(s)?ownerNext(f):'chmod 600 the file; it must belong to the Broker user');};
  secret('evidence key',cfg.evidence_key_path);
  if(a.git&&a.git.token_path)secret('anchor repository token',a.git.token_path);
  if(a.witness&&a.witness.key_path)secret('witness key',a.witness.key_path);
  // directories, sockets, hooks: nothing group- or world-writable
  // owned=true: the directory must be a real directory (not a link) that belongs to the Broker user
  const notWritable=(name,f,dirMask=0o022,owned=false)=>{let s=null;try{s=lstat(f);}catch{}
    if(s&&owned&&(s.isSymbolicLink()||!s.isDirectory())){add('FAIL',name,f+' is a symlink or not a directory','replace it with a real directory owned by the Broker user');return;}
    if(s&&owned&&!ownerOk(s)){add('FAIL',name,ownerMsg(f,s),ownerNext(f));return;}
    if(s&&s.isSymbolicLink()){add('FAIL',name,f+' is a symbolic link (not followed)','replace it with a real directory');return;}
    add(s&&!(s.mode&dirMask)?'PASS':'FAIL',name,s?mode(s):'missing','chmod go-w '+f);};
  // the workspace directory: with a separate Broker user, the Broker user and the agent must pass through it (to broker/, the owner signer
  // files and run/broker.sock), so search (x) bits for group and others are expected; read (listing) and write bits are not. With one OS
  // user nobody else needs it: no group or other bits at all.
  {const m=expName?0o066:0o077;let s=null;try{s=lstat(d);}catch{}
   add(s&&!s.isSymbolicLink()&&s.isDirectory()&&!(s.mode&m)?'PASS':'FAIL','workspace directory',!s?'missing':s.isSymbolicLink()?d+' is a symbolic link (not followed)':!s.isDirectory()?d+' is not a directory':
     mode(s)+(s.mode&m?(expName?' (group and others may only pass through it: no read or write bits)':' (no group or other bits)'):''),expName?'chmod 0710 '+d+' (o+x is not needed when the Broker user and the agent user share the workspace group)':'chmod 700 '+d);}
  // the folders above the workspace: a real directory owned by root or the workspace owner and not writable by group or others (a sticky
  // directory only when the workspace owner owns it); anyone else could rename the workspace away and put another in its place
  if(expName&&wsOwner!==null){let bad=null;
    for(let p=dirname(d);;p=dirname(p)){let s=null;try{s=lstat(p);}catch{bad=p+' cannot be inspected';break;}
      if(s.isSymbolicLink()||!s.isDirectory()){bad=p+' is a symbolic link or not a directory';break;}
      if(s.uid!==0&&s.uid!==wsOwner){bad=p+' is owned by uid '+s.uid+', not by root or the workspace owner (uid '+wsOwner+')';break;}
      if((s.mode&0o022)&&!((s.mode&0o1000)&&s.uid===wsOwner)){bad=p+' is writable by group or others ('+(s.mode&0o7777).toString(8)+')';break;}
      if(p===dirname(p))break;}
    add(bad?'FAIL':'PASS','parent folders',bad??'every folder above '+d+' belongs to root or the workspace owner and is not writable by group or others',
      'move the workspace under folders that only root or the owner can change (guard init --profile strict checks this when it creates the workspace)');}
  notWritable('Broker directory',P.broker,0o077,true);notWritable('socket directory',P.run,0o022,true);
  if(a.witness_socket){notWritable('witness socket directory',dirname(a.witness_socket.path));let s=null;try{s=lstatSync(a.witness_socket.path);}catch{}
    add(s&&s.isSocket()&&!(s.mode&0o002)?'PASS':'FAIL','witness socket',s?mode(s):'missing','the witness socket must be 0660 or 0600 (guard-anchor-witness serve)');}
  if(cfg.notify&&cfg.notify.command)notWritable('notification hook',cfg.notify.command);
  // logged path: every list empty
  const logged=[];if(Array.isArray(cfg.logged_push_uids)&&cfg.logged_push_uids.length)logged.push('logged_push_uids');
  const acts=[];for(const [k,c] of Object.entries(cfg.actuators??{}))if(c&&typeof c==='object')acts.push([k,c]);
  const ad=join(P.broker,'actuator-config');if(existsSync(ad))for(const n of readdirSync(ad).filter((x)=>x.endsWith('.json'))){const k=n.replace(/\.json$/,'');const f=join(ad,n);let c=null,foreign=null;
    try{c=actuatorConfig(k,null,P.broker,(st)=>{let s=st;if(deps.lstat){try{s=lstat(f);}catch{return false;}}if(ownerOk(s))return true;foreign=s;return false;});}catch{c=null;}
    if(c)acts.push([k,c]);else if(foreign)add('FAIL','actuator config',ownerMsg(f,foreign),ownerNext(f));else add('FAIL','actuator config',n+' unreadable or unsafe (the Broker refuses it)','make '+join(ad,n)+' a regular file owned by the Broker user, mode 0600, holding one JSON object, or remove it');}
  const tests=[];
  for(const [k,c] of acts)for(const [key,val] of Object.entries(c)){if(/^logged_/.test(key)&&!(Array.isArray(val)&&val.length===0))logged.push(k+'.'+key);if(key==='test_only'&&val===true)tests.push(k);}
  if(a.git&&a.git.test_only===true)tests.push('anchor.git');
  add(logged.length?'FAIL':'PASS','logged path',logged.length?'not empty: '+logged.join(', '):'every logged_* list is empty (every operation needs a card or a grant)','empty the lists named here (the strict profile keeps the logged path off)');
  add(tests.length?'FAIL':'PASS','test-only overrides',tests.length?'test_only in: '+tests.join(', '):'none','remove test_only and test_ca_file');
  if(cfg.approval&&cfg.approval.mode==='test')add('WARN','approval mode','test namespace (practice workspace)','production: root-owned signer files and approval mode prod (docs/MCP-QUICKSTART.md)');
  await (await import('./guard-journal-cli.mjs')).doctorGateJournal(d,add,{separateUsers:true,uid:me,lstat});
  return report(rows,{...w,profile:'strict'},v);}
