// IMMUNE Guard: the MCP gate commands of the "guard" command (src/cli/guard-cli.mjs dispatches here).
//   guard mcp wrap-config   --config FILE [--dir DIR] [--server NAME ...] [--owner-key FILE] [--force]
//   guard mcp unwrap-config --config FILE [--dir DIR] [--force]
//   guard pin mcp           [--dir DIR] [--server NAME ...] [--key FILE] [--decide SERVER/TOOL=LEVEL ...] [--accept-new] [--json]   (also: guard mcp pin)
//   guard mcp show          --card ID [--dir DIR]
//   guard mcp approve       --card ID [--dir DIR] [--key FILE] [--decide LEVEL] [--yes]
//   guard mcp deny          --card ID [--dir DIR] [--reason TEXT] [--yes]
//   guard mcp cards         [--dir DIR]
//   guard mcp serve         --server NAME [--dir DIR]                                   (what a wrapped client entry runs)
//   guard mcp memory-ledger [--dir DIR] [--server NAME ...] [--run ID] [--flagged] [--json]   (rc7: the memory write ledger, chain-checked)
// Everything stays in DIR/mcp-gate (0700; its config is gate.json) and the client config file named; no sudo, no network, nothing under /tmp.
// Symlinks are never followed for anything written here (the secrets directory, a secret file, the client file).
import {readFileSync,writeFileSync,existsSync,mkdirSync,renameSync,statSync,chmodSync,readdirSync,rmSync,lstatSync,openSync,writeSync,closeSync,fstatSync,fchmodSync,constants as FSC} from 'node:fs';
import {join,dirname,basename,resolve} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {gatePaths,loadGateConfig,loadPin,serveGate,cardBytes,readCard,cardRecorded,GATE_FORMAT,saveDef,loadDef,readDenial,recordDeniedTarget} from '../mcp/generic-gate.mjs';
import {checkArgRules} from '../mcp/arg-policy.mjs';
import {GRANT_V2_NS} from '../grant.mjs';
import {ts,actor,journal,showCard,cardState} from './guard-mcp-cards.mjs';
import {toolDigests,serverDigest,upstreamSha256,policySha256,upstreamEnv,sshSign,sshVerify,reviewText,REVIEW_MAX,NS_PIN,NS_CALL,PIN_FORMAT,SERVER_ID,DEFAULT_ENV_ALLOWLIST,classify,defDiff,defOf} from '../mcp/gate-core.mjs';
import {connectUpstream,listTools} from '../mcp/upstream-client.mjs';
import {safeMkdirSync} from '../safe-mkdir.mjs';
import {readLedger,flagged} from '../mcp/memory-ops.mjs';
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
  const cfg=ensureGate(d,v,E);const P=gatePaths(d);safeMkdirSync(P.wrap,{mode:0o700});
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
    const wrapped={command:process.execPath,args:[join(ROOT,'bin','guard.mjs'),'mcp','serve','--dir',d,'--server',name]};
    for(const [k,val] of Object.entries(e))if(!['command','args','env','cwd','type','envFile'].includes(k))wrapped[k]=val;   // keep client-only keys (e.g. disabled, timeout)
    raw.mcpServers[name]=wrapped;}
  if(typeof v['arg-rules']==='string'){
    const arFile=resolve(v['arg-rules']);let arRaw;
    try{arRaw=JSON.parse(readFileSync(arFile,'utf8'));}catch{E('MCP_ARG_POLICY_BAD','cannot parse --arg-rules file '+arFile);}
    try{gc.arg_rules=checkArgRules(arRaw);}catch(e){E(e?.code??'MCP_ARG_POLICY_BAD',e?.detail??String(e?.message??e));}
  } else if(gc.arg_rules!==undefined){
    try{gc.arg_rules=checkArgRules(gc.arg_rules);}catch(e){E(e?.code??'MCP_ARG_POLICY_BAD',e?.detail??String(e?.message??e));}
  }
  if(!gc.classes||gc.classes['*']!=='DENY')gc.classes={...(gc.classes??{}),'*':'DENY'};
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
const LEVELS=['ALLOW','LOGGED','APPROVE','DENY'];
/** --decide server/tool=LEVEL (repeatable) -> Map */
function parseDecide(list,E){const m=new Map();for(const x of list??[]){const r=/^([a-z0-9][a-z0-9_-]{0,31})\/([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})=(ALLOW|LOGGED|APPROVE|DENY)$/.exec(x);
  if(!r)E('GUARD_USAGE','--decide takes server/tool=ALLOW|LOGGED|APPROVE|DENY (got '+x+')');m.set(r[1]+'/'+r[2],r[3]);}return m;}
/** the earlier pin, only when its signature checks out (else nothing of it is reused) */
function trustedOldPin(P,cfg){try{const bytes=readFileSync(P.pin);const sig=readFileSync(P.pinSig,'utf8');
  if(!sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_PIN,bytes,sigText:sig,scratchDir:P.scratch}))return null;return JSON.parse(bytes.toString('utf8'));}catch{return null;}}
export async function pinMcp(d,v,E){const cfg=(()=>{try{return loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD','check '+gatePaths(d).config+' ('+(e.detail??'')+')');}})();
  const P=gatePaths(d);const names=v.server&&v.server.length?v.server:Object.keys(cfg.upstreams);
  if(!names.length)E('GUARD_MCP_NOTHING_TO_PIN','no upstream in '+P.config+' (guard mcp wrap-config adds them)');
  for(const n of names)if(!cfg.upstreams[n])E('GUARD_MCP_SERVER_UNKNOWN','no upstream "'+n+'" in '+P.config);
  const key=typeof v.key==='string'?resolve(v.key):cfg.owner_key;if(!key||!existsSync(key))E('GUARD_OWNER_KEY_REQUIRED','pass --key FILE (the owner\'s SSH private key)');
  const decide=parseDecide(v.decide,E);
  for(const k of decide.keys())if(!names.includes(k.split('/')[0]))E('GUARD_USAGE','--decide '+k+': that server is not pinned in this run');
  const old=trustedOldPin(P,cfg);const oldV2=!!old&&old.format===PIN_FORMAT;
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
      if(decide.has(k))dcs=decide.get(k);
      else if(cls==='DENY')dcs='DENY';                                     // a DENY rule is kept, by name
      else if(first)dcs=cls;                                               // the first pin of a server takes the owner's class table
      else if(prev[name]===h)dcs=oldV2&&prevDec[name]!=='UNDECIDED'?cls:'UNDECIDED';   // same definition: the current class table (a pin of an earlier format: decide again)
      else if(Object.hasOwn(prev,name))dcs='UNDECIDED';                    // changed definition: never carried over by name
      else dcs=v['accept-new']?cls:'UNDECIDED';                            // a tool that appeared since the last pin
      decisions[name]=dcs;
      // an UNDECIDED tool keeps the last definition the owner decided (digest and level), so its card can show what changed since then
      if(dcs==='UNDECIDED'){if(prevPrev[name])previous[name]=prevPrev[name];else if(Object.hasOwn(prev,name)&&prev[name]!==h)previous[name]={sha256:prev[name],decision:oldV2?(prevDec[name]??null):null};}
      const bd=Object.hasOwn(prev,name)?(oldV2?(prevDec[name]??'UNDECIDED'):null):null;
      if(prev[name]!==h||bd!==dcs){const df=prev[name]!==h?defDiff(Object.hasOwn(prev,name)?loadDef(P,prev[name]):null,defOf(raw.find((t)=>t.name===name))):{changed_fields:[],fields:{}};
        detail[name]=df;changes.push({tool:k,before_sha256:prev[name]??null,after_sha256:h,before_decision:bd,after_decision:dcs,changed_fields:df.changed_fields});}}
    for(const name of Object.keys(prev))if(!Object.hasOwn(tools,name))changes.push({tool:n+'/'+name,before_sha256:prev[name],after_sha256:null,before_decision:oldV2?(prevDec[name]??'UNDECIDED'):null,after_decision:null,changed_fields:[]});
    for(const k of decide.keys())if(k.startsWith(n+'/')&&!Object.hasOwn(tools,k.slice(n.length+1)))E('GUARD_USAGE','--decide '+k+': the upstream does not list that tool');
    const diff={added:Object.keys(tools).filter((k)=>!(k in prev)),changed:Object.keys(tools).filter((k)=>k in prev&&prev[k]!==tools[k]),removed:Object.keys(prev).filter((k)=>!(k in tools))};
    man.servers[n]={upstream_sha256:upstreamSha256(spec),policy_sha256:policySha256(cfg.classes,n,cfg.memory,cfg.arg_rules),server_sha256:serverDigest(tools),tools,decisions,...(Object.keys(previous).length?{previous}:{})};report.push({server:n,tools,decisions,diff,detail});}
  for(const k of Object.keys(man.servers))if(!cfg.upstreams[k])delete man.servers[k];
  const bytes=Buffer.from(JSON.stringify(man,null,2)+'\n');let sig;try{sig=sshSign(key,NS_PIN,bytes);}catch{E('GUARD_PIN_SIGN_FAILED','check the owner key '+key+' (a passphrase prompt needs a terminal)');}
  journal(P,{event:'pin',actor:actor('guard pin mcp'),servers:names,pin_sha256:sha(bytes),earlier_pin:old?(oldV2?'signed':'earlier-format'):'none',changes},E);
  atomicWrite(P.pin,bytes,0o600);atomicWrite(P.pinSig,sig,0o600);
  if(v.json){say(JSON.stringify({ok:true,at:ts(),pin:P.pin,pin_sha256:sha(bytes),servers:report.map((r)=>({server:r.server,tools:r.tools,decisions:r.decisions,...r.diff}))}));return 0;}
  say(ts()+'  guard pin mcp: signed '+P.pin+' (sha256 '+sha(bytes).slice(0,16)+'...)');
  for(const r of report){say('  '+r.server+': '+Object.keys(r.tools).length+' tool(s)'+(r.diff.added.length?'; new: '+r.diff.added.join(', '):'')+(r.diff.changed.length?'; CHANGED: '+r.diff.changed.join(', '):'')+(r.diff.removed.length?'; gone: '+r.diff.removed.join(', '):''));
    for(const [t,h] of Object.entries(r.tools))say('    '+t.padEnd(28)+' '+h.slice(0,16)+'...  '+r.decisions[t]);
    for(const [t,df] of Object.entries(r.detail)){if(!df.changed_fields.length)continue;say('    changed '+t+': '+df.changed_fields.join(', '));
      for(const [f,x] of Object.entries(df.fields)){say('      --- '+f+' before: '+reviewText(x.before??'(none)'));say('      +++ '+f+' after:  '+reviewText(x.after??'(none)'));}}}
  if(report.some((r)=>Object.values(r.decisions).includes('UNDECIDED')))say('UNDECIDED tools get a card that shows their definition until you decide: guard pin mcp --decide server/tool=LEVEL, or guard mcp approve --card ID --decide LEVEL');
  say('Review the tool descriptions you pinned: a changed description or schema later makes that tool UNDECIDED (a card shows the change).');return 0;}

// ---------------------------------------------------------------- cards
function cardFor(d,v,E,cmd){const cfg=(()=>{try{return loadGateConfig(d);}catch(e){E(e.code??'MCP_GATE_CONFIG_BAD','check '+gatePaths(d).config);}})();const P=gatePaths(d);
  if(typeof v.card!=='string')E('GUARD_USAGE','guard mcp '+cmd+' --card ID [--dir DIR]');
  const c=readCard(P,v.card);if(!c)E('GUARD_MCP_CARD_UNKNOWN','no card '+v.card+' in '+P.cards+' (guard mcp cards lists them)');
  if(c.review&&(typeof c.review!=='object'||c.review.after_sha256!==c.tool_def_sha256))E('MCP_CARD_REVIEW_MISMATCH','the definition shown on this card is not the one the call is bound to, so it is not signed');
  // rc10.2 (L-26): a memory-write card whose ledger "card" row is missing (the gate stopped between the card's final name and the row) is not shown, signed or denied
  if(!cardRecorded(P,cfg,c))E('MCP_CARD_NOT_RECORDED','card '+c.card_id+' has no "card" row in the memory ledger '+P.memoryLedger+', so it is not shown, signed or denied; the agent asks again for a new card');
  return {cfg,P,c};}
/** guard mcp show --card ID: the whole card (definition change and arguments), nothing signed or changed */
export function show(d,v,E){const {P,c}=cardFor(d,v,E,'show');showCard(P,c,say);return 0;}
/** a new owner-signed pin with one tool's decision for exactly the definition the card shows */
function decideFromCard(P,cfg,c,level,key,E){
  const t=loadDef(P,c.tool_def_sha256);if(!t)E('MCP_DEFINITION_NOT_KEPT','the definition this card shows is not kept in '+P.defs+'; decide with guard pin mcp --decide instead');
  let m;try{const bytes=readFileSync(P.pin);if(!sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_PIN,bytes,sigText:readFileSync(P.pinSig,'utf8'),scratchDir:P.scratch}))throw 0;m=JSON.parse(bytes.toString('utf8'));}
  catch{E('MCP_PIN_SIGNATURE_INVALID','the current pin does not verify; sign a new one with guard pin mcp');}
  if(m.format!==PIN_FORMAT||!m.servers?.[c.server])E('MCP_PIN_OUTDATED','the current pin '+P.pin+' has no entry for '+c.server+' in this format; run guard pin mcp');
  const e=m.servers[c.server];if(e.upstream_sha256!==c.upstream_sha256)E('MCP_PIN_STALE','the upstream start command changed since this card; run guard pin mcp');
  const before={sha:e.tools?.[c.tool]??null,decision:e.decisions?.[c.tool]??null};
  e.tools={...(e.tools??{}),[c.tool]:c.tool_def_sha256};e.decisions={...(e.decisions??{}),[c.tool]:level};if(e.previous){delete e.previous[c.tool];if(!Object.keys(e.previous).length)delete e.previous;}e.server_sha256=serverDigest(Object.fromEntries(Object.keys(e.tools).sort().map((k)=>[k,e.tools[k]])));
  m.created_at=new Date().toISOString();const bytes=Buffer.from(JSON.stringify(m,null,2)+'\n');let sig;try{sig=sshSign(key,NS_PIN,bytes);}catch{E('GUARD_PIN_SIGN_FAILED','check the owner key '+key);}
  journal(P,{event:'decide',actor:actor('guard mcp approve --decide'),card_id:c.card_id,tool:c.server+'/'+c.tool,before_sha256:before.sha,after_sha256:c.tool_def_sha256,before_decision:before.decision,after_decision:level,changed_fields:c.review?.changed_fields??[],pin_sha256:sha(bytes)},E);
  atomicWrite(P.pin,bytes,0o600);atomicWrite(P.pinSig,sig,0o600);
  say(ts()+'  decided '+reviewText(c.server)+'/'+reviewText(c.tool)+' = '+level+' for definition '+c.tool_def_sha256.slice(0,16)+'... (new pin sha256 '+sha(bytes).slice(0,16)+'...)');}
function denyCard(P,c,reason,cli){const f=join(P.denied,c.card_id);safeMkdirSync(P.denied,{mode:0o700});const act=actor(cli);
  writeFileSync(f,JSON.stringify({card_id:c.card_id,at:ts(),reason:typeof reason==='string'?reason.slice(0,500):null,actor:act})+'\n',{mode:0o600,flag:'wx'});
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
  showCard(P,c,say);
  // on a terminal the owner answers after reading; anything but y / yes signs nothing (--yes skips the question). Without a terminal nothing
  // is signed unless --yes is given. guard mcp deny refuses a card; an unsigned card is never run and expires on its own.
  const what=level?(level==='DENY'?'decide DENY for this definition and deny this call':'approve this call once and decide '+level+' for this definition'):'approve this call once';
  if(!v.yes&&!isTTY){say(ts()+'  not signed: there is no terminal to ask on. Read the card above and run the same command with --yes to '+what+'; the card is still waiting (it expires at '+c.expires_at+')');return 1;}
  if(isTTY&&!v.yes){const ok=await askLine(what+' with the owner key? [y/N] ',input);if(!ok){say(ts()+'  not signed: the card is still waiting (it expires at '+c.expires_at+')');return 1;}}
  if(level)decideFromCard(P,cfg,c,level,key,E);
  if(level==='DENY'){denyCard(P,c,'decided DENY','guard mcp approve --decide');journal(P,{event:'card-deny',actor:actor('guard mcp approve --decide'),card_id:c.card_id,tool:c.server+'/'+c.tool},E);
    say(ts()+'  denied card '+c.card_id+' '+reviewText(c.server)+'/'+reviewText(c.tool)+' (nothing will be sent for it)');return 0;}
  let sig;try{sig=sshSign(key,NS_CALL,cardBytes(c));}catch{E('GUARD_MCP_SIGN_FAILED','check the owner key '+key);}
  journal(P,{event:'card-approve',actor:actor('guard mcp approve'),card_id:c.card_id,tool:c.server+'/'+c.tool,args_sha256:c.args_sha256,tool_def_sha256:c.tool_def_sha256,review:!!c.review},E);
  writeFileSync(join(P.cards,c.card_id+'.sig'),sig,{mode:0o600});say(ts()+'  signed card '+c.card_id+' '+reviewText(c.server)+'/'+reviewText(c.tool)+': the agent can now ask again with the same arguments (the card is used once)');return 0;}
/** guard mcp deny --card ID [--reason TEXT] [--yes]: shows the whole card, then refuses it (no key needed: a refusal widens nothing) */
export async function deny(d,v,E,{isTTY=process.stdin.isTTY===true,input=process.stdin}={}){const {P,c}=cardFor(d,v,E,'deny');
  if(readDenial(P,c.card_id))E('GUARD_MCP_CARD_DENIED','this card was denied already');
  if(existsSync(join(P.spent,c.card_id)))E('GUARD_MCP_CARD_USED','this card was used already; a used card cannot be denied');
  if(!(Date.parse(c.expires_at)>Date.now()))E('GUARD_MCP_CARD_EXPIRED','this card expired; nothing will run for it');
  showCard(P,c,say);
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
    const state=cardState(P,c);
    const pv=reviewText(typeof c.preview==='string'?c.preview:'');
    say(c.card_id+'  '+state.padEnd(8)+reviewText(c.server)+'/'+reviewText(c.tool)+(c.review?'  [definition changed: '+(c.review.changed_fields??[]).join(',')+']':'')+'  '+(pv.length>80?pv.slice(0,80)+' ... ('+pv.length+' characters; guard mcp show shows all of them)':pv));n++;}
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
    card:{type:'string'},'arg-rules':{type:'string'},force:{type:'boolean'},json:{type:'boolean'},yes:{type:'boolean'},decide:{type:'string',multiple:true},'accept-new':{type:'boolean'},reason:{type:'string'},run:{type:'string'},flagged:{type:'boolean'}}});}catch(e){E('GUARD_USAGE','guard --help lists the options ('+String(e.message).split('\n')[0]+')');}
  const v=p.values;const d=wsDir(v);
  switch(sub){
    case 'wrap-config':return wrapConfig(d,v,ROOT,E);
    case 'unwrap-config':return unwrapConfig(d,v,E);
    case 'pin':return pinMcp(d,v,E);
    case 'approve':return await approve(d,v,E);
    case 'deny':return await deny(d,v,E);
    case 'show':return show(d,v,E);
    case 'cards':return cards(d,E);
    case 'memory-ledger':return memoryLedger(d,v,E);
    case 'serve':{if(!v.server||v.server.length!==1)E('GUARD_USAGE','guard mcp serve --server NAME [--dir DIR]');
      process.stderr.write('GUARD_WARNING: light profile (one OS user): the gate and its upstream run as this OS user; an agent with a shell as this same OS user can read the credential files, edit the Guard\'s own files and sign with a passphrase-less local owner key, so credentials are not isolated from it. Use the strict profile (a separate OS user) before adding production credentials. (guard doctor shows what this host offers)\n');
      try{await serveGate({dir:d,server:v.server[0]});}catch(e){if(e&&typeof e.code==='string')E(e.code,(e.detail?e.detail+'; ':'')+'check '+gatePaths(d).config);throw e;}return 0;}
    default:E('GUARD_USAGE','guard mcp wrap-config | unwrap-config | pin | show | approve | deny | cards | memory-ledger | serve');}}
