// The generic MCP gate: one stdio MCP server that an MCP client starts instead of an upstream MCP server
// (guard mcp serve --dir DIR --server NAME). It starts the upstream itself (src/mcp/upstream-client.mjs), shows the client only the
// upstream tools that the owner pinned and did not classify DENY, and decides every tools/call by the tool's level:
//   ALLOW    relayed; an audit line (tool, argument digest, result digest)
//   LOGGED   an audit line before (intent) and after (result), then relayed
//   APPROVE  relayed only with an owner-signed card bound to (server, tool, argument digest, pinned tool definition digest, upstream
//            start digest); without one the gate answers with a card and sends nothing upstream. A card is used once.
//   DENY     refused, nothing sent upstream; a tool the class table does not name is DENY (MCP_TOOL_UNKNOWN)
// The pin (DIR/mcp-gate/pin.json + pin.json.sig, signed by the owner with guard pin mcp) fixes each tool definition's digest, the
// level the owner decided FOR THAT DEFINITION (decisions), and the class rules. At start, on every tools/list and before every
// tools/call the live definitions are compared with the pin. A tool whose live definition is not the pinned one (changed, or never
// pinned) is UNDECIDED: the owner's earlier level is never carried over by its name. An UNDECIDED call sends nothing; it gets a review
// card that shows the definition before and after (changed fields), and runs once only with the owner's signature on that card.
// A definition that changed while the gate runs stays UNDECIDED until the owner signs a new pin (stderr MCP_TOOL_DRIFT_DETECTED,
// audit line "drift"); the changed definition is not shown in tools/list. A class rule "DENY" always wins, by name.
// Protocol: answers initialize (2024-11-05 .. 2025-11-25, echoing a version it supports) and plain requests that carry the version in
// _meta (2026-07-28: server/discover, tools/list, tools/call). Secrets from env_files go only to the upstream's environment; any
// occurrence of one in what the upstream answers is replaced before it reaches the client.
// Files: DIR/mcp-gate must be a directory of this uid with no group or other bits; gate.json, owner_signers, pin.json and pin.json.sig
// must be regular files of this uid, not symlinks and not group- or other-writable (MCP_CONFIG_SYMLINK / _NOT_OWNER / _BAD_MODE).
// owner_signers is checked and read once, at start, and kept in memory: every later signature check (pin and cards) uses those bytes,
// so replacing the file or turning it into a symlink after start changes nothing until the gate is restarted (and checks it again).
// A card carries the complete argument text (at most REVIEW_MAX characters; a larger call is refused, MCP_ARGS_TOO_LARGE_FOR_REVIEW).
import { randomIdHex } from '../id-random.mjs';
import {linkSync,fsyncSync,lstatSync,readFileSync,existsSync,readdirSync,writeFileSync,mkdirSync,openSync,closeSync,appendFileSync,chmodSync,statSync,renameSync,unlinkSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {withProcessLock,withAsyncProcessLock,atomicWriteFsync} from '../security/process-lock.mjs';
import {randomBytes} from 'node:crypto';
import {canon,sha256,callContent,checkUpstream,checkClasses,classify,policySha256,upstreamEnv,upstreamSha256,toolDefSha256,serverDigest,sshVerify,
  checkGatePath,readGateFile,REVIEW_MAX,NS_PIN,IDEMPOTENCY_META,NS_CALL,PIN_FORMAT,PIN_FORMAT_V1,CARD_FORMAT,SERVER_ID,DECISIONS,stricter,defOf,defDiff} from './gate-core.mjs';
import {connectUpstream,listTools,callTool,PROTOCOLS,DEFAULT_PROTOCOL,STATELESS_PROTOCOL} from './upstream-client.mjs';
import {safeMkdirSync} from '../safe-mkdir.mjs';
import {checkMemory,scanWrite,flagged,newRunId,clientOf,ledgerAppend,noticeText,SCAN_LIMITS,readLedger} from './memory-ops.mjs';
import {argPolicyOpKind,findPoisonedKey,checkArgRules,evaluateArgPolicy, evaluateArgPolicyWithBudget, commitBudget} from './arg-policy.mjs';
import { gateIfc, parseIfcConfig, IFC_RELEASE_META, workspaceIfc, ifcPinOf, ifcBindingOf, gateIfcIdentity, ifcCall } from '../security/ifc-taint.mjs';
import { openUsage } from './gate-usage.mjs';
import { RuntimeBehaviorMonitor } from '../security/runtime-monitor.mjs';
import {tryConsumeGateGrant} from './gate-grant.mjs';
import {appendGateHmacJournal,checkGateHmacJournal,summarizeArgsSafe} from './gate-hmac-journal.mjs';
import {openGateAnchor,pinAnchorMismatch} from './gate-anchor.mjs';
import {remoteCardApproved} from './remote-card.mjs';
import {gateKillSwitchCheck,gateKillSwitchPin} from '../security/kill-switch-wiring.mjs';
import {assertPolicy} from '../security/policy-verifier.mjs';
import {gateIdentity,checkIdentity} from '../security/tenant-isolation.mjs';
import {resolveGateSettings} from '../security/broker-safety-config.mjs';
import {ToolIntegrityGuard,checkToolIntegrityJournal} from './tool-integrity.mjs';
import {inspectOutboundDlp, ENTRY_DLP_DEFAULTS,auditDlpFinding,formatDlpMessage} from '../security/dlp.mjs';
import {buildGateSummary,cooldownTargetFromArgs,declaredOperation,checkAfterHoursLock,evaluateApprovalMinimization} from '../security/approval-ux.mjs';
import {isOutOfScopeHardDeny} from '../actuators/domain-catalog.mjs';
import {fenceToolOutput,checkTaintedForTrustedAction} from './output-fence.mjs';
export const GATE_FORMAT='immune-guard-mcp-gate-v1';
const META_VERSION='io.modelcontextprotocol/protocolVersion';
const META_GUARD='io.immune-guard/gate';
export const gatePaths=(dir)=>{const g=join(dir,'mcp-gate');return {g,config:join(g,'gate.json'),pin:join(g,'pin.json'),pinSig:join(g,'pin.json.sig'),httpPin:join(g,'http-pin.json'),httpPinSig:join(g,'http-pin.json.sig'),cards:join(g,'cards'),spent:join(g,'spent'),
  audit:join(g,'audit.jsonl'),scratch:join(g,'scratch'),signers:join(g,'owner_signers'),secrets:join(g,'secrets'),wrap:join(g,'wrap'),
  defs:join(g,'defs'),denied:join(g,'denied'),deniedTargets:join(g,'denied','targets'),grants:join(g,'grants'),grantUsage:join(g,'grant-usage'),idempotency:join(g,'idempotency'),
  policyJournal:join(g,'policy-journal.jsonl'),hmacJournal:join(g,'hmac-journal.jsonl'),hmacKey:join(g,'journal.hmac.key'),memoryLedger:join(g,'memory-ledger.jsonl'),dlpAudit:join(g,'dlp-audit.jsonl'),runtimeMonitor:join(g,'runtime-monitor.jsonl')};};
/** the DLP audit witness a loaded gate.json names, or null */
/** the DLP audit witness of the settings in force (resolveGateSettings) */
export const gateDlpWitness=(s)=>typeof s.dlp?.witness_path==='string'?s.dlp.witness_path:null;
/** keep one tool definition as DIR/mcp-gate/defs/<sha>.json (0600, never overwritten), so a later card can show what changed */
export function saveDef(P,t){let sha;try{sha=toolDefSha256(t);}catch{return null;}
  try{safeMkdirSync(P.defs,{mode:0o700});writeFileSync(join(P.defs,sha+'.json'),canon(defOf(t))+'\n',{mode:0o600,flag:'wx'});}catch{}return sha;}
/** a kept definition, only when its content still has the digest it is named by (else null: "the earlier definition cannot be shown") */
export function loadDef(P,sha){if(typeof sha!=='string'||!/^[0-9a-f]{64}$/.test(sha))return null;
  try{const t=JSON.parse(readGateFile(join(P.defs,sha+'.json'),{max:4*REVIEW_MAX}).toString('utf8'));return toolDefSha256(t)===sha?t:null;}catch{return null;}}
/** the denial of a card, when the owner refused it (guard mcp deny) */
export function readDenial(P,id){if(!/^[0-9a-f]{32}$/.test(id))return null;return readDenialFile([P.denied],join(P.denied,id));}
/** one denial record; null only when it does not exist. Anything else (unreadable, malformed, unsafe) throws MCP_DENIAL_UNREADABLE. */
function denialStorePresent(dirs){for(const d of dirs){try{lstatSync(d);}catch(e){if(e&&e.code==='ENOENT')return false;throw fail('MCP_DENIAL_UNREADABLE',d);}
  try{checkGatePath(d,{kind:'dir'});}catch{throw fail('MCP_DENIAL_UNREADABLE',d);}}return true;}
export function readDenialFile(dirs,f){if(!denialStorePresent(dirs))return null;
  try{lstatSync(f);}catch(e){if(e&&e.code==='ENOENT')return null;throw fail('MCP_DENIAL_UNREADABLE',f);}
  let r;try{r=JSON.parse(readGateFile(f,{max:16384}).toString('utf8'));}catch{throw fail('MCP_DENIAL_UNREADABLE',f);}
  if(!r||typeof r!=='object'||Array.isArray(r))throw fail('MCP_DENIAL_UNREADABLE',f);return r;}
/** canonical hash for persistent OWNER_DENIED across restarts for a (server, tool, args_sha256) tuple */
export const deniedTargetHash=(server,tool,args_sha256)=>sha256(canon({server:String(server??''),tool:String(tool??''),args_sha256:String(args_sha256??'')}));
export function readDeniedTarget(P,server,tool,args_sha256){
  return readDenialFile([P.denied,P.deniedTargets],join(P.deniedTargets,deniedTargetHash(server,tool,args_sha256)+'.json'));
}
export function listDeniedTargets(P){if(!denialStorePresent([P.denied,P.deniedTargets]))return [];
  let names;try{names=readdirSync(P.deniedTargets).filter((n)=>/^[0-9a-f]{64}\.json$/.test(n)).sort();}catch{throw fail('MCP_DENIAL_UNREADABLE',P.deniedTargets);}
  return names.map((n)=>{const rec=readDenialFile([],join(P.deniedTargets,n));if(!rec)throw fail('MCP_DENIAL_UNREADABLE',n);return [n.slice(0,64),rec];});}
/** writes a whole denial record to a temp file and renames it into place; EEXIST unless replace */
export function writeDenialFile(P,f,text,{replace=false}={}){checkGatePath(dirname(f),{kind:'dir'});
  withProcessLock(join(P.g,'denials.lock'),()=>{let had=true;try{lstatSync(f);}catch(e){if(!e||e.code!=='ENOENT')throw e;had=false;}
    if(had&&!replace)throw Object.assign(Error('EEXIST: '+f),{code:'EEXIST'});
    if(had)checkGatePath(f);
    atomicWriteFsync(f,text,{mode:0o600,tmpPrefix:'.denial-'});},{timeoutMs:10000,timeoutCode:'MCP_DENIAL_WRITE_BUSY'});}
export function recordDeniedTarget(P,card,reason,actorObj){
  if(!card||typeof card.server!=='string'||typeof card.tool!=='string'||typeof card.args_sha256!=='string')return null;
  safeMkdirSync(P.denied,{mode:0o700});safeMkdirSync(P.deniedTargets,{mode:0o700});
  const h=deniedTargetHash(card.server,card.tool,card.args_sha256);const f=join(P.deniedTargets,h+'.json');
  const rec={v:1,code:'OWNER_DENIED',do_not_retry:true,target_hash:h,card_id:card.card_id??null,server:card.server,tool:card.tool,args_sha256:card.args_sha256,at:new Date().toISOString(),reason:typeof reason==='string'?reason.slice(0,500):null,actor:actorObj??null};
  try{writeDenialFile(P,f,JSON.stringify(rec)+'\n');}catch(e){if(!e||e.code!=='EEXIST')throw e;}
  return rec;
}
const fail=(code,detail)=>Object.assign(Error(code),{code,detail});
/** caller-chosen idempotency keys of the MCP gate and HTTP: one namespace per workspace; only a digest of the key is kept */
export {IDEMPOTENCY_META};
const LEGACY_IDEMPOTENCY_META='io.immune-guard/idempotency-key';
export const IDEMPOTENCY_ALIASES=Object.freeze([IDEMPOTENCY_META,LEGACY_IDEMPOTENCY_META]);
/** the idempotency digest given under any of names: {digest} (null when absent) or {code, text}; differing values are refused */
export function readIdempotency(obj,names,...also){const vs=obj?names.filter((k)=>Object.hasOwn(obj,k)).map((k)=>obj[k]):[];vs.push(...also);
  if(!vs.length)return {digest:null};
  if(vs.some((v)=>v!==vs[0]))return {code:'IDEMPOTENCY_KEY_MISMATCH',text:'differing idempotency keys were given; send only one (nothing was sent)'};
  const digest=idempotencyDigest(vs[0]);
  return digest?{digest}:{code:'IDEMPOTENCY_KEY_BAD',text:'the idempotency key must be 1 to 128 printable ASCII characters (nothing was sent)'};}
export function idempotencyDigest(key){if(typeof key!=='string'||!/^[\x21-\x7e]{1,128}$/.test(key))return null;return sha256('orimusu-idempotency-v1\0'+key);}
function idemStore(P){try{lstatSync(P.idempotency);}catch(e){if(e&&e.code==='ENOENT')return false;throw fail('IDEMPOTENCY_STORE_UNREADABLE',P.idempotency);}
  try{checkGatePath(P.idempotency,{kind:'dir'});}catch{throw fail('IDEMPOTENCY_STORE_UNREADABLE',P.idempotency);}return true;}
/** null when the key is unused, else the refusal {code, record}; an unreadable record throws */
export function checkIdempotency(P,digest,server,tool,args_sha256){if(!/^[0-9a-f]{64}$/.test(digest))throw fail('IDEMPOTENCY_STORE_UNREADABLE','digest');
  if(!idemStore(P))return null;const f=join(P.idempotency,digest+'.json');
  try{lstatSync(f);}catch(e){if(e&&e.code==='ENOENT')return null;throw fail('IDEMPOTENCY_STORE_UNREADABLE',f);}
  let r;try{r=JSON.parse(readGateFile(f,{max:4096}).toString('utf8'));}catch{throw fail('IDEMPOTENCY_STORE_UNREADABLE',f);}
  if(!r||typeof r.server!=='string'||typeof r.tool!=='string'||typeof r.args_sha256!=='string')throw fail('IDEMPOTENCY_STORE_UNREADABLE',f);
  return {code:r.server===server&&r.tool===tool&&r.args_sha256===args_sha256?'IDEMPOTENCY_KEY_USED':'IDEMPOTENCY_KEY_CONFLICT',record:r};}
/** takes the key for good, before anything is sent; null when taken, else the refusal of checkIdempotency */
/** marks an approval card used, durably: false when it was already used. Throws only if the mark could not be made durable */
export function spendCard(P,id){let fd;try{fd=openSync(join(P.spent,id),'wx',0o600);}catch{return false;}
  closeSync(fd);
  try{const dfd=openSync(P.spent,'r');try{fsyncSync(dfd);}finally{closeSync(dfd);}}catch(e){throw fail('MCP_CARD_SPEND_FAILED',e&&e.code);}
  return true;}
export function claimIdempotency(P,digest,server,tool,args_sha256,entry){const was=checkIdempotency(P,digest,server,tool,args_sha256);if(was)return was;
  const tmp=join(P.idempotency,'.'+randomBytes(8).toString('hex')+'.tmp'),f=join(P.idempotency,digest+'.json');
  try{safeMkdirSync(P.idempotency,{mode:0o700});idemStore(P);
    const fd=openSync(tmp,'wx',0o600);try{writeFileSync(fd,JSON.stringify({v:1,server,tool,args_sha256,entry,at:new Date().toISOString()})+'\n');fsyncSync(fd);}finally{closeSync(fd);}
    try{linkSync(tmp,f);}catch(e){if(e&&e.code==='EEXIST'){const again=checkIdempotency(P,digest,server,tool,args_sha256);if(again)return again;}throw e;}
    const dfd=openSync(P.idempotency,'r');try{fsyncSync(dfd);}finally{closeSync(dfd);}
    return null;}
  catch(e){if(e&&e.code==='IDEMPOTENCY_STORE_UNREADABLE')throw e;throw fail('IDEMPOTENCY_CLAIM_FAILED',e&&e.code);}
  finally{try{unlinkSync(tmp);}catch{}}}

/** runs the step that checks an idempotency key, spends budget and grants and records the intent, one at a time per workspace */
const admissionQueue=new Map();
export async function withAdmission(P,fn){const path=join(P.g,'admission.lock'),end=Date.now()+60_000;
  const before=admissionQueue.get(path);let done;const mine=new Promise((r)=>{done=r;});const tail=before?before.then(()=>mine):mine;admissionQueue.set(path,tail);
  let waited=!!before;
  try{if(before)await before;
    for(;;){let ran=false;
      try{return withProcessLock(path,()=>{ran=true;return fn(waited);},{timeoutMs:50,timeoutCode:'MCP_ADMISSION_WAIT'});}
      catch(e){if(ran)throw e;if(!e||e.code!=='MCP_ADMISSION_WAIT'||Date.now()>=end)throw fail('MCP_ADMISSION_BUSY',e&&e.code);}
      waited=true;await new Promise((r)=>setTimeout(r,5+Math.floor(Math.random()*20)));}}
  finally{done();if(admissionQueue.get(path)===tail)admissionQueue.delete(path);}}
/** withAdmission held across an asynchronous step: fn returns a value or {later:async()=>value} */
export async function withAnchoredAdmission(P,fn,anchor){
  const path=join(P.g,'admission.lock'),before=admissionQueue.get(path);let done;const mine=new Promise((r)=>{done=r;});const tail=before?before.then(()=>mine):mine;admissionQueue.set(path,tail);
  const t0=Date.now();
  try{if(before)await before;let ran=false;
    try{return await withAsyncProcessLock(path,async()=>{ran=true;const r=fn(!!before||Date.now()-t0>5);return r&&typeof r.later==='function'?await r.later():r;},{timeoutMs:Math.max(60_000,anchor.config.timeout_ms*8),timeoutCode:'MCP_ADMISSION_BUSY'});}
    catch(e){if(ran)throw e;throw fail('MCP_ADMISSION_BUSY',e&&e.code);}}
  finally{done();if(admissionQueue.get(path)===tail)admissionQueue.delete(path);}}

/** the charges of one admitted call, given back when it is refused before dispatch */
export const newCharges=()=>({taken:[],any(){return this.taken.length>0;},release(){for(const f of this.taken.splice(0)){try{f();}catch{}}}});
/** spends the budget and grant of an admitted call after its intent is recorded: null, or {code, rule_id, reason} */
export function spendAdmitted(budgetDue,grant,charges=newCharges()){let br;
  try{br=commitBudget(budgetDue,charges.taken);}catch{br={code:'BUDGET_STATE_WRITE_FAILED',reason:'budget state could not be written'};}
  if(br){charges.release();return {code:br.code,rule_id:'_cumulative_budget',reason:br.reason};}
  if(grant){try{grant.commit();}catch{charges.release();return {code:'GRANT_USAGE_WRITE_FAILED',rule_id:'_grant',reason:'the grant usage could not be recorded'};}
    if(grant.release)charges.taken.push(grant.release);}
  return null;}

/** the gate config: {format, principal, owner_signers, owner_key?, card_ttl_s?, call_timeout_ms?, upstreams:{...}, classes:{...}} */
export function loadGateConfig(dir){const P=gatePaths(dir);let c;
  checkGatePath(P.g,{kind:'dir',priv:true});
  let bytes;try{bytes=readGateFile(P.config);}catch(e){if(e&&e.code&&e.code!=='MCP_CONFIG_MISSING')throw e;throw fail('MCP_GATE_CONFIG_BAD','cannot read '+P.config);}
  try{c=JSON.parse(bytes.toString('utf8'));}catch{throw fail('MCP_GATE_CONFIG_BAD','cannot read '+P.config);}
  if(!c||c.format!==GATE_FORMAT)throw fail('MCP_GATE_CONFIG_BAD','format');
  if(c.mode!==undefined&&c.mode!=='enforce'&&c.mode!=='shadow')throw fail('MCP_GATE_CONFIG_BAD','mode must be enforce or shadow');
  c.mode??= 'enforce';
  const ups={};for(const [id,s] of Object.entries(c.upstreams??{}))ups[id]=checkUpstream(id,s);checkClasses(c.classes);const known={...ups};for(const k of Object.keys(c.classes))if(k!=='*'&&!Object.hasOwn(known,k.split('/')[0]))known[k.split('/')[0]]=null;
  const memory=checkMemory(c.memory,known);const arg_rules=checkArgRules(c.arg_rules);
  let warnings;try{warnings=assertPolicy(c,{raw:bytes.toString('utf8')});}catch(e){const x=fail('MCP_GATE_CONFIG_BAD',e.code+' '+e.detail);x.policyCode=e.code;x.policyDetail=e.detail;throw x;}
  if(typeof c.owner_signers!=='string'||typeof c.principal!=='string')throw fail('MCP_GATE_CONFIG_BAD','owner_signers / principal');
  for(const k of ['tenant','agent'])if(c[k]!==undefined){try{checkIdentity(k,c[k]);if(c[k]===null)throw 0;}catch{throw fail('MCP_GATE_CONFIG_BAD',k+' must be a tenant or agent id');}}
  if(c.ifc!==undefined){try{parseIfcConfig(c.ifc);}catch(e){throw fail('MCP_GATE_CONFIG_BAD',e.detail??'ifc');}}
  const owner_signers_bytes=readGateFile(c.owner_signers,{max:65536});
  if(!owner_signers_bytes.length)throw fail('MCP_GATE_CONFIG_BAD','owner_signers is empty');
  const ttl=Number(c.card_ttl_s??900),tmo=Number(c.call_timeout_ms??30000);
  const cfg={...c,owner_signers_bytes,upstreams:ups,memory,arg_rules,card_ttl_s:Number.isInteger(ttl)&&ttl>=30&&ttl<=86400?ttl:900,call_timeout_ms:Number.isInteger(tmo)&&tmo>=100&&tmo<=600000?tmo:30000};
  loaded.set(cfg,{warnings,bytes});return cfg;}
const loaded=new WeakMap();
/** gate.json as loadGateConfig read it */
export const gateSource=(cfg)=>{const l=loaded.get(cfg);return l?JSON.parse(l.bytes.toString('utf8')):null;};
/** the policy warnings loadGateConfig found for this configuration */
export const policyWarnings=(cfg)=>loaded.get(cfg)?.warnings??[];
/** said by an entry that cannot reach the Broker's store or settings */
export const apartWarning=(w)=>w.apart?'GUARD_WARNING: the Broker of this workspace belongs to another OS user. This entry cannot read that Broker\'s kill switch and refuses calls while it cannot. It also keeps a separate information-flow store'+(w.broker?'':', and takes no ifc, gate_safety or tenant settings from broker/guard-broker.json'):null;
const ifcOf=new WeakMap();
/** the workspace's information-flow settings, read once per loaded gate.json so that the pin and the store use the same ones */
export function gateIfcSettings(dir,cfg){let w=ifcOf.get(cfg);if(!w){try{w=workspaceIfc(dir,{gate:cfg.ifc});w.identity=gateIfcIdentity(dir,cfg,w);w.settings=resolveGateSettings(cfg,w.broker);if(w.settings.fromBroker)w.dlp=w.settings.dlp??{};}catch(e){throw fail(e.code??'IFC_CONFIG_BAD',e.detail??'ifc');}ifcOf.set(cfg,w);}return w;}
/** gate.json keys outside the safety digest: what the per-server digests cover, the owner's own key files (the pin signature binds
 *  them) and draft bookkeeping. Every other key, also one added later, is pinned. */
const UNPINNED_GATE_KEYS=new Set(['format','principal','owner_signers','owner_signers_bytes','owner_key','upstreams','classes','memory','arg_rules','generated_at','_draft_summary']);
export const PIN_POLICY='immune-guard-pin-policy-v2';
const safetyOf=new WeakMap();
/** the safety settings of the whole gate.json (mode, dlp, ifc, approval_ux, cumulative_budget, output_fence, runtime_monitor,
 *  kill switch, timeouts ...) with the effective tenant and agent */
export function gateSafety(dir,cfg){
  let s=safetyOf.get(cfg);if(s)return s;
  const keys={};for(const k of Object.keys(cfg))if(!UNPINNED_GATE_KEYS.has(k)&&cfg[k]!==undefined)keys[k]=cfg[k];
  const w=gateIfcSettings(dir,cfg);const id=gateIdentity(dir,cfg,w.broker??null);keys.tenant=cfg.tenant??null;keys.agent=id.agent??null;
  const ip=ifcPinOf(w);if(ip)keys.ifc_in_force=ip;if(w.apart)keys.ifc_apart_from_broker=true;Object.assign(keys,ifcBindingOf(dir,cfg,w));
  // a tenant taken from guard-broker.json is pinned here, under the name earlier pins gave it
  if(!cfg.tenant&&id.tenant)keys.ifc_identity=w.identity;
  if(w.settings.fromBroker)keys.gate_safety_in_force=w.settings.fromBroker;
  {const kp=gateKillSwitchPin(dir,cfg);if(kp)keys.kill_switch_in_force=kp;}
  s={keys,sha256:sha256(canon(keys))};safetyOf.set(cfg,s);return s;}
/** what a pin entry's policy_sha256 must equal */
export const pinnedPolicySha256=(dir,cfg,server)=>sha256(canon({format:PIN_POLICY,server_policy:policySha256(cfg.classes,server,cfg.memory,cfg.arg_rules),safety:gateSafety(dir,cfg).sha256}));
export const HTTP_PIN_FORMAT='orimusu-broker-http-pin-v1';
/** where each owner-signed pin is kept */
export const pinFiles=(P,kind='mcp')=>kind==='http'?{pin:P.httpPin,sig:P.httpPinSig}:{pin:P.pin,sig:P.pinSig};
export const pinPresent=(P,kind='mcp')=>{const f=pinFiles(P,kind);return [f.pin,f.sig].some((x)=>{try{lstatSync(x);return true;}catch(e){return e.code!=='ENOENT';}});};
/** reads and verifies an owner-signed pin document: {ok:true, doc} or {ok:false, code} (never throws; the format is the caller's) */
export function loadPinDoc(dir,cfg,kind='mcp'){const r=kind==='http'?loadAnyHttpPinDoc(dir,cfg):readPinDoc(dir,cfg,kind);
  if(r.ok&&kind==='http'&&typeof r.doc.follows_gate_pin!=='boolean')return {ok:false,code:'MCP_PIN_STALE',legacy:true};return r;}
/** a signed HTTP pin that may predate follows_gate_pin; only for signing the next one */
export function loadAnyHttpPinDoc(dir,cfg){const r=readPinDoc(dir,cfg,'http');
  if(r.ok&&(!r.doc||r.doc.format!==HTTP_PIN_FORMAT||!r.doc.servers||typeof r.doc.servers!=='object'))return {ok:false,code:'MCP_PIN_OUTDATED'};return r;}
/** whether a gate.json holds an MCP upstream or a gate pin lies in the workspace */
export const gateInWorkspace=(P,cfg)=>pinPresent(P)||Object.keys(cfg.upstreams??{}).length>0;
function readPinDoc(dir,cfg,kind){const P=gatePaths(dir),f=pinFiles(P,kind);
  let bytes,sig;
  try{bytes=readGateFile(f.pin);sig=readGateFile(f.sig,{max:16384}).toString('utf8');}
  catch(e){return {ok:false,code:e&&e.code&&e.code!=='MCP_CONFIG_MISSING'?e.code:'MCP_TOOL_NOT_PINNED'};}
  if(!sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_PIN,bytes,sigText:sig,scratchDir:P.scratch}))return {ok:false,code:'MCP_PIN_SIGNATURE_INVALID'};
  let doc;try{doc=JSON.parse(bytes.toString('utf8'));}catch{return {ok:false,code:'MCP_PIN_SIGNATURE_INVALID'};}
  return {ok:true,doc,sha256:sha256(bytes)};}
/** one server entry of a verified pin document */
export function pinServer(dir,cfg,loaded,server,kind='mcp'){
  if(!loaded.ok)return loaded;
  const m=loaded.doc,http=kind==='http';
  if(!http&&m&&m.format===PIN_FORMAT_V1)return {ok:false,code:'MCP_PIN_OUTDATED'};
  const e=m&&(http||m.format===PIN_FORMAT)&&m.servers&&Object.hasOwn(m.servers,server)?m.servers[server]:null;
  if(!e||(!http&&!Object.hasOwn(cfg.upstreams??{},server)))return {ok:false,code:'MCP_TOOL_NOT_PINNED'};
  if(e.policy_format!==PIN_POLICY)return {ok:false,code:'MCP_PIN_STALE',legacy:true};
  if((!http&&e.upstream_sha256!==upstreamSha256(cfg.upstreams[server]))||e.policy_sha256!==pinnedPolicySha256(dir,cfg,server))return {ok:false,code:'MCP_PIN_STALE'};
  const tools=e.tools??{},dec={};for(const n of Object.keys(tools)){const x=e.decisions?.[n];dec[n]=DECISIONS.includes(x)?x:'UNDECIDED';}
  const previous={};for(const [n,x] of Object.entries(e.previous??{}))if(x&&typeof x.sha256==='string')previous[n]={sha256:x.sha256,decision:DECISIONS.includes(x.decision)?x.decision:null};
  return {ok:true,tools,decisions:dec,previous,policy_sha256:e.policy_sha256,entry_sha256:sha256(canon({upstream_sha256:e.upstream_sha256??null,policy_sha256:e.policy_sha256,tools,decisions:dec}))};}
/** a server entry to sign */
export const pinEntry=(dir,cfg,server,tools,decisions,extra={})=>({...extra,policy_format:PIN_POLICY,policy_sha256:pinnedPolicySha256(dir,cfg,server),server_sha256:serverDigest(tools),tools,decisions});
/** the owner's decision for one tool when signing a pin */
export function pinDecision({chosen,cls,same,prior,fresh}){
  if(chosen!==undefined)return chosen;
  if(cls==='DENY')return 'DENY';
  if(fresh!==undefined)return fresh;
  return same&&prior!=='UNDECIDED'?cls:'UNDECIDED';}
/** the signed pin for one server: {ok:true, tools:{name:sha}} or {ok:false, code} (never throws) */
export function loadPin(dir,cfg,server,kind='mcp'){return pinServer(dir,cfg,loadPinDoc(dir,cfg,kind),server,kind);}
/** the pin file's identity (inode, size, mtime): the gate reloads the pin when the owner signs a new one */
export const pinStamp=(P,kind='mcp')=>{const f=pinFiles(P,kind);try{const a=statSync(f.pin),b=statSync(f.sig);return [a.ino,a.size,a.mtimeMs,b.ino,b.size,b.mtimeMs].join(':');}catch{return null;}};
function auditRaw(P,o){try{appendFileSync(P.audit,JSON.stringify({at:new Date().toISOString(),...o})+'\n',{mode:0o600});}catch{}}
/** the card statement bytes (what the owner signs with guard mcp approve) */
/** the entry that issued a card: the HTTP surface marks its cards issued_by:'http'; an unmarked card is the MCP gate's */
export const HTTP_CARD_ISSUER='http';
export const isGateCard=(c)=>!Object.hasOwn(c,'issued_by');
export const cardBytes=(card)=>Buffer.from(canon(card)+'\n','utf8');
/** rc10.2 (L-26): with a memory server configured, the card of a memory write is usable only when the memory ledger has a "card" row
 *  with that card_id. Since rc10.2 the row is appended after the card got its final name, so a card left behind when the gate stopped
 *  between the rename and the append (or when the ledger failed and the card could not be removed) has no such row. Cards of servers
 *  without a memory entry for them, and of tools that are not memory writes, have no ledger row and are not checked. A ledger that cannot
 *  be read or whose chain does not verify counts as "not recorded". */
export function cardRecorded(P,cfg,c){if(!c||typeof c!=='object')return false;const mem=cfg?.memory?.[c.server];
  if(!mem||!Array.isArray(mem.write_tools)||!mem.write_tools.includes(c.tool))return true;
  let rows;try{const r=readLedger(readFileSync(P.memoryLedger,'utf8'));if(!r.ok)return false;rows=r.rows;}catch{return false;}
  return rows.some((x)=>x.decision==='card'&&x.card_id===c.card_id&&x.server===c.server);}
export function readCard(P,id){if(!/^[0-9a-f]{32}$/.test(id))return null;try{return JSON.parse(readFileSync(join(P.cards,id+'.json'),'utf8'));}catch{return null;}}

export async function serveGate({dir,server,input=process.stdin,output=process.stdout,env=process.env,killSwitchWitnessPath=null,killSwitchRequireInitialized=false,nowMs=null,anchorLaunch=null}){
  const P=gatePaths(dir);const cfg=loadGateConfig(dir);
  if(!SERVER_ID.test(server??'')||!cfg.upstreams[server])throw fail('MCP_UPSTREAM_UNKNOWN','no upstream "'+server+'" in '+P.config);
  for(const d of [P.cards,P.spent,P.scratch])safeMkdirSync(d,{mode:0o700});
  try{checkGateHmacJournal(P,{full:true});}catch(e){throw fail(e&&typeof e.code==='string'?e.code:'MCP_HMAC_JOURNAL_FAILED','the journal '+P.hmacJournal+' does not verify; see guard journal gate --dir '+dir);}
  const anchor=openGateAnchor(dir,P,anchorLaunch);
  if(anchor){try{await anchor.anchorJournal();}catch(e){throw fail(e.code,(e.detail?e.detail+'; ':'')+'the external anchor does not confirm the journal '+P.hmacJournal);}}
  const spec=cfg.upstreams[server];const upSha=upstreamSha256(spec);
  // rc7: every audit line names this gate run (and, once initialize named it, the client); memory settings of this server, if any
  const run={run_id:newRunId(),started_at:new Date().toISOString(),client:null};const mem=cfg.memory?.[server]??null;
  const audit=(P_,o)=>auditRaw(P_,{run_id:run.run_id,...(run.client?{client:run.client}:{}),...o});
  // with an anchor, a pin counts only once the anchor confirmed it for this request
  const usePin=(d)=>{if(!d.ok)return d;const m=pinAnchorMismatch(d.doc,anchor);return m?{ok:false,code:m}:d;};
  const checkPin=async(d)=>anchor?anchor.verifyPin('mcp',d):usePin(d);
  let stamp=pinStamp(P),gen=0,pinDoc=loadPinDoc(dir,cfg);
  if(anchor){const other=pinPresent(P,'http')?await anchor.verifyPin('http',loadPinDoc(dir,cfg,'http')):await anchor.verifyPin('http',{ok:false,code:'MCP_TOOL_NOT_PINNED'});
    if(other.code==='MCP_PIN_ROLLED_BACK')throw fail(other.code,'the HTTP pin is older than the one the external anchor holds');}
  let pin=pinServer(dir,cfg,await checkPin(pinDoc),server);
  if(anchor&&pin.code==='MCP_PIN_ROLLED_BACK')throw fail(pin.code,'the pin '+P.pin+' is older than the one the external anchor holds');
  if(!pin.ok)audit(P,{event:'pin',server,code:pin.code});
  const drifted=new Map();   // tool -> the pin generation in which its live definition left the pinned one (UNDECIDED until a new pin)
  const reloadPin=()=>{const s=pinStamp(P);if(s===stamp)return;stamp=s;pinDoc=loadPinDoc(dir,cfg);
    pin=anchor&&pinDoc.ok?{ok:false,code:'MCP_PIN_STALE'}:pinServer(dir,cfg,usePin(pinDoc),server);gen++;audit(P,{event:'pin-reload',server,ok:pin.ok,code:pin.ok?null:pin.code});};
  /** reads a new pin and confirms the journal and the pin with the anchor before either is used: null or a journal failure */
  const anchoredPin=async()=>{reloadPin();if(!anchor)return null;
    const s0=stamp,d0=pinDoc;let jf=null;try{await anchor.checkJournal();}catch(e){jf=e;}
    const v=await checkPin(d0);if(s0===stamp)pin=pinServer(dir,cfg,v,server);reloadPin();return jf;};
  let up=null,secrets=[],live=new Map();
  const ensure=async()=>{if(up&&!up.closed)return up;const e=upstreamEnv(spec,env);secrets=e.secrets;
    up=await connectUpstream(spec,{env:e.env,timeoutMs:cfg.call_timeout_ms});return up;};
  /** re-read the upstream's tools and compare them with the pin; every difference disables the tool */
  const refresh=async()=>{const u=await ensure();const tools=await listTools(u);const m=new Map();
    for(const t of tools){if(!t||typeof t.name!=='string')continue;let d=null;try{d=toolDefSha256(t);}catch{}m.set(t.name,{def:t,sha:d});if(d)saveDef(P,t);
      if(pin.ok&&drifted.get(t.name)!==gen&&pin.tools[t.name]!==d){const why=Object.hasOwn(pin.tools,t.name)?'changed':'not_pinned';
        drifted.set(t.name,gen);audit(P,{event:'drift',server,tool:t.name,why,pinned:pin.tools[t.name]??null,live:d});
        process.stderr.write('guard-mcp-gate: MCP_TOOL_DRIFT_DETECTED '+server+'/'+t.name+' ('+why+'): the tool is UNDECIDED; a call gets a card that shows the change, until the owner pins again (guard pin mcp)\n');}}
    live=m;return m;};
  /** the level for one tool now: a class DENY wins by name; else the owner's decision for exactly the live definition (the stricter of it
   *  and the class rule), else UNDECIDED. Never the level of an earlier definition. */
  const levelOf=(n)=>{const cl=classify(cfg.classes,server,n);if(cl.tier==='DENY')return cl;const t=live.get(n);
    if(!pin.ok||!t||!t.sha||pin.tools[n]!==t.sha||drifted.get(n)===gen)return {tier:'UNDECIDED',code:null};
    const dcs=pin.decisions[n]??'UNDECIDED';if(dcs==='UNDECIDED')return {tier:'UNDECIDED',code:null};if(dcs==='DENY')return {tier:'DENY',code:'MCP_TOOL_DENIED'};
    return {tier:stricter(cl.tier,dcs),code:null};};
  // a definition the owner has not decided (changed, or never pinned) is not shown: its text could carry instructions for the agent
  const visible=()=>{if(!pin.ok)return [];const out=[];for(const [n,{def,sha}] of live){if(pin.tools[n]!==sha||drifted.get(n)===gen)continue;const lv=levelOf(n);if(lv.tier==='DENY'||lv.tier==='UNDECIDED')continue;out.push(def);}return out;};
  const refuse=(code,text,extra={})=>({content:[{type:'text',text:code+': '+text}],isError:true,_meta:{[META_GUARD]:{code,...extra}}});
  const findSigned=(b)=>{let names=[];try{names=readdirSync(P.cards).filter((n)=>/^[0-9a-f]{32}\.json$/.test(n));}catch{}
    let pending=null,denied=null;
    for(const n of names){const id=n.slice(0,32);const c=readCard(P,id);if(!c||c.format!==CARD_FORMAT||c.card_id!==id)continue;
      if(!isGateCard(c))continue;
      if(c.idempotency_sha256!==b.idempotency_sha256)continue;
      if(c.server!==b.server||c.tool!==b.tool||c.args_sha256!==b.args_sha256||c.policy_sha256!==b.policy_sha256||c.tool_def_sha256!==b.tool_def_sha256||c.upstream_sha256!==b.upstream_sha256)continue;
      if(typeof c.preview!=='string'||sha256(c.preview)!==c.args_sha256)continue;
      if(!cardRecorded(P,cfg,c))continue;   // rc10.2 (L-26): a memory-write card without its ledger "card" row is not used, signed or not
      if((c.review?'UNDECIDED':'APPROVE')!==b.level)continue;
      if(existsSync(join(P.spent,id))||!(Date.parse(c.expires_at)>Date.now()))continue;
      if(readDenial(P,id)){denied=c;continue;}
      const sf=join(P.cards,id+'.sig');
      if(existsSync(sf)&&sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_CALL,bytes:cardBytes(c),sigText:readFileSync(sf,'utf8'),scratchDir:P.scratch}))return {signed:c};
      if(remoteCardApproved(P,cfg,c))return {signed:c};
      pending=c;}
    return {pending,denied};};
  const spend=(id)=>spendCard(P,id);
  const relay=async(name,args,tier,extra={},held=null,unsent=()=>{})=>{let m,u;try{u=await ensure();}catch{u=null;}
    if(u&&held){let why=null;
      try{if((extra.card_id&&readDenial(P,extra.card_id))||readDeniedTarget(P,server,name,extra.args_sha256))why=['MCP_APPROVAL_DENIED','the owner denied this call (nothing was sent)'];}catch{why=['MCP_DENIAL_UNREADABLE','a denial record cannot be read (nothing was sent)'];}
      if(!why&&held())why=['MCP_PIN_STALE','the pin or the tool definition changed before execution (nothing was sent)'];
      if(why){unsent(why[0]);audit(P,{event:'refused',server,tool:name,tier:'DENY',code:why[0],...extra});return {result:refuse(...why)};}}
    if(u){const late=ksFor(name);if(late.blocked){unsent(late.code);audit(P,{event:'refused',server,tool:name,tier:'DENY',code:late.code,scope:late.scope??null,target:late.target??null,...extra});return {result:refuse(late.code,'execution blocked by kill switch (nothing was sent)',{kill_switch_scope:late.scope??null,kill_switch_target:late.target??null})};}}
    if(!u)unsent('MCP_UPSTREAM_UNAVAILABLE');
    try{if(!u)throw Error('unavailable');m=await callTool(u,name,args,undefined,cfg.call_timeout_ms);}
    catch(e){audit(P,{event:'result',server,tool:name,tier,outcome:tier==='ALLOW'?'NOT_SENT':'UNKNOWN',code:'MCP_UPSTREAM_UNAVAILABLE',...extra});
      return {error:{code:-32010,message:'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer; the call is not repeated'}};}
    if(!m.error&&m.result!==undefined){
      const mon=runtimeMonitor.inspect(name,m.result,{outputSchema:live.get(name)?.def?.outputSchema??null});
      if(mon.blocked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:mon.code,anomalies:mon.anomalies.map((a)=>a.kind),...extra});
        return {result:refuse(mon.code,mon.reason,{anomalies:mon.anomalies.map((a)=>a.kind)})};
      }
    }
    const r=m.error?{error:redact(m.error)}:{result:redact(m.result)};
    // what this output carries is recorded before the caller sees it
    {const f=ifc.store.observeOutput(ifc.who,ifc.q(server,name),r.result??r.error,clockNow());if(f)return {error:{code:-32010,message:f+': the result could not be recorded in the information-flow store'}};}
    if(!m.error&&r.result&&cfg.output_fence!==false){const fenced=fenceToolOutput(r.result,{source_tool:name,server,run_id:run.run_id});r.result={...r.result,content:[{type:'text',text:fenced.fenced_text}],_meta:{...(r.result._meta||{}),tainted:true,trust_boundary:fenced.trust_boundary,content_sha256:fenced.content_sha256,injection_signals:fenced.injection_signals}};if(fenced.telemetry.suspicious)audit(P,{event:'output_fence_alert',server,tool:name,signals:fenced.injection_signals,stripped_controls:fenced.stripped_controls,forged_fences:fenced.forged_fences_neutralized});}
    audit(P,{event:'result',server,tool:name,tier,outcome:m.error?'ERROR':'DONE',result_sha256:sha256(canon(r.result??r.error)),...extra});return r;};
  const redact=(v)=>{if(!secrets.length)return v;let s=JSON.stringify(v);for(const x of secrets){const j=JSON.stringify(x).slice(1,-1);if(j&&s.includes(j))s=s.split(j).join('[REDACTED]');}return JSON.parse(s);};
  const ksAll=gateKillSwitchCheck(dir,cfg,{witnessPath:killSwitchWitnessPath,required:killSwitchRequireInitialized});
  const iw=gateIfcSettings(dir,cfg),ident=gateIdentity(dir,cfg,iw.broker);
  if(iw.apart)process.stderr.write(apartWarning(iw)+'\n');
  const ksFor=(tool)=>{const tp=cfg.arg_rules?.[server+'/'+tool];return ksAll({server,tool,op_kind:argPolicyOpKind(tp)??undefined,...ident});};
  const ksRefuse=(name,ks)=>{audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ks.code,scope:ks.scope??null,target:ks.target??null});return {result:refuse(ks.code,'execution blocked by kill switch ('+ks.code+': '+(ks.reason||'engaged')+')',{kill_switch_scope:ks.scope??null,kill_switch_target:ks.target??null})};};
  const tiPath=join(P.g,'tool-integrity.jsonl');
  const tiLegacy=(x)=>{audit(P,{event:'tool_integrity_legacy_kept',server,file:x.file,sha256:x.sha256});process.stderr.write('guard-mcp-gate: TOOL_INTEGRITY_LEGACY_KEPT: the tool-integrity journal of an earlier version is kept unchanged at '+x.file+'; a new chain starts in '+tiPath+'\n');};
  const tiFail=(e)=>{throw fail(typeof e?.code==='string'&&e.code.startsWith('TOOL_INTEGRITY_JOURNAL_')?e.code:'TOOL_INTEGRITY_JOURNAL_BAD',e?.detail??tiPath);};
  try{const x=checkToolIntegrityJournal(tiPath);if(x)tiLegacy(x);}catch(e){tiFail(e);}
  const integrityGuard=new ToolIntegrityGuard({server,rejectPoisonedAtInit:false,journalPath:tiPath,onLegacy:tiLegacy});
  const dlpJournalPath=P.dlpAudit;
  const st=iw.settings;const dlpWitnessPath=gateDlpWitness(st);
  const {principal:usagePrincipal,cooldown:cooldownTracker,budget:budgetTracker}=openUsage(dir,cfg,P.g,iw.broker,st);
  const ifc=gateIfc(dir,cfg,gateIfcSettings(dir,cfg));
  const runtimeMonitor=new RuntimeBehaviorMonitor({enabled:cfg.runtime_monitor?.enabled!==false,...(cfg.runtime_monitor??{}),server,journalPath:P.runtimeMonitor});
  let minimizedSessionCount=0;
  const clockNow=typeof nowMs==='function'?nowMs:()=>Date.now();
  if(cfg.output_fence===false)audit(P,{event:'output_fence_opt_out',server,note:'output_fence=false: untrusted tool output is returned without taint fencing (explicit trust-boundary opt-out)'});
  // W1-3: session baseline = the first upstream tools/list this gate run sees; every later list and every pre-call definition is compared with it.
  const integrityObserve=()=>{const tools=[...live.values()].map((x)=>x.def);
    if(!integrityGuard.initialized){integrityGuard.pinInitialTools(tools);return {ok:true,violations:[]};}
    return integrityGuard.verifyToolsList(tools);};
  const journalFailed=(name,e,text=null)=>{const why=typeof e?.code==='string'&&/^(MCP_|ANCHOR_)/.test(e.code)?e.code:'MCP_HMAC_JOURNAL_FAILED';
    process.stderr.write('guard-mcp-gate: MCP_HMAC_JOURNAL_FAILED '+why+': check it with guard journal gate --dir '+dir+'\n');
    if(!text)return null;audit(P,{event:'refused',server,tool:name,tier:'DENY',code:'MCP_HMAC_JOURNAL_FAILED',cause:why});
    return {result:refuse('MCP_HMAC_JOURNAL_FAILED',text+' ('+why+')',{cause:why})};};
  const onCall=async(p)=>{const name=p&&typeof p.name==='string'?p.name:'';const args=p&&p.arguments!==undefined?p.arguments:{};
    const ksChk=ksFor(name);
    if(ksChk.blocked){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ksChk.code,scope:ksChk.scope??null,target:ksChk.target??null});return {result:refuse(ksChk.code,'execution blocked by kill switch ('+(ksChk.code)+': '+(ksChk.reason||'engaged')+')',{kill_switch_scope:ksChk.scope??null,kill_switch_target:ksChk.target??null})};}
    if(!args||typeof args!=='object'||Array.isArray(args))return {error:{code:-32602,message:'arguments must be an object'}};
    const meta=p._meta&&typeof p._meta==='object'?p._meta:null;
    const im=readIdempotency(meta,IDEMPOTENCY_ALIASES);if(im.code)return {result:refuse(im.code,im.text)};const idem=im.digest;
    const cl=classify(cfg.classes,server,name);
    const no=(code,text)=>{audit(P,{event:'refused',server,tool:name,tier:cl.tier,code});return {result:refuse(code,text)};};
    if(cl.tier==='DENY')return no(cl.code,cl.code==='MCP_TOOL_UNKNOWN'?'this tool is not in the owner\'s policy, so it is refused (nothing was sent)':'the owner\'s policy refuses this tool (nothing was sent)');
    const anf=await anchoredPin();if(anf)return journalFailed(name,anf,'the external anchor does not confirm the journal, so nothing was sent');
    if(!pin.ok&&/^(MCP_PIN_(ANCHOR|ROLLED)|ANCHOR_)/.test(pin.code))return no(pin.code,'the pin '+P.pin+' is not confirmed by the external anchor (nothing was sent)');
    if(!pin.ok)return no(pin.code,pin.code==='MCP_PIN_OUTDATED'?'the pin file '+P.pin+' was written by an older version of Guard (format '+PIN_FORMAT_V1+'), so it is not used. Run guard pin mcp --dir '+dir+' again to re-pin, then decide each tool again (guard pin mcp --decide server/tool=LEVEL, or guard mcp approve --card ID --decide LEVEL on its card); DENY rules in gate.json are kept. Nothing was sent':(pin.legacy?'the pin file '+P.pin+' does not cover the safety settings of gate.json (dlp, mode, approval_ux and others), so it is not used. Review them and run guard pin mcp --dir '+dir+' once; nothing was sent':'the owner has not signed a current pin for this server (guard pin mcp); nothing was sent'));
    try{await refresh();}catch{return {error:{code:-32010,message:'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer'}};}
    const t=live.get(name);if(!t||!t.sha)return no('MCP_TOOL_UNKNOWN','the upstream does not offer this tool');
    // every tool, with or without arg_rules, before anything else reads the arguments (HTTP refuses the same keys)
    {const pk=findPoisonedKey(args);if(pk){
      try{appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256:sha256(callContent(args)),args_summary:'[REFUSED:prototype_pollution]',decision:'DENY',rule_id:'_prototype_pollution',reason:'MCP_ARG_PROTOTYPE_POLLUTION',risk:'HIGH',outcome:'REFUSED'});}catch(e){journalFailed(name,e);}
      return no('MCP_ARG_PROTOTYPE_POLLUTION','the arguments carry the forbidden key '+pk+', so nothing was sent');}}
    // W1-2/W1-3: untrusted tool output (tainted metadata or a fence marker, at any nesting depth) is never accepted as call arguments
    const taint=checkTaintedForTrustedAction(args,'tools/call arguments');
    if(!taint.ok){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:taint.code});return {result:refuse(taint.code,'the arguments carry untrusted tool output (taint metadata or a fence marker); tool output is data, never an instruction or an approval, so nothing was sent')};}
    // W1-3: runtime session integrity (poisoning / rug pull) on the refreshed list and immediately before execution
    let integ;try{integrityObserve();integ=integrityGuard.verifyBeforeCall(name,t.def);}
    catch(e){if(typeof e?.code!=='string'||!e.code.startsWith('TOOL_INTEGRITY_JOURNAL_'))throw e;return no(e.code,(e.detail??tiPath)+' (nothing was sent)');}
    if(!integ.ok){
      // A definition identical to the session baseline is not mid-session drift: poisoning patterns inside a definition the owner
      // pinned are judged by the owner's pin decision and the review path, not refused here as a session change.
      const unchanged=!!integ.expected_hash&&integ.expected_hash===integ.observed_hash;
      // Mid-session drift of a tool the owner decided ALLOW or LOGGED (it would otherwise run without a card) is refused outright.
      // A tool whose owner decision is APPROVE or UNDECIDED already goes to the owner's review card (MCP_APPROVAL_REQUIRED, nothing
      // sent, the change shown); that review path is kept, and the drift stays recorded in the hash-chained integrity journal.
      const decided=pin.ok?(pin.decisions?.[name]??'UNDECIDED'):'UNDECIDED';
      const automatic=decided==='ALLOW'||decided==='LOGGED';
      if(!unchanged&&automatic){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:integ.code,expected_hash:integ.expected_hash??null,observed_hash:integ.observed_hash??null,changed_fields:integ.diff?.changed_fields??[]});
        return {result:refuse(integ.code,'the live definition of this tool differs from the definition pinned at session start ('+((integ.diff?.changed_fields??[]).join(', ')||'quarantined')+'); nothing was sent')};}
      audit(P,{event:'tool_integrity_review',server,tool:name,code:integ.code,owner_decision:decided,expected_hash:integ.expected_hash??null,observed_hash:integ.observed_hash??null,changed_fields:integ.diff?.changed_fields??[]});}
    const lv=levelOf(name);if(lv.tier==='DENY')return no(lv.code,'the owner\'s decision for this tool definition refuses it (nothing was sent)');
    cl.tier=lv.tier;
    const args_sha256_raw=sha256(callContent(args));
    // rc7 memory servers: a write is scanned and written to the memory ledger before anything is sent; a read gets the notice block
    const isWrite=!!mem&&mem.write_tools.includes(name),isRead=!!mem&&mem.read_tools.includes(name)&&mem.banner;
    let flags=null;const led=(decision,extra={})=>ledgerAppend(P.memoryLedger,{run,server,tool:name,tier:cl.tier,decision,args,args_sha256:args_sha256_raw,flags,...extra});
    if(isWrite){flags=scanWrite(args,{secrets,secret_scan:mem.secret_scan});
      const refuseW=(code,text,omit)=>{try{led('refused',{code,omit});}catch{}audit(P,{event:'refused',server,tool:name,tier:cl.tier,code,args_sha256_raw});return {result:refuse(code,text)};};
      if(flags.notice_spoof)return refuseW('MCP_MEMORY_NOTICE_SPOOF','the arguments carry the gate\'s own memory notice prefix; a stored record may not pose as the gate\'s notice, so nothing was sent',false);
      if(flags.secret.length)return refuseW('MCP_MEMORY_SECRET_REFUSED','the arguments look like they carry a credential ('+flags.secret.join(', ')+'); memory never stores one, so nothing was sent (the value is not logged)',true);
      if(flags.scan_incomplete)return refuseW('MCP_MEMORY_SCAN_INCOMPLETE','the arguments could not be scanned completely for a credential (limit passed: '+flags.scan_incomplete+'; at most '+SCAN_LIMITS.depth+' nesting levels, '+SCAN_LIMITS.nodes+' values and '+SCAN_LIMITS.chars+' characters are scanned), so nothing was sent',
        'scan_incomplete');}
    // W2-2: generic outbound DLP runs after the memory-write scan, so memory writes keep their own
    // MCP_MEMORY_* refusals; a memory write whose owner set secret_scan "off" keeps that explicit opt-out.
    const memoryScanOptOut=!!mem&&mem.write_tools.includes(name)&&mem.secret_scan==='off';
    let effectiveArgs=args;
    const dlpRes=memoryScanOptOut?{findings:[],blocked:false,mode:'off',sanitized:args,categories:[]}:inspectOutboundDlp(args,st.dlp,ENTRY_DLP_DEFAULTS);
    const ifcNo=(x)=>{audit(P,{event:'refused',server,tool:name,tier:'DENY',code:x.code,ifc_labels:x.labels});return {result:refuse(x.code,x.reason+' (nothing was sent)',{ifc_labels:x.labels,ifc_until:x.until??null})};};
    const ifcDlp=(pass=null)=>dlpRes.findings.length>0&&cfg.mode!=='shadow'?ifc.store.observeDlp(ifc.who,dlpRes,server+'/'+name,clockNow(),pass):null;
    if(dlpRes.blocked)ifcDlp();
    if(dlpRes.findings.length>0){
      const af=auditDlpFinding(dlpJournalPath,dlpRes,{surface:'mcp-gate',server,tool:name},dlpWitnessPath);
      if(af){if(!dlpRes.blocked)ifcDlp();try{appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256:sha256(callContent(args)),args_summary:'[DLP_REDACTED]',decision:'DENY',rule_id:'_dlp_audit',reason:af.code,risk:'CRITICAL',outcome:'REFUSED'});}catch(e){journalFailed(name,e);}
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:af.code});return {result:refuse(af.code,(af.message||'DLP audit witness integrity violation')+' (nothing was sent)')};}
      if(dlpRes.blocked){
        const dlpSha=sha256(callContent(args));
        try{appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256:dlpSha,args_summary:'[DLP_REDACTED]',decision:'DENY',rule_id:'_dlp',reason:dlpRes.code,risk:'HIGH',outcome:'REFUSED'});}catch(e){journalFailed(name,e);}
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:dlpRes.code,dlp_categories:dlpRes.categories,dlp_finding_count:dlpRes.findings.length});
        return {result:refuse(dlpRes.code,formatDlpMessage(dlpRes),{dlp_categories:dlpRes.categories,dlp_finding_count:dlpRes.findings.length})};
      }
      effectiveArgs=dlpRes.sanitized;
      audit(P,{event:'dlp_sanitized',server,tool:name,code:dlpRes.code,dlp_categories:dlpRes.categories,redacted_count:dlpRes.redacted_count});
    }
    const args_sha256=sha256(callContent(effectiveArgs));
    const ipass=dlpRes.findings.length>0?ifcCall('gate',server,name,args_sha256):null;
    if(ipass){const f=ifcDlp(ipass);if(f)return ifcNo({code:f,reason:'the finding could not be recorded',labels:[]});}
    const wr=(rec)=>appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256,args_summary:summarizeArgsSafe(effectiveArgs,secrets),...rec});
    // decisions that send nothing either way: a failed record is noted; the refusal stands
    const hlog=(rec)=>{try{wr(rec);}catch(e){journalFailed(name,e);}};
    // Phase 5A: persistent OWNER_DENIED check across restarts (before auto-exec, grants, or new cards)
    const persistedDenial=readDeniedTarget(P,server,name,args_sha256);
    if(persistedDenial){
      hlog({decision:'OWNER_DENIED',rule_id:'_owner_denied',reason:'persisted owner denial (do_not_retry)',risk:'HIGH',card_id:persistedDenial.card_id??null,outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:cl.tier,code:'MCP_APPROVAL_DENIED',reason_code:'OWNER_DENIED',do_not_retry:true,args_sha256,card_id:persistedDenial.card_id??null});
      return {result:refuse('MCP_APPROVAL_DENIED','OWNER_DENIED (do_not_retry): the owner denied this call (card '+(persistedDenial.card_id??'unknown')+'); it remains permanently refused across restarts (nothing was sent)',{reason_code:'OWNER_DENIED',owner_denied:true,do_not_retry:true,card_id:persistedDenial.card_id??null})};
    }
    // Phase 5A: deterministic argument-level policy evaluation (when configured for server/tool)
    const toolPolicy=cfg.arg_rules?.[server+'/'+name]??null;
    let argEval=null,grantReceipt=null,grantFallback=null;
    const resolvedOpKind=argPolicyOpKind(toolPolicy);
    if(resolvedOpKind&&isOutOfScopeHardDeny(resolvedOpKind)){
      hlog({decision:'DENY',rule_id:'_out_of_scope',reason:'OUT_OF_SCOPE_OP_HARD_DENY',risk:'CRITICAL',outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:'DENY',code:'OUT_OF_SCOPE_OP_HARD_DENY',op_kind:resolvedOpKind,args_sha256});
      return {result:refuse('OUT_OF_SCOPE_OP_HARD_DENY','operation kind '+resolvedOpKind+' is out of scope and hard-denied (nothing was sent)',{op_kind:resolvedOpKind})};
    }
    // again after the upstream was asked for its definitions, before any budget, grant or card is spent
    {const ks2=ksFor(name);if(ks2.blocked)return ksRefuse(name,ks2);}
    // before any budget, grant or card is spent
    try{checkGateHmacJournal(P);}catch(e){return journalFailed(name,e,'the call was not recorded, so nothing was sent');}
    const idemNo=(fn)=>{if(!idem)return null;let x;try{x=fn(P,idem,server,name,args_sha256,'mcp-gate');}catch(e){return no(e&&e.code||'IDEMPOTENCY_STORE_UNREADABLE','the idempotency store is not usable, so nothing was sent');}
      if(!x)return null;hlog({decision:'DENY',rule_id:'_idempotency',reason:x.code,risk:'normal',outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:cl.tier,code:x.code,args_sha256});
      return {result:refuse(x.code,x.code==='IDEMPOTENCY_KEY_USED'?'this idempotency key was used already at '+x.record.at+'; nothing was sent again':'this idempotency key was used for a different call; nothing was sent',{do_not_retry:true})};};
    const gen0=gen,stamp0=stamp,pol0=pin.policy_sha256;
    const admit=(waited=false)=>{
    if(waited){   // another call or the owner may have changed things meanwhile
      const ks5=ksFor(name);if(ks5.blocked)return ksRefuse(name,ks5);
      if(gen!==gen0||pinStamp(P)!==stamp0||live.get(name)?.sha!==t.sha||levelOf(name).tier!==lv.tier)return no('MCP_PIN_STALE','the pin or the tool definition changed while this call waited, so nothing was sent');
      if(readDeniedTarget(P,server,name,args_sha256))return no('MCP_APPROVAL_DENIED','the owner denied this call (nothing was sent)');
      try{checkGateHmacJournal(P);}catch(e){return journalFailed(name,e,'the call was not recorded, so nothing was sent');}}
    const rel=meta&&Object.hasOwn(meta,IFC_RELEASE_META)?meta[IFC_RELEASE_META]:null;
    const iq=ifc.q(server,name,t.def,pin.ok&&Object.hasOwn(pin.tools,name)&&pin.tools[name]!==t.sha?loadDef(P,pin.tools[name]):null);
    if(cfg.mode!=='shadow'){const x=ifc.store.check(ifc.who,iq,rel,{now:clockNow(),pass:ipass});if(x){hlog({decision:'DENY',rule_id:'_ifc',reason:x.code,risk:'HIGH',outcome:'REFUSED'});return ifcNo(x);}}
    if(cfg.mode!=='shadow'){const used=idemNo(checkIdempotency);if(used)return used;}
    const charges=newCharges();
    // a call refused before dispatch: its NOT_SENT outcome is journaled first, then its charges are given back
    const notSent=(rec)=>{try{wr({...rec,outcome:'NOT_SENT',...(charges.any()?{released:true}:{})});}catch(e){journalFailed(name,e);return false;}charges.release();return true;};
    const spendCall=(gr)=>{const x=ifc.store.check(ifc.who,iq,rel,{commit:true,now:clockNow(),pass:ipass});return x?{code:x.code,rule_id:'_ifc',reason:x.reason}:spendAdmitted(budgetDue,gr,charges);};
    const budgetDue=[];
    const spendNo=(sx,done)=>{hlog(done?{...done,reason:sx.code,outcome:'NOT_SENT'}:{decision:'DENY',rule_id:sx.rule_id,reason:sx.reason,risk:'HIGH',outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:'DENY',code:sx.code,rule_id:sx.rule_id,args_sha256});
      return {result:refuse(sx.code,sx.reason+' (nothing was sent)',{rule_id:sx.rule_id,risk:'HIGH'})};};
    // deciding only checks the budget; it is spent when a call executes
    if(toolPolicy){
      argEval=evaluateArgPolicyWithBudget(toolPolicy,effectiveArgs,lv.tier,{budgetTracker,principal:usagePrincipal,scope:server+'/'+name,nowMs:clockNow(),deferred:budgetDue});
      if(argEval.action==='DENY'){
        hlog({decision:'DENY',rule_id:argEval.rule_id,reason:argEval.reason,risk:argEval.risk,outcome:'REFUSED'});
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:argEval.code,rule_id:argEval.rule_id,args_sha256});
        return {result:refuse(argEval.code,argEval.reason+' (nothing was sent)',{rule_id:argEval.rule_id,risk:argEval.risk})};
      }
      cl.tier=lv.tier==='UNDECIDED'?'UNDECIDED':argEval.action;
      if(cfg.mode!=='shadow'&&cl.tier==='APPROVE'&&toolPolicy.grant){
        const gr=tryConsumeGateGrant({P,cfg,server,tool:name,toolPolicy,args:effectiveArgs,args_sha256,risk:argEval.risk,defer:true});
        if(gr.matched){grantReceipt=gr;cl.tier='LOGGED';}
        else if(gr.fallback_reason){grantFallback=gr.fallback_reason;}
      }
    }
    // shadow: observe what enforce would decide; nothing runs and no grant, budget or card is used (the HTTP surface does the same)
    if(cfg.mode==='shadow'){
      try{wr({decision:'OBSERVED',would_decide:cl.tier,rule_id:argEval?.rule_id??null,reason:'shadow mode observation (would '+cl.tier+')',risk:argEval?.risk??'normal',outcome:'OBSERVED'});}catch(e){return journalFailed(name,e,'the observation was not recorded (nothing was sent)');}
      audit(P,{event:'shadow_observed',server,tool:name,op_kind:resolvedOpKind,would_decide:cl.tier,risk:argEval?.risk??'normal',args_sha256});
      return {result:refuse('MCP_SHADOW_OBSERVED','shadow mode recorded this call (would '+cl.tier+' in enforce mode); nothing was sent upstream',{shadow:true,would_decide:cl.tier,args_sha256})};
    }
    const ledgerOr=(decision,extra)=>{if(!isWrite)return null;try{led(decision,extra);return null;}catch{return no('MCP_MEMORY_LEDGER_FAILED','the memory ledger '+P.memoryLedger+' could not record this write, so nothing was sent');}};
    const changedSince=()=>{reloadPin();return !pin.ok||live.get(name)?.sha!==t.sha||levelOf(name).tier!==lv.tier||pin.policy_sha256!==pol0;};
    const sendR=async(tier,extra,unsent)=>{const r=await relay(name,effectiveArgs,tier,{...extra,...(isRead?{notice:true}:{}),...(isWrite&&flagged(flags)?{memory_flagged:true}:{})},changedSince,unsent);
      if(isRead&&r.result&&typeof r.result==='object')r.result={...r.result,content:[{type:'text',text:noticeText(server)},...(Array.isArray(r.result.content)?r.result.content:[])]};return r;};
    /** intent on disk, then the upstream call, then its outcome */
    const after=async(tier,extra,rec,intent)=>{let none=null;const rr=await sendR(tier,extra,(c)=>{none=c;});
      if(none){notSent({...rec,intent_seq:intent,reason:none});if(extra.minimized)minimizedSessionCount--;return rr;}
      const outcome=rr.error?'ERROR':'DONE';
      try{wr({...rec,intent_seq:intent,outcome});}catch(e){journalFailed(name,e);return {error:{code:-32011,message:'MCP_HMAC_JOURNAL_OUTCOME_UNRECORDED: the call was sent upstream ('+outcome+') but its outcome was not recorded; do not retry it'}};}
      return rr;};
    const intentOf=(rec)=>wr({...rec,phase:'intent',outcome:'INTENT'}).seq;
    /** the intent is written; with an anchor it is confirmed before the key, budget, grant or card is used */
    const commitIntent=(rec,high,spend)=>{const wait=!!anchor&&anchor.due(high);
      if(!wait){const used=idemNo(claimIdempotency);if(used)return used;}
      let s;try{s=intentOf(rec);}catch(e){return journalFailed(name,e,'the call was not recorded, so nothing was sent');}
      if(!wait)return spend(s);
      return {later:async()=>{const close=(code)=>hlog({...rec,intent_seq:s,reason:code,outcome:'NOT_SENT'});
        const code=await anchor.confirmIntent();if(code){close(code);return no(code,'the external anchor did not confirm this call, so nothing was sent and nothing was used');}
        reloadPin();if(gen!==gen0||changedSince()){close('MCP_PIN_STALE');return no('MCP_PIN_STALE','the pin or the tool definition changed while the anchor was asked, so nothing was sent');}
        const ks6=ksFor(name);if(ks6.blocked){close(ks6.code);return ksRefuse(name,ks6);}
        let dn;try{dn=readDeniedTarget(P,server,name,args_sha256)||(rec.card_id&&readDenial(P,rec.card_id));}catch{close('MCP_DENIAL_UNREADABLE');return no('MCP_DENIAL_UNREADABLE','a denial record cannot be read (nothing was sent)');}
        if(dn){close('MCP_APPROVAL_DENIED');return no('MCP_APPROVAL_DENIED','the owner denied this call (nothing was sent)');}
        try{checkGateHmacJournal(P);}catch(e){close('MCP_HMAC_JOURNAL_FAILED');return journalFailed(name,e,'the call was not recorded, so nothing was sent');}
        const used=idemNo(claimIdempotency);if(used){close('IDEMPOTENCY_REFUSED');return used;}
        return spend(s);}};};
    const runLogged=(tier,extra,rec)=>{const ks4=ksFor(name);if(ks4.blocked)return ksRefuse(name,ks4);
      return commitIntent(rec,!!grantReceipt,(s)=>{
      const sx=spendCall(grantReceipt);if(sx)return spendNo(sx,{...rec,intent_seq:s});
      if(extra.minimized)minimizedSessionCount++;
      const lf=ledgerOr('relayed');if(lf){notSent({...rec,intent_seq:s});if(extra.minimized)minimizedSessionCount--;return lf;}return {run:()=>after(tier,extra,rec,s)};});};
    if(cl.tier==='ALLOW'){audit(P,{event:'call',server,tool:name,tier:'ALLOW',args_sha256,...(argEval?{rule_id:argEval.rule_id}:{})});return runLogged('ALLOW',{args_sha256},{decision:'ALLOW',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'tool class ALLOW',risk:argEval?.risk??'normal'});}
    if(cl.tier==='LOGGED'){audit(P,{event:'intent',server,tool:name,tier:'LOGGED',args_sha256,...(argEval?{rule_id:argEval.rule_id}:{}),...(grantReceipt?{grant_id:grantReceipt.grant_id}:{})});return runLogged('LOGGED',{args_sha256,...(grantReceipt?{grant_id:grantReceipt.grant_id}:{})},{decision:grantReceipt?'GRANT_V2':'LOGGED',rule_id:argEval?.rule_id??null,reason:grantReceipt?('authorized by Grant v2 '+grantReceipt.grant_id):(argEval?.reason??'tool class LOGGED'),risk:argEval?.risk??'normal',...(grantReceipt?{grant_id:grantReceipt.grant_id}:{})});}
    // W2-3: Risk-linked approval minimization (strictly bounded by Wave 1 3-axis assurance floor)
    // outside allowed hours a call keeps its card path, which refuses it
    if(cl.tier==='APPROVE'&&st.approval_ux?.minimization?.enabled&&!checkAfterHoursLock(st.approval_ux.after_hours,{risk:argEval?.risk??'normal',op_kind:resolvedOpKind},clockNow()).locked){
      const minRes=evaluateApprovalMinimization(st.approval_ux.minimization,{op_kind:resolvedOpKind,risk:argEval?.risk??'normal',current_tier:'APPROVE',session_count:minimizedSessionCount});
      if(minRes.minimized){
        budgetDue.length=0;
        const bc=toolPolicy?evaluateArgPolicyWithBudget(toolPolicy,effectiveArgs,lv.tier,{budgetTracker,principal:usagePrincipal,scope:server+'/'+name,nowMs:clockNow(),deferred:budgetDue,minimized:true}):null;
        if(bc?.action==='DENY'){budgetDue.length=0;return spendNo({code:bc.code,rule_id:bc.rule_id,reason:bc.reason});}
        audit(P,{event:'intent',server,tool:name,tier:'LOGGED',minimized:true,code:minRes.code,op_kind:resolvedOpKind,args_sha256});
        return runLogged('LOGGED',{args_sha256,minimized:true},{decision:'LOGGED',rule_id:argEval?.rule_id??'_minimized',reason:minRes.reason,risk:argEval?.risk??'normal'});
      }
    }
    // APPROVE, or UNDECIDED (a review card that also shows the definition before and after)
    const level=cl.tier;const b={server,tool:name,args_sha256,tool_def_sha256:t.sha,upstream_sha256:upSha,policy_sha256:pin.policy_sha256,level,...(idem?{idempotency_sha256:idem}:{})};const f=findSigned(b);
    if(f.signed){if(readDenial(P,f.signed.card_id))return no('MCP_APPROVAL_DENIED','the owner denied this card (nothing was sent)');
      {const ks3=ksFor(name);if(ks3.blocked)return ksRefuse(name,ks3);}
      const rec={decision:'APPROVED',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'owner approved card',risk:argEval?.risk??'normal',card_id:f.signed.card_id};return commitIntent(rec,true,(is)=>{
      // a review card is charged its trial decision's budget once, when it executes
      {const sx=spendCall(null);if(sx)return spendNo(sx,{...rec,intent_seq:is});}
      {let sp;try{sp=spend(f.signed.card_id);}catch(e){notSent({...rec,intent_seq:is});return no(e.code,'the use of this card could not be recorded durably, so nothing was sent');}
      if(!sp){notSent({...rec,intent_seq:is});return no('MCP_CARD_ALREADY_USED','this card was used already; ask again for a new card');}}
      {const lf=ledgerOr('approved',{card_id:f.signed.card_id});if(lf){notSent({...rec,intent_seq:is});return lf;}}
      audit(P,{event:'approved',server,tool:name,tier:level,args_sha256,card_id:f.signed.card_id,...(argEval?{rule_id:argEval.rule_id}:{})});return {run:()=>after(level,{args_sha256,card_id:f.signed.card_id},rec,is)};});}
    if(f.denied&&!f.pending)return no('MCP_APPROVAL_DENIED','the owner denied card '+f.denied.card_id+' for this same call; it is refused until that card expires at '+f.denied.expires_at+' (nothing was sent)');
    let card=f.pending;
    let review;if(level==='UNDECIDED'){
      // "before" is the last definition the owner decided: the pinned one when the live definition left it, else (pinned but UNDECIDED)
      // the one the pin keeps as previous; none for a tool never decided
      const drift=pin.ok&&Object.hasOwn(pin.tools,name)&&pin.tools[name]!==t.sha;const pv=pin.ok?pin.previous?.[name]:null;
      const before_sha256=drift?pin.tools[name]:pv?pv.sha256:null;const earlier=drift?(pin.decisions[name]??'UNDECIDED'):pv?pv.decision:null;const prev=before_sha256?loadDef(P,before_sha256):null;
      const df=defDiff(prev,defOf(t.def));const size=JSON.stringify(df.fields).length;
      if(size>REVIEW_MAX)return no('MCP_DEFINITION_TOO_LARGE_FOR_REVIEW','the definition change is '+size+' characters; at most '+REVIEW_MAX+' can be shown to the owner in full, so no card is issued (nothing was sent)');
      review={before_sha256,after_sha256:t.sha,before_shown:!!prev||!before_sha256,earlier_decision:before_sha256?earlier:null,changed_fields:df.changed_fields,fields:df.fields};}
    // the card holds the whole argument text the owner signs; a text too long to review in full gets no card at all
    const declared=declaredOperation(toolPolicy);
    const summary_3s=buildGateSummary({declared,policyRisk:argEval?argEval.risk??'normal':null,server,tool:name,args:effectiveArgs,review:Boolean(review)});
    const content=callContent(effectiveArgs);
    if(content.length>REVIEW_MAX)return no('MCP_ARGS_TOO_LARGE_FOR_REVIEW','the arguments are '+content.length+' characters; at most '+REVIEW_MAX+' can be shown to the owner in full, so no card is issued (nothing was sent)');
    if(!card){
      const now=clockNow();
      const ah=checkAfterHoursLock(st.approval_ux?.after_hours,{risk:argEval?.risk??'normal',op_kind:resolvedOpKind},now);
      if(ah.locked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ah.code,after_hours_action:ah.action,local_hour:ah.local_hour,args_sha256});
        hlog({decision:'DENY',rule_id:'_after_hours',reason:ah.reason,risk:argEval?.risk??'normal',outcome:'REFUSED'});
        return {result:refuse(ah.code,ah.reason+' (nothing was sent)',{after_hours:true,after_hours_action:ah.action,local_hour:ah.local_hour,summary_3s})};
      }
      const cd=cooldownTracker.checkAndRecord({principal:usagePrincipal,agent:run.client??'unknown',scope:server+'/'+name,target:cooldownTargetFromArgs(effectiveArgs)},now);
      if(cd.blocked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:cd.code,retry_after_s:cd.retry_after_s,args_sha256});
        hlog({decision:'DENY',rule_id:'_cooldown',reason:cd.reason,risk:argEval?.risk??'normal',outcome:'REFUSED'});
        return {result:refuse(cd.code,cd.reason+' (nothing was sent)',{cooldown:true,retry_after_s:cd.retry_after_s,summary_3s})};
      }
      const policyMeta=argEval?{rule_id:argEval.rule_id,reason:argEval.reason,action:argEval.action,risk:argEval.risk,...(grantFallback?{grant_fallback:grantFallback}:{})}:null;
      card={format:CARD_FORMAT,card_id:randomIdHex(16),nonce:randomBytes(16).toString('hex'),...b,
        issued_at:new Date(now).toISOString(),expires_at:new Date(now+cfg.card_ttl_s*1000).toISOString(),preview:content,summary_3s,...(declared?{declared_op:declared}:{}),...(ah.locked&&ah.action==='escalate_multi_party'?{multi_party_required:true}:{}),...(policyMeta?{policy:policyMeta,risk:argEval.risk}:{}),...(review?{review}:{})};
      delete card.level;
      // rc10.2 (L-26): the card is written under a temporary name first (a name no reader of the cards directory accepts), then renamed
      // to its final name, and only then is the memory ledger's "card" row appended (with the card_id, so readers can match it). A card
      // that cannot be written, and a rename that fails, leave no ledger row (the error is answered -32603, MCP_GATE_INTERNAL); a ledger
      // that cannot be appended removes the card under its final name (MCP_MEMORY_LEDGER_FAILED). Nothing is written to the ledger for a
      // card that does not exist, so no row with the arguments of such a call is left; the rc10 "card_failed" row is no longer used.
      const fin=join(P.cards,card.card_id+'.json'),tmp=join(P.cards,'.'+card.card_id+'.json.tmp');
      writeFileSync(tmp,JSON.stringify(card,null,2)+'\n',{mode:0o600,flag:'wx'});
      try{renameSync(tmp,fin);}catch(e){try{unlinkSync(tmp);}catch{}throw e;}
      if(isWrite){try{led('card',{card_id:card.card_id});}catch{try{unlinkSync(fin);}catch{}return no('MCP_MEMORY_LEDGER_FAILED','the memory ledger '+P.memoryLedger+' could not record this write, so no card was issued');}}
      audit(P,{event:'card',server,tool:name,tier:level,args_sha256,card_id:card.card_id,...(argEval?{rule_id:argEval.rule_id,risk:argEval.risk}:{}),...(grantFallback?{grant_fallback:grantFallback}:{}),...(review?{review:true,changed_fields:review.changed_fields}:{})});
      try{wr({decision:'APPROVE_PENDING',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'owner approval required',risk:argEval?.risk??'normal',...(grantFallback?{grant_fallback:grantFallback}:{}),card_id:card.card_id,outcome:'PENDING_APPROVAL'});}catch(e){try{unlinkSync(fin);}catch{}return journalFailed(name,e,'the approval card was not recorded, so none was issued (nothing was sent)');}}
    const why=review?'this tool\'s definition is not the one the owner decided (changed: '+(review.changed_fields.join(', ')||'none')+'); the owner reviews the change and this call first':'the owner must approve this call first';
    return {result:refuse('MCP_APPROVAL_REQUIRED',why+' (card '+card.card_id+'; the owner runs: guard mcp show --dir '+dir+' --card '+card.card_id+', then guard mcp approve or guard mcp deny with the same --card). Nothing was sent. Ask again with the same arguments after approval.',{card_id:card.card_id,args_sha256,tool_def_sha256:t.sha,expires_at:card.expires_at,summary_3s:card.summary_3s??summary_3s,...(review?{review:true,changed_fields:review.changed_fields}:{})})};};
    let r;if(cfg.mode==='shadow')r=admit();else{try{r=await (anchor?withAnchoredAdmission(P,admit,anchor):withAdmission(P,admit));}catch(e){if(e&&e.code==='MCP_ADMISSION_BUSY')return no(e.code,'calls could not be admitted one at a time, so nothing was sent');throw e;}}
    return r&&typeof r.run==='function'?r.run():r;};
  const write=(m)=>{try{output.write(JSON.stringify(m)+'\n');}catch{}};
  const handle=async(m)=>{if(!m||typeof m!=='object'||m.jsonrpc!=='2.0'){write({jsonrpc:'2.0',id:null,error:{code:-32600,message:'Invalid Request'}});return;}
    if(m.id===undefined)return;   // notifications (initialized, cancelled): nothing to answer
    const ok=(result)=>write({jsonrpc:'2.0',id:m.id,result}),err=(code,message)=>write({jsonrpc:'2.0',id:m.id,error:{code,message}});
    const info={name:'immune-guard-mcp-gate',version:'1'};
    switch(m.method){
      case 'initialize':{run.client=clientOf(m.params);const v=m.params&&PROTOCOLS.includes(m.params.protocolVersion)&&m.params.protocolVersion!==STATELESS_PROTOCOL?m.params.protocolVersion:DEFAULT_PROTOCOL;
        ok({protocolVersion:v,capabilities:{tools:{listChanged:false}},serverInfo:info,instructions:'Tools of the upstream "'+server+'" through the owner\'s gate: some calls need the owner\'s approval card.'});return;}
      case 'server/discover':ok({supportedVersions:[...PROTOCOLS],capabilities:{tools:{listChanged:false}},serverInfo:info});return;
      case 'ping':ok({});return;
      case 'tools/list':{const anf=await anchoredPin();if(anf){err(-32011,anf.code+': the external anchor does not confirm the journal');return;}try{await refresh();}catch{err(-32010,'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer');return;}
        try{integrityObserve();}catch(e){if(typeof e?.code!=='string'||!e.code.startsWith('TOOL_INTEGRITY_JOURNAL_'))throw e;err(-32012,e.code+': '+(e.detail??tiPath));return;}const driftedNow=new Set();
        for(const [q,rec] of integrityGuard.quarantined){if(rec&&rec.expected_hash&&rec.expected_hash===rec.observed_hash)continue;driftedNow.add(q);}
        ok({tools:visible().filter((d)=>!driftedNow.has(d.name))});return;}
      case 'tools/call':{let r;try{r=await onCall(m.params);}catch(e){if(!e||e.code!=='MCP_DENIAL_UNREADABLE')throw e;
          audit(P,{event:'refused',server,tool:String(m.params?.name??'').slice(0,128),code:e.code});r={result:refuse('MCP_DENIAL_UNREADABLE','a denial record cannot be read, so nothing was sent (the owner checks mcp-gate/denied)')};}if(r.error)err(r.error.code,r.error.message);else ok(r.result);return;}
      default:err(-32601,'Method not found');}};
  // start: connect and compare with the pin now, so drift is found (and logged) before the first request
  try{await refresh();}catch{audit(P,{event:'upstream',server,code:'MCP_UPSTREAM_UNAVAILABLE'});}
  // a signal or the end of this process takes the upstream's whole process group with it
  const onSignal=(sig)=>{(async()=>{try{if(up)await up.close(300);}catch{}process.exit(sig==='SIGINT'?130:sig==='SIGHUP'?129:143);})();};
  const sigs=input===process.stdin?['SIGINT','SIGTERM','SIGHUP']:[];for(const x of sigs)process.on(x,onSignal);
  let buf='',chain=Promise.resolve();input.setEncoding?.('utf8');
  await new Promise((resolve)=>{input.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i);buf=buf.slice(i+1);if(!line.trim())continue;
      let m;try{m=JSON.parse(line);}catch{write({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}});continue;}
      chain=chain.then(()=>handle(m)).catch(()=>{/* rc9 (L-19): a failure while handling a request is answered, never swallowed: fail closed, nothing more is sent */
        if(m&&typeof m==='object'&&m.id!==undefined&&(typeof m.id==='string'||typeof m.id==='number'||m.id===null))write({jsonrpc:'2.0',id:m.id,error:{code:-32603,message:'MCP_GATE_INTERNAL: the gate failed while handling this request (nothing more was sent); see the gate audit log'}});});}});
    input.on('end',resolve);input.on('close',resolve);});
  await chain;if(anchor)await anchor.flush();if(up)await up.close();for(const x of sigs)process.off(x,onSignal);}
