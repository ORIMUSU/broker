// common actuator: the common layer that runs inside the Broker (the process that holds the keys). Owns, for EVERY
// operation kind: the delegation check, the decision order, the owner card, the write-ahead journal (begin/end, fsync), the
// once-per-request_id rule, UNKNOWN hold / list / resolve, verify against the counterparty, and human denials that survive a
// restart. An actuator only supplies meta + resolveTarget / execute / verify (src/actuators/*.mjs).
//
// Answer (CommonResult): {verdict ADMITTED|DENIED|UNRESOLVED, outcome NOT_EXECUTED|DELIVERED|NOT_SENT|OBSERVED|UNKNOWN,
//   reason, reasons, request_id, attempt_ref, record_ref?, code?, duplicate?, verify?}
// UNRESOLVED only with a valid delegation and (no owner card yet | target not identified). UNRESOLVED never executes.
// Approved but result unknown = ADMITTED + UNKNOWN: kept in the journal (also across a restart: a begin without an end reads
// back as UNKNOWN), listed for the owner, never re-run, the same body is held while it is UNKNOWN. verify() MATCH resolves an
// UNKNOWN as delivered (with the evidence in the journal); no counterparty record never resolves it (stays UNKNOWN = mismatch).
import {canon,sha256} from './canon.mjs';
import {sentNothing,publishedBy} from './actuators/unsent.mjs';
import {checkKillSwitchAll} from './security/kill-switch-wiring.mjs';
import {tenantResolver,tenantPrincipal} from './security/tenant-isolation.mjs';
import {inspectOutboundDlp, ENTRY_DLP_DEFAULTS,auditDlpFinding,normalizeDlpConfig} from './security/dlp.mjs';
import {IfcStore,ifcIdentity,openActuateIfc,ifcCall} from './security/ifc-taint.mjs';
import {CumulativeBudgetTracker} from './security/velocity-budget.mjs';
import {actuatorFailure,createExecutionBreaker,transportCode} from './security/circuit-breaker.mjs';
import {buildThreeSecondSummary,ApprovalCooldownTracker,checkAfterHoursLock} from './security/approval-ux.mjs';
import {isOutOfScopeHardDeny} from './actuators/domain-catalog.mjs';
import {checkTaintedForTrustedAction} from './mcp/output-fence.mjs';
import {enforceActuatorAssurance} from './actuate-approval.mjs';
import {MAGIC as GUARD_MAGIC,parseStatement} from './approval.mjs';
import {getActuatorAssurance,verifyAssuranceManifestIntegrity,ASSURANCE_FLOOR_RANK} from './actuators/manifest.mjs';
import {join as joinPath,dirname as dirPath,resolve as resolvePath} from 'node:path';
import {openJournal,journalWrite,anchorBodyOf,canonLine} from './actuator-journal.mjs';
import {basename} from 'node:path';
import {checkDelegation,CHAIN_MAX_DEPTH,checkTarget,checkTargetScope,buildE1OptInStatement,E1_OPTIN_NS} from './delegation.mjs';
import {buildActuateStatement,nsForMode,principalForMode,preCheckGuardProof,matchGuardProof,declaredBind,bindSha256,refundOfBind,buildBatchStatement,BATCH_MAX} from './actuate-approval.mjs';
import {parseGrantStatement,grantCovers,grantTargetProblem,grantTargetProtected,grantOpProblem,grantBudgetProblem,grantSummary,grantChain,GRANT_LIMITS,GRANT_HIGH_RISK_OPS} from './grant.mjs';
import {notifyMeta} from './notify-hook.mjs';
import {targetOf,contentOf,boundLineOf,resolvesOverNetwork} from './actuate-target.mjs';
import {AXES,TARGET_NS} from './actuators/index.mjs';
import {OP_KINDS,EVIDENCE_RANK} from './actuator-types.mjs';
import {deriveCoreBudget,buildCorePreview} from './actuate-preview.mjs';
import {ownerApprovalRequired} from './flow.mjs';
import {randomBytes} from 'node:crypto';
import {readFileSync,closeSync as closeFd} from 'node:fs';
import {userInfo} from 'node:os';
import {REQUEST_BUDGET_MS,VERIFY_RESERVE_MS,execWindowOf} from './actuate-limits.mjs';
import {cleanSummary} from './actuators/response-summary.mjs';
// the target namespace of an operation = its actuator's meta.target_ns. loadActuators (src/actuators/load.mjs) refuses a registry
// actuator whose meta.target_ns differs from the registry table (TARGET_NS), so the Broker always checks it; an engine built in-process
// around a test double that declares no namespace is not namespace-checked.
const inNs=(meta,id)=>{const ns=meta&&Array.isArray(meta.target_ns)?meta.target_ns:null;if(!ns)return typeof id==='string';
  return typeof id==='string'&&ns.some((p)=>typeof p==='string'&&p.length>0&&id.startsWith(p)&&id.length>p.length);};
// the decision axes of an operation: the actuator's meta (loadActuators holds every production registry actuator to the registry
// table), else the table entry of its kind, else null (-> strictest)
const axesFor=(meta,op)=>{if(meta&&typeof meta.reversible==='boolean'&&typeof meta.widens_authority==='boolean')return {reversible:meta.reversible,widens_authority:meta.widens_authority};
  return Object.hasOwn(AXES,op)?AXES[op]:null;};
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
// operation kinds that may take the logged (no owner card, audited) path; the actuator must also export policy.loggedPush(plan, ctx).
// Each kind has its own logged scope in its actuator config, empty by default (= every request needs the owner card):
//   git.push / git.push_commits: logged_refs (never a hard-protected or protected ref), slack.post: logged_channels.
// (mcp.call is never logged here: it may widen authority, so the Broker always wants the owner card; its LOGGED tier lives in the gate.)
export const LOGGED_OPS=Object.freeze(new Set(['git.push','git.push_commits','slack.post']));
const GIT_LOGGED=Object.freeze(new Set(['git.push','git.push_commits']));
const ID_RE=/^[0-9a-f]{16,64}$/;
const CODE=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:null;
const INT=(x)=>Number.isInteger(x)?x:null;
const REF=(x)=>typeof x==='string'&&/^[A-Za-z0-9._:@<>+-]{1,128}$/.test(x)?x:null;
export const ACTUATOR_JOURNAL='actuator-journal.jsonl';
export const ACTUATE_COOLDOWN_FILE='actuate-cooldown.json';
export const ACTUATE_BUDGET_FILE='actuate-cumulative-budget.json';
export const DLP_JOURNAL='dlp-audit.jsonl';
export const VERIFY_TIMEOUT_MS=5000;
export const PREVIEW_CHARS=400;
export const ANCHOR_DOMAIN='ajanchor';
export const ANCHOR_CODES=Object.freeze({missing:'ACTUATOR_JOURNAL_ANCHOR_MISSING',bad:'ACTUATOR_JOURNAL_ANCHOR_BAD',truncated:'ACTUATOR_JOURNAL_TRUNCATED',
  diverged:'ACTUATOR_JOURNAL_DIVERGED',behind:'ACTUATOR_JOURNAL_ANCHOR_BEHIND'});
// actuate_prepare may run resolveTarget (credential + network for git.push https). In-memory limit per
// (agent, op_kind, target): at most max calls per window_ms; over it -> PREPARE_RATE_LIMITED before resolveTarget. Lost on restart.
export const PREPARE_RATE_DEFAULT=Object.freeze({window_ms:60000,max:10});
export function checkPrepareRate(x){
  if(x===undefined)return {ok:true,rate:PREPARE_RATE_DEFAULT};
  const okKeys=x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).every((k)=>k==='window_ms'||k==='max');
  if(!okKeys||!Number.isInteger(x.window_ms)||x.window_ms<1000||x.window_ms>3600000||!Number.isInteger(x.max)||x.max<1||x.max>1000)return {ok:false,code:'PREPARE_RATE_BAD'};
  return {ok:true,rate:Object.freeze({window_ms:x.window_ms,max:x.max})};
}

/** a grant and those above it: a use of a chained grant is also a use of each of them */
function grantLineage(grants,id){const out=[];let g=grants.get(id);
  while(g&&!out.includes(g)&&out.length<CHAIN_MAX_DEPTH){out.push(g);g=g.parent_grant_id!==undefined?grants.get(g.parent_grant_id):null;}return out;}
function dropTime(g,t){const i=g.times.lastIndexOf(t);if(i>=0)g.times.splice(i,1);}
function grantSpend(g,r){
  if(r.type==='grant-use'){const ts=Math.max(Number.isFinite(r.t)?r.t:Date.parse(r.at),g.last_t??0);g.last_t=ts;g.uses++;g.times.push(ts);if(g.times.length>GRANT_LIMITS.max_uses)g.times.shift();
    if(typeof r.request_id==='string')g.used.set(r.request_id,ts);}
  else if(r.type==='grant-reserve'){if(typeof r.attempt_id==='string'&&!g.reserved.has(r.attempt_id)){
        const ts=Math.max(Number.isFinite(r.t)?r.t:Date.parse(r.at),g.last_t??0);g.last_t=ts;
        g.uses++;g.times.push(ts);if(g.times.length>GRANT_LIMITS.max_uses)g.times.shift();
        const amt=Number.isSafeInteger(r.amount)?r.amount:0;
        g.reserved.set(r.attempt_id,{amount:amt,unit:r.unit??null,t:ts,state:'reserved'});
        g.reserved_total=(g.reserved_total??0)+amt;
        g.window_entries.push({attempt_id:r.attempt_id,t:ts,amount:amt});}}
  else if(r.type==='grant-commit'){const rv=g.reserved.get(r.attempt_id);if(rv&&rv.state==='reserved'){
        rv.state='committed';g.reserved_total=Math.max(0,(g.reserved_total??0)-rv.amount);g.committed_total=(g.committed_total??0)+rv.amount;}}
  else if(r.type==='grant-release'){const rv=g.reserved.get(r.attempt_id);if(rv&&rv.state==='reserved'){
        rv.state='released';g.reserved_total=Math.max(0,(g.reserved_total??0)-rv.amount);g.uses=Math.max(0,g.uses-1);dropTime(g,rv.t);
        g.window_entries=g.window_entries.filter((e)=>e.attempt_id!==r.attempt_id);}
    else if(r.v1===true&&g.used.has(r.attempt_id)){dropTime(g,g.used.get(r.attempt_id));g.used.delete(r.attempt_id);g.uses=Math.max(0,g.uses-1);}}
}
function spec(){
  return {domain:'ajournal',badCode:'ACTUATOR_JOURNAL_BAD',writeCode:'ACTUATOR_JOURNAL_WRITE_FAILED',
    // the tail anchor (src/actuator-journal.mjs): seq + last mac + the attempt count and the consumed-proof set digest
    anchor:{domain:ANCHOR_DOMAIN,codes:ANCHOR_CODES},
    anchorStats:(st)=>({attempts:st.nBegin,proofs:st.proofs.size,proofs_h:st.proofsH}),
    init:()=>({attempts:new Map(),unknownByBody:new Map(),cards:new Map(),rejected:new Set(),proofs:new Map(),conflicts:new Map(),nBegin:0,proofsH:'0'.repeat(64),grants:new Map(),batches:new Set(),policy:{dels:null,dels_sha:undefined,config:undefined}}),
    apply(st,r){
      // proofs = every consumed proof_k (consume line, written BEFORE resolveTarget; begin carries it again); proofs_h chains them in order
      if(r.proof_k&&(r.type==='consume'||r.type==='begin')&&!st.proofs.has(r.proof_k)){st.proofs.set(r.proof_k,r.type==='consume'?r.request_id:r.attempt_id);st.proofsH=sha256(st.proofsH+r.proof_k);}
      if(r.type==='card')st.cards.set(r.request_id,{state:'pending',plan_k:r.plan_k,deny_k:r.deny_k,bind_k:r.bind_k??null,deadline:r.deadline,op_kind:r.op_kind,nonce:r.nonce});
      else if(r.type==='approve'){const c=st.cards.get(r.request_id);if(c)c.state='approved';}
      else if(r.type==='burn'){const c=st.cards.get(r.request_id);if(c)c.state='burned';}
      else if(r.type==='reject'){const c=st.cards.get(r.request_id);if(c)c.state='rejected';if(r.deny_k)st.rejected.add(r.deny_k);}
      // grants: registered once, every use counted from its own line (so a restart rebuilds the spent budget), revocation is final
      else if(r.type==='grant'){if(!st.grants.has(r.grant_id))st.grants.set(r.grant_id,{v:r.v??1,grant_id:r.grant_id,agent:r.agent,op_kind:r.op_kind,target_kind:r.target_kind,
        target_pattern:r.target_pattern,max_uses:r.max_uses,budget:r.budget??null,...(r.v===2&&r.allow_high_risk===true?{allow_high_risk:true}:{}),per_window:r.per_window??null,max_bytes:r.max_bytes??undefined,...(r.parent_grant_id!==undefined?{parent_grant_id:r.parent_grant_id}:{}),issued_at:r.issued_at,expires_at:r.expires_at,
        issued_ms:Date.parse(r.issued_at),expires_ms:Date.parse(r.expires_at),uses:0,times:[],used:new Map(),reserved:new Map(),committed_total:0,reserved_total:0,window_entries:[],last_t:0,revoked:false});}
      else if(r.type==='grant-use'||r.type==='grant-reserve'||r.type==='grant-commit'||r.type==='grant-release'){for(const g of grantLineage(st.grants,r.grant_id))grantSpend(g,r);}
      else if(r.type==='grant-revoke'){const g=st.grants.get(r.grant_id);if(g)g.revoked=true;}
      else if(r.type==='restore'){if(Number.isSafeInteger(r.before_ms))st.restoredBefore=Math.max(st.restoredBefore??0,r.before_ms);}
      // policy changes (delegations file, Broker settings): the journal keeps the last journaled state, so the next change is a diff against it
      else if(r.type==='policy-change'){if(r.what==='delegations'){const m=new Map(st.policy.dels??[]);for(const x of r.removed??[])m.delete(x.delegation_sha);
          for(const x of r.added??[])m.set(x.delegation_sha,x.record);st.policy.dels=[...m];st.policy.dels_sha=r.after_sha256??null;}
        else if(r.what==='broker-settings')st.policy.config=r.after??null;}
      else if(r.type==='batch-approve')st.batches.add(r.batch_k);
      else if(r.type==='begin'){st.nBegin++;st.attempts.set(r.attempt_id,{outcome:'PENDING',op_kind:r.op_kind,ref:r.ref,body_k:r.body_k,plan_k:r.plan_k,req_k:r.req_k??null,delegation_k:typeof r.delegation_k==='string'?r.delegation_k:null,target_id:typeof r.target_id==='string'?r.target_id:null,lookup_k:typeof r.lookup_k==='string'?r.lookup_k:null,claims_k:typeof r.claims_k==='string'?r.claims_k:null,claim_keys:Array.isArray(r.claim_keys)?r.claim_keys:[],grant_id:typeof r.grant_id==='string'?r.grant_id:null,begin_ms:Number.isFinite(r.begin_ms)?r.begin_ms:Date.parse(r.at),preview_sha256:typeof r.preview_sha256==='string'?r.preview_sha256:null});}
      else if(r.type==='proof_conflict')st.conflicts.set(r.request_id,{attempt_id:r.attempt_id,request_id:r.request_id,at:r.at});
      else if(r.type==='end'){const a=st.attempts.get(r.attempt_id)??{};Object.assign(a,{outcome:r.outcome,record_ref:r.record_ref??null,claims_k:r.claims_k??a.claims_k??null,claim_keys:(Array.isArray(r.claim_keys)&&r.claim_keys.length)?r.claim_keys:(a.claim_keys??[]),code:r.code??null,resp:r.resp??null,...(r.outcome==='PENDING'?{job_status:typeof r.job_status==='string'?r.job_status:'started'}:{})});
        if(r.outcome==='PENDING'&&!a.pending_since)a.pending_since=Date.parse(r.at);
        st.attempts.set(r.attempt_id,a);if((r.outcome==='UNKNOWN'||r.outcome==='PENDING')&&a.body_k)st.unknownByBody.set(a.body_k,r.attempt_id);}
      else if(r.type==='verify'){const a=st.attempts.get(r.attempt_id);if(a){a.verify=r.result;if(typeof r.evidence_tier==='string')a.evidence_tier=r.evidence_tier;if(typeof r.job_status==='string')a.job_status=r.job_status;if(typeof r.error_code==='string')a.error_code=r.error_code;if(typeof r.mismatch_code==='string')a.mismatch_code=r.mismatch_code;if(typeof r.expected_env==='string')a.expected_env=r.expected_env;if(typeof r.observed_env==='string')a.observed_env=r.observed_env;if(typeof r.expected_artifact_sha==='string')a.expected_artifact_sha=r.expected_artifact_sha;if(typeof r.observed_artifact_sha==='string')a.observed_artifact_sha=r.observed_artifact_sha;if(typeof r.readback_at==='string')a.readback_at=r.readback_at;}}
      else if(r.type==='resolve'){const a=st.attempts.get(r.attempt_id);if(a)a.resolved=r.resolution;for(const [b,id] of st.unknownByBody)if(id===r.attempt_id)st.unknownByBody.delete(b);}
    },
    afterLoad(st){
      for(const [id,a] of st.attempts)if(a.outcome==='PENDING'){a.midSend=true;a.outcome='UNKNOWN';a.why='BROKER_RESTART_MID_SEND';if(a.body_k)st.unknownByBody.set(a.body_k,id);}
      st.orphanReservations=[];
      for(const [gid,g] of st.grants){
        for(const [aid,rv] of g.reserved){
          if(rv.state==='reserved'&&!st.attempts.has(aid))st.orphanReservations.push({grant_id:gid,attempt_id:aid});
        }
      }
    }};
}

/**
 * @param {{actuators:Map<string,object>, ctxFor:(op_kind:string)=>object, journalFile:string, hmac:(raw:string,domain:string)=>string,
 *          delegations:{get:(sha:string)=>object|null}, agents:Map<string,Set<number>>, verifier?:(bytes,sig,{namespace,principal})=>Promise<boolean>, approvalMode?:'test'|'prod', now?:()=>number, cardTtlMs?:number, execTimeoutMs?:number, requestBudgetMs?:number, verifyReserveMs?:number}} o
 */
// The fields an actuate / actuate_prepare request may carry, and the argument names each built-in operation kind takes. Anything else
// is refused before the target is resolved (an unknown field is never silently ignored). Kinds not listed here keep their own checks.
export const RESOLVE_MAGIC='IMMUNE-GUARD-RESOLVE-v1\n';
export function buildResolveStatement({attempt_id,resolution}={}){
  if(typeof attempt_id!=='string'||!ID_RE.test(attempt_id))throw fail('ATTEMPT_ID_BAD');
  if(resolution!=='delivered'&&resolution!=='not_delivered')throw fail('RESOLUTION_BAD');
  return Buffer.from(RESOLVE_MAGIC+canon({v:1,attempt_id,resolution})+'\n','utf8');
}
export const REQUEST_FIELDS=Object.freeze(['op','id','request_id','agent','op_kind','delegation_sha','args','proof','grant_id','declass_grant_id']);
export const ARG_KEYS=Object.freeze({
  'git.push':['ref','path','content','force'],'git.push_commits':['ref','new_sha','bundle','create','force'],
  'mail.send':['to','subject','text'],'discord.post':['dest_id','content','files'],'http.request':['endpoint','text'],
  'file.write':['path','content'],'file.move':['from','to'],'file.delete':['path'],
  'github.release':['repo','tag','name','notes'],'github.pr_create':['repo','head','base','title','body'],
  'payment.refund':['payment_intent','amount','note'],'slack.post':['channel','text'],'resource.delete':['target','scope','count_estimate'],
  'authority.grant':['target','principal','scopes','ttl_seconds'],'mcp.call':['server','tool','arguments']});
// the tool name each built-in actuator declares (meta.tool): the argument list applies to the built-in actuator of that kind, or to any
// actuator that declares its own list in meta.args
export const BUILTIN_TOOL=Object.freeze({'git.push':'git_push','git.push_commits':'git_push_commits','mail.send':'mail_send','discord.post':'http_send',
  'http.request':'http_request','file.write':'file_write','file.move':'file_move','file.delete':'file_delete','github.release':'github_release',
  'github.pr_create':'github_pr_create','payment.refund':'payment_refund','slack.post':'slack_post','resource.delete':'resource_delete',
  'authority.grant':'authority_grant','mcp.call':'mcp_call'});
/** -> null | 'REQUEST_FIELD_UNKNOWN' | 'ARGS_NOT_OBJECT' | 'ARGS_UNKNOWN_FIELD' */
export function requestShapeBad(r,op,act){
  if(Object.keys(r).some((k)=>!REQUEST_FIELDS.includes(k)))return 'REQUEST_FIELD_UNKNOWN';
  const own=act&&act.meta&&Array.isArray(act.meta.args)?act.meta.args:null;
  const keys=own??(Object.hasOwn(ARG_KEYS,op)&&act&&act.meta&&act.meta.tool===BUILTIN_TOOL[op]?ARG_KEYS[op]:null);
  if(keys===null)return null;
  const a=r.args;if(a===undefined)return null;
  if(a===null||typeof a!=='object'||Array.isArray(a)||Object.getPrototypeOf(a)!==Object.prototype)return 'ARGS_NOT_OBJECT';
  return Object.keys(a).some((k)=>!keys.includes(k))?'ARGS_UNKNOWN_FIELD':null;
}
/** after a journal was restored from a backup: ends open cards and grants, and refuses statements and grants issued before now */
export function retireRestoredJournal(file,hmac,nowMs=Date.now()){
  const J=openJournal(file,hmac,spec());
  try{
    if(!J.ok){const e=Error(J.code);e.code=J.code;throw e;}
    let cards=0,grants=0;const actor={uid:process.getuid(),user:null,cli:'guard backup restore'};
    for(const [id,c] of J.cards)if((c.state==='pending'||c.state==='approved')&&!J.attempts.has(id)){journalWrite(J,hmac,{type:'burn',request_id:id});cards++;}
    for(const [id,g] of J.grants)if(!g.revoked){journalWrite(J,hmac,{type:'grant-revoke',grant_id:id,actor});grants++;}
    journalWrite(J,hmac,{type:'restore',before_ms:nowMs+GRANT_LIMITS.skew_ms,actor});
    return {cards,grants};
  }finally{if(J.fd!==null)closeFd(J.fd);}
}

export function createActuatorEngine(o){
  const now=o.now??Date.now,hmac=o.hmac,cardTtlMs=o.cardTtlMs??600000,execTimeoutMs=o.execTimeoutMs;
  const breaker=createExecutionBreaker({now:()=>now()});   // one circuit per op_kind
  const allowedOps=new Set([...OP_KINDS,...(o.actuators?o.actuators.keys():[])]);   // undefined: each actuator's meta.exec_timeout_ms (src/actuate-limits.mjs execWindowOf)
  // the whole-request budget (src/actuate-limits.mjs): a smaller value only for tests
  const budgetMs=Number.isInteger(o.requestBudgetMs)&&o.requestBudgetMs>=100&&o.requestBudgetMs<=REQUEST_BUDGET_MS?o.requestBudgetMs:REQUEST_BUDGET_MS;
  const reserveMs=Number.isInteger(o.verifyReserveMs)&&o.verifyReserveMs>=0&&o.verifyReserveMs<=VERIFY_RESERVE_MS?o.verifyReserveMs:VERIFY_RESERVE_MS;
  const J=openJournal(o.journalFile,hmac,spec());
  // Phase 2: an async job that the counterparty accepted (end line PENDING with a job id) is not a send interrupted mid-flight.
  // Journal replay marked it UNKNOWN like any PENDING attempt; restore it to PENDING here, where the actuator registry is known,
  // so guard_status keeps polling it after a Broker restart. Everything else keeps the existing UNKNOWN recovery.
  if(J.ok&&J.attempts){for(const [,a] of J.attempts){if(a.midSend!==true)continue;delete a.midSend;
    const act=o.actuators?o.actuators.get(a.op_kind):null;
    if(a.outcome==='UNKNOWN'&&a.why==='BROKER_RESTART_MID_SEND'&&a.pending_since&&typeof a.record_ref==='string'&&a.record_ref&&act&&act.ownerSpec&&act.ownerSpec.execution_mode==='async'){
      a.outcome='PENDING';delete a.why;}}}
  if(J.ok&&Array.isArray(J.orphanReservations)&&J.orphanReservations.length){
    for(const orph of J.orphanReservations){
      try{journalWrite(J,hmac,{type:'grant-release',grant_id:orph.grant_id,attempt_id:orph.attempt_id,reason:'NO_BEGIN',t:now()});}catch{}
    }
    J.orphanReservations=[];
  }
  // Tier 2 anchor (optional; src/anchor/policy.mjs). Checked once against the chain as read at open, before the first request is
  // answered: a witness record the local chain does not cover (shorter, or another mac at its seq) refuses every request.
  const AP=o.anchorPolicy??null;
  const apOk=AP===null||(AP&&typeof AP.startup==='function'&&typeof AP.publish==='function'&&typeof AP.classify==='function'&&typeof AP.needsPublish==='function'&&typeof AP.noteLogged==='function');
  let anchorFail=apOk?null:'ANCHOR_CONFIG_BAD';
  const anchorReady=AP&&apOk&&J.ok?Promise.resolve().then(()=>AP.startup({journal:basename(o.journalFile),macs:J.macsAtOpen??[]}))
    .then((r)=>{if(!r||r.ok!==true)anchorFail=CODE(r&&r.code)??'ANCHOR_EXTERNAL_UNAVAILABLE';},()=>{anchorFail='ANCHOR_EXTERNAL_UNAVAILABLE';}):Promise.resolve();
  const anchorGate=async()=>{await anchorReady;return anchorFail;};
  // guard-uid is OFF by default. The host list is guardHostUids (config: guard_host_uids). Fail closed when enabled:
  // overlap with the Broker uid, overlap with any agents-table uid, a missing agents table or unknown Broker uid
  // (cannot distinguish the roles), the legacy key guardUids / guard_uids alone, or both keys at once.
  const selfUid=Number.isInteger(o.selfUid)?o.selfUid:(o.selfUid!==undefined?null:(typeof process.getuid==='function'?process.getuid():null));
  const listOk=(a)=>Array.isArray(a)&&a.every((x)=>Number.isInteger(x)&&x>=0);
  let hostFail=null;
  if(o.guardUidEnabled===true){
    if(o.guardUids!==undefined&&o.guardHostUids!==undefined)hostFail='GUARD_HOST_UIDS_CONFLICT';
    else if(o.guardUids!==undefined)hostFail='GUARD_HOST_UIDS_LEGACY';   // old key is not honoured (would grant the path silently)
    else if(!listOk(o.guardHostUids))hostFail='GUARD_HOST_UIDS_BAD';
    else if(o.guardHostUids.length===0)hostFail='GUARD_HOST_UIDS_EMPTY';   // 21: enabled with nobody named is a configuration error, not "off"
    else if(selfUid===null||!(o.agents instanceof Map))hostFail='GUARD_HOST_UID_INDISTINGUISHABLE';
    else{
      const hosts=new Set(o.guardHostUids);
      if(hosts.has(selfUid))hostFail='GUARD_HOST_UID_IS_BROKER';
      else{for(const set of o.agents.values())for(const u of set)if(hosts.has(u)){hostFail='GUARD_HOST_UID_OVERLAPS_AGENT';break;}}
    }
  }
  {const pr=checkPrepareRate(o.prepareRate);if(!pr.ok&&!hostFail)hostFail=pr.code;}
  const prepareRate=checkPrepareRate(o.prepareRate).rate??PREPARE_RATE_DEFAULT;
  const prepareSeen=new Map();   // key -> [times] inside the window (memory only)
  const guardUids=new Set(o.guardUidEnabled===true&&!hostFail?o.guardHostUids:[]);
  const guardUidEnabled=o.guardUidEnabled===true&&!hostFail;
  // logged-push callers (config: logged_push_uids, default [] = none): peer uids, typically the MCP shell (guard-mcp) running as its
  // own uid, whose git.push WITHOUT an owner-signed statement may take the logged path below. Narrower than guard_host_uids: it never
  // skips the owner signature for anything else. Every other condition of the logged path still applies, decided here in the Broker.
  if(o.loggedPushUids!==undefined&&!listOk(o.loggedPushUids)&&!hostFail)hostFail='LOGGED_PUSH_UIDS_BAD';
  const loggedUids=new Set(!hostFail&&listOk(o.loggedPushUids)?o.loggedPushUids:[]);
  const proofRid=new Map();   // proof_k -> the request_id that presented it first (memory; the begin line makes it permanent)
  const verifying=new Set();   // request_ids whose signature is being checked
  const activeReq=new Map();   // request_id -> request key of the call handling it now (a repeat with other content is refused)
  const active=new Set();   // request_ids an actuate call is handling right now (memory only; the begin line makes it permanent)
  const previews=new Map();   // request_id -> owner-screen summary of a pending card (memory only; the journal keeps hashes)
  // W1-1: tenant of a request. The request schema has no tenant field, so the tenant comes from the Broker's own
  // configuration: o.agentTenants (Map or object agent -> tenant) or o.tenant. Remembered per card so approve() sees it.
  const cardScope=new Map();
  const tenantOf=tenantResolver({tenant:o.tenant,agentTenants:o.agentTenants});
  // every engine honours a kill-switch directory: the configured one, else dir/kill-switch, else the journal's directory/kill-switch
  const ksDir=typeof o.killSwitchDir==='string'&&o.killSwitchDir?o.killSwitchDir:joinPath(o.dir?String(o.dir):dirPath(resolvePath(String(o.journalFile??'.'))),'kill-switch');
  const ksOthers=Array.isArray(o.killSwitchAlsoDirs)?o.killSwitchAlsoDirs.filter((x)=>typeof x==='string'&&x):[];
  const ksCheck=(agent,op)=>{const a=typeof agent==='string'&&agent&&agent!=='\u0000unbound'?agent:undefined;
    return checkKillSwitchAll(ksDir,ksOthers,{tenant:tenantOf(a),agent:a,op_kind:op,tool:op},{witnessPath:o.killSwitchWitnessPath??null,requireInitialized:o.killSwitchRequired===true});};
  const ksKnown=(agent)=>typeof agent==='string'&&o.agents instanceof Map&&o.agents.has(agent)?agent:undefined;
  const ksCard=(id)=>{const c=J.cards.get(id);const sc=cardScope.get(id)??previews.get(id)??{};return ksCheck(ksKnown(sc.agent),c?c.op_kind:undefined);};
  // W1-2: the 3-axis manifest must be intact, and an operation whose floor is hard_deny (or an unregistered kind) never runs.
  const dlpJournalPath=o.dir?joinPath(o.dir,DLP_JOURNAL):null;
  const dlpWitnessPath=typeof o.dlp?.witness_path==='string'?o.dlp.witness_path:null;
  const cooldownWitnessPath=typeof o.approvalUx?.cooldown?.witness_path==='string'?o.approvalUx.cooldown.witness_path:null;
  const uxCooldown=new ApprovalCooldownTracker({...(o.approvalUx?.cooldown??{}),strictState:o.approvalUx?.cooldown?.enabled===true,statePath:o.dir?joinPath(o.dir,ACTUATE_COOLDOWN_FILE):null,...(cooldownWitnessPath?{witnessPath:cooldownWitnessPath}:{})});
  // information flow: the workspace's shared store, keyed by the Broker's tenant and the agent bound to the peer uid
  const ifcDir=o.dir?resolvePath(String(o.dir)):null;
  const ifc=o.ifcStore instanceof IfcStore?o.ifcStore:ifcDir?openActuateIfc(ifcDir,o.ifc,o.dlp):new IfcStore(null,o.ifc??{},{dlp:o.dlp??{}});
  const ifcWho=(r,peer)=>{const uid=peer&&Number.isInteger(peer.uid)?peer.uid:null;const u=typeof r.agent==='string'&&o.agents instanceof Map?o.agents.get(r.agent):null;
    const host=uid!==null&&guardUidEnabled&&guardUids.has(uid);const bound=!!u&&uid!==null&&(u.has(uid)||host);
    const peerKey=uid===null?'actuate':'uid:'+uid;
    return bound?{id:ifcIdentity(tenantOf(r.agent),r.agent),peer:peerKey}:{id:ifcIdentity(tenantOf(null),'\u0000unbound-'+peerKey),peer:peerKey};};
  const ifcQ=(op)=>{const m=o.actuators.get(op)?.meta??{};return {op_kind:op,tool:m.tool??'',exit:m.exit??'',privileged:m.widens_authority===true};};
  const ifcClean=new WeakSet();
  const ifcPass=(rid,op,args)=>ifc.enabled&&rid?ifcCall('actuate',rid,op,args??null):null;
  const ifcObserve=(who,op,dlp,rid)=>{if(!dlp.findings||!dlp.findings.length)return null;let pass=null;if(dlp.mode==='sanitize'&&!dlp.blocked){try{pass=ifcPass(rid,op,dlp.sanitized);}catch{pass=null;}}const x=ifc.observeDlp(who,dlp,op,now(),pass);if(pass&&!x)ifcClean.add(dlp);return x;};
  const ifcCheck=(who,op,r,commit=false,pass=null,ticket=null)=>{return ifc.check(who,ifcQ(op),r.declass_grant_id??null,{commit,now:now(),pass,auto:true,ticket});};
  const budgetTracker=o.budgetTracker instanceof CumulativeBudgetTracker?o.budgetTracker:new CumulativeBudgetTracker({enabled:o.cumulativeBudget?.enabled===true,...(o.cumulativeBudget??{}),strictState:o.cumulativeBudget?.enabled===true,statePath:o.dir?joinPath(o.dir,ACTUATE_BUDGET_FILE):null});
  const peerKeyOf=(peer)=>peer&&Number.isInteger(peer.uid)?'uid:'+peer.uid:'actuate';
  // a tenant's budget is one budget whichever of its agents or uids calls; without a tenant it is kept per peer uid.
  // Spending an earlier version kept per uid for this tenant's agents still counts within the window.
  const carried=new Map();
  const budgetKey=(agent,peer)=>{const t=tenantOf(agent);if(!t)return {principal:peerKeyOf(peer)};
    let carry=carried.get(t);
    if(!carry){const s=new Set(['actuate']);for(const [x,us] of o.agents instanceof Map?o.agents:[])if(tenantOf(x)===t)for(const u of us)s.add('uid:'+u);
      for(const u of guardUids)s.add('uid:'+u);carried.set(t,carry=[...s]);}
    const own=peerKeyOf(peer);return {principal:tenantPrincipal(t),carry:carry.includes(own)?carry:[...carry,own]};};
  const runDlpCheck=(op,rawArgs,cfg=o.dlp)=>{
    const res=inspectOutboundDlp(rawArgs,cfg,ENTRY_DLP_DEFAULTS);
    if(res.findings.length>0&&dlpJournalPath){
      const af=auditDlpFinding(dlpJournalPath,res,{surface:'actuate',op_kind:op},dlpWitnessPath);
      if(af)return {ok:false,blocked:true,mode:res.mode,code:af.code,findings:res.findings,categories:res.categories||[],sanitized:null};
    }
    return res;
  };
  // content an actuator decoded from encoded arguments (a git bundle) is scanned too; it cannot be rewritten, so a finding blocks
  const planDlp=async(who,op,plan,ms)=>{const read=publishedBy(plan);if(!read)return null;
    const cfg=normalizeDlpConfig(o.dlp,ENTRY_DLP_DEFAULTS);if(!cfg.enabled||cfg.mode==='off')return null;
    const block={...cfg,mode:'block'},secrets={...block,check_pii:false};
    let hit=null,how=block;const scan=(kind,text)=>{const x={[kind]:text},c=kind==='identity'?secrets:block;const d=inspectOutboundDlp(x,c,ENTRY_DLP_DEFAULTS);if(!d.findings.length&&!d.blocked)return false;hit=x;how=c;return true;};
    let err;try{err=await withTimeout(Promise.resolve().then(()=>read(scan)),Math.max(1,ms),'REQUEST_BUDGET_EXCEEDED');}catch(e){err=CODE(e&&e.code)??'DLP_SCAN_ERROR';}
    if(hit){const dlp=runDlpCheck(op,hit,how);ifcObserve(who,op,dlp,null);
      return {code:CODE(dlp.code)??'DLP_SCAN_ERROR',x:{dlp_categories:dlp.categories,dlp_finding_count:dlp.findings.length}};}
    return err?{code:CODE(err)??'DLP_SCAN_ERROR',x:{}}:null;};
  const assuranceHardStop=(op)=>{
    if(isOutOfScopeHardDeny(op))return 'OUT_OF_SCOPE_OP_HARD_DENY';try{verifyAssuranceManifestIntegrity();}catch{return 'MANIFEST_INTEGRITY_VIOLATION';}
    const info=getActuatorAssurance(op);if(!info.registered)return null;return info.floor==='hard_deny'?'ASSURANCE_DOWNGRADE_REJECTED':null;};

  // the optional notification hook (src/notify-hook.mjs): metadata only, after the journal line, never awaited, never decisive
  const notify=(m)=>{if(typeof o.notify!=='function')return;const meta=notifyMeta(m);queueMicrotask(()=>{try{const p=o.notify(meta);if(p&&typeof p.catch==='function')p.catch(()=>{});}catch{}});};
  const cfgOf=(op)=>{try{const c=o.ctxFor(op);return c&&typeof c==='object'?c.config:undefined;}catch{return undefined;}};
  // high risk = may widen authority (or unknown axes), money / external deletion kinds, or a protected git ref: never in a batch, never granted
  const riskOf=(act,op,target_id)=>{const ax=axesFor(act&&act.meta,op);const os=act&&act.ownerSpec;
    if(os&&(os.reversible!==true||os.risk_class==='money'||os.risk_class==='delete'))return 'high';
    return !ax||ax.widens_authority!==false||GRANT_HIGH_RISK_OPS.has(op)||grantTargetProtected(op,target_id,cfgOf(op))?'high':'normal';};
  // after-hours lock on the operation's own risk (src/security/approval-ux.mjs)
  const afterHours=(op,act,target_id)=>{const cfg=o.approvalUx?.after_hours;if(!cfg||cfg.enabled!==true)return null;
    const ah=checkAfterHoursLock(cfg,{risk:riskOf(act,op,target_id),op_kind:op},now());return ah.locked?{code:ah.code,x:{after_hours:true,after_hours_action:ah.action,local_hour:ah.local_hour}}:null;};
  const earlyAfterHours=(op,args)=>{const act=o.actuators?o.actuators.get(op):null;let t=null;try{t=act?targetOf(act.meta,args):null;}catch{t=null;}return afterHours(op,act,t?t.target_id:'');};
  // cumulative budget on the amount the resolved plan binds (never plan.facts): manifest budget_source, the refund bind, else bind.amount
  const budgetOf=(bind,coreBudget)=>{if(coreBudget)return {field:'budget_source:'+coreBudget.unit+':'+coreBudget.exponent,amount:coreBudget.amount};
    const rf=refundOfBind(bind);if(rf)return {field:'refund:'+rf.currency,amount:rf.amount_minor};
    return bind&&Object.hasOwn(bind,'amount')&&Number.isFinite(bind.amount)?{field:'amount',amount:bind.amount}:null;};
  const nsOf=(act,op)=>act&&act.meta&&Array.isArray(act.meta.target_ns)?act.meta.target_ns:(Object.hasOwn(TARGET_NS,op)?TARGET_NS[op]:[]);
  // the grant checks that need no target: registered, not revoked / expired / spent, this agent, this operation kind, a grantable kind
  const delegationCheck=(d,agent,op)=>checkDelegation(d,{agent,op_kind:op,now:now(),lookup:(s)=>o.delegations.get(s),tenantOf},allowedOps);
  // a chained grant is checked, and spends, from its root down
  const chainBudget=(g,t,b=null)=>{if(!g||g.parent_grant_id===undefined)return grantBudgetProblem(g,t,b);
    const c=grantChain(g,(id)=>J.grants.get(id),tenantOf);if(c.code)return c.code;
    for(const x of c.chain){const bp=grantBudgetProblem(x,t,b);if(bp)return bp;}return null;};
  const grantGate=(id,agent,op,act)=>{const g=typeof id==='string'&&ID_RE.test(id)?J.grants.get(id):null;
    const bp=chainBudget(g??null,now());if(bp)return bp;
    if(g.agent!==agent)return 'GRANT_AGENT_MISMATCH';if(g.op_kind!==op)return 'GRANT_OP_MISMATCH';
    return grantOpProblem(op,axesFor(act.meta,op),act.ownerSpec??null,g);};
  const grantTargetCheck=(g,op,kind,id)=>!grantCovers(g,kind,id)?'GRANT_TARGET_OUT_OF_SCOPE':grantTargetProtected(op,id,cfgOf(op))?'GRANT_PROTECTED_TARGET':null;
  const K=(dom,v)=>hmac(typeof v==='string'?v:canon(v),dom);
  const res=(verdict,outcome,reasons,extra={})=>({verdict,outcome,reason:reasons[0]??(verdict==='ADMITTED'?'AUTHORIZED':'DENIED'),reasons,...extra});
  const write=(rec)=>journalWrite(J,hmac,rec);
  const settleGrantCommit=(grantId,attemptId)=>{
    if(!grantId||!attemptId)return;
    const g=J.grants.get(grantId);const rv=g&&g.reserved&&g.reserved.get(attemptId);
    if(rv&&rv.state==='reserved'){try{write({type:'grant-commit',grant_id:grantId,attempt_id:attemptId,t:now()});}catch{}}
  };
  const settleGrantRelease=(grantId,attemptId,reason)=>{
    if(!grantId||!attemptId)return;
    const g=J.grants.get(grantId);const rv=g&&g.reserved&&g.reserved.get(attemptId);
    if(rv&&rv.state==='reserved'){try{write({type:'grant-release',grant_id:grantId,attempt_id:attemptId,reason,t:now()});}catch{}}
  };
  const checkPrecondition=(ownerSpec,plan)=>{
    if(!ownerSpec)return {ok:true,precondition:null};
    const mode=ownerSpec.precondition_mode;
    if(mode==='none')return {ok:true,precondition:null};
    const pc=plan&&plan.precondition;
    if(!pc||typeof pc!=='object'||Array.isArray(pc)||typeof pc.enforced_by!=='string'||typeof pc.kind!=='string'||!pc.kind||(typeof pc.expected!=='string'&&typeof pc.expected!=='number'))return {ok:false,code:'PRECONDITION_MISSING'};
    if(pc.enforced_by!==mode)return {ok:false,code:'PRECONDITION_MODE_MISMATCH'};
    return {ok:true,precondition:{enforced_by:pc.enforced_by,kind:pc.kind,expected:pc.expected}};
  };
  const checkMinEvidenceTier=async(ownerSpec,d)=>{
    if(!ownerSpec)return {ok:true};
    const defaultMin=(ownerSpec.risk_class==='money'||ownerSpec.risk_class==='delete')?'E3':'E2';
    let want=defaultMin;
    if(d&&d.v===2&&typeof d.min_evidence_tier==='string'){
      if(d.min_evidence_tier==='E1'){
        if(ownerSpec.risk_class==='money'||ownerSpec.risk_class==='delete')return {ok:false,code:'EVIDENCE_TIER_BELOW_MIN'};
        if(typeof d.allow_e1_sig!=='string')return {ok:false,code:'E1_OWNER_SIG_REQUIRED'};
        const vf=o.grantVerifier??o.verifier;
        if(typeof vf!=='function')return {ok:false,code:'E1_OWNER_SIG_REQUIRED'};
        let sigOk=false;
        try{sigOk=await vf(buildE1OptInStatement(d),d.allow_e1_sig,{namespace:E1_OPTIN_NS,principal:principalForMode(o.approvalMode,vf)})===true;}catch{sigOk=false;}
        if(!sigOk)return {ok:false,code:'E1_OWNER_SIG_BAD'};
        want='E1';
      }else if((EVIDENCE_RANK[d.min_evidence_tier]??0)>=(EVIDENCE_RANK[defaultMin]??2)){
        want=d.min_evidence_tier;
      }else{
        return {ok:false,code:'EVIDENCE_TIER_BELOW_MIN'};
      }
    }
    if((EVIDENCE_RANK[ownerSpec.max_evidence_tier]??0)<(EVIDENCE_RANK[want]??2))return {ok:false,code:'EVIDENCE_TIER_BELOW_MIN'};
    return {ok:true};
  };
  // who changed a policy, as far as this machine can tell: an OS uid and user name and the program that made the change (never a person)
  const userOf=(uid)=>{if(!Number.isInteger(uid))return null;try{if(uid===process.getuid())return userInfo().username;}catch{}
    try{for(const l of readFileSync('/etc/passwd','utf8').split('\n')){const f=l.split(':');if(f.length>3&&Number(f[2])===uid)return f[0].slice(0,64);}}catch{}return null;};
  const cliOf=(c)=>typeof c==='string'&&/^[a-z][a-z0-9 ._-]{0,47}$/.test(c)?c:null;
  const actorOf=(peer,cli)=>{const uid=peer&&Number.isInteger(peer.uid)?peer.uid:null;return {uid,user:userOf(uid),cli:cliOf(cli)};};
  const DEL_LINE_MAX=48*1024;
  const delSummary=(k,d)=>({delegation_sha:k,record:d&&typeof d==='object'?{op_kind:d.op_kind,agent:d.agent,target:d.target,approval:d.approval,expires_at:d.expires_at,conditions:d.conditions,...(d.parent!==undefined?{parent:d.parent}:{})}:null});
  /** journal the delegations file when it differs from the last journaled state (before and after sha256, added / removed records);
   *  a failed write refuses the request (POLICY_JOURNAL_FAILED): no request is decided on a delegation set the journal does not hold */
  function policySync(){
    if(!o.delegations||typeof o.delegations.snapshot!=='function')return null;
    let s;try{s=o.delegations.snapshot();}catch{return null;}
    const after=s.sha256??null;if(J.policy.dels_sha!==undefined&&J.policy.dels_sha===after)return null;
    const before=new Map(J.policy.dels??[]);const cur=new Map(s.records??[]);const added=[],removed=[];
    for(const [k,v] of cur)if(!before.has(k))added.push({delegation_sha:k,record:v});for(const [k,v] of before)if(!cur.has(k))removed.push({delegation_sha:k,record:v});
    let rec={type:'policy-change',what:'delegations',before_sha256:J.policy.dels_sha??null,after_sha256:after,status:s.code??'OK',added,removed,
      file:s.file??null,actor:{uid:s.file?.uid??null,user:userOf(s.file?.uid),cli:'delegations file edit'}};
    if(JSON.stringify(rec).length>DEL_LINE_MAX)rec={...rec,added:added.map((x)=>delSummary(x.delegation_sha,x.record)),removed:removed.map((x)=>delSummary(x.delegation_sha,x.record)),summarised:true};
    try{write(rec);}catch{return 'POLICY_JOURNAL_FAILED';}
    return null;}
  /** the Broker settings at start: one sha256 per setting name; a line when any differs from the last journaled start (secrets never written) */
  if(J.ok&&o.policySettings&&typeof o.policySettings==='object'){const prev=J.policy.config??null;const cur=o.policySettings;
    const keys=[...new Set([...Object.keys(prev??{}),...Object.keys(cur)])].sort();const changed={};for(const k of keys)if((prev??{})[k]!==cur[k])changed[k]={before:(prev??{})[k]??null,after:cur[k]??null};
    if(prev===null||Object.keys(changed).length){try{write({type:'policy-change',what:'broker-settings',before:prev,after:cur,changed,actor:actorOf({uid:process.getuid()},'guard-broker start')});}catch{}}}
  if(J.ok)policySync();
  const withTimeout=(p,ms,code)=>new Promise((resolve,reject)=>{const t=setTimeout(()=>reject(fail(code)),ms);Promise.resolve(p).then((v)=>{clearTimeout(t);resolve(v);},(e)=>{clearTimeout(t);reject(e);});});
  // resolveTarget may answer a Promise (an actuator that runs git or uses the network, so the Broker keeps answering other requests).
  // A Promise is awaited for at most ms (then REQUEST_BUDGET_EXCEEDED: a slow resolve is never reported as a changed target). A
  // synchronous answer is used as is, without an await. syncOnly: the signed statement is not consumed yet, so an await here would split
  // its single-use check from its mark; an asynchronous answer is then refused (only a resolve_network actuator, whose statement is
  // consumed before resolveTarget, may resolve asynchronously).
  const settle=(rt,ms,syncOnly)=>{if(!rt||typeof rt.then!=='function')return rt;
    if(syncOnly){Promise.resolve(rt).catch(()=>{});return {ok:false,code:'RESOLVE_ASYNC_UNDECLARED'};}
    return withTimeout(rt,Math.max(1,ms),'REQUEST_BUDGET_EXCEEDED').catch((e)=>{const c=CODE(e&&e.code);return {ok:false,code:c==='REQUEST_BUDGET_EXCEEDED'?c:'RESOLVE_THREW'};});};
  // the logged-path answer of the actuator for a plan, or null (anything unexpected, thrown or malformed -> null = owner card)
  const loggedOf=(act,op,plan)=>{if(!LOGGED_OPS.has(op)||!act||!act.meta||act.meta.op_kind!==op||!act.policy||typeof act.policy.loggedPush!=='function')return null;
    let l;try{l=act.policy.loggedPush(plan,o.ctxFor(op));}catch{return null;}
    // a non-git kind names its logged target (the resolved target id itself) and the policy entry that matched
    if(!GIT_LOGGED.has(op))return l&&l.ok===true&&typeof l.ref==='string'&&l.ref===plan.target_id&&l.ref.length<=200&&(l.pattern===undefined||typeof l.pattern==='string')?l:null;
    return l&&l.ok===true&&typeof l.ref==='string'&&typeof l.commit==='string'&&typeof l.path==='string'&&REF(l.commit)&&l.ref.length<=200&&l.path.length<=200?l:null;};
  // git.push_commits adds what the audit line must name about the pushed history (never content): the new tip, the commit and file counts
  const loggedExtra=(l)=>l&&typeof l.new_sha==='string'&&/^[0-9a-f]{40,64}$/.test(l.new_sha)?{new_sha:l.new_sha,commits:INT(l.commits),files:INT(l.files),created:l.created===true}:{};
  // the audit line of a logged run: git kinds keep their git-push-logged line (same fields as before); other kinds write op-logged
  const loggedResult=(logged,rid,op,digest,commit,outcome)=>GIT_LOGGED.has(op)?{type:'git-push-logged',phase:'result',request_id:rid,op_kind:op,ref:logged.ref,commit,base_commit:logged.commit,path:logged.path,digest,outcome,...loggedExtra(logged)}
    :{type:'op-logged',phase:'result',request_id:rid,op_kind:op,target:logged.ref,digest,outcome,record_ref:commit};
  const pickK=(obj,keys)=>K('aclaims',keys.map((k)=>[k,obj&&obj[k]!==undefined?obj[k]:null]));
  const SAFE_ENV=(v)=>typeof v==='string'&&/^[a-z][a-z0-9._-]{0,31}$/.test(v)?v:null;
  const SAFE_SHA=(v)=>typeof v==='string'&&/^(?:[0-9a-f]{40,64}|sha256:[0-9a-f]{64})$/.test(v)?v:null;
  const SAFE_ISO=(v)=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(v)?v:null;
  const NORM_JOB_STATUS=(v)=>v==='in_progress'?'running':(['started','running','succeeded','failed','timed_out'].includes(v)?v:null);
  async function verifyAttempt(id,a,act,receipt){
    const os=act&&act.ownerSpec?act.ownerSpec:null;
    const lookupMode=act&&act.meta&&act.meta.reconcile&&act.meta.reconcile.lookup==='attempt_key'?'attempt_key':'none';
    const lookupKey=typeof a.lookup_k==='string'?a.lookup_k:(lookupMode==='attempt_key'?id:null);
    const rcIn={...receipt,attempt_id:id,...(lookupKey!==null?{lookup_k:lookupKey,lookup_key:lookupKey}:{}),claim_keys:a.claim_keys??[]};
    let rec;try{rec=await withTimeout(act.verify(rcIn,o.ctxFor(a.op_kind)),VERIFY_TIMEOUT_MS,'VERIFY_TIMEOUT');}catch{rec={reachable:false,found:false,observed:{}};}
    const keys=a.claim_keys??[];
    const complete=!!(rec&&rec.reachable===true&&(rec.lookup_complete===true||rec.complete===true));
    const isPending=!!(rec&&rec.reachable===true&&rec.pending===true);
    const isFailed=!!(rec&&rec.reachable===true&&rec.failed===true);
    const result=!rec||rec.reachable!==true?'UNREACHABLE':isPending?'PENDING':isFailed?'FAILED':rec.found!==true?'NOT_FOUND':(a.claims_k&&keys.length&&pickK(rec.observed,keys)===a.claims_k)?'MATCH':'MISMATCH';
    const ownerMaxRank=os?(EVIDENCE_RANK[os.max_evidence_tier]??0):3;
    const claimed=rec&&typeof rec.evidence_tier==='string'&&Object.hasOwn(EVIDENCE_RANK,rec.evidence_tier)?rec.evidence_tier:null;
    let inferredRank=result==='UNREACHABLE'?0:(result==='MATCH'||result==='NOT_FOUND'||result==='FAILED')?(lookupMode==='attempt_key'?3:2):result==='PENDING'?2:1;
    let adapterRank=claimed!==null?Math.min(EVIDENCE_RANK[claimed],3):inferredRank;
    if(adapterRank>=3&&(lookupMode!=='attempt_key'||rec.attempt_id_matched===false))adapterRank=2;
    if(result==='UNREACHABLE')adapterRank=0;
    const effRank=Math.min(adapterRank,ownerMaxRank);
    const effTier=['E0','E1','E2','E3'][effRank];
    const beginMs=Number.isFinite(a.begin_ms)?a.begin_ms:0;
    const settleDelayMs=os?(os.settle_delay_s*1000):0;
    const settleOk=!os||(now()-beginMs>=settleDelayMs);
    const jobStatus=NORM_JOB_STATUS(rec&&rec.job_status);
    const expectedEnv=SAFE_ENV(rec&&rec.expected&&rec.expected.env);
    const observedEnv=SAFE_ENV(rec&&rec.observed&&rec.observed.env);
    const expectedSha=SAFE_SHA(rec&&rec.expected&&rec.expected.artifact_sha);
    const observedSha=SAFE_SHA(rec&&rec.observed&&rec.observed.artifact_sha);
    const readbackAt=SAFE_ISO(rec&&rec.readback_at);
    const errorCode=result==='FAILED'?(CODE(rec&&rec.error_code)??(jobStatus==='timed_out'?'JOB_TIMED_OUT':'JOB_FAILED')):null;
    const mismatchCode=result==='MISMATCH'?(expectedSha&&observedSha&&expectedSha!==observedSha?'ARTIFACT_SHA_MISMATCH':expectedEnv&&observedEnv&&expectedEnv!==observedEnv?'ENVIRONMENT_MISMATCH':'READBACK_MISMATCH'):null;
    const sideEffectFree=!!(result==='FAILED'&&jobStatus!=='timed_out'&&rec&&rec.side_effect_free===true&&rec.not_executed===true);
    const canAutoFailedRelease=sideEffectFree&&lookupMode==='attempt_key'&&complete&&(!os||(os.max_evidence_tier==='E3'&&effTier==='E3'&&settleOk&&(os.risk_class!=='delete'||rec.tombstone_verified===true)));
    try{write({type:'verify',attempt_id:id,op_kind:a.op_kind,record_ref:REF(receipt&&receipt.record_ref),...(lookupKey!==null?{lookup_k:REF(lookupKey)}:{}),result,...(result==='NOT_FOUND'&&complete?{lookup_complete:true}:{}),observed_k:rec&&rec.found?pickK(rec.observed,keys):null,...(jobStatus?{job_status:jobStatus}:{}),...(errorCode?{error_code:errorCode}:{}),...(mismatchCode?{mismatch_code:mismatchCode}:{}),...(result==='FAILED'?{side_effect_free:sideEffectFree}:{}),...(expectedEnv?{expected_env:expectedEnv}:{}),...(observedEnv?{observed_env:observedEnv}:{}),...(expectedSha?{expected_artifact_sha:expectedSha}:{}),...(observedSha?{observed_artifact_sha:observedSha}:{}),...(readbackAt?{readback_at:readbackAt}:{}),...(os?{evidence_tier:effTier,owner_max_tier:os.max_evidence_tier,lookup_mode:lookupMode,settle_ok:settleOk}:{})});}catch{}
    if(a.outcome==='PENDING'&&os&&Number.isFinite(a.pending_since)&&(now()-a.pending_since>=os.pending_max_s*1000)){
      a.outcome='UNKNOWN';a.why='PENDING_MAX_EXCEEDED';
    }
    if((a.outcome==='UNKNOWN'||a.outcome==='PENDING')&&!a.resolved){
      if(result==='MATCH'){
        try{write({type:'resolve',attempt_id:id,resolution:'delivered',by:'verify'});}catch{}
        settleGrantCommit(a.grant_id,id);
      }else if(result==='FAILED'&&a.outcome==='PENDING'){
        if(canAutoFailedRelease){
          try{write({type:'resolve',attempt_id:id,resolution:'failed',by:'verify',side_effect_free:true});}catch{}
          settleGrantRelease(a.grant_id,id,errorCode??'JOB_FAILED');
        }
      }else if(result==='NOT_FOUND'&&lookupMode==='attempt_key'&&complete){
        const canAutoNotExec=!os||(os.max_evidence_tier==='E3'&&effTier==='E3'&&settleOk&&(os.risk_class!=='delete'||rec.tombstone_verified===true));
        if(canAutoNotExec){
          try{write({type:'resolve',attempt_id:id,resolution:'not_executed',by:'reconcile'});}catch{}
          settleGrantRelease(a.grant_id,id,'NOT_EXECUTED');
        }
      }
    }
    return result;
  }
  // requests being answered, by request_id and by approval
  const inFlight=new Map();
  const proofKeyOf=(q)=>{try{const s=q&&q.proof&&q.proof.statement;if(typeof s!=='string'||s.length>256*1024||!s.startsWith(GUARD_MAGIC))return null;
    const st=parseStatement(Buffer.from(s,'utf8'));return st&&st.v===1&&st.kind==='approve'&&typeof st.nonce==='string'?K('aproof',st.nonce):null;}catch{return null;}};
  /** an agent request. peer = {uid} of the connecting process (SO_PEERCRED)
   *  marks a signed request's refusal not_sent:true only when the journal shows that neither this request_id nor its approval ran */
  async function request(req,peer){
    const q=req&&typeof req==='object'?req:{};
    const id=typeof q.request_id==='string'?'i'+q.request_id:null,pk=proofKeyOf(q);
    const keys=[id,pk].filter(Boolean);
    for(const k of keys)inFlight.set(k,(inFlight.get(k)??0)+1);
    try{
      const r=await requestOnce(req,peer);
      try{
        if(!r||!pk||r.duplicate===true)return r;
        const denied=((r.verdict==='DENIED'||r.verdict==='UNRESOLVED')&&r.outcome==='NOT_EXECUTED')||((r.verdict==='DENIED'||r.verdict==='ADMITTED')&&r.outcome==='NOT_SENT');
        if(!denied)return r;
        if(AP&&await anchorGate())return r;
        if(hostFail||anchorFail||!J.ok||!J.attempts||typeof r.request_id!=='string'||active.has(r.request_id))return r;
        if(keys.some((k)=>inFlight.get(k)>1))return r;
        if(['IFC_PROOF_REUSED','REQUEST_ID_REUSED'].includes(r.reason)||J.conflicts.has(r.request_id))return r;
        const a=J.attempts.get(r.request_id);
        if(a&&!(r.outcome==='NOT_SENT'&&a.outcome==='NOT_SENT'))return r;
        const used=J.proofs.get(pk),held=proofRid.get(pk);
        if((used!==undefined&&used!==r.request_id)||(held&&held!==r.request_id))return r;
        r.not_sent=true;
      }catch{}
      return r;
    }finally{for(const k of keys){const n=inFlight.get(k)-1;if(n>0)inFlight.set(k,n);else inFlight.delete(k);}}
  }
  async function requestOnce(req,peer){
    const r=req&&typeof req==='object'?req:{};
    const rid=typeof r.request_id==='string'&&ID_RE.test(r.request_id)?r.request_id:null;
    const op=typeof r.op_kind==='string'?r.op_kind:'';
    const base={request_id:rid,attempt_ref:rid?rid.slice(0,12):null};
    const t0=performance.now();const budgetLeft=()=>budgetMs-(performance.now()-t0);
    if(hostFail)return res('DENIED','NOT_EXECUTED',[hostFail],base);
    {const ks=ksCheck(ksKnown(r.agent),op);if(ks.blocked)return res('DENIED','NOT_EXECUTED',[ks.code],{...base,kill_switch_scope:ks.scope??null,kill_switch_target:ks.target??null});}
    {const tc=checkTaintedForTrustedAction({args:r.args,proof:r.proof},'actuate request');if(!tc.ok)return res('DENIED','NOT_EXECUTED',[tc.code],base);}
    const who=ifcWho(r,peer);let clean=null;
    {const dlp=runDlpCheck(op,r.args);const ifail=ifcObserve(who,op,dlp,rid);if(ifcClean.has(dlp))clean=ifcPass(rid,op,dlp.sanitized);if(dlp.blocked)return res('DENIED','NOT_EXECUTED',[dlp.code],{...base,dlp_categories:dlp.categories,dlp_finding_count:dlp.findings.length});
      if(ifail)return res('DENIED','NOT_EXECUTED',[ifail],base);if(dlp.mode==='sanitize'&&dlp.findings.length>0)r.args=dlp.sanitized;}
    const replay=!!rid&&J.ok&&J.attempts.has(rid);   // a journaled repeat runs nothing and is answered from the journal below
    {const ah=replay?null:earlyAfterHours(op,r.args);if(ah)return res('DENIED','NOT_EXECUTED',[ah.code],{...base,...ah.x});}
    {const hs=assuranceHardStop(op);if(hs)return res('DENIED','NOT_EXECUTED',[hs],base);}
    if(!replay){const x=ifcCheck(who,op,r,false,clean);if(x)return res('DENIED','NOT_EXECUTED',[x.code],{...base,ifc_labels:x.labels,ifc_until:x.until??null});}
    if(AP||anchorFail){const af=await anchorGate();if(af)return res('DENIED','NOT_EXECUTED',[af],base);}
    // 1-3 delegation (looked up by sha in the Broker's own store; the caller cannot supply the record)
    {const pc=policySync();if(pc)return res('DENIED','NOT_EXECUTED',[pc],base);}
    const d=o.delegations.get(r.delegation_sha);
    const uids=typeof r.agent==='string'?o.agents.get(r.agent):null;
    const hostPeer=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    const agent=uids&&peer&&Number.isInteger(peer.uid)&&(uids.has(peer.uid)||hostPeer)?r.agent:'\u0000unbound';
    const dc=delegationCheck(d,agent,op);if(!dc.ok)return res('DENIED','NOT_EXECUTED',[dc.reason],base);
    if(!rid)return res('DENIED','NOT_EXECUTED',['REQUEST_ID_BAD'],base);
    if(!cardScope.has(rid))cardScope.set(rid,{agent,tenant:tenantOf(agent)});
    // once per request_id: a repeat runs nothing and answers what the journal holds
    if(!J.ok)return res('DENIED','NOT_EXECUTED',[J.code],base);
    // a repeat must be the same request: same operation, delegation, agent and arguments (req_k); otherwise it is refused and never
    // answered with the earlier outcome. Attempts journaled before 0.3.0-rc6 have no req_k: only the operation kind is compared.
    let req_k=null;try{req_k=K('areq',[op,String(r.delegation_sha??''),String(r.agent??''),r.args??null]);}catch{return res('DENIED','NOT_EXECUTED',['ARGS_NOT_OBJECT'],base);}
    const prior=J.attempts.get(rid);
    if(prior&&((prior.req_k&&prior.req_k!==req_k)||(prior.op_kind&&prior.op_kind!==op)))return res('DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED'],base);
    if(prior){const priorAct=o.actuators.get(op);const isAsyncPending=prior.outcome==='PENDING'&&priorAct&&priorAct.ownerSpec&&priorAct.ownerSpec.execution_mode==='async'&&typeof prior.record_ref==='string'&&prior.record_ref.length>0;const out=isAsyncPending?'PENDING':(prior.outcome==='PENDING'?'UNKNOWN':prior.outcome);return res('ADMITTED',out,out==='UNKNOWN'?['UNKNOWN_DELIVERY']:[],{...base,duplicate:true,record_ref:prior.record_ref??null,...(isAsyncPending&&prior.code?{code:prior.code}:{}),...(typeof prior.verify==='string'&&out==='DELIVERED'?{verify:prior.verify}:{}),...(prior.resolved?{resolved:prior.resolved}:{})});}
    // a repeat of a request_id that is still being handled (resolving can take seconds now that it does not block the Broker) runs
    // nothing: it may be sent by the first call, so the answer is UNKNOWN, exactly as for a repeat after its begin line
    if(active.has(rid)&&activeReq.get(rid)!==req_k)return res('DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED'],base);
    if(active.has(rid))return res('ADMITTED','UNKNOWN',['UNKNOWN_DELIVERY','REQUEST_IN_PROGRESS'],{...base,duplicate:true,record_ref:null});
    let circuit=null;
    active.add(rid);activeReq.set(rid,req_k);try{return await (async()=>{
    // 4 actuator
    const act=o.actuators.get(op);if(!act)return res('DENIED','NOT_EXECUTED',['ACTUATOR_NOT_REGISTERED'],base);
    {const sb=requestShapeBad(r,op,act);if(sb)return res('DENIED','NOT_EXECUTED',[sb],base);}
    // before resolveTarget (which may use the network and the credential, e.g. git.push https ls-remote), in this order:
    //   a) owner approval + signature: form, SSH signature, expiry, single use (IFC_PROOF_*), unless the caller is a Guard host uid
    //   b) the target the actuator declares from the args alone (meta.target_from) must be the signed target -> TARGET_CHANGED
    //   c) that target must be inside the delegation -> DELEGATION_TARGET_OUT_OF_SCOPE
    // so none of these refusals starts a git process, opens a connection or hands out the credential.
    const hostPeer7=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    // a logged-push caller that presents no owner-signed statement: it can only ever get the logged git.push path (checked below,
    // before resolveTarget and again on the resolved plan); anything else is IFC_PROOF_REQUIRED exactly as for any other caller.
    const loggedPeer=!hostPeer7&&!!peer&&Number.isInteger(peer.uid)&&loggedUids.has(peer.uid)&&(r.proof===undefined||r.proof===null);
    // judged before the statement is checked, so no await lies between its single-use check and its consumption
    const tierCheck=act.ownerSpec?await checkMinEvidenceTier(act.ownerSpec,d):null;
    let pre=null,proof_k=null;
    const openCircuit=()=>res('DENIED','NOT_EXECUTED',['CIRCUIT_BREAKER_OPEN'],{...base,retry_after_ms:breaker.wait(op)||1});
    // asked before a statement, budget or grant is spent. A statement already consumed by this call lets it go on.
    const admitCircuit=(heldBody=null)=>{
      if(circuit)return circuit.stale()&&!(proof_k&&J.proofs.get(proof_k)===rid)?openCircuit():null;
      const t=breaker.admit(op);if(t.ok){circuit=t;return null;}
      const h=heldBody&&J.unknownByBody.get(heldBody);   // an UNKNOWN of the same body is reported as such, breaker or not
      if(h)return res('ADMITTED','NOT_SENT',[],{...base,code:'UNKNOWN_PRIOR_SAME_BODY',held_ref:J.attempts.get(h)?.ref??null});
      return openCircuit();};
    const resolveFailed=(code)=>{if(circuit&&transportCode(code))circuit.record(true);};
    if(loggedPeer&&(!LOGGED_OPS.has(op)||d.approval!=='pre'||!act.policy||typeof act.policy.loggedRef!=='function'||typeof act.policy.loggedPush!=='function'))
      return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED'],base);
    // a budgeted grant (src/grant.mjs) in place of a per-request owner statement: no statement presented, a registered grant named
    let grant=null;
    if(!hostPeer7&&!loggedPeer&&(r.proof===undefined||r.proof===null)&&r.grant_id!==undefined){
      const gc=grantGate(r.grant_id,agent,op,act);if(gc)return res('DENIED','NOT_EXECUTED',[gc],base);grant=J.grants.get(r.grant_id);}
    if(!hostPeer7&&!loggedPeer&&!grant){
      pre=await preCheckGuardProof(r.proof,{verifier:o.verifier,mode:o.approvalMode,now});
      if(!pre.ok)return res('DENIED','NOT_EXECUTED',[pre.reason],base);
      if(J.restoredBefore&&!(Date.parse(pre.st.issued_at)>J.restoredBefore))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REUSED'],base);
      proof_k=K('aproof',pre.nonce);const holder=proofRid.get(proof_k);   // single use: one request_id per signed Guard statement
      const usedBy=J.proofs.get(proof_k);
      if((usedBy!==undefined&&usedBy!==rid)||(holder&&holder!==rid)){
        // a signed statement used first by ANOTHER request that was sent (or may have been): the Guard will record "not sent"
        // for this one while the Broker journal holds the send. Recorded once and shown to the owner as a warning.
        const used=J.proofs.get(proof_k);const ua=used?J.attempts.get(used):null;
        if(used&&used!==rid&&ua&&ua.outcome!=='NOT_SENT'&&!J.conflicts.has(rid)){try{write({type:'proof_conflict',attempt_id:used,request_id:rid});}catch{}}
        return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REUSED'],base);}
    }
    // the signed recipient must lie in this operation's target namespace (a card signed for another kind names another namespace)
    if(pre&&!inNs(act.meta,pre.st.recipient?.id))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_MISMATCH'],base);
    let early=null;try{early=targetOf(act.meta,r.args);}catch{early=null;}
    if(early){
      if(pre&&pre.st.recipient?.id!==early.target_id)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED','IFC_PROOF_MISMATCH'],base);
      const sc=checkTargetScope(d,early);if(!sc.ok)return res('DENIED','NOT_EXECUTED',[sc.reason],base);
    }
    // a grant: the declared target must be covered and unprotected before resolveTarget (no network for a target the grant cannot cover)
    if(grant){if(!early&&resolvesOverNetwork(act.meta))return res('DENIED','NOT_EXECUTED',['TARGET_UNDECLARED'],base);
      if(early){const gt=grantTargetCheck(grant,op,early.target_kind,early.target_id);if(gt)return res('DENIED','NOT_EXECUTED',[gt],base);}}
    // logged-push caller: the declared ref must already be a configured ref that matches logged_refs and no protected ref, judged from
    // the args and the policy file alone (no git, no network, no credential), so a ref that could never be logged is refused here.
    if(loggedPeer){const lp=op==='slack.post'?'slack:':'git:';const ref=early&&typeof early.target_id==='string'&&early.target_id.startsWith(lp)?early.target_id.slice(lp.length):null;
      let lr=null;try{lr=ref?act.policy.loggedRef(ref,o.ctxFor(op)):null;}catch{lr=null;}
      if(!lr||lr.ok!==true)return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED','GIT_PUSH_NOT_LOGGED'],base);}
    // WRITE-AHEAD: the signed statement is consumed durably (journal 'consume' line fsync'd, then the tail anchor renamed and
    // the directory fsync'd) BEFORE the first step that may use a credential or the network, and after every check that needs
    // neither (so a request with another body / target refused locally does not burn the owner's statement):
    //   resolve_network actuators (git.push https: ls-remote): here, before resolveTarget; the declared body (content_arg) is
    //     compared with the signed preview.text first (IFC_PROOF_MISMATCH, nothing consumed). A refusal AFTER this point (the tip
    //     moved: IFC_PROOF_MISMATCH) leaves the statement consumed (the owner signs again).
    //   other actuators (resolveTarget is a local read): right after the full statement match below, before card / begin / execute.
    // No await between the single-use check above and the consume line: two requests with one statement cannot both pass.
    const consume=()=>{if(!proof_k||J.proofs.get(proof_k)===rid)return null;
      try{write({type:'consume',request_id:rid,proof_k});return null;}catch(e){return res('DENIED','NOT_EXECUTED',[CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED'],base);}};
    if(pre&&resolvesOverNetwork(act.meta)){
      if(!early)return res('DENIED','NOT_EXECUTED',['TARGET_UNDECLARED'],base);   // fail closed: a network resolve needs the declared target
      const body=contentOf(act.meta,r.args);
      if(body!==undefined&&(body===null||pre.st.preview?.text!==body))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_MISMATCH'],base);
      const bl=boundLineOf(act.meta,r.args);
      if(bl!==undefined&&(bl===null||typeof pre.st.preview?.text!=='string'||!pre.st.preview.text.split('\n').includes(bl)))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_MISMATCH'],base);
      const b=admitCircuit();if(b)return b;
      const c=consume();if(c)return c;}
    if(!pre&&resolvesOverNetwork(act.meta)){const b=admitCircuit();if(b)return b;}
    // 5 target
    // resolving may use only what is left of the budget after the execute window and the read-back are reserved
    const execMs=execTimeoutMs??execWindowOf(act.meta);const resolveLeft=()=>budgetLeft()-execMs-reserveMs;
    let rt;try{rt=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch{rt={ok:false,code:'RESOLVE_THREW'};}
    if(rt&&typeof rt.then==='function')rt=await settle(rt,resolveLeft(),!!pre&&J.proofs.get(proof_k)!==rid);
    if(!rt||rt.ok!==true||!rt.plan||typeof rt.plan.target_id!=='string'){resolveFailed(rt&&rt.code);return res('UNRESOLVED','NOT_EXECUTED',['TARGET_UNRESOLVED'],{...base,code:CODE(rt&&rt.code)});}
    const plan=rt.plan;
    if(early&&(plan.target_id!==early.target_id||plan.target_kind!==early.target_kind))return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);   // the resolved target is the one checked above
    if(!inNs(act.meta,plan.target_id))return res('DENIED','NOT_EXECUTED',['TARGET_NAMESPACE_MISMATCH'],base);
    // 6-7 target scope and conditions
    const tc=checkTarget(d,plan);if(!tc.ok)return res('DENIED','NOT_EXECUTED',[tc.reason],base);
    const ownerSpec=act.ownerSpec??null;
    const digest=typeof plan.body_digest==='string'?plan.body_digest:sha256(canon(plan.body??null));
    const bind=plan.bind&&typeof plan.bind==='object'&&!Array.isArray(plan.bind)?plan.bind:{};
    // Pillar 3 (D3=B): check minimum evidence tier for external v2 ops
    if(ownerSpec){
      if(!tierCheck.ok)return res('DENIED','NOT_EXECUTED',[tierCheck.code],base);
      if(d.v===2&&d.require_remote_cas===true&&ownerSpec.precondition_mode!=='remote_cas')return res('DENIED','NOT_EXECUTED',['PRECONDITION_CAS_REQUIRED'],base);
    }
    // Pillar 2 (M-3): precondition validation
    const pcChk=checkPrecondition(ownerSpec,plan);if(!pcChk.ok)return res('DENIED','NOT_EXECUTED',[pcChk.code],base);
    const precond=pcChk.precondition;
    // Pillar 1 (H-1): core derives budget amount & unit directly from bind/args (never trusts plan.facts)
    let coreBudget=null;
    if(ownerSpec&&ownerSpec.budget_source){
      const bd=deriveCoreBudget({ownerSpec,bind,args:r.args,facts:plan.facts});
      if(!bd.ok)return res('DENIED','NOT_EXECUTED',[bd.code],base);
      coreBudget=bd.budget;
    }
    // Pillar 4 (D4=C, H-4, M-4): deterministic core-rendered hybrid preview bound by preview_sha256
    let pv2=null;
    if(ownerSpec){
      pv2=buildCorePreview({op_kind:op,target_kind:plan.target_kind,target_id:plan.target_id,ownerSpec,budget:coreBudget,precondition:precond,body_content:plan.body?.content,body_sha256:digest,adapter_note:plan.preview_note,bind,args:r.args,facts:plan.facts});
      if(!pv2.ok)return res('DENIED','NOT_EXECUTED',[pv2.code],base);
    }
    // the grant again on the resolved plan: covered, unprotected, within v1 byte bound or v2 cumulative budget
    if(grant){const gt=grantTargetCheck(grant,op,plan.target_kind,plan.target_id);if(gt)return res('DENIED','NOT_EXECUTED',[gt],base);
      if(grant.max_bytes!==undefined){const b=plan.facts&&typeof plan.facts==='object'?plan.facts.bytes:undefined;if(!Number.isInteger(b)||b>grant.max_bytes)return res('DENIED','NOT_EXECUTED',['GRANT_BOUND_EXCEEDED'],base);}
      if(grant.v===2){
        if(!coreBudget)return res('DENIED','NOT_EXECUTED',['GRANT_BUDGET_METRIC_BAD'],base);
        const gb2=chainBudget(J.grants.get(grant.grant_id),now(),coreBudget);if(gb2)return res('DENIED','NOT_EXECUTED',[gb2],base);
      }}
    const plan_k=pv2?K('aplan',[op,plan.target_id,digest,pv2.preview_sha256]):K('aplan',[op,plan.target_id,digest]);
    const bind_k=precond?K('abind',[op,plan.target_id,digest,bind,precond]):K('abind',[op,plan.target_id,digest,bind]);
    const deny_k=K('adeny',[op,plan.target_id,typeof plan.deny_key==='string'?plan.deny_key:digest]);
    // 8 human denials (journal, survive a restart: same or reworded body, any request_id)
    if(J.cards.get(rid)?.state==='rejected')return res('DENIED','NOT_EXECUTED',['APPROVAL_REJECTED'],base);
    if(J.rejected.has(deny_k))return res('DENIED','NOT_EXECUTED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED'],base);
    // 7b owner approval + signature required: an owner-signed Guard statement for exactly this target and body. An agent calling
    // actuate directly without one is refused. guard_host_uids (a Guard host uid that needs none) exists but is OFF unless enabled explicitly.
    // the plan part of the signed statement (target, body, bind); synchronous, so the single-use check above and this mark are
    // not separated by an await
    if(pre){const pc=matchGuardProof(pre.st,plan,op,pv2?pv2.preview_sha256:undefined);if(!pc.ok)return res('DENIED','NOT_EXECUTED',[pc.reason],base);
      {const b=admitCircuit(K('abody',[op,plan.target_id,digest]));if(b)return b;}
      proofRid.set(proof_k,rid);
      const c=consume();if(c)return c;}   // no-op when consumed above (resolve_network); else the write-ahead point
    // the scan of published content is asynchronous: after the statement is consumed, before any card, budget or grant is used
    if(publishedBy(plan)){const pd=await planDlp(who,op,plan,resolveLeft());if(pd)return res('DENIED','NOT_EXECUTED',[pd.code],{...base,...pd.x});}
    // 8a the logged exception (git.push and git.push_commits ONLY; see LOGGED_OPS): no owner card when ALL of these hold: no owner-signed statement was
    //    presented (the caller is a Guard-host uid, or a logged-push uid of logged_push_uids), the delegation is pre-approving, and the actuator's own branch policy says the
    //    resolved ref is in logged_refs, not hard-protected, not in protected_refs, and the plan is a plain fast-forward. Such a push
    //    is still recorded: a 'git-push-logged' line (ref, base commit, path, digest; never content) is written BEFORE the begin line,
    //    and a failed write refuses the push (fail closed). Every other case keeps the floor below.
    const logged=!pre&&!grant&&d.approval==='pre'?loggedOf(act,op,plan):null;
    // a logged-push caller never gets an owner card from the Broker: not logged on the resolved plan -> refused, nothing written
    if(loggedPeer&&!logged)return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED','GIT_PUSH_NOT_LOGGED'],base);
    if(!circuit){const b=admitCircuit(K('abody',[op,plan.target_id,digest]));if(b)return b;}
    // safety settings on the resolved plan, per authenticated caller
    {const ah=afterHours(op,act,plan.target_id);if(ah)return res('DENIED','NOT_EXECUTED',[ah.code],{...base,...ah.x});}
    if(!J.cards.has(rid)){const cd=uxCooldown.checkAndRecord({principal:peerKeyOf(peer),agent,scope:op,target:plan.target_id},now());if(cd.blocked)return res('DENIED','NOT_EXECUTED',[cd.code],{...base,cooldown:true,retry_after_s:cd.retry_after_s});}
    const spend=budgetTracker.enabled?budgetOf(bind,coreBudget):null;
    let charged=null;
    const budget=(record)=>{if(!spend)return null;const bChk=budgetTracker.checkAndRecord({...budgetKey(agent,peer),scope:op,...spend,nowMs:now(),record,releasable:record});if(bChk.charge)charged=bChk.charge;
      return bChk.blocked?res('DENIED','NOT_EXECUTED',[bChk.code],{...base,current_total:bChk.current_total,projected_total:bChk.projected_total,max_cumulative:bChk.max_cumulative}):null;};
    {const b=budget(false);if(b)return b;}
    // 8 owner card. Decision floor (src/flow.mjs actionFloor): an operation that is not reversible or that widens authority is never
    // run on a pre-approving delegation alone; without an owner-signed Guard statement it takes the owner card path.
    // a valid grant stands in for the owner card (it is the owner's own signature, given once, with a budget)
    // H11-M1: an owner-signed Guard card for a Broker operation (the Guard puts the reason BROKER_OPERATION and the operation's op_kind on
    // every such card, src/guard.mjs; the MCP shell refuses to hold a card without them, src/mcp/card.mjs) IS the owner's per-request
    // approval of exactly this target, body and bind: the Broker verified its signature, expiry, single use and plan match above. For an
    // approval:'card' delegation it therefore stands in for the Broker's own card, so one owner approval (e.g. via guard-approve-mcp)
    // executes once, with no second Broker card. A statement without both marks keeps the Broker card path unchanged.
    const guardCardApproved=!!pre&&Array.isArray(pre.st?.reasons)&&pre.st.reasons.includes('BROKER_OPERATION')&&pre.st.op_kind===op;
    if(!logged&&!grant&&!guardCardApproved&&(d.approval==='card'||(!pre&&ownerApprovalRequired(axesFor(act.meta,op))))){
      const c=J.cards.get(rid);
      const show=(card)=>{if(!previews.has(rid)){const preview=pv2?pv2.rendered:(typeof plan.body?.content==='string'?plan.body.content.slice(0,PREVIEW_CHARS):null);
        const statement=buildActuateStatement({nonce:card.nonce,op_kind:op,target_id:plan.target_id,body_sha256:digest,bind,delegation_sha:String(r.delegation_sha),agent,deadline:card.deadline,...(pv2?{preview_sha256:pv2.preview_sha256}:{})});
        previews.set(rid,{op_kind:op,target_id:plan.target_id,facts:plan.facts??{},preview,summary_3s:buildThreeSecondSummary({op_kind:op,target:plan.target_id,risk:riskOf(act,op,plan.target_id),amount:coreBudget?{value:coreBudget.amount,unit:coreBudget.unit}:(op==='payment.refund'&&refundOfBind(bind)?{value:refundOfBind(bind).amount_minor,unit:refundOfBind(bind).currency}:null)}),...(pv2?{preview_obj:pv2.preview_obj,preview_sha256:pv2.preview_sha256}:{}),body_sha256:digest,bind,nonce:card.nonce,statement:statement.toString('utf8'),statement_bytes:statement});}};
      if(!c){const deadline=now()+cardTtlMs;const nonce=randomBytes(16).toString('hex');
        try{write({type:'card',request_id:rid,op_kind:op,plan_k,deny_k,bind_k,deadline,nonce});}catch(e){return res('DENIED','NOT_EXECUTED',[e.code],base);}
        show(J.cards.get(rid));
        notify({event:'card',card_id:rid,op,target:plan.target_id,risk:riskOf(act,op,plan.target_id),expires_at:new Date(deadline).toISOString()});
        return res('UNRESOLVED','NOT_EXECUTED',['CARD_PENDING'],base);}
      if(c.plan_k!==plan_k)return res('DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED'],base);
      if(c.bind_k&&c.bind_k!==bind_k)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);   // content / path / symlink changed after the card was signed
      if(c.state==='rejected')return res('DENIED','NOT_EXECUTED',['APPROVAL_REJECTED'],base);
      if(c.state==='burned')return res('DENIED','NOT_EXECUTED',['BAD_SIGNATURE','REISSUE_REQUIRED'],base);
      if(c.state==='pending'){if(now()>=c.deadline)return res('DENIED','NOT_EXECUTED',['APPROVAL_EXPIRED'],base);show(c);return res('UNRESOLVED','NOT_EXECUTED',['CARD_PENDING'],base);}
      if(c.state!=='approved')return res('DENIED','NOT_EXECUTED',['APPROVAL_STATE_BAD'],base);
    }
    // W1-2: 3-axis assurance floor at the execution decision.
    //   owner-signed Guard statement / owner-signed grant / owner-approved Broker card -> human_approval
    //   documented logged exception (owner-configured logged_refs / logged_channels) or plain automatic execution -> logged
    // A floor of critical_approval is met by the owner's signature: the actuator engine has no second-approver quorum, so it is
    // enforced as "never below owner approval" (docs/WAVE1-SAFETY.md). hard_deny never executes. The owner-configured logged
    // exception is an explicit owner decision, not a silent downgrade, and is left as it was.
    {const info=getActuatorAssurance(op);
     if(info.registered&&info.floor==='hard_deny')return res('DENIED','NOT_EXECUTED',['ASSURANCE_DOWNGRADE_REJECTED'],base);
     if(info.registered){
       let level='logged';
       if(pre||grant||guardCardApproved)level='human_approval';
       else{const cc=J.cards.get(rid);if(cc&&cc.state==='approved')level='human_approval';}
       const want=info.floor==='critical_approval'?'human_approval':info.floor;
       // An automatic run that the existing decision floor allows (reversible, does not widen authority: e.g. a reversible
       // http.request from a Guard-host uid on a pre-approving delegation) is not a silent downgrade and keeps its behavior.
       // An automatic run of an operation whose axes require the owner's approval, if it ever got here, is refused.
       const autoAllowed=level==='logged'&&!ownerApprovalRequired(axesFor(act.meta,op));
       if(!logged&&!autoAllowed&&ASSURANCE_FLOOR_RANK[level]<ASSURANCE_FLOOR_RANK[want]){
         try{enforceActuatorAssurance(op,level);}catch(err){return res('DENIED','NOT_EXECUTED',[err.code??'ASSURANCE_DOWNGRADE_REJECTED'],base);}
         return res('DENIED','NOT_EXECUTED',['ASSURANCE_DOWNGRADE_REJECTED'],base);}}}
    // ADMITTED. Refusals that leave nothing (checked before any line is written) keep the actuator's code.
    if(plan.refuse)return res('ADMITTED','NOT_SENT',[],{...base,code:CODE(plan.refuse)??'ACTUATOR_REFUSED'});
    const body_k=K('abody',[op,plan.target_id,digest]);
    const held=J.unknownByBody.get(body_k);if(held)return res('ADMITTED','NOT_SENT',[],{...base,code:'UNKNOWN_PRIOR_SAME_BODY',held_ref:J.attempts.get(held)?.ref??null});
    // TOCTOU: resolve the target again right before the begin line; any change of real path, content hash or declared binding = DENIED
    {let again,thrown=null;try{again=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch(e){again=null;thrown=CODE(e&&e.code);}
     if(again&&typeof again.then==='function')again=await settle(again,resolveLeft(),false);
     // a second resolve that FAILED (timeout, network, actuator error) says nothing about the target: report its own code, run nothing.
     // TARGET_CHANGED is only for a second resolve that succeeded and describes something else than what was signed.
     if(!again||again.ok!==true||!again.plan||typeof again.plan!=='object'){const code=(again&&CODE(again.code))??thrown??'TARGET_RESOLVE_FAILED';
       resolveFailed(code);
      return res('UNRESOLVED','NOT_EXECUTED',[code,'TARGET_UNRESOLVED'],{...base,code});}
     const ap=again.plan;const ad=ap?(typeof ap.body_digest==='string'?ap.body_digest:sha256(canon(ap.body??null))):null;
     const pc2=checkPrecondition(ownerSpec,ap);
     if(!pc2.ok)return res('DENIED','NOT_EXECUTED',[pc2.code],base);
     if(precond&&canon(pc2.precondition)!==canon(precond))return res('DENIED','NOT_EXECUTED',['PRECONDITION_DRIFT'],base);
     const abind2=ap&&ap.bind&&typeof ap.bind==='object'&&!Array.isArray(ap.bind)?ap.bind:{};
     const abindK2=pc2.precondition?K('abind',[op,ap.target_id,ad,abind2,pc2.precondition]):K('abind',[op,ap.target_id,ad,abind2]);
     if(!ap||ap.target_id!==plan.target_id||ad!==digest||abindK2!==bind_k)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);
     // the logged path is decided again on the re-resolved plan (the policy file may have changed): no longer logged -> no send
     if(logged){const l2=loggedOf(act,op,ap);if(!l2||l2.ref!==logged.ref||l2.commit!==logged.commit||l2.path!==logged.path||l2.new_sha!==logged.new_sha)return res('DENIED','NOT_EXECUTED',['GIT_PUSH_LOGGED_CHANGED'],base);}}
    // execute gets its whole window or does not start: the answer always reaches the Guard before its call times out
    if(budgetLeft()<execMs+reserveMs)return res('ADMITTED','NOT_SENT',[],{...base,code:'REQUEST_BUDGET_EXCEEDED'});
    // the kill switch again, after resolving and verifying, before a grant use is spent or the begin line is written
    {const ks=ksCheck(agent,op);if(ks.blocked)return res('DENIED','NOT_EXECUTED',[ks.code],{...base,kill_switch_scope:ks.scope??null,kill_switch_target:ks.target??null});}
    {const ah=afterHours(op,act,plan.target_id);if(ah)return res('DENIED','NOT_EXECUTED',[ah.code],{...base,...ah.x});}
    const ifcTicket={};
    {const x=ifcCheck(who,op,r,true,clean,ifcTicket);if(x)return res('DENIED','NOT_EXECUTED',[x.code],{...base,ifc_labels:x.labels,ifc_until:x.until??null});}
    // what the owner may have withdrawn while this request waited: a denial, the delegation, the grant
    const withdrawn=()=>{
      if(J.cards.get(rid)?.state==='rejected')return ['APPROVAL_REJECTED'];
      if(J.rejected.has(deny_k))return ['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED'];
      const pc=policySync();if(pc)return [pc];
      const dc2=delegationCheck(o.delegations.get(r.delegation_sha),agent,op);if(!dc2.ok)return [dc2.reason];
      if(grant){const t=now();for(const g of grantLineage(J.grants,grant.grant_id)){if(g.revoked)return ['GRANT_REVOKED'];if(!(t<g.expires_ms))return ['GRANT_EXPIRED'];}}
      return null;};
    {const w=withdrawn();if(w)return res('DENIED','NOT_EXECUTED',w,base);}
    {const b=admitCircuit();if(b)return b;}
    {const b=budget(true);if(b)return b;}
    let grantSpent=false;
    // nothing was dispatched: give the budget charge and the grant use back, each recorded as a new journal line
    const unspend=(reason='NOT_SENT')=>{
      if(charged){const c=charged;charged=null;try{write({type:'budget-release',attempt_id:rid,charge:c.id,reason,t:now()});budgetTracker.release(c);}catch{}}
      if(grantSpent){grantSpent=false;const g=J.grants.get(grant.grant_id);
        if(g&&g.v!==2&&g.used.has(rid)){try{write({type:'grant-release',grant_id:grant.grant_id,attempt_id:rid,reason,v1:true,t:now()});}catch{}}
        else settleGrantRelease(grant.grant_id,rid,reason);}};
    // the grant's budget is spent HERE, durably, before the begin line: checked and written with no await in between (two requests
    // cannot both take the last use), and a restart counts this line again (the budget never comes back)
    if(grant){
      const curG=J.grants.get(grant.grant_id);
      const gb=chainBudget(curG,now(),curG&&curG.v===2?coreBudget:null);if(gb){unspend();return res('DENIED','NOT_EXECUTED',[gb],base);}
      try{
        if(curG&&curG.v===2){
          write({type:'grant-reserve',grant_id:grant.grant_id,attempt_id:rid,request_id:rid,op_kind:op,amount:coreBudget.amount,unit:coreBudget.unit,t:now()});
        }else{
          write({type:'grant-use',grant_id:grant.grant_id,request_id:rid,op_kind:op,t:now()});
        }
      }catch(e){unspend();return res('DENIED','NOT_EXECUTED',[CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED'],base);}
      grantSpent=true;
      notify({event:'grant_use',grant_id:grant.grant_id,op,target:plan.target_id,risk:riskOf(act,op,plan.target_id),uses:curG.uses,max_uses:curG.max_uses});}
    if(logged){try{write(GIT_LOGGED.has(op)?{type:'git-push-logged',phase:'intent',request_id:rid,op_kind:op,ref:logged.ref,commit:logged.commit,path:logged.path,digest,
        content_sha256:logged.content_sha256,pattern:logged.pattern,...loggedExtra(logged),delegation_k:K('adeleg',String(r.delegation_sha)),agent_k:K('aagent',String(agent))}
        :{type:'op-logged',phase:'intent',request_id:rid,op_kind:op,target:logged.ref,digest,pattern:typeof logged.pattern==='string'?logged.pattern.slice(0,200):null,delegation_k:K('adeleg',String(r.delegation_sha)),agent_k:K('aagent',String(agent))});}
      catch(e){unspend();return res('DENIED','NOT_EXECUTED',[CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED','GIT_PUSH_LOG_FAILED'],base);}}
    const lookupMode=act&&act.meta&&act.meta.reconcile&&act.meta.reconcile.lookup==='attempt_key'?'attempt_key':'none';
    const lookup_k=typeof plan.lookup_key==='string'&&REF(plan.lookup_key)?plan.lookup_key:(lookupMode==='attempt_key'?rid:null);
    const expClaims=plan.expected_claims&&typeof plan.expected_claims==='object'&&!Array.isArray(plan.expected_claims)?plan.expected_claims:null;
    const expKeys=expClaims?Object.keys(expClaims).sort():[];
    try{write({type:'begin',attempt_id:rid,op_kind:op,ref:rid.slice(0,12),body_k,plan_k,req_k,delegation_k:K('adeleg',String(r.delegation_sha)),target_id:plan.target_id,begin_ms:now(),...(pv2?{preview_sha256:pv2.preview_sha256}:{}),...(lookup_k?{lookup_k}:{}),...(expKeys.length?{claims_k:pickK(expClaims,expKeys),claim_keys:expKeys}:{}),...(proof_k?{proof_k}:{}),...(grant?{grant_id:grant.grant_id}:{})});}
    catch(e){unspend('NO_BEGIN');return res('ADMITTED','NOT_SENT',[],{...base,code:e.code})}
    previews.delete(rid);
    // Tier 2 anchor gate (src/anchor/policy.mjs): for an operation of a class the policy names, the journal state up to and including
    // this begin line is confirmed by every external sink BEFORE execute; a failure ends the attempt as NOT_SENT (nothing was sent).
    if(AP){const ax=axesFor(act.meta,op)??{reversible:false,widens_authority:true};const cls=AP.classify({...ax,logged:!!logged});
      if(AP.needsPublish(cls)){const body=anchorBodyOf(J);let pb;try{pb=await AP.publish({...body,mac:hmac(canonLine(body),ANCHOR_DOMAIN)});}catch{pb={ok:false,code:'ANCHOR_EXTERNAL_UNAVAILABLE'};}
        const stop=(code)=>{try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code});}catch{}unspend();return res('DENIED','NOT_SENT',[code],{...base,code});};
        if(!pb||pb.ok!==true)return stop(CODE(pb&&pb.code)??'ANCHOR_EXTERNAL_UNAVAILABLE');
        try{write({type:'anchor-receipt',attempt_id:rid,anchored_seq:body.seq,sinks:pb.receipts.map((x)=>String(x.sink)),receipts_k:K('areceipt',pb.receipts)});}catch(e){return stop(CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED');}}
      else if(cls==='logged')AP.noteLogged();}
    // the anchor step may have used time: the same rule again, now with the begin line written (so the attempt ends NOT_SENT)
    if(budgetLeft()<execMs+reserveMs){try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code:'REQUEST_BUDGET_EXCEEDED'});}catch{}unspend();
      if(logged){try{write(loggedResult(logged,rid,op,digest,null,'NOT_SENT'));}catch{}}
      return res('ADMITTED','NOT_SENT',[],{...base,code:'REQUEST_BUDGET_EXCEEDED'});}
    {const ks=ksCheck(agent,op);if(ks.blocked){try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code:ks.code});}catch{}unspend();
      if(logged){try{write(loggedResult(logged,rid,op,digest,null,'NOT_SENT'));}catch{}}
      return res('DENIED','NOT_SENT',[ks.code],{...base,code:ks.code,kill_switch_scope:ks.scope??null,kill_switch_target:ks.target??null});}}
    {const ah=afterHours(op,act,plan.target_id);if(ah){try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code:ah.code});}catch{}unspend();
      if(logged){try{write(loggedResult(logged,rid,op,digest,null,'NOT_SENT'));}catch{}}
      return res('DENIED','NOT_SENT',[ah.code],{...base,code:ah.code,...ah.x});}}
    {const w=withdrawn();if(w){try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code:w[0]});}catch{}unspend();
      if(logged){try{write(loggedResult(logged,rid,op,digest,null,'NOT_SENT'));}catch{}}
      return res('DENIED','NOT_SENT',w,{...base,code:w[0]});}}
    // labels recorded while the anchor step waited; a release this call already used still covers it
    {const x=ifcCheck(who,op,r,true,clean,ifcTicket);if(x){try{write({type:'end',attempt_id:rid,outcome:'NOT_SENT',record_ref:null,claims_k:null,claim_keys:[],code:x.code});}catch{}unspend();
      if(logged){try{write(loggedResult(logged,rid,op,digest,null,'NOT_SENT'));}catch{}}
      return res('DENIED','NOT_SENT',[x.code],{...base,code:x.code,ifc_labels:x.labels,ifc_until:x.until??null});}}
    let rc;try{let ctx=o.ctxFor(op);
      if(op==='discord.post'&&ctx&&typeof ctx==='object')ctx={...ctx,retryCheck:()=>{const ks=ksCheck(agent,op);if(ks.blocked)return ks.code;const ah=afterHours(op,act,plan.target_id);if(ah)return ah.code;return withdrawn()?.[0]??null;}};
      rc=await withTimeout(act.execute(plan,rid,ctx),execMs,'ACTUATOR_TIMEOUT');}
    catch(e){rc={outcome:'UNKNOWN',record_ref:null,claims:{},code:e.code==='ACTUATOR_TIMEOUT'?'ACTUATOR_TIMEOUT':'ACTUATOR_EXECUTE_THREW'};}   // it may have acted: never NOT_SENT
    const outcome=['DELIVERED','PENDING','NOT_SENT','OBSERVED','UNKNOWN'].includes(rc&&rc.outcome)?rc.outcome:'UNKNOWN';
    const claims=rc&&rc.claims&&typeof rc.claims==='object'?rc.claims:{};const keys=Object.keys(claims).sort();
    const det=rc&&rc.detail&&typeof rc.detail==='object'?rc.detail:{};
    const end={type:'end',attempt_id:rid,outcome,record_ref:REF(rc&&rc.record_ref),claims_k:keys.length?pickK(claims,keys):null,claim_keys:keys,code:CODE(rc&&rc.code),
      http_status:INT(det.http_status),tries:INT(det.tries),wait_ms:INT(det.wait_ms),
      // 0.3.0-rc7: a failure's secret-free answer summary (message class, errors[] resource / field / code); re-checked here, never raw text
      ...(outcome!=='DELIVERED'&&cleanSummary(det.resp)?{resp:cleanSummary(det.resp)}:{})};
    if(outcome!=='NOT_SENT'){const f=ifc.observeOutput(who,ifcQ(op),undefined,now());if(f)ifc.broken=true;}
    try{write(end);}catch{}   // the begin line already makes this attempt UNKNOWN after a restart if the end line is lost
    circuit.record(actuatorFailure(outcome,end.code,end.http_status));
    // after execute only a built-in actuator's own pre-send refusal gives the charges back; an external actuator's NOT_SENT keeps them
    if(outcome==='NOT_SENT'&&sentNothing(op,act,rc))unspend();
    if(grant){
      if(outcome==='DELIVERED')settleGrantCommit(grant.grant_id,rid);
      // UNKNOWN and PENDING: HOLD reservation (D1=A)
    }
    if(logged){try{write(loggedResult(logged,rid,op,digest,end.record_ref,outcome));}catch{}}
    const out=res('ADMITTED',outcome,outcome==='UNKNOWN'?['UNKNOWN_DELIVERY']:[],{...base,record_ref:end.record_ref,code:end.code,http_status:end.http_status,...(end.resp?{resp:end.resp}:{})});
    if((end.record_ref&&(outcome==='DELIVERED'||outcome==='UNKNOWN'))||(outcome==='DELIVERED'&&lookupMode==='attempt_key'))out.verify=await verifyAttempt(rid,J.attempts.get(rid),act,{outcome,record_ref:end.record_ref,target_id:plan.target_id});   // rc10.3: the approved target, so a git verify checks that ref only
    return out;
    })();}finally{if(circuit)circuit.release();active.delete(rid);activeReq.delete(rid);}
  }
  /** 'actuate_prepare'. What the Guard needs to put bind_sha256 on its approval statement (the Guard
   *  approval statement v1, kind 'approve': the field exists there since the first version and the version is NOT raised; checkGuardProof wants v===1).
   *  Same checks as request() for steps 1-7 (host settings, delegation looked up by sha, agent bound to the peer uid, actuator, target,
   *  scope and conditions) and the human denial of this body; resolveTarget runs ONCE with the request_id the actuate call will use.
   *  Writes NOTHING (no journal line, no card, no nonce, no single-use mark) and answers hashes only, never the bind itself.
   *  actuate re-resolves and re-checks everything (bind_sha256 against its own bindSha256, TOCTOU) exactly as before. */
  async function prepare(req,peer){
    const r=req&&typeof req==='object'?req:{};
    const op=typeof r.op_kind==='string'?r.op_kind:'';
    const rid=typeof r.request_id==='string'&&ID_RE.test(r.request_id)?r.request_id:null;
    const no=(verdict,reasons,extra={})=>({verdict,reason:reasons[0],reasons,...extra});
    const t0=performance.now();
    if(hostFail)return no('DENIED',[hostFail]);
    {const ks=ksCheck(ksKnown(r.agent),op);if(ks.blocked)return no('DENIED',[ks.code],{kill_switch_scope:ks.scope??null,kill_switch_target:ks.target??null});}
    {const tc=checkTaintedForTrustedAction({args:r.args,proof:r.proof},'actuate prepare');if(!tc.ok)return no('DENIED',[tc.code]);}
    let clean=null;
    {const who=ifcWho(r,peer);const dlp=runDlpCheck(op,r.args);if(dlp.blocked){ifcObserve(who,op,dlp);return no('DENIED',[dlp.code],{dlp_categories:dlp.categories,dlp_finding_count:dlp.findings.length});}
      const f=ifcObserve(who,op,dlp,rid);if(ifcClean.has(dlp))clean=ifcPass(rid,op,dlp.sanitized);if(f)return no('DENIED',[f]);if(dlp.mode==='sanitize'&&dlp.findings.length>0)r.args=dlp.sanitized;}
    {const ah=earlyAfterHours(op,r.args);if(ah)return no('DENIED',[ah.code],ah.x);}
    {const hs=assuranceHardStop(op);if(hs)return no('DENIED',[hs]);}
    {const x=ifcCheck(ifcWho(r,peer),op,r,false,clean);if(x)return no('DENIED',[x.code],{ifc_labels:x.labels,ifc_until:x.until??null});}
    if(AP||anchorFail){const af=await anchorGate();if(af)return no('DENIED',[af]);}
    {const pc=policySync();if(pc)return no('DENIED',[pc]);}
    const d=o.delegations.get(r.delegation_sha);
    const uids=typeof r.agent==='string'?o.agents.get(r.agent):null;
    const hostPeer=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    const agent=uids&&peer&&Number.isInteger(peer.uid)&&(uids.has(peer.uid)||hostPeer)?r.agent:'\u0000unbound';
    const dc=delegationCheck(d,agent,op);if(!dc.ok)return no('DENIED',[dc.reason]);
    if(!rid)return no('DENIED',['REQUEST_ID_BAD']);
    if(!J.ok)return no('DENIED',[J.code]);
    if(J.attempts.has(rid)||J.cards.has(rid))return no('DENIED',['REQUEST_ID_REUSED']);
    const act=o.actuators.get(op);if(!act)return no('DENIED',['ACTUATOR_NOT_REGISTERED']);
    {const sb=requestShapeBad(r,op,act);if(sb)return no('DENIED',[sb]);}
    // the delegation scope of the target declared from the args alone, before resolveTarget (no network for an out-of-scope ask)
    let early=null;try{early=targetOf(act.meta,r.args);}catch{early=null;}
    if(early){const sc=checkTargetScope(d,early);if(!sc.ok)return no('DENIED',[sc.reason]);}
    {const w=breaker.wait(op);if(w)return no('DENIED',['CIRCUIT_BREAKER_OPEN'],{retry_after_ms:w});}
    // rate limit before resolveTarget (fail closed; counted per agent + op_kind + declared target, or + 'args' without one)
    {const key=canon([agent,op,early?early.target_id:'\u0000args']);const t=now();const w=(prepareSeen.get(key)??[]).filter((x)=>t-x<prepareRate.window_ms);
     if(w.length>=prepareRate.max){prepareSeen.set(key,w);return no('DENIED',['PREPARE_RATE_LIMITED']);}
     w.push(t);prepareSeen.set(key,w);if(prepareSeen.size>4096)for(const k of prepareSeen.keys()){if(k!==key){prepareSeen.delete(k);break;}}}
    let rt;try{rt=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch{rt={ok:false,code:'RESOLVE_THREW'};}
    if(rt&&typeof rt.then==='function')rt=await settle(rt,budgetMs-(performance.now()-t0),false);   // prepare writes nothing and consumes nothing
    if(!rt||rt.ok!==true||!rt.plan||typeof rt.plan.target_id!=='string')return no('UNRESOLVED',['TARGET_UNRESOLVED'],{code:CODE(rt&&rt.code)});
    const plan=rt.plan;
    if(early&&(plan.target_id!==early.target_id||plan.target_kind!==early.target_kind))return no('DENIED',['TARGET_CHANGED']);
    if(!inNs(act.meta,plan.target_id))return no('DENIED',['TARGET_NAMESPACE_MISMATCH']);
    {const pd=await planDlp(ifcWho(r,peer),op,plan,budgetMs-(performance.now()-t0));if(pd)return no('DENIED',[pd.code],pd.x);}
    const tc=checkTarget(d,plan);if(!tc.ok)return no('DENIED',[tc.reason]);
    {const ah=afterHours(op,act,plan.target_id);if(ah)return no('DENIED',[ah.code],ah.x);}
    const digest=typeof plan.body_digest==='string'?plan.body_digest:sha256(canon(plan.body??null));
    if(J.rejected.has(K('adeny',[op,plan.target_id,typeof plan.deny_key==='string'?plan.deny_key:digest])))return no('DENIED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']);
    const ownerSpec=act.ownerSpec??null;
    const bindObj=plan.bind&&typeof plan.bind==='object'&&!Array.isArray(plan.bind)?plan.bind:{};
    if(ownerSpec){
      const et=await checkMinEvidenceTier(ownerSpec,d);if(!et.ok)return no('DENIED',[et.code]);
      if(d.v===2&&d.require_remote_cas===true&&ownerSpec.precondition_mode!=='remote_cas')return no('DENIED',['PRECONDITION_CAS_REQUIRED']);
    }
    const pcChk=checkPrecondition(ownerSpec,plan);if(!pcChk.ok)return no('DENIED',[pcChk.code]);
    let coreBudget=null;
    if(ownerSpec&&ownerSpec.budget_source){
      const bd=deriveCoreBudget({ownerSpec,bind:bindObj,args:r.args,facts:plan.facts});
      if(!bd.ok)return no('DENIED',[bd.code]);
      coreBudget=bd.budget;
    }
    {const spend=budgetTracker.enabled?budgetOf(bindObj,coreBudget):null;   // refuse an over-budget card without spending anything
     if(spend){const bChk=budgetTracker.checkAndRecord({...budgetKey(agent,peer),scope:op,...spend,nowMs:now(),record:false});
       if(bChk.blocked)return no('DENIED',[bChk.code],{current_total:bChk.current_total,projected_total:bChk.projected_total,max_cumulative:bChk.max_cumulative});}}
    let pv2=null;
    if(ownerSpec){
      pv2=buildCorePreview({op_kind:op,target_kind:plan.target_kind,target_id:plan.target_id,ownerSpec,budget:coreBudget,precondition:pcChk.precondition,body_content:plan.body?.content,body_sha256:digest,adapter_note:plan.preview_note,bind:bindObj,args:r.args,facts:plan.facts});
      if(!pv2.ok)return no('DENIED',[pv2.code]);
    }
    const bind=declaredBind(plan);
    // the one exception to "hashes only": for payment.refund ONLY, the two values the owner must see and
    // sign, refund:{amount_minor,currency} (currency upper-cased), nothing else of the bind. A bind that is not a valid refund (or a
    // target that is not its payment intent) -> no card. actuate re-resolves and compares them with its own plan (IFC_PROOF_MISMATCH).
    let refund;
    if(op==='payment.refund'){const rf=refundOfBind(bind);if(!rf||plan.target_id!=='stripe:'+bind.payment_intent)return no('DENIED',['REFUND_BIND_BAD']);refund={amount_minor:rf.amount_minor,currency:rf.currency};}
    // logged: a HINT for the Guard that actuate from this caller, without an owner-signed statement, would take the logged git.push path
    // (Guard-host or logged-push caller, pre-approving delegation, the actuator's branch policy on this plan). actuate decides again.
    const loggedHint=!!peer&&Number.isInteger(peer.uid)&&(hostPeer||loggedUids.has(peer.uid))&&d.approval==='pre'&&!!loggedOf(act,op,plan);
    // content: the body the owner is shown and that checkGuardProof compares with the statement's preview.text (not the bind)
    return {verdict:'PREPARED',reason:'PREPARED',reasons:[],request_id:rid,op_kind:op,target_id:plan.target_id,body_sha256:digest,bind_sha256:bind?bindSha256(bind):null,content:typeof plan.body?.content==='string'?plan.body.content:null,statement:'guard-approval-v1',...(pv2?{preview_sha256:pv2.preview_sha256,preview_obj:pv2.preview_obj}:{}),...(refund?{refund}:{}),...(loggedHint?{logged:true}:{})};
  }
  // ---- owner only (the Broker checks the peer uid before calling these) ----
  function pending(){
    const attempts=[...J.attempts].filter(([,a])=>(a.outcome==='PENDING'||a.outcome==='UNKNOWN')&&!a.resolved||(a.outcome==='DELIVERED'&&a.verify&&a.verify!=='MATCH'))
      .map(([id,a])=>({attempt_id:id,ref:a.ref,op_kind:a.op_kind,state:a.outcome==='DELIVERED'?'UNVERIFIED':a.outcome,verify:a.verify??null,why:a.why??null,code:a.mismatch_code??a.error_code??a.code??null}));
    const cards=[...J.cards].filter(([,c])=>c.state==='pending').map(([id,c])=>{const {statement_bytes,...pv}=previews.get(id)??{};return {request_id:id,op_kind:c.op_kind,expired:now()>=c.deadline,...pv};});
    // approvals used by another request than the Guard's own (Guard evidence "not sent" vs Broker journal "sent")
    const warnings=[...J.conflicts.values()].map((w)=>({kind:'APPROVAL_USED_BY_OTHER_REQUEST',sent_attempt_id:w.attempt_id,sent_state:J.attempts.get(w.attempt_id)?.outcome??null,refused_request_id:w.request_id,at:w.at??null}));
    const held_reservations=[];
    const curT=now();
    for(const [gid,g] of J.grants){
      if(!g.reserved)continue;
      const actM=o.actuators.get(g.op_kind);
      const revAfterMs=((actM&&actM.ownerSpec&&actM.ownerSpec.reservation_review_after_s)||3600)*1000;
      for(const [aid,rv] of g.reserved){
        if(rv.state==='reserved')held_reservations.push({grant_id:gid,attempt_id:aid,amount:rv.amount,unit:rv.unit,t:rv.t,review_needed:(curT-rv.t)>=revAfterMs});
      }
    }
    return {attempts,cards,warnings,...(held_reservations.length?{held_reservations}:{})};
  }
  /** An owner card needs a SIGNATURE over the card's statement bytes (nonce, op, target, body hash, delegation, expiry), checked by the
   *  same verifier the Guard's card uses. No signature / a bad one burns the card (the agent must ask again with a new request_id). */
  async function approve({request_id,sig}){
    if(typeof o.verifier!=='function')throw fail('APPROVAL_VERIFIER_MISSING');
    const c=J.cards.get(request_id);if(!c||c.state!=='pending'||verifying.has(request_id))throw fail('CARD_NOT_PENDING');
    {const ks=ksCard(request_id);if(ks.blocked)throw fail(ks.code);}
    {const pvT=previews.get(request_id);if(pvT){const tc=checkTaintedForTrustedAction({preview:pvT.preview,statement:pvT.statement},'actuate approval');if(!tc.ok)throw fail(tc.code);}}
    {const hs=assuranceHardStop(c.op_kind);if(hs)throw fail(hs);}
    if(now()>=c.deadline)throw fail('APPROVAL_EXPIRED');
    const pv=previews.get(request_id);if(!pv||!pv.statement_bytes)throw fail('CARD_STATEMENT_LOST');   // after a restart: the agent asks again and the card is shown again
    verifying.add(request_id);
    try{
      let ok=false;try{ok=typeof sig==='string'&&await o.verifier(Buffer.from(pv.statement_bytes),sig,{namespace:nsForMode(o.approvalMode),principal:principalForMode(o.approvalMode,o.verifier)})===true;}catch{ok=false;}
      if(J.cards.get(request_id)!==c||c.state!=='pending')throw fail('CARD_NOT_PENDING');   // decided by another caller while the signature was verified: write nothing
      if(now()>=c.deadline)throw fail('APPROVAL_EXPIRED');
      {const ks=ksCard(request_id);if(ks.blocked)throw fail(ks.code);}
      if(!ok){write({type:'burn',request_id});previews.delete(request_id);return {approved:false,verdict:'DENIED',reasons:['BAD_SIGNATURE','REISSUE_REQUIRED']};}
      write({type:'approve',request_id});return {approved:true};
    }finally{verifying.delete(request_id);}
  }
  /** Batch approval: ONE owner signature over a batch statement that lists up to BATCH_MAX pending cards of the SAME operation kind by
   *  request id and the sha256 of each card's own statement bytes (src/actuate-approval.mjs buildBatchStatement). Every card keeps its
   *  binding (target, body, bind, nonce, expiry: all inside its statement) and is consumed once, exactly as by approve(). Refused as a whole,
   *  before anything is written: an empty, too large or duplicated list, a card that is not pending / expired / lost after a restart,
   *  mixed operation kinds, any high-risk card (may widen authority, money / external deletion kinds, a protected git ref), a batch
   *  statement already used, a bad signature. Nothing is burned by a refused batch; each card can still be approved on its own. */
  async function approveBatch({request_ids,sig}={}){
    if(typeof o.verifier!=='function')throw fail('APPROVAL_VERIFIER_MISSING');
    if(!J.ok)throw fail(J.code);
    if(!Array.isArray(request_ids)||request_ids.length===0)throw fail('BATCH_EMPTY');
    if(request_ids.length>BATCH_MAX)throw fail('BATCH_TOO_LARGE');
    if(!request_ids.every((x)=>typeof x==='string'&&ID_RE.test(x)))throw fail('BATCH_BAD_REQUEST');
    if(new Set(request_ids).size!==request_ids.length)throw fail('BATCH_DUPLICATE');
    const t=now();let op=null;const items=[];
    for(const id of request_ids){const c=J.cards.get(id);
      if(!c||c.state!=='pending'||verifying.has(id))throw fail('BATCH_CARD_NOT_PENDING');
      {const ks=ksCard(id);if(ks.blocked)throw fail(ks.code);}
      if(t>=c.deadline)throw fail('BATCH_CARD_EXPIRED');
      const pv=previews.get(id);if(!pv||!pv.statement_bytes)throw fail('CARD_STATEMENT_LOST');
      if(op===null)op=c.op_kind;else if(c.op_kind!==op)throw fail('BATCH_MIXED_OPS');
      if(riskOf(o.actuators.get(c.op_kind),c.op_kind,pv.target_id)!=='normal')throw fail('BATCH_HIGH_RISK');
      items.push({request_id:id,statement_sha256:sha256(Buffer.from(pv.statement_bytes))});}
    const bytes=buildBatchStatement({op_kind:op,cards:items});
    const batch_k=K('abatch',sha256(bytes));
    if(J.batches.has(batch_k))throw fail('BATCH_REUSED');
    if(typeof sig!=='string'||sig.length>8192)throw fail('BATCH_BAD_SIGNATURE');
    for(const id of request_ids)verifying.add(id);
    try{
      let ok=false;try{ok=await o.verifier(bytes,sig,{namespace:nsForMode(o.approvalMode),principal:principalForMode(o.approvalMode,o.verifier)})===true;}catch{ok=false;}
      if(!ok)return {approved:false,verdict:'DENIED',reasons:['BATCH_BAD_SIGNATURE']};
      // re-checked after the await, then written with no await in between
      const t2=now();for(const id of request_ids){const c=J.cards.get(id);if(!c||c.state!=='pending')throw fail('BATCH_CARD_NOT_PENDING');if(t2>=c.deadline)throw fail('BATCH_CARD_EXPIRED');const ks=ksCard(id);if(ks.blocked)throw fail(ks.code);}
      if(J.batches.has(batch_k))throw fail('BATCH_REUSED');
      write({type:'batch-approve',batch_k,op_kind:op,n:request_ids.length});
      for(const id of request_ids)write({type:'approve',request_id:id,via:'batch',batch_k});
      return {approved:true,count:request_ids.length,op_kind:op};
    }finally{for(const id of request_ids)verifying.delete(id);}
  }
  /** Register an owner-signed grant (src/grant.mjs). Owner only (the Broker checks the peer uid); never reachable from an agent request. */
  async function grantAdd({statement,sig,peer,cli}={}){
    if(!J.ok)throw fail(J.code);
    if(typeof o.grantVerifier!=='function')throw fail('GRANT_VERIFIER_MISSING');
    const p=parseGrantStatement(statement);if(!p.ok)throw fail(p.code);const g=p.g;
    if(o.grantVerifier.fingerprints instanceof Set&&!o.grantVerifier.fingerprints.has(g.issuer_fingerprint))throw fail('GRANT_ISSUER_MISMATCH');
    const t=now();if(!(t<g.expires_ms))throw fail('GRANT_EXPIRED');if(g.issued_ms>t+GRANT_LIMITS.skew_ms)throw fail('GRANT_TIME_BAD');if(J.restoredBefore&&!(g.issued_ms>J.restoredBefore))throw fail('GRANT_TIME_BAD');
    {const ks=ksCheck(ksKnown(g.agent),g.op_kind);if(ks.blocked)throw fail(ks.code);}
    const act=o.actuators.get(g.op_kind);if(!act)throw fail('ACTUATOR_NOT_REGISTERED');
    const fo=grantOpProblem(g.op_kind,axesFor(act.meta,g.op_kind),act.ownerSpec??null,g);if(fo)throw fail(fo);
    if(g.v===2&&act.ownerSpec&&!act.ownerSpec.budget_source)throw fail('GRANT_BUDGET_METRIC_BAD');
    const tp=grantTargetProblem(g.op_kind,g.target_pattern,{target_ns:nsOf(act,g.op_kind),config:cfgOf(g.op_kind)});if(tp)throw fail(tp);
    if(!(o.agents instanceof Map)||!o.agents.has(g.agent))throw fail('GRANT_AGENT_UNKNOWN');
    if(J.grants.has(g.grant_id))throw fail('GRANT_REUSED');
    let ok=false;try{ok=typeof sig==='string'&&sig.length<=8192&&await o.grantVerifier(Buffer.from(statement,'utf8'),sig)===true;}catch{ok=false;}
    if(!ok)throw fail('GRANT_BAD_SIGNATURE');
    if(J.grants.has(g.grant_id))throw fail('GRANT_REUSED');   // again after the await: one registration per grant id
    {const ks=ksCheck(ksKnown(g.agent),g.op_kind);if(ks.blocked)throw fail(ks.code);}
    if(!(now()<g.expires_ms))throw fail('GRANT_EXPIRED');
    if(g.parent_grant_id!==undefined){const c=grantChain(g,(id)=>J.grants.get(id),tenantOf);if(c.code)throw fail(c.code);
      for(const x of c.chain.slice(0,-1)){const bp=grantBudgetProblem(x,now());if(bp)throw fail(bp);}}
    write({type:'grant',...(g.parent_grant_id!==undefined?{parent_grant_id:g.parent_grant_id}:{}),v:g.v??1,grant_id:g.grant_id,agent:g.agent,op_kind:g.op_kind,target_kind:g.target_kind,target_pattern:g.target_pattern,max_uses:g.max_uses,
      ...(g.v===2?{budget:g.budget,...(g.allow_high_risk===true?{allow_high_risk:true}:{})}:{}),per_window:g.per_window??null,max_bytes:g.max_bytes??null,issued_at:g.issued_at,expires_at:g.expires_at,issuer_fingerprint:g.issuer_fingerprint,statement_k:K('agrant',statement),actor:actorOf(peer,cli)});
    return {registered:true,grant:grantSummary(J.grants.get(g.grant_id),now())};
  }
  const listed=(g)=>{const s=grantSummary(g,now());if(g.parent_grant_id===undefined||s.state!=='active')return s;
    const c=grantChain(g,(id)=>J.grants.get(id),tenantOf);if(c.code)return {...s,state:'invalid'};
    for(const x of c.chain.slice(0,-1)){const st=grantSummary(x,now()).state;if(st!=='active')return {...s,state:st};}return s;};
  function grantList(){return {grants:[...J.grants.values()].map(listed)};}
  function grantRevoke({grant_id,peer,cli}={}){const g=typeof grant_id==='string'&&ID_RE.test(grant_id)?J.grants.get(grant_id):null;if(!g)throw fail('GRANT_UNKNOWN');
    if(g.revoked)throw fail('GRANT_REVOKED');write({type:'grant-revoke',grant_id,actor:actorOf(peer,cli)});return {revoked:true};}
  function reject({request_id}){const c=J.cards.get(request_id);if(!c||c.state!=='pending')throw fail('CARD_NOT_PENDING');
    write({type:'reject',request_id,deny_k:c.deny_k});previews.delete(request_id);return {rejected:true};}
  function resolve({attempt_id,resolution,sig}={}){
    if(typeof attempt_id!=='string'||!ID_RE.test(attempt_id))throw fail('ATTEMPT_ID_BAD');
    if(resolution!=='delivered'&&resolution!=='not_delivered')throw fail('RESOLUTION_BAD');
    const a=J.attempts.get(attempt_id);if(!a||(a.outcome!=='UNKNOWN'&&a.outcome!=='PENDING')||a.resolved)throw fail('NOT_UNKNOWN');
    const commit=(signed)=>{
      write({type:'resolve',attempt_id,resolution,by:'owner',...(signed?{signed:true}:{})});
      if(resolution==='delivered')settleGrantCommit(a.grant_id,attempt_id);
      else if(resolution==='not_delivered')settleGrantRelease(a.grant_id,attempt_id,'OWNER_NOT_DELIVERED');
      return {resolved:resolution,...(signed?{signed:true}:{})};
    };
    if(sig===undefined)return commit(false);
    if(typeof o.verifier!=='function')throw fail('APPROVAL_VERIFIER_MISSING');
    if(typeof sig!=='string'||sig.length>8192)throw fail('RESOLVE_BAD_SIGNATURE');
    const bytes=buildResolveStatement({attempt_id,resolution});
    return (async()=>{
      let ok=false;try{ok=await o.verifier(bytes,sig,{namespace:nsForMode(o.approvalMode),principal:principalForMode(o.approvalMode,o.verifier)})===true;}catch{ok=false;}
      if(!ok)throw fail('RESOLVE_BAD_SIGNATURE');
      const a2=J.attempts.get(attempt_id);if(!a2||(a2.outcome!=='UNKNOWN'&&a2.outcome!=='PENDING')||a2.resolved)throw fail('NOT_UNKNOWN');
      return commit(true);
    })();
  }
  async function verify({attempt_id}){
    const a=J.attempts.get(attempt_id);if(!a)throw fail('ATTEMPT_UNKNOWN');const act=o.actuators.get(a.op_kind);if(!act)throw fail('ACTUATOR_NOT_REGISTERED');
    if(a.outcome==='PENDING'&&!a.pending_since)throw fail('ATTEMPT_IN_FLIGHT');
    return {result:await verifyAttempt(attempt_id,a,act,{outcome:a.outcome,record_ref:a.record_ref??null,...(typeof a.target_id==='string'?{target_id:a.target_id}:{})}),resolved:J.attempts.get(attempt_id).resolved??null};   // rc10.3
  }
  /** Read-only agent-callable status poll for an async/long-running attempt initiated by this agent+delegation. */
  async function status(req,peer){
    const r=req&&typeof req==='object'?req:{};
    const op=typeof r.op_kind==='string'?r.op_kind:'';
    const rid=typeof r.request_id==='string'&&ID_RE.test(r.request_id)?r.request_id:null;
    if(hostFail)throw fail(hostFail);
    const d=o.delegations.get(r.delegation_sha);
    const uids=typeof r.agent==='string'?o.agents.get(r.agent):null;
    const hostPeer=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    const agent=uids&&peer&&Number.isInteger(peer.uid)&&(uids.has(peer.uid)||hostPeer)?r.agent:'\u0000unbound';
    const dc=delegationCheck(d,agent,op);if(!dc.ok)throw fail(dc.reason);
    if(!rid)throw fail('REQUEST_ID_BAD');
    if(!J.ok)throw fail(J.code);
    const a=J.attempts.get(rid);
    const callerDelK=K('adeleg',String(r.delegation_sha));
    if(!a||a.op_kind!==op||a.delegation_k!==callerDelK)throw fail('ATTEMPT_UNKNOWN');
    const act=o.actuators.get(a.op_kind);if(!act)throw fail('ACTUATOR_NOT_REGISTERED');
    if(a.outcome==='PENDING'&&!a.resolved&&a.verify!=='MATCH'&&a.verify!=='MISMATCH'&&a.verify!=='FAILED'){
      if(a.pending_since){
        await verifyAttempt(rid,a,act,{outcome:a.outcome,record_ref:a.record_ref??null,...(typeof a.target_id==='string'?{target_id:a.target_id}:{})});
      }
    }
    const cur=J.attempts.get(rid);
    const v=cur.verify??(cur.outcome==='PENDING'?'PENDING':null);
    const js=cur.job_status??(v==='MATCH'||cur.outcome==='DELIVERED'?'succeeded':v==='FAILED'?'failed':cur.outcome==='PENDING'?'started':null);
    const code=v==='MISMATCH'?(cur.mismatch_code??'ARTIFACT_SHA_MISMATCH'):v==='FAILED'?(cur.error_code??'JOB_FAILED'):cur.why??cur.code??null;
    return {
      request_id:rid,attempt_ref:cur.ref,op_kind:cur.op_kind,outcome:cur.outcome,
      job_id:cur.record_ref??null,job_status:js,verification:v,evidence_tier:cur.evidence_tier??null,code,
      ...(cur.resolved?{resolved:cur.resolved}:{}),
      ...(cur.expected_env?{expected_env:cur.expected_env}:{}),
      ...(cur.observed_env?{observed_env:cur.observed_env}:{}),
      ...(cur.expected_artifact_sha?{expected_artifact_sha:cur.expected_artifact_sha}:{}),
      ...(cur.observed_artifact_sha?{observed_artifact_sha:cur.observed_artifact_sha}:{}),
      ...(cur.readback_at?{readback_at:cur.readback_at}:{}),
    };
  }
  return {request,prepare,status,pending,approve,approveBatch,grantAdd,grantList,grantRevoke,reject,resolve,verify,ok:()=>J.ok&&!hostFail&&!anchorFail,code:()=>hostFail??anchorFail??J.code,
    anchorCheck:anchorGate,   // resolves to null, or the code every request is refused with (the Tier 2 start-up check or a bad policy)
    anchor:()=>AP&&typeof AP.describe==='function'?AP.describe():{require:'off',sinks:[]}};
}
