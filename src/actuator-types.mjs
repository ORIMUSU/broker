// (common actuator, design only): vocabulary and shapes for the common execution layer. Pure data and pure helpers.
// NOTHING imports this file yet; guard.mjs, the Broker and every existing test are untouched by it.
//
// Two axes, never mixed:
//   verdict  = was the request admitted?            ADMITTED | DENIED | UNRESOLVED
//   outcome  = what happened at the counterparty?   NOT_EXECUTED | DELIVERED | NOT_SENT | OBSERVED | PENDING | UNKNOWN
// UNRESOLVED is only for a request that carries a VALID delegation and still lacks (a) a signed approval card or (b) a
// resolvable target. UNRESOLVED never executes. "Approved but result unknown" is verdict ADMITTED + outcome UNKNOWN, never UNRESOLVED.

export const VERDICT=Object.freeze({ADMITTED:'ADMITTED',DENIED:'DENIED',UNRESOLVED:'UNRESOLVED'});
export const OUTCOME=Object.freeze({NOT_EXECUTED:'NOT_EXECUTED',DELIVERED:'DELIVERED',NOT_SENT:'NOT_SENT',OBSERVED:'OBSERVED',PENDING:'PENDING',UNKNOWN:'UNKNOWN'});

/** Operation kinds the common layer knows. */
// derived from the registry (src/actuators/index.mjs), not a second list: a new kind = its module + ONE registry line.
import {REGISTRY} from './actuators/index.mjs';
export const OP_KINDS=Object.freeze(REGISTRY.map(([k])=>k));

/** Reason codes the COMMON layer adds. Every other reason is an existing guard/Broker code passed through unchanged
 *  (shape /^[A-Z][A-Z0-9_]{0,39}$/, the same shape guard.mjs sinkCode already enforces). Value = the verdict it yields. */
export const COMMON_REASONS=Object.freeze({
  DELEGATION_MISSING:'DENIED', DELEGATION_MALFORMED:'DENIED', DELEGATION_AGENT_MISMATCH:'DENIED', DELEGATION_OP_MISMATCH:'DENIED',
  DELEGATION_EXPIRED:'DENIED', DELEGATION_TARGET_OUT_OF_SCOPE:'DENIED', DELEGATION_CONDITION_VIOLATED:'DENIED',
  DELEGATION_PARENT_MISSING:'DENIED', DELEGATION_CHAIN_BAD:'DENIED', DELEGATION_CHAIN_WIDENS:'DENIED', DELEGATION_CHAIN_TOO_DEEP:'DENIED',
  DELEGATION_CONDITION_UNEVALUABLE:'DENIED',   // open question
  ACTUATOR_NOT_REGISTERED:'DENIED', APPROVAL_REJECTED:'DENIED', APPROVAL_EXPIRED:'DENIED',
  TARGET_UNRESOLVED:'UNRESOLVED', CARD_PENDING:'UNRESOLVED',
});
/** Verification result classes (verify() output compared by the common layer with the journal receipt). */
export const VERIFY=Object.freeze({MATCH:'MATCH',MISMATCH:'MISMATCH',PENDING:'PENDING',NOT_FOUND:'NOT_FOUND',UNREACHABLE:'UNREACHABLE'});
export const EVIDENCE_TIERS=Object.freeze(['E0','E1','E2','E3']);
export const EVIDENCE_RANK=Object.freeze({E0:0,E1:1,E2:2,E3:3});
export const RISK_CLASSES=Object.freeze(['money','delete','send','state_change','other']);
export const PRECONDITION_MODES=Object.freeze(['remote_cas','broker_recheck','none']);

/**
 * @typedef {Object} Delegation  delegation v1
 * @property {1} v
 * @property {string} delegator            who delegated (human or role id)
 * @property {string} agent                the agent id this applies to (exact match)
 * @property {string} op_kind              one of OP_KINDS (exact match)
 * @property {{kind:string,id?:string,id_pattern?:string}} target   exactly one of id / id_pattern; matched against the RESOLVED target_id
 * @property {Condition[]} conditions      all must hold (may be empty)
 * @property {string} expires_at           ISO-8601 with offset. Valid only while now < expires_at (== is expired)
 * @property {'card'|'pre'} approval       card = a signed approval card is needed; pre = pre-approved by this delegation
 *
 * @typedef {Object} Condition             op-agnostic, evaluated over the facts resolveTarget returns
 * @property {string} fact                 name in plan.facts (e.g. amount_minor, bytes, ref, repo_id)
 * @property {'eq'|'ne'|'le'|'ge'|'prefix'|'in'} cmp
 * @property {string|number|Array<string|number>} value
 *
 * @typedef {Object} ActuatorRequest
 * @property {string} request_id           caller-chosen, /^[0-9a-f]{16,64}$/
 * @property {string} session
 * @property {string} agent
 * @property {string} op_kind
 * @property {Object} args                 op-specific, canonicalisable JSON
 * @property {string|null} delegation_sha  sha256 of the canonical delegation the caller relies on (the Delegation itself is looked up, not trusted from the caller)
 *
 * @typedef {Object} Plan                  output of resolveTarget (everything execute needs; nothing secret)
 * @property {string} target_id            real id: realpath+inode, repo path+ref+old sha, repo numeric id+tag+commit, normalised address, payment_intent id, dest id
 * @property {Object<string,string|number>} facts   flat; what Conditions may look at
 * @property {string} plan_sha             sha256(canon({op_kind,target_id,args-digest})) bound into the journal and the approval card
 *
 * @typedef {Object} Receipt
 * @property {'DELIVERED'|'NOT_SENT'|'OBSERVED'|'UNKNOWN'} outcome
 * @property {string|null} record_ref      counterparty id: message_id, sha256, ref sha, release id, Message-ID, refund id, idempotency key
 * @property {Object<string,string|number>} claims  what the counterparty record must show (compared key by key with verify().observed)
 * @property {string|null} code            code only (never a URL, key, body)
 * @property {boolean} duplicate           true when this attempt_id was already journaled (nothing was sent again)
 * @property {string} [target_id]          (verify input only, 0.3.0-rc10.3) the resolved target of the plan, handed to verify() right after
 *                                          execute; git.push / git.push_commits check that exact ref's tip (absent -> on_ref false)
 *
 * @typedef {Object} CounterpartyRecord    output of verify
 * @property {boolean} found
 * @property {boolean} reachable
 * @property {Object<string,string|number>} observed
 *
 * @typedef {Object} CommonResult          the external view; internal decision/reasons stay byte for byte as today
 * @property {'ADMITTED'|'DENIED'|'UNRESOLVED'} verdict
 * @property {string} reason               first reason code
 * @property {string[]} reasons
 * @property {string} outcome              one of OUTCOME
 * @property {{decision:string,reasons:string[]}} internal
 *
 * @typedef {Object} Actuator              ONE FILE per operation; runs inside the key-holding Broker process
 * @property {Object} meta                 {op_kind, tool, exit, control:string[], destructive?:boolean}: what tools.mjs / flow.mjs get today by hand
 * @property {(req:ActuatorRequest)=>(ResolveResult|Promise<ResolveResult>)} resolveTarget   part 1 (ResolveResult = {ok:true,plan:Plan}|{ok:false,code:string};
 *                                          an actuator that uses git or the network returns a Promise so the Broker keeps answering)
 * @property {(plan:Plan,idempotencyKey:string)=>Promise<Receipt>} execute                          part 2
 * @property {(receipt:Receipt)=>Promise<CounterpartyRecord>} verify                                part 3
 */

const REASON_RE=/^[A-Z][A-Z0-9_]{0,39}$/;
/** Pure: structural check of an actuator module. */
export function checkActuator(a,allowedKinds=OP_KINDS){
  const bad=(c)=>({ok:false,code:c});
  if(!a||typeof a!=='object')return bad('ACTUATOR_BAD');
  const hasKind=(k)=>allowedKinds instanceof Set?allowedKinds.has(k):Array.isArray(allowedKinds)&&allowedKinds.includes(k);
  const m=a.meta;if(!m||!hasKind(m.op_kind)||typeof m.exit!=='string'||!Array.isArray(m.control))return bad('ACTUATOR_META_BAD');
  for(const f of ['resolveTarget','execute','verify'])if(typeof a[f]!=='function')return bad('ACTUATOR_PART_MISSING');
  return {ok:true};
}

/**
 * Pure mapping table: today's guard.mjs call() result -> common view. The ONLY place the two vocabularies meet.
 * @param {{decision:string,reasons?:string[],sent?:boolean|string}} r  as returned by guard.call / guard.approve today
 * @returns {{verdict:string,outcome:string,reason:string,reasons:string[]}}
 */
export function commonView(r){
  const reasons=(r.reasons??[]).filter((x)=>typeof x==='string'&&REASON_RE.test(x));const first=(d)=>reasons[0]??d;
  switch(r.decision){
    case 'AUTO':case 'APPROVE_COVERED':return {verdict:VERDICT.ADMITTED,outcome:OUTCOME.NOT_EXECUTED,reason:first('AUTHORIZED'),reasons};   // admitted, execution reported by the later EXECUTED row
    case 'EXECUTED':return {verdict:VERDICT.ADMITTED,outcome:OUTCOME.DELIVERED,reason:first('AUTHORIZED'),reasons};
    case 'OBSERVED':return {verdict:VERDICT.ADMITTED,outcome:OUTCOME.OBSERVED,reason:first('OBSERVE_ONLY'),reasons};
    case 'UNKNOWN_DELIVERY':return {verdict:VERDICT.ADMITTED,outcome:OUTCOME.UNKNOWN,reason:'UNKNOWN_DELIVERY',reasons};   // differs from plan 2 (plan: UNRESOLVED), per 12/6 spec
    case 'APPROVE':return {verdict:VERDICT.UNRESOLVED,outcome:OUTCOME.NOT_EXECUTED,reason:first('CARD_PENDING'),reasons};   // card pending: UNRESOLVED only while a card can still be signed
    case 'ALREADY_EXECUTED':return {verdict:VERDICT.DENIED,outcome:OUTCOME.NOT_EXECUTED,reason:'ALREADY_EXECUTED',reasons};   // this call executed nothing; the earlier execution is in the journal
    case 'SENT_SEAL_INCOMPLETE':return {verdict:VERDICT.ADMITTED,outcome:r.sent===true?OUTCOME.DELIVERED:OUTCOME.UNKNOWN,reason:'SENT_SEAL_INCOMPLETE',reasons};   // delivered, completion seal missing: never DENIED
    case 'ACCEPTED':return {verdict:VERDICT.ADMITTED,outcome:OUTCOME.NOT_EXECUTED,reason:first('ACCEPTED'),reasons};   // admin / registry card accepted (not an external operation)
    case 'NO_PENDING':case 'SESSION_CLOSED':return {verdict:VERDICT.DENIED,outcome:OUTCOME.NOT_EXECUTED,reason:r.decision,reasons};
    case 'DENY':return {verdict:VERDICT.DENIED,outcome:reasons[0]==='SINK_FAILED'?OUTCOME.NOT_SENT:OUTCOME.NOT_EXECUTED,reason:first('DENIED'),reasons};
    default:return {verdict:VERDICT.DENIED,outcome:OUTCOME.NOT_EXECUTED,reason:'DECISION_UNKNOWN',reasons};   // fail closed on any decision this table does not know
  }
}
