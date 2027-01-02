// IMMUNE Guard MCP shell: approval-receiver outcome mapping. Trusted side; never reachable from an MCP tool.
// A SINK_FAILED that the Broker marked as not sent for this request (broker:true, not_sent:true) is refused with the Broker's code.
// mapApproveResult(ret) turns the return value of the Guard's approve() into what approval-receiver records. `refused` ONLY when the reason proves the Guard refused BEFORE
// sending ; SINK_FAILED is ALWAYS `unknown` (exec() was called: the sink may have sent); anything unknown, malformed or thrown is `unknown`.
//   decision EXECUTED                                                   -> executed
//   decision SESSION_CLOSED                                             -> refused
//   decision DENY, reasons has no SINK_FAILED, and either (A) reasons[0] is the Guard's NON_OVERRIDABLE identifier with non_overridable === true,
//     or (B) reasons[0] is in REFUSED_BEFORE_SEND and every other reason is REISSUE_REQUIRED                         -> refused
//   reasons[0] APPROVAL_SCREEN_RECORD_REQUIRED and NO SINK_FAILED anywhere in reasons (the card is still pending)  -> NOT recorded
//   everything else (SINK_FAILED, NO_PENDING, UNKNOWN_DELIVERY, SENT_SEAL_INCOMPLETE, OBSERVED, unknown values, non-objects) -> unknown
// SINK_FAILED is checked FIRST: anywhere in reasons, mixed with APPROVAL_SCREEN_RECORD_REQUIRED or not, the result is recorded as `unknown`, and the
// recorded audit code is SINK_FAILED even when it is the 2nd or a later reason (it is never hidden behind reasons[0]).
// The NON_OVERRIDABLE identifier is passed in by the trusted host; without it path (A) never matches (unknown).
// recordApproveOutcome() writes it to the durable block store, WRITE-ONCE : an `unknown` first writes an OUTCOME_UNKNOWN block for the key (it may supersede
// an OUTCOME_NOT_OBSERVED block of the same key and nh) and then the outcome; a later outcome for the same nh is refused by the store (M8_OUTCOME_CONFLICT), so an
// `unknown` (SINK_FAILED included) is never overwritten and its block is removed ONLY by a signed owner clear (owner-clear.mjs).
export const REFUSED_BEFORE_SEND=Object.freeze(['GUARD_SUPERSEDED','EXPIRED','STALE_APPROVAL','BAD_SIGNATURE','SOURCE_READ_ERROR','FP_MISMATCH','SCOPE_CHANGED',
  'AGGREGATE_CHANGED','DENIED_DURING_VERIFY','SEND_SEAL_LATCHED','SEND_INTENT_SEAL_FAILED',
  'REREQUEST_BLOCKED','REJECTED_RETRY_BLOCKED','M8_STORE_INTEGRITY','SHELL_STOPPED','CHARTER_EXPIRED','PRE_EXECUTION_CHECK_FAILED']);
const CODE_RE=/^[A-Z][A-Z0-9_]{0,39}$/,REF_RE=/^[A-Za-z0-9._:-]{1,64}$/;
const NO_CODE='NO_CODE',NO_REF='none';   // the block store requires both fields; choice of the placeholders
/** -> {record:false} | {record:true,status,code,attempt_ref}. Never throws. opts: {nonOverridable: the Guard's identifier (string) or undefined} */
export function mapApproveResult(ret,opts={}){
  try{
    const reasons=ret&&typeof ret==='object'&&Array.isArray(ret.reasons)?ret.reasons:null;
    const r0=reasons&&typeof reasons[0]==='string'?reasons[0]:null;
    const sinkFailed=reasons!==null&&reasons.includes('SINK_FAILED');
    const code=sinkFailed?'SINK_FAILED':r0!==null&&CODE_RE.test(r0)?r0:(ret&&typeof ret==='object'&&typeof ret.decision==='string'&&CODE_RE.test(ret.decision)?ret.decision:NO_CODE);
    const ref=ret&&typeof ret==='object'&&typeof ret.attempt_ref==='string'&&REF_RE.test(ret.attempt_ref)?ret.attempt_ref:NO_REF;
    const out=(status)=>({record:true,status,code,attempt_ref:ref});
    // the Broker's own statement that this signed request was not sent, for any earlier attempt of it either
    if(sinkFailed&&ret.decision==='DENY'&&reasons.length===1&&ret.broker===true&&ret.not_sent===true&&typeof ret.detail==='string'&&CODE_RE.test(ret.detail)&&ret.detail!=='SINK_FAILED'&&ret.detail!=='UNKNOWN_DELIVERY')return {record:true,status:'refused',code:ret.detail,attempt_ref:ref};
    if(sinkFailed)return out('unknown');
    if(!ret||typeof ret!=='object'||typeof ret.decision!=='string')return out('unknown');
    if(r0==='APPROVAL_SCREEN_RECORD_REQUIRED')return {record:false};   // reached only without SINK_FAILED
    if(ret.decision==='EXECUTED'||ret.decision==='STARTED')return out('executed');
    if(ret.decision==='SESSION_CLOSED')return out('refused');
    if(ret.decision==='DENY'&&reasons&&reasons.every((x)=>typeof x==='string')){
      if(typeof opts.nonOverridable==='string'&&r0===opts.nonOverridable&&ret.non_overridable===true)return out('refused');
      if(REFUSED_BEFORE_SEND.includes(r0)&&reasons.slice(1).every((x)=>x==='REISSUE_REQUIRED'))return out('refused');
    }
    return out('unknown');
  }catch{return {record:true,status:'unknown',code:NO_CODE,attempt_ref:NO_REF};}
}
/** writes the mapped outcome. item: {key, nh, tool}. -> {ok:true,status} | {ok:true,recorded:false} | {ok:false,code} (the caller refuses new gated calls on failure) */
export function recordApproveOutcome(blockStore,item,ret,opts={}){
  const m=mapApproveResult(ret,opts);
  if(!m.record)return {ok:true,recorded:false};
  if(m.status==='unknown'){
    const ex=blockStore.isBlocked(item.key);
    if(!(ex&&ex.cause==='OUTCOME_UNKNOWN'&&ex.nh===item.nh)){
      const b=blockStore.recordBlock({key:item.key,cause:'OUTCOME_UNKNOWN',nh:item.nh,tool:item.tool});if(!b.ok)return {ok:false,code:b.code};
    }
  }
  const o=blockStore.recordOutcome({nh:item.nh,status:m.status,code:m.code,attempt_ref:m.attempt_ref});   // the store refuses a second outcome per nh
  if(!o.ok)return {ok:false,code:o.code};
  return {ok:true,status:m.status};
}
