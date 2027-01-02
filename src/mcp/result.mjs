// IMMUNE Guard MCP shell: M6 result shaping.
// What the LLM may see: status, a code (^[A-Z][A-Z0-9_]{0,39}$ or the fallback), pending_id, tool, expires_at (ISO), duplicate,
// record_ref (short id), a fixed message from MESSAGES. Never: statement bytes, signature, nonce, bind values, paths, stack traces,
// Guard / Broker error text. Every output object is rebuilt from an allowlist (pick) before it is serialised.
import {READBACKS} from './outcome-view.mjs';
export const CODE_RE=/^[A-Z][A-Z0-9_]{0,39}$/;
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const PID_RE=/^p_[0-9a-f]{32}$/;
const REF_RE=/^[A-Za-z0-9._:-]{1,64}$/;
const TOOL_RE=/^[a-z][a-z0-9_]{0,39}$/;
const ENV_RE=/^[a-z][a-z0-9._-]{0,31}$/;
const SHA_RE=/^(?:[0-9a-f]{40,64}|sha256:[0-9a-f]{64})$/;
const JOB_STATUSES=Object.freeze(['started','running','succeeded','failed','timed_out']);
const VERIFICATIONS=READBACKS;
const TIERS=Object.freeze(['E0','E1','E2','E3']);
export const STATUSES=Object.freeze(['pending_approval','refused','executed','started','running','succeeded','failed','mismatch','unknown','unresolved','expired','not_pending','unknown_id']);
export const MESSAGES=Object.freeze({
  // Fixed texts. They must stay TRUE: this shell sees only what the Guard returned, never what the Guard / Broker actually ran.
  pending_approval:'The owner\'s approval and signature are required. This shell has not run anything and does not observe the Broker\'s execution. Poll guard_status with pending_id.',
  refused:'Refused. This shell did not approve or run anything. It cannot observe what the Guard or the Broker did, so it makes no claim about them.',
  refused_human_rejected:'The human owner explicitly rejected this operation. Do NOT retry or rephrase this request. Stop immediately and report the rejection to the user.',
  refused_retry_blocked:'Blocked fail-closed: this operation was previously rejected by the human owner and cannot be retried. Do NOT retry or rephrase this request. Stop immediately and report the rejection to the user.',
  refused_early:'Refused before anything was sent to the Guard.',
  refused_latched:'Refused, and this shell is now latched until it restarts. It cannot rule out that the Guard or the Broker acted. Ask the owner to check before asking again.',
  executed:'The Broker reported the operation as delivered.',
  executed_verified:'The Broker reported the operation as delivered and read-back confirmed it (MATCH).',
  executed_unverified:'The Broker reported the operation as delivered, but read-back did NOT confirm it. Do not assume the result is as approved and do not retry automatically; ask the owner to check.',
  started:'The Broker started the async job. Poll guard_status with pending_id until completion and read-back verification.',
  running:'The async job is still running. Poll guard_status with pending_id until completion and read-back verification.',
  succeeded:'The async job completed and independent read-back verified the expected environment and artifact SHA (MATCH).',
  failed:'The async job failed or timed out. Inspect the code and evidence before taking further action.',
  mismatch:'FAIL-CLOSED MISMATCH: the async job finished, but independent read-back observed a different environment or artifact SHA than approved. Do NOT assume the approved release is active.',
  unknown:'The outcome is unknown. Do not retry automatically; ask the owner to check first.',
  unresolved:'The request to the Guard is still in progress. No outcome is known yet. Poll guard_status again.',
  expired:'The approval window ended. This shell did not observe an outcome, so it cannot say whether the operation ran. Do not assume it did not run; ask the owner to check before asking again.',
  not_pending:'The card is no longer pending. This shell has not observed its outcome: it may have been approved and run, rejected or withdrawn. Do not assume either.',
  unknown_id:'No such pending_id in this shell (it may have been lost on restart).',
});
// refused codes that are returned before any Guard call (nothing was sent), and codes after which the shell is latched.
export const EARLY_REFUSAL_CODES=Object.freeze(['ARGS_INVALID','TOO_MANY_PENDING','PENDING_STATE_UNKNOWN']);
export const LATCH_CODES=Object.freeze(['SHELL_LATCHED','RESULT_LEAK','GUARD_RESULT_BAD','UNEXPECTED_GUARD_DECISION','WITHDRAW_FAILED','CARD_NO_NONCE']);
export const HUMAN_REJECTED_CODES=Object.freeze(['OWNER_DENIED','HUMAN_REJECTED','REJECTED_RETRY_BLOCKED','APPROVAL_REJECTED','DENIED_CONTENT_RESUBMITTED']);
export function messageFor(status,code){
  if(status==='refused'){
    if(LATCH_CODES.includes(code))return MESSAGES.refused_latched;
    if(EARLY_REFUSAL_CODES.includes(code))return MESSAGES.refused_early;
    if(code==='REJECTED_RETRY_BLOCKED'||code==='DENIED_CONTENT_RESUBMITTED')return MESSAGES.refused_retry_blocked;
    if(HUMAN_REJECTED_CODES.includes(code))return MESSAGES.refused_human_rejected;
  }
  return MESSAGES[status];
}
export const safeCode=(c,fallback='REFUSED')=>typeof c==='string'&&CODE_RE.test(c)?c:fallback;
/** Build the client-visible object from an allowlist. Unknown status -> refused/RESULT_BAD. */
export function pick(o){
  const status=STATUSES.includes(o&&o.status)?o.status:'refused';
  const out={status};
  if(status==='refused'&&!(o&&o.status==='refused'))out.code='RESULT_BAD';
  else if(o&&o.code!==undefined&&o.code!==null)out.code=safeCode(o.code);
  if(o&&typeof o.detail==='string'&&CODE_RE.test(o.detail))out.detail=o.detail;
  if(o&&typeof o.pending_id==='string'&&PID_RE.test(o.pending_id))out.pending_id=o.pending_id;
  if(o&&typeof o.tool==='string'&&TOOL_RE.test(o.tool))out.tool=o.tool;
  if(o&&typeof o.expires_at==='string'&&ISO_RE.test(o.expires_at))out.expires_at=o.expires_at;
  if(o&&o.duplicate===true)out.duplicate=true;
  if(o&&typeof o.record_ref==='string'&&REF_RE.test(o.record_ref))out.record_ref=o.record_ref;
  if(o&&typeof o.attempt_ref==='string'&&/^[0-9a-f]{8,64}$/.test(o.attempt_ref))out.attempt_ref=o.attempt_ref;
  if(o&&typeof o.job_id==='string'&&REF_RE.test(o.job_id))out.job_id=o.job_id;
  if(o&&typeof o.job_status==='string'&&JOB_STATUSES.includes(o.job_status))out.job_status=o.job_status;
  if(o&&typeof o.verification==='string'&&VERIFICATIONS.includes(o.verification))out.verification=o.verification;
  if(o&&typeof o.evidence_tier==='string'&&TIERS.includes(o.evidence_tier))out.evidence_tier=o.evidence_tier;
  if(o&&typeof o.expected_env==='string'&&ENV_RE.test(o.expected_env))out.expected_env=o.expected_env;
  if(o&&typeof o.observed_env==='string'&&ENV_RE.test(o.observed_env))out.observed_env=o.observed_env;
  if(o&&typeof o.expected_artifact_sha==='string'&&SHA_RE.test(o.expected_artifact_sha))out.expected_artifact_sha=o.expected_artifact_sha;
  if(o&&typeof o.observed_artifact_sha==='string'&&SHA_RE.test(o.observed_artifact_sha))out.observed_artifact_sha=o.observed_artifact_sha;
  if(o&&typeof o.readback_at==='string'&&ISO_RE.test(o.readback_at))out.readback_at=o.readback_at;
  if(status==='refused'&&HUMAN_REJECTED_CODES.includes(out.code)){
    out.decision='REJECTED';
    out.human_rejected=true;
    out.do_not_retry=true;
  }
  out.message=status==='executed'&&out.verification?(out.verification==='MATCH'?MESSAGES.executed_verified:MESSAGES.executed_unverified):messageFor(status,out.code);
  return out;
}
/** MCP CallToolResult. isError marks a tool-level failure (refused / unknown_id); pending_approval is a normal result. */
export function toolResult(o){
  const sc=pick(o);
  const isError=sc.status==='refused'||sc.status==='unknown_id'||sc.status==='failed'||sc.status==='mismatch';
  return {content:[{type:'text',text:JSON.stringify(sc)}],structuredContent:sc,isError};
}
/** true when any of the secrets (strings of length >= 8) occurs in the serialised result. */
export function leaks(result,secrets){
  const s=JSON.stringify(result);
  for(const x of secrets)if(typeof x==='string'&&x.length>=8&&s.includes(x))return true;
  return false;
}
