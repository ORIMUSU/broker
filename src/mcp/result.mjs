// IMMUNE Guard MCP shell: M6 result shaping.
// What the LLM may see: status, a code (^[A-Z][A-Z0-9_]{0,39}$ or the fallback), pending_id, tool, expires_at (ISO), duplicate,
// record_ref (short id), a fixed message from MESSAGES. Never: statement bytes, signature, nonce, bind values, paths, stack traces,
// Guard / Broker error text. Every output object is rebuilt from an allowlist (pick) before it is serialised.
export const CODE_RE=/^[A-Z][A-Z0-9_]{0,39}$/;
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const PID_RE=/^p_[0-9a-f]{32}$/;
const REF_RE=/^[A-Za-z0-9_-]{1,64}$/;
const TOOL_RE=/^[a-z][a-z0-9_]{0,39}$/;
export const STATUSES=Object.freeze(['pending_approval','refused','executed','unknown','unresolved','expired','not_pending','unknown_id']);
export const MESSAGES=Object.freeze({
  // Fixed texts. They must stay TRUE: this shell sees only what the Guard returned, never what the Guard / Broker actually ran.
  pending_approval:'The owner\'s approval and signature are required. This shell has not run anything and does not observe the Broker\'s execution. Poll guard_status with pending_id.',
  refused:'Refused. This shell did not approve or run anything. It cannot observe what the Guard or the Broker did, so it makes no claim about them.',
  refused_early:'Refused before anything was sent to the Guard.',
  refused_latched:'Refused, and this shell is now latched until it restarts. It cannot rule out that the Guard or the Broker acted. Ask the owner to check before asking again.',
  executed:'The Broker reported the operation as delivered.',
  unknown:'The outcome is unknown. Do not retry automatically; ask the owner to check first.',
  unresolved:'The request to the Guard is still in progress. No outcome is known yet. Poll guard_status again.',
  expired:'The approval window ended. This shell did not observe an outcome, so it cannot say whether the operation ran. Do not assume it did not run; ask the owner to check before asking again.',
  not_pending:'The card is no longer pending. This shell has not observed its outcome: it may have been approved and run, rejected or withdrawn. Do not assume either.',
  unknown_id:'No such pending_id in this shell (it may have been lost on restart).',
});
// refused codes that are returned before any Guard call (nothing was sent), and codes after which the shell is latched.
export const EARLY_REFUSAL_CODES=Object.freeze(['ARGS_INVALID','TOO_MANY_PENDING','PENDING_STATE_UNKNOWN']);
export const LATCH_CODES=Object.freeze(['SHELL_LATCHED','RESULT_LEAK','GUARD_RESULT_BAD','UNEXPECTED_GUARD_DECISION','WITHDRAW_FAILED','CARD_NO_NONCE']);
export function messageFor(status,code){
  if(status==='refused'){
    if(LATCH_CODES.includes(code))return MESSAGES.refused_latched;
    if(EARLY_REFUSAL_CODES.includes(code))return MESSAGES.refused_early;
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
  out.message=messageFor(status,out.code);
  return out;
}
/** MCP CallToolResult. isError marks a tool-level failure (refused / unknown_id); pending_approval is a normal result. */
export function toolResult(o){
  const sc=pick(o);
  const isError=sc.status==='refused'||sc.status==='unknown_id';
  return {content:[{type:'text',text:JSON.stringify(sc)}],structuredContent:sc,isError};
}
/** true when any of the secrets (strings of length >= 8) occurs in the serialised result. */
export function leaks(result,secrets){
  const s=JSON.stringify(result);
  for(const x of secrets)if(typeof x==='string'&&x.length>=8&&s.includes(x))return true;
  return false;
}
