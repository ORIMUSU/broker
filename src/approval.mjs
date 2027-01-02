// Approval statements. The signed object is the exact byte string the guard issued.
import {canon,sha256} from './canon.mjs';
export const MAGIC='IMMUNE-APPROVAL-v1\n';
export const NS=Object.freeze({APPROVE:'immune-guard-approve-v1',TASK:'immune-guard-task-v1',ADMIN:'immune-guard-admin-v1',REGISTRY:'immune-guard-registry-v1',RESEND:'immune-guard-resend-v1',CLEAR:'immune-guard-mcp-clear-v1',TEST:'immune-guard-test-v1'});
export const REGISTRY_MAGIC='IMMUNE-REGISTRY-v1\n';
export const PRINCIPAL=Object.freeze({FOUNDER:'founder@orimusu',TEST:'test-approver@orimusu'});
export const PREVIEW_PER_FILE=16*1024, PREVIEW_TOTAL=64*1024;
export const TTL_MS=10*60*1000;
export function buildStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,op:f.op,nonce:f.nonce,fp:f.fp,labels:f.labels,recipient:f.recipient,
    purpose:f.purpose,reasons:f.reasons,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy,env:f.env,preview:f.preview};
  if(f.gfp!==undefined)obj.gfp=f.gfp;   // keyed self-fp HMAC(K,'guardself',full guardId); binds the statement to the FULL internal guard id (alias is display only)
  if(f.rule)obj.rule=f.rule;
  if(f.aggregate)obj.aggregate=f.aggregate;   // only present when the aggregate rule fired
  if(f.send_binding!==undefined){obj.text_recipient=f.text_recipient;obj.send_binding=f.send_binding;}   // only on sends to a text-derived recipient
  if(f.prior_denial)obj.prior_denial=f.prior_denial;   // only on a re-ask after a human denial in the lineage (counts only)
  if(Array.isArray(f.number_origins))obj.number_origins=f.number_origins;   // origin labels + redacted digit placeholders only; never raw values
  if(f.kind==='declassify'){obj.handoff_to=f.handoff_to;obj.covers=f.covers;obj.task_numbers=f.task_numbers;}
  // optional bind_sha256 (sha256 of the actuator's declared bind). The Guard's decision path does not set this today
  // (it would need the Broker's resolveTarget before the card is issued). When present, the Broker requires it to match.
  if(typeof f.bind_sha256==='string')obj.bind_sha256=f.bind_sha256;
  if(typeof f.preview_sha256==='string')obj.preview_sha256=f.preview_sha256;
  // the structured operation fields behind preview_sha256, so the approval views show them without reading the body text
  if(typeof f.preview_sha256==='string'&&f.preview_obj&&typeof f.preview_obj==='object')obj.preview_obj=f.preview_obj;
  // optional op_kind: the Broker operation kind a Broker card is for (set by the Guard for every Broker operation). When present, the
  // Broker and the receiver require it to equal the operation being run.
  if(typeof f.op_kind==='string')obj.op_kind=f.op_kind;
  // payment.refund only. The refund amount (integer, minor units) and the currency (ISO 4217, upper
  // case) are SIGNED, so the owner sees the money on the screen (tools/immune-approve.py). The version stays v:1; for payment.refund
  // both are required at the Broker (matchGuardProof) and at the receiver (verifyActuateRecord): no fallback for statements without them.
  if(f.refund_amount_minor!==undefined||f.refund_currency!==undefined){obj.refund_amount_minor=f.refund_amount_minor;obj.refund_currency=f.refund_currency;}
  const bytes=Buffer.from(MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(MAGIC.length));
}
/** true unless the statement carries a preview_obj that is not the one its preview_sha256, op_kind and target name */
export function previewObjMatches(st){
  if(!st||!Object.hasOwn(st,'preview_obj'))return true;
  const p=st.preview_obj,c=p&&typeof p==='object'&&!Array.isArray(p)?p.core_fields:null;
  if(!c||typeof c!=='object'||Array.isArray(c)||typeof st.preview_sha256!=='string')return false;
  try{return sha256(canon(p))===st.preview_sha256&&c.op_kind===st.op_kind&&c.target_id===st.recipient?.id;}catch{return false;}
}
export const iso=(ms)=>new Date(ms).toISOString();
/** the operation whose Guard statement must carry the signed refund amount and currency */
export const REFUND_OP='payment.refund';
/** a refund amount on the statement: a JSON integer, 1..Number.MAX_SAFE_INTEGER (minor units of the currency) */
export const isRefundAmount=(n)=>Number.isSafeInteger(n)&&n>=1;
/** a refund currency on the statement: exactly three upper-case ASCII letters */
export const isRefundCurrency=(c)=>typeof c==='string'&&/^[A-Z]{3}$/.test(c);

export function buildRegistryStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,nonce:f.nonce,recipient:f.recipient,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy};
  const bytes=Buffer.from(REGISTRY_MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseRegistryStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(REGISTRY_MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(REGISTRY_MAGIC.length));
}
export const RESEND_MAGIC='IMMUNE-RESEND-v1\n';
export function buildResendStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,nonce:f.nonce,trial:f.trial,body_fps:f.body_fps,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy};
  const bytes=Buffer.from(RESEND_MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseResendStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(RESEND_MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(RESEND_MAGIC.length));
}

