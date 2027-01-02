// Guard side: turn the Broker's 'actuate_prepare' answer into the field the Guard puts on its
// approval statement (Guard approval statement v1, buildStatement in approval.mjs; the version is not raised). Fail closed: anything
// but a well-formed PREPARED answer for exactly this request, operation and target throws, and no card is issued.
// The answer is only a hint for the card: the Broker recomputes bindSha256 at actuate time and refuses a wrong or missing value
// (IFC_PROOF_MISMATCH / IFC_PROOF_INCOMPLETE), so an answer altered in the agent's process can only lead to a refusal.
import {REFUND_OP,isRefundAmount,isRefundCurrency,previewObjMatches} from './approval.mjs';
const HEX64=/^[0-9a-f]{64}$/;
const fail=(code)=>Object.assign(Error(code),{code});
// for payment.refund ONLY the answer also carries refund:{amount_minor,currency} (exactly those two keys,
// safe positive integer, three upper-case letters) and a bind_sha256; they go on the statement as refund_amount_minor / refund_currency.
// Any other operation with a refund field, or a refund answer without a valid one -> PREPARE_ANSWER_BAD (no card).
/** @returns {{bind_sha256?:string,refund_amount_minor?:number,refund_currency?:string}} spread into buildStatement({...}) */
export function statementBindField(answer,{request_id,op_kind,target_id}){
  const a=answer&&typeof answer==='object'&&!Array.isArray(answer)?answer:null;
  if(!a||a.verdict!=='PREPARED')throw fail('PREPARE_REFUSED');
  if(a.statement!=='guard-approval-v1'||a.request_id!==request_id||a.op_kind!==op_kind||a.target_id!==target_id||!HEX64.test(a.body_sha256??''))throw fail('PREPARE_ANSWER_BAD');
  if(a.content!==null&&a.content!==undefined&&typeof a.content!=='string')throw fail('PREPARE_ANSWER_BAD');
  if(op_kind===REFUND_OP){const f=a.refund;
    if(!f||typeof f!=='object'||Array.isArray(f)||Object.keys(f).sort().join(',')!=='amount_minor,currency'||!isRefundAmount(f.amount_minor)||!isRefundCurrency(f.currency))throw fail('PREPARE_ANSWER_BAD');
    if(typeof a.bind_sha256!=='string'||!HEX64.test(a.bind_sha256))throw fail('PREPARE_ANSWER_BAD');
    return {bind_sha256:a.bind_sha256,refund_amount_minor:f.amount_minor,refund_currency:f.currency};}
  if(a.refund!==undefined)throw fail('PREPARE_ANSWER_BAD');
  const extra={};
  if(a.preview_sha256!==undefined){
    if(typeof a.preview_sha256!=='string'||!HEX64.test(a.preview_sha256))throw fail('PREPARE_ANSWER_BAD');
    extra.preview_sha256=a.preview_sha256;
  }
  if(a.bind_sha256===null)return extra;
  if(typeof a.bind_sha256!=='string'||!HEX64.test(a.bind_sha256))throw fail('PREPARE_ANSWER_BAD');
  return {bind_sha256:a.bind_sha256,...extra};
}
/** the structured preview for the statement, checked against the preview_sha256 accepted by statementBindField */
export function statementPreviewField(answer,field,{op_kind,target_id}){
  if(field.preview_sha256===undefined||answer.preview_obj===undefined)return {};
  const p=answer.preview_obj;
  if(!previewObjMatches({preview_obj:p,preview_sha256:field.preview_sha256,op_kind,recipient:{id:target_id}}))throw fail('PREPARE_ANSWER_BAD');
  return {preview_obj:structuredClone(p)};
}
