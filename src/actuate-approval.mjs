// common actuator: the signed owner card of an actuate request. Same signature machinery as the Guard's approval card
// (src/approval.mjs namespaces + principals, the same verifier function: createSshVerifier / the host's), a different statement
// MAGIC so a signature over a Guard card is never a signature over an actuate card and the other way round.
// The signed bytes name: the card nonce (random, journaled, single use), the operation kind, the
// resolved target, the SHA-256 of the body, the actuator's declared binding (real paths, pre-execution sha256 of the target, content
// sha256 / bytes / mode, ref + old SHA, ...), the delegation and agent, and the expiry. The preview the owner reads is NOT signed
// (it may be cut); the match is by sha256.
import {canon,sha256} from './canon.mjs';
/** sha256 of the declared bind object (canonical JSON). Empty / missing bind -> null (nothing extra to bind). */
export const declaredBind=(plan)=>{const b=plan&&plan.bind&&typeof plan.bind==='object'&&!Array.isArray(plan.bind)?plan.bind:null;return b&&Object.keys(b).length?b:null;};
export const bindSha256=(bind)=>sha256(canon(bind));
import {NS,PRINCIPAL} from './approval.mjs';
import {verifierPrincipal} from './sshsig.mjs';
export const ACTUATE_MAGIC='IMMUNE-ACTUATE-APPROVAL-v1\n';
export const nsForMode=(mode)=>mode==='prod'?NS.APPROVE:NS.TEST;
// in prod the principal comes from the (genuine) verifier: FOUNDER without a signer profile, the profile's principal with one; a verifier
// that is not genuine throws (every caller below already turns a throw into "signature not verified").
export const principalForMode=(mode,verifier)=>mode==='prod'?verifierPrincipal(verifier):PRINCIPAL.TEST;
/** @returns {Buffer} */
export function buildActuateStatement(f){
  const obj={v:2,kind:'actuate',nonce:f.nonce,op_kind:f.op_kind,target_id:f.target_id,body_sha256:f.body_sha256,bind:f.bind??{},delegation_sha:f.delegation_sha,
    agent:f.agent,expires_at:new Date(f.deadline).toISOString(),...(typeof f.preview_sha256==='string'?{preview_sha256:f.preview_sha256}:{})};
  return Buffer.from(ACTUATE_MAGIC+canon(obj)+'\n','utf8');
}
export const statementSha=(bytes)=>sha256(Buffer.from(bytes));
// batch approval: one owner signature over the list of cards it approves. Same namespace and principal as a single card; another MAGIC,
// so a batch signature is never a card signature and the other way round. Each entry names the card's request id and the sha256 of that
// card's exact statement bytes (which carry its nonce, target, body hash, bind and expiry).
export const BATCH_MAGIC='IMMUNE-ACTUATE-BATCH-v1\n';
export const BATCH_MAX=10;
/** @returns {Buffer} */
export function buildBatchStatement({op_kind,cards}){
  const obj={v:1,kind:'actuate-batch',op_kind,cards:cards.map((c)=>({request_id:c.request_id,statement_sha256:c.statement_sha256}))};
  return Buffer.from(BATCH_MAGIC+canon(obj)+'\n','utf8');
}

// owner approval + signature required. The Guard runs in the agent's process, so the Broker does not trust what that process
// merely says. An actuate request is admitted only with ONE of:
//   'guard-card'  the Guard's approval statement (the card the owner was shown) + the OWNER's signature over it,
//                 verified here with the same verifier; it must name this target and show exactly this body, be unexpired,
//                 and is single use (its nonce is journaled). The agent cannot make the signature.
//   'guard-uid'   the caller's peer uid is one of the Broker's guard_host_uids AND guard_uid_enabled is true.
// Neither -> DENIED IFC_PROOF_REQUIRED (an agent calling actuate directly is refused).
import {MAGIC as GUARD_MAGIC,parseStatement,REFUND_OP,isRefundAmount,isRefundCurrency,previewObjMatches} from './approval.mjs';
// payment.refund puts the refund amount and currency on the signed Guard statement (v:1 kept).
/** the payment.refund shape of a declared bind (payment_intent + amount + currency), whether or not its values are valid */
export const isRefundBind=(bind)=>!!bind&&typeof bind==='object'&&!Array.isArray(bind)&&Object.hasOwn(bind,'payment_intent')&&Object.hasOwn(bind,'amount')&&Object.hasOwn(bind,'currency');
/** what the statement must carry for this bind: {amount_minor,currency} (currency upper-cased), or null when the bind's values are not
 *  a valid refund (payment intent string, safe positive integer amount, three ASCII letters) -> no card / refused */
export function refundOfBind(bind){
  if(!isRefundBind(bind)||typeof bind.payment_intent!=='string'||!isRefundAmount(bind.amount)||typeof bind.currency!=='string'||!/^[A-Za-z]{3}$/.test(bind.currency))return null;
  return {amount_minor:bind.amount,currency:bind.currency.toUpperCase()};
}
/** null = fine; else 'INCOMPLETE' (refund operation, neither field on the statement) or 'MISMATCH' (anything else that is not exactly
 *  right: one field only, wrong type / range / case, a value that differs from the plan, a target that is not the bind's payment intent,
 *  or refund fields on a statement for any other operation). The refund rule applies when op_kind is payment.refund OR the bind has the
 *  refund shape (either one is enough: fail closed). */
export function refundProofProblem(st,{op_kind,bind,target_id}){
  const hasA=Object.hasOwn(st,'refund_amount_minor'),hasC=Object.hasOwn(st,'refund_currency');
  if(op_kind!==REFUND_OP&&(op_kind!==undefined||!isRefundBind(bind)))return hasA||hasC?'MISMATCH':null;
  if(!hasA&&!hasC)return 'INCOMPLETE';
  const want=refundOfBind(bind);if(!want)return 'MISMATCH';
  if(!isRefundAmount(st.refund_amount_minor)||!isRefundCurrency(st.refund_currency))return 'MISMATCH';
  if(st.refund_amount_minor!==want.amount_minor||st.refund_currency!==want.currency)return 'MISMATCH';
  if(target_id!=='stripe:'+bind.payment_intent||st.recipient?.id!==target_id)return 'MISMATCH';
  return null;
}
// the check is split in two so the Broker can refuse BEFORE resolveTarget (which may use the network and the credential,
// e.g. git.push https runs ls-remote): preCheckGuardProof = form, signature, expiry (needs no plan); matchGuardProof = the plan part
// (target, body, bind). checkGuardProof = both, same codes and the same order as before.
/** @returns {Promise<{ok:false,reason:string}|{ok:true,st:object,nonce:string}>} */
export async function preCheckGuardProof(proof,{verifier,mode,now}){
  if(!proof||typeof proof!=='object'||typeof proof.statement!=='string'||typeof proof.sig!=='string'||proof.statement.length>256*1024||proof.sig.length>4096)return {ok:false,reason:'IFC_PROOF_REQUIRED'};
  if(typeof verifier!=='function')return {ok:false,reason:'IFC_PROOF_UNVERIFIABLE'};
  const bytes=Buffer.from(proof.statement,'utf8');if(!proof.statement.startsWith(GUARD_MAGIC))return {ok:false,reason:'IFC_PROOF_BAD'};
  let st;try{st=parseStatement(bytes);}catch{return {ok:false,reason:'IFC_PROOF_BAD'};}
  if(!st||st.v!==1||st.kind!=='approve'||typeof st.nonce!=='string')return {ok:false,reason:'IFC_PROOF_BAD'};
  let ok=false;try{ok=await verifier(bytes,proof.sig,{namespace:nsForMode(mode),principal:principalForMode(mode,verifier)})===true;}catch{ok=false;}
  if(!ok)return {ok:false,reason:'IFC_PROOF_BAD_SIGNATURE'};
  const exp=Date.parse(st.expires_at);if(!Number.isFinite(exp)||now()>=exp)return {ok:false,reason:'IFC_PROOF_EXPIRED'};
  return {ok:true,st,nonce:st.nonce};
}
/** operation kinds whose owner-signed statement must name the operation kind (op_kind). The Guard puts op_kind on every Broker card;
 *  for these kinds there is no older statement form to accept. */
export const SIGNED_OP_REQUIRED=Object.freeze(new Set(['slack.post','resource.delete','authority.grant','git.push_commits','mcp.call','github.pr_create']));
/** synchronous (no await between the Broker's single-use check and its mark). st = preCheckGuardProof(...).st */
export function matchGuardProof(st,plan,op_kind,expectedPreviewSha256=undefined){
  const files=st.preview?.files;
  let reason=null;
  if(st.recipient?.id!==plan.target_id||typeof plan.body?.content!=='string'||st.preview?.text!==plan.body.content||(Array.isArray(files)&&files.length))reason='IFC_PROOF_MISMATCH';
  // fail-closed: a non-empty declared bind (real paths, amount, tag, ref + old SHA, ...) must have its sha256 in the
  // signed Guard statement. Missing -> IFC_PROOF_INCOMPLETE; present but different -> IFC_PROOF_MISMATCH; present and equal
  // -> admitted (this is the specified behaviour: an owner-signed statement that carries the right bind_sha256 is accepted).
  // wording: the Guard's own issuer does not put this field on the card yet (it would need resolveTarget at the
  // Broker before issue), so a card the Guard issues TODAY for a bound operation is refused as IFC_PROOF_INCOMPLETE; a statement
  // that does carry the right value passes (owner-card also signs bind).
  const bind=declaredBind(plan);
  if(!reason&&bind){const need=bindSha256(bind);if(typeof st.bind_sha256!=='string'||!st.bind_sha256)reason='IFC_PROOF_INCOMPLETE';
    else if(st.bind_sha256!==need)reason='IFC_PROOF_MISMATCH';}
  // the other direction: a plan with NO declared bind (discord.post) admits only a statement with NO bind_sha256 at all. A statement
  // that carries one was issued for an operation that has a bind, so it is never accepted here (cross-operation replay).
  if(!reason&&!bind&&Object.hasOwn(st,'bind_sha256'))reason='IFC_PROOF_MISMATCH';
  // the signed operation kind: when the statement names one it must be this operation; for the kinds listed in SIGNED_OP_REQUIRED it
  // must be present. (The target namespace of the operation is checked by the engine, src/actuate.mjs, for every kind.)
  if(!reason&&Object.hasOwn(st,'op_kind')&&st.op_kind!==op_kind)reason='IFC_PROOF_MISMATCH';
  if(!reason&&SIGNED_OP_REQUIRED.has(op_kind)&&st.op_kind!==op_kind)reason='IFC_PROOF_INCOMPLETE';
  // payment.refund (by op_kind or by the bind's shape): the signed refund_amount_minor / refund_currency must be exactly the
  // amount and the upper-cased currency of the Broker's OWN plan (re-resolved here, never the agent's or prepare's word). Neither ->
  // IFC_PROOF_INCOMPLETE; anything else not exactly right -> IFC_PROOF_MISMATCH. bind_sha256 stays required (checked above).
  if(!reason){const p=refundProofProblem(st,{op_kind,bind,target_id:plan.target_id});if(p)reason=p==='INCOMPLETE'?'IFC_PROOF_INCOMPLETE':'IFC_PROOF_MISMATCH';}
  if(!reason&&typeof expectedPreviewSha256==='string'){
    if(!Object.hasOwn(st,'preview_sha256'))reason='IFC_PROOF_INCOMPLETE';
    else if(st.preview_sha256!==expectedPreviewSha256)reason='IFC_PROOF_MISMATCH';
  }
  if(!reason&&expectedPreviewSha256===undefined&&Object.hasOwn(st,'preview_sha256'))reason='IFC_PROOF_MISMATCH';
  if(!reason&&!previewObjMatches(st))reason='IFC_PROOF_MISMATCH';
  // nonce is returned even on mismatch so the caller can treat a spent statement as IFC_PROOF_REUSED first (bind of a
  // write/move/push changes after the first send).
  if(reason)return {ok:false,reason,nonce:st.nonce};
  return {ok:true,kind:'guard-card',nonce:st.nonce};
}
export async function checkGuardProof(proof,{plan,op_kind,verifier,mode,now,preview_sha256}){
  const pre=await preCheckGuardProof(proof,{verifier,mode,now});if(!pre.ok)return pre;
  return matchGuardProof(pre.st,plan,op_kind,preview_sha256);
}

// IMMUNE Wave 1 (W1-2): 3-axis actuator assurance floor enforcement
export {
  ACTUATOR_ASSURANCE_MANIFEST,
  MANIFEST_DIGEST_SHA256,
  ASSURANCE_AXES,
  ASSURANCE_FLOORS,
  computeAssuranceFloor,
  getActuatorAssurance,
  enforceAssuranceFloor,
  verifyAssuranceManifestIntegrity,
} from './actuators/manifest.mjs';
import { enforceAssuranceFloor as _enforceAssuranceFloor } from './actuators/manifest.mjs';
export function enforceActuatorAssurance(op_kind, requested_level, opts = {}) {
  return _enforceAssuranceFloor({ op_kind, requested_level, ...opts });
}
