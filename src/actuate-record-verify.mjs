// the RECEIVING SIDE's check of one Broker actuate record. Given the Broker's actuator journal (HMAC-chained under K), the
// owner-signed Guard statement that was presented, the delegation record and what the receiver itself observed (attempt id, target,
// body, declared bind, the record_ref it holds), it answers {ok:true,...} or {ok:false,code} with the FIRST failing check. Pure: the
// caller passes hmac(raw,domain) (from loadEvidenceKey) and the signature verifier (createSshVerifier, the same function the Broker
// uses). It never returns key material, the statement body, a URL or a token.
//
// Checks, in order (code on failure):
//   1 the whole journal chain: seq 1..n, prev = previous mac, mac = HMAC(K,'ajournal', prev + NUL + canonical line)   JOURNAL_EMPTY / JOURNAL_CHAIN_BAD
//   1b the tail anchor: <journal>.anchor, MAC'd under K, must match: not shorter, same mac at anchor.seq, at most one
//      line ahead, same attempt count / consumed-proof digest  JOURNAL_ANCHOR_MISSING / JOURNAL_ANCHOR_BAD / JOURNAL_TRUNCATED /
//                                                                                    JOURNAL_DIVERGED / JOURNAL_ANCHOR_BEHIND
//   2 one begin line for the attempt, one end line, outcome DELIVERED                                                 ATTEMPT_NOT_FOUND / ATTEMPT_DUPLICATE / END_MISSING / NOT_DELIVERED
//   3 op_kind, and the end's record_ref = what the receiver holds                                                    OP_KIND_MISMATCH / RECORD_MISMATCH
//   4 the statement's form (Guard approval v1, kind approve) and the owner's signature over its exact bytes            APPROVAL_BAD / APPROVAL_BAD_SIGNATURE
//   5 this statement is the one the Broker used: begin.proof_k = HMAC(K,'aproof',nonce); no other request holds it APPROVAL_NOT_IN_JOURNAL / APPROVAL_REPLAYED
//   5b write-ahead: exactly one consume line for it, by this attempt, before the begin line               APPROVAL_NOT_CONSUMED_FIRST
//   6 the signed target and body are what was delivered; the signed bind_sha256 = sha256 of the receiver's bind        TARGET_MISMATCH / BIND_MISMATCH
//   6b payment.refund (op_kind or refund-shaped bind): the signed refund_amount_minor / refund_currency = the     REFUND_MISSING / REFUND_MISMATCH
//      receiver's bind amount / upper-cased currency (no fallback for statements without them; fields on any other op = mismatch)
//   7 the approval was unexpired when the begin line was written                                                     APPROVAL_EXPIRED_AT_USE
//   8 the delegation: its sha is the one asked for and the one journaled (delegation_k), its op_kind and target scope   DELEGATION_MISMATCH / DELEGATION_SCOPE_BAD /
//     cover the attempt, and it was unexpired at the begin line                                                     DELEGATION_EXPIRED_AT_USE
//   9 the journaled plan_k = HMAC(K,'aplan',[op_kind,target_id,body_digest])                                         PLAN_MISMATCH
import {canonLine} from './actuator-journal.mjs';
import {canon} from './canon.mjs';
import {MAGIC as GUARD_MAGIC,parseStatement,previewObjMatches} from './approval.mjs';
import {nsForMode,principalForMode,bindSha256,refundProofProblem} from './actuate-approval.mjs';
import {delegationSha,checkTargetScope,checkDelegation} from './delegation.mjs';
import {parseAnchor,checkAnchor} from './actuator-journal.mjs';
import {sha256} from './canon.mjs';
export const ANCHOR_DOMAIN='ajanchor';   // = src/actuate.mjs ANCHOR_DOMAIN (not imported: the receiver does not load the engine)
const RCODES=Object.freeze({missing:'JOURNAL_ANCHOR_MISSING',bad:'JOURNAL_ANCHOR_BAD',truncated:'JOURNAL_TRUNCATED',diverged:'JOURNAL_DIVERGED',behind:'JOURNAL_ANCHOR_BEHIND'});
export const JOURNAL_DOMAIN='ajournal';
const no=(code)=>({ok:false,code});
const MAX_LINES=100000;
/** chain check of journal text; returns {ok:true,rows} or {ok:false,code} */
export function checkJournalChain(text,hmac){
  if(typeof text!=='string'||typeof hmac!=='function')return no('JOURNAL_CHAIN_BAD');
  const lines=text.split('\n').filter(Boolean);if(!lines.length)return no('JOURNAL_EMPTY');if(lines.length>MAX_LINES)return no('JOURNAL_CHAIN_BAD');
  let prev='0'.repeat(64),seq=0;const rows=[],macs=[];
  for(const ln of lines){let o;try{o=JSON.parse(ln);}catch{return no('JOURNAL_CHAIN_BAD');}
    if(!o||typeof o!=='object'||Array.isArray(o)||typeof o.mac!=='string')return no('JOURNAL_CHAIN_BAD');
    const {mac,...rest}=o;
    if(rest.prev!==prev||rest.seq!==seq+1)return no('JOURNAL_CHAIN_BAD');
    let want;try{want=hmac(prev+'\u0000'+canonLine(rest),JOURNAL_DOMAIN);}catch{return no('JOURNAL_CHAIN_BAD');}
    if(typeof want!=='string'||want!==mac)return no('JOURNAL_CHAIN_BAD');
    prev=mac;seq=rest.seq;rows.push(rest);macs.push(mac);}
  return {ok:true,rows,macs};
}
/** the engine's anchor stats, recomputed here from the rows alone */
export function journalStats(rows){
  let attempts=0,h='0'.repeat(64);const seen=new Set();
  for(const r of rows){if(r.type==='begin')attempts++;
    if(r.proof_k&&(r.type==='consume'||r.type==='begin')&&!seen.has(r.proof_k)){seen.add(r.proof_k);h=sha256(h+r.proof_k);}}
  return {attempts,proofs:seen.size,proofs_h:h};
}
/** tail-anchor check of a chain-checked journal. anchorText undefined/null = no anchor (refused: a receiver never bootstraps) */
export function checkJournalAnchor(ch,anchorText,hmac){
  if(typeof anchorText!=='string')return no(RCODES.missing);
  const r=checkAnchor(parseAnchor(anchorText,hmac,ANCHOR_DOMAIN),ch.macs,journalStats(ch.rows),RCODES);
  return r.ok?{ok:true}:no(r.code);
}
/**
 * @param {{journal:string, anchor:string, hmac:(raw:string,domain:string)=>string, proof:{statement:string,sig:string}, verifier:Function, mode:'test'|'prod',
 *          delegation:object, expect:{attempt_id:string, op_kind:string, target_kind:string, target_id:string, content:string, bind:object|null,
 *          body_digest:string, record_ref:string, delegation_sha:string}}} a
 */
export async function verifyActuateRecord(a){
  const {journal,anchor,hmac,proof,verifier,mode,delegation,expect:x}=a??{};
  if(!x||typeof x!=='object')return no('EXPECT_MISSING');
  const ch=checkJournalChain(journal,hmac);if(!ch.ok)return ch;
  const an=checkJournalAnchor(ch,anchor,hmac);if(!an.ok)return an;
  const K=(dom,v)=>hmac(typeof v==='string'?v:canon(v),dom);
  const begins=ch.rows.filter((r)=>r.type==='begin'&&r.attempt_id===x.attempt_id),ends=ch.rows.filter((r)=>r.type==='end'&&r.attempt_id===x.attempt_id);
  if(!begins.length)return no('ATTEMPT_NOT_FOUND');if(begins.length>1||ends.length>1)return no('ATTEMPT_DUPLICATE');
  const b=begins[0],e=ends[0];if(!e)return no('END_MISSING');if(e.outcome!=='DELIVERED')return no('NOT_DELIVERED');
  if(b.op_kind!==x.op_kind)return no('OP_KIND_MISMATCH');
  if(typeof x.record_ref!=='string'||e.record_ref!==x.record_ref)return no('RECORD_MISMATCH');
  if(!proof||typeof proof.statement!=='string'||typeof proof.sig!=='string'||!proof.statement.startsWith(GUARD_MAGIC))return no('APPROVAL_BAD');
  const bytes=Buffer.from(proof.statement,'utf8');let st;try{st=parseStatement(bytes);}catch{return no('APPROVAL_BAD');}
  if(!st||st.v!==1||st.kind!=='approve'||typeof st.nonce!=='string')return no('APPROVAL_BAD');
  if(typeof verifier!=='function')return no('APPROVAL_BAD_SIGNATURE');
  let sigOk=false;try{sigOk=await verifier(bytes,proof.sig,{namespace:nsForMode(mode),principal:principalForMode(mode,verifier)})===true;}catch{sigOk=false;}
  if(!sigOk)return no('APPROVAL_BAD_SIGNATURE');
  const pk=K('aproof',st.nonce);
  if(b.proof_k!==pk)return no('APPROVAL_NOT_IN_JOURNAL');
  if(ch.rows.some((r)=>r.proof_k===pk&&(r.type==='begin'?r.attempt_id:r.request_id)!==x.attempt_id)||ch.rows.filter((r)=>r.type==='begin'&&r.proof_k===pk).length!==1)return no('APPROVAL_REPLAYED');
  {const c=ch.rows.filter((r)=>r.type==='consume'&&r.proof_k===pk);if(c.length!==1||!(c[0].seq<b.seq))return no('APPROVAL_NOT_CONSUMED_FIRST');}
  if(Object.hasOwn(st,'op_kind')&&st.op_kind!==x.op_kind)return no('OP_KIND_MISMATCH');
  if(st.recipient?.id!==x.target_id||typeof x.content!=='string'||st.preview?.text!==x.content)return no('TARGET_MISMATCH');
  const hasBind=x.bind&&typeof x.bind==='object'&&!Array.isArray(x.bind)&&Object.keys(x.bind).length;
  if(hasBind?st.bind_sha256!==bindSha256(x.bind):st.bind_sha256!==undefined)return no('BIND_MISMATCH');
  {const p=refundProofProblem(st,{op_kind:x.op_kind,bind:hasBind?x.bind:null,target_id:x.target_id});if(p)return no(p==='INCOMPLETE'?'REFUND_MISSING':'REFUND_MISMATCH');}
  const at=Date.parse(b.at),exp=Date.parse(st.expires_at),iss=Date.parse(st.issued_at);
  if(!Number.isFinite(at)||!Number.isFinite(exp)||!(at<exp)||(Number.isFinite(iss)&&iss>at))return no('APPROVAL_EXPIRED_AT_USE');
  if(!delegation||typeof x.delegation_sha!=='string'||delegationSha(delegation)!==x.delegation_sha||b.delegation_k!==K('adeleg',x.delegation_sha))return no('DELEGATION_MISMATCH');
  if(delegation.op_kind!==x.op_kind||!checkTargetScope(delegation,{target_kind:x.target_kind,target_id:x.target_id}).ok)return no('DELEGATION_SCOPE_BAD');
  if(!(at<Date.parse(delegation.expires_at)))return no('DELEGATION_EXPIRED_AT_USE');
  if(delegation.parent!==undefined){   // a chained delegation needs its parents (a.parents: records of the delegations file)
    const ps=new Map((Array.isArray(a.parents)?a.parents:[]).map((p)=>[delegationSha(p),p]));
    const dc=checkDelegation(delegation,{agent:delegation.agent,op_kind:x.op_kind,now:at,lookup:(s)=>ps.get(s)},[x.op_kind]);if(!dc.ok)return no(dc.reason);}
  if(typeof x.preview_sha256==='string'){if(st.preview_sha256!==x.preview_sha256)return no('PREVIEW_MISMATCH');}
  else if(Object.hasOwn(st,'preview_sha256'))return no('PREVIEW_MISMATCH');
  if(!previewObjMatches(st))return no('PREVIEW_MISMATCH');
  // v2 records bind plan_k to preview_sha256; legacy (rc10.3) records keep the exact original check below
  if(typeof x.preview_sha256==='string'){if(typeof x.body_digest!=='string'||b.plan_k!==K('aplan',[x.op_kind,x.target_id,x.body_digest,x.preview_sha256]))return no('PLAN_MISMATCH');}
  else if(typeof x.body_digest!=='string'||b.plan_k!==K('aplan',[x.op_kind,x.target_id,x.body_digest]))return no('PLAN_MISMATCH');
  return {ok:true,attempt_id:x.attempt_id,record_ref:e.record_ref,begin_seq:b.seq,end_seq:e.seq,lines:ch.rows.length};
}
