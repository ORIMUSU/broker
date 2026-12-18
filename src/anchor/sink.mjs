// Anchor sinks: where the tail anchor of an HMAC-chained journal (src/actuator-journal.mjs) is kept.
//   Tier 1  the local anchor file <journal>.anchor, rewritten after every journal line by the journal itself (same directory, same key).
//           It detects truncation, divergence and a stale anchor, but not a rollback of BOTH files by someone who holds the key.
//   Tier 2  an external witness that keeps every published anchor body in its own append-only log and refuses to go back:
//           a lower seq than it already holds, or another last_mac at a seq it holds, is refused. A copy there survives a local
//           rollback, so a journal shorter than (or different from) the witness's latest record is detected at the next start.
// Interface (every sink): {id, tier, publish(body) -> Promise<{ok:true,receipt}|{ok:false,code}>, latest(journal) -> Promise<{ok:true,body|null}|{ok:false,code}>,
//                          health() -> Promise<{ok:boolean,code?}>, checkReceipt?(receipt, body) -> boolean}
// body = the anchor body plus its mac: {v:1, journal, seq, last_mac, ...stats, mac}. A receipt names the sink, the seq and last_mac it
// recorded and sha256 of the canonical body, so it can be checked against the body it is said to cover. Codes only in answers.
import {canon,sha256} from '../canon.mjs';
export const SINK_CODES=Object.freeze({BAD:'ANCHOR_SINK_BAD',UNAVAILABLE:'ANCHOR_EXTERNAL_UNAVAILABLE',TIMEOUT:'ANCHOR_EXTERNAL_TIMEOUT',
  RECEIPT:'ANCHOR_RECEIPT_INVALID',REGRESSION:'ANCHOR_SEQ_REGRESSION',FORK:'ANCHOR_FORK',ROLLBACK:'ANCHOR_ROLLBACK_DETECTED',BODY:'ANCHOR_BODY_BAD'});
const HEX64=/^[0-9a-f]{64}$/;
const ID_RE=/^[a-z][a-z0-9-]{0,31}$/;
const JOURNAL_RE=/^[A-Za-z0-9._-]{1,128}$/;
/** structural check of a sink object */
export function checkSink(s){
  if(!s||typeof s!=='object')return {ok:false,code:SINK_CODES.BAD};
  if(typeof s.id!=='string'||!ID_RE.test(s.id)||(s.tier!==1&&s.tier!==2))return {ok:false,code:SINK_CODES.BAD};
  for(const f of ['publish','latest','health'])if(typeof s[f]!=='function')return {ok:false,code:SINK_CODES.BAD};
  return {ok:true};
}
/** a well-formed anchor body (with its mac) or null */
export function bodyOk(b){
  if(!b||typeof b!=='object'||Array.isArray(b))return false;
  if(b.v!==1||typeof b.journal!=='string'||!JOURNAL_RE.test(b.journal)||!Number.isInteger(b.seq)||b.seq<0)return false;
  if(typeof b.last_mac!=='string'||!HEX64.test(b.last_mac)||typeof b.mac!=='string'||!HEX64.test(b.mac))return false;
  return true;
}
export const bodySha256=(b)=>sha256(canon(b));
/** the generic part of a receipt check: same sink, same seq / last_mac, same body hash. A sink may add its own check (checkReceipt). */
export function receiptMatches(sink,receipt,body){
  if(!receipt||typeof receipt!=='object'||Array.isArray(receipt))return false;
  if(receipt.sink!==sink.id||receipt.seq!==body.seq||receipt.last_mac!==body.last_mac||receipt.body_sha256!==bodySha256(body))return false;
  if(typeof sink.checkReceipt==='function'){try{return sink.checkReceipt(receipt,body)===true;}catch{return false;}}
  return true;
}
/** the rollback decision for one sink's latest record against the local chain (macs[i] = mac of line i+1) */
export function compareWithLocal(latest,macs){
  if(latest===null||latest===undefined)return {ok:true,empty:true};
  if(!bodyOk(latest))return {ok:false,code:SINK_CODES.BODY};
  const n=macs.length;
  if(latest.seq>n)return {ok:false,code:SINK_CODES.ROLLBACK,detail:'local_shorter'};
  const at=latest.seq===0?'0'.repeat(64):macs[latest.seq-1];
  if(at!==latest.last_mac)return {ok:false,code:SINK_CODES.ROLLBACK,detail:'diverged'};
  return {ok:true,behind:n-latest.seq};
}
