// IMMUNE Guard MCP shell: M5 pending store: opaque pending_id, idempotency, cap, expiry. Memory only.
// - pending_id = 'p_' + 128 random bits (hex). It is NOT derived from the Guard nonce; the nonce never leaves the shell.
// - Idempotency: the same idempotency key (binding.mjs: server pin + tool + inputSchema hash + canonical args) while a record is
//   LIVE (in_flight or pending) returns the SAME record; no second Guard call, no second card. Two identical calls that arrive
//   together share one in-flight promise. A live 'pending' record whose card the Guard no longer lists is retired first
//   (isStillPending), so a duplicate after expiry / withdrawal / approval asks again instead of returning a dead id.
// - Cap: at most `cap` live records (default 5 = the Guard's MAX_PENDING). Over the cap -> TOO_MANY_PENDING, nothing sent.
// - Refused attempts are not kept (no id is handed out for them).
// - Terminal records (executed / refused-after-card / unknown / expired / not_pending) are kept for guard_status, at most
//   maxRecords; the oldest terminal ones are evicted first. Live records are never evicted.
// - Restart loses everything. Not verified: whether the Guard's own pending survives a restart (design says no).
import { randomPrefixedId } from '../id-random.mjs';
import {randomBytes} from 'node:crypto';
const fail=(c)=>Object.assign(new Error(c),{code:c});
const LIVE=new Set(['in_flight','pending']);
export const isLive=(r)=>LIVE.has(r.state);
export function createPendingStore({cap=5,maxRecords=256,now=Date.now,newId=()=>randomPrefixedId('p_',16),isStillPending=()=>true}={}){
  if(!Number.isInteger(cap)||cap<1||cap>64||!Number.isInteger(maxRecords)||maxRecords<cap)throw fail('STORE_BAD');
  const byId=new Map(),byKey=new Map(),byNonce=new Map();
  function retire(r,state,code=null){
    if(!isLive(r))return;
    r.state=state;if(code)r.code=code;
    if(byKey.get(r.key)===r)byKey.delete(r.key);
  }
  function sweep(){
    const t=now();
    for(const r of byId.values()){
      if(r.state!=='pending')continue;
      if(t>=r.expiresAtMs){retire(r,'expired','APPROVAL_EXPIRED');continue;}
    }
  }
  function prune(){
    if(byId.size<=maxRecords)return;
    for(const [id,r] of byId){
      if(byId.size<=maxRecords)break;
      if(isLive(r))continue;
      byId.delete(id);if(r.nonce&&byNonce.get(r.nonce)===r)byNonce.delete(r.nonce);
    }
  }
  const liveCount=()=>{let n=0;for(const r of byId.values())if(isLive(r))n++;return n;};
  /**
   * @param {string} key idempotency key
   * @param {string} tool
   * @param {(r:object)=>Promise<object>} create  resolves to an outcome: {state:'pending',nonce,expiresAtMs,expires_at,binding_sha256},
   *        {state:'executed', record_ref} (a logged git.push the Broker ran without a card) or {state:'refused'|'unknown', code, record_ref?}.
   *        A throw is treated as refused GUARD_CALL_FAILED.
   * @returns {Promise<{record:object|null,duplicate:boolean,refused?:string}>}
   */
  async function getOrCreate(key,tool,create){
    sweep();
    const ex=byKey.get(key);
    if(ex&&ex.state==='pending'){
      // isStillPending: true (listed) / false (confirmed gone) / anything else = unknown. Unknown asks for NOTHING new (the old
      // card may still be live) and keeps the record.
      let st=null;try{st=isStillPending(ex);}catch{st=null;}
      if(st===true)return {record:ex,duplicate:true};
      if(st!==false)return {record:null,duplicate:false,refused:'PENDING_STATE_UNKNOWN'};
      retire(ex,'not_pending','OUTCOME_NOT_OBSERVED');
    }else if(ex&&ex.state==='in_flight'){
      const r=await ex.promise;
      return {record:r,duplicate:true};
    }
    if(liveCount()>=cap)return {record:null,duplicate:false,refused:'TOO_MANY_PENDING'};
    const r={id:newId(),key,tool,state:'in_flight',nonce:null,expiresAtMs:0,expires_at:null,binding_sha256:null,code:null,record_ref:null,createdAt:now()};
    if(byId.has(r.id))throw fail('ID_COLLISION');
    byId.set(r.id,r);byKey.set(key,r);
    r.promise=(async()=>{
      let out;
      try{out=await create(r);}catch{out={state:'refused',code:'GUARD_CALL_FAILED'};}
      if(!out||typeof out!=='object')out={state:'refused',code:'GUARD_CALL_FAILED'};
      if(r.state!=='in_flight')return r;   // already retired (e.g. close())
      if(out.state==='pending'){
        r.state='pending';r.nonce=out.nonce;r.expiresAtMs=out.expiresAtMs;r.expires_at=out.expires_at;r.binding_sha256=out.binding_sha256;
        byNonce.set(r.nonce,r);
      }else if(out.state==='executed'){
        r.state='executed';r.record_ref=typeof out.record_ref==='string'?out.record_ref:null;
        if(out.attempt_ref)r.attempt_ref=out.attempt_ref;if(out.verification)r.verification=out.verification;
        if(byKey.get(key)===r)byKey.delete(key);
      }else{
        r.state=out.state==='unknown'?'unknown':'refused';r.code=out.code??'REFUSED';
        if(r.state==='unknown'&&typeof out.record_ref==='string')r.record_ref=out.record_ref;
        if(r.state==='unknown'){if(out.attempt_ref)r.attempt_ref=out.attempt_ref;if(out.verification)r.verification=out.verification;}
        if(byKey.get(key)===r)byKey.delete(key);
        if(r.state==='refused'){byId.delete(r.id);}   // refused attempts keep no id
      }
      prune();
      return r;
    })();
    const done=await r.promise;
    return {record:done,duplicate:false};
  }
  function get(id){sweep();return typeof id==='string'&&byId.has(id)?byId.get(id):null;}
  /** Trusted side only, never reachable from MCP. outcome = {status:'executed'|'refused'|'unknown', code?, record_ref?} */
  function recordOutcome(nonce,outcome){
    const r=typeof nonce==='string'?byNonce.get(nonce):null;
    if(!r||!outcome||typeof outcome!=='object')return false;
    const st=outcome.status==='executed'?'executed':outcome.status==='started'?'started':outcome.status==='unknown'?'unknown':outcome.status==='refused'?'refused':null;
    if(!st)return false;
    if(isLive(r)){r.state=st;if(byKey.get(r.key)===r)byKey.delete(r.key);}
    else if(r.state!=='not_pending'&&r.state!=='expired')return false;   // first observed outcome wins
    else r.state=st;
    r.code=typeof outcome.code==='string'?outcome.code:null;
    r.record_ref=typeof outcome.record_ref==='string'?outcome.record_ref:null;
    r.attempt_ref=typeof outcome.attempt_ref==='string'?outcome.attempt_ref:null;
    r.verification=typeof outcome.verification==='string'?outcome.verification:null;
    if(st==='started'){
      r.job_id=typeof outcome.job_id==='string'?outcome.job_id:(r.record_ref??null);
      r.request_id=typeof outcome.request_id==='string'?outcome.request_id:null;
      r.op_kind=typeof outcome.op_kind==='string'?outcome.op_kind:null;
    }
    return true;
  }
  /** mark a pending record as no longer listed by the Guard (status poll) */
  function markNotPending(r){retire(r,'not_pending','OUTCOME_NOT_OBSERVED');}
  function close(){for(const r of byId.values())retire(r,'not_pending','SHELL_CLOSED');}
  /** Trusted side only: the opaque pending_id of a live card (by its Guard nonce), or null */
  function idOf(nonce){const r=typeof nonce==='string'?byNonce.get(nonce):null;return r&&r.state==='pending'?r.id:null;}
  function secrets(){const s=[];for(const r of byId.values())if(r.nonce)s.push(r.nonce);return s;}
  return Object.freeze({getOrCreate,get,recordOutcome,markNotPending,close,liveCount,secrets,sweep,idOf});
}
