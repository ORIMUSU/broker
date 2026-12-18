// brokerhmac: the Guard process no longer holds the evidence key K.
// Every HMAC(K, ·) the Guard writes to evidence is computed by the Broker (tools/guard-broker.mjs, started with
// --serve-guard) and fetched over its Unix socket with a SYNCHRONOUS call: a worker thread owns the socket, the Guard's
// thread posts the request and blocks on Atomics.wait until the answer (or the timeout).
// Same interface as loadEvidenceKey(): {id, hmac(raw, domain)} — same key_id derivation and the same HMAC bytes, computed
// in the Broker by the same loadEvidenceKey() closure. Fail closed:
//   - no socket path, a relative path, no answer to health at createGuard -> startup refused (EVIDENCE_BROKER_UNAVAILABLE)
//
//   - any later timeout / socket error / bad answer -> this client is dead for the rest of the process (no reconnect, no
//     local fallback, no unkeyed value): every hmac() throws EVIDENCE_BROKER_UNAVAILABLE and alive() is false, so the
//     Guard denies and its sinks refuse to deliver.
// The socket path is not a secret (it names no key); it comes from createGuard({evidenceBrokerSocket}) or the env below.
import {Worker,MessageChannel,receiveMessageOnPort} from 'node:worker_threads';
import {isAbsolute,normalize} from 'node:path';
import {ACTUATE_CALL_TIMEOUT_MS} from './actuate-limits.mjs';

export const BROKER_SOCKET_ENV='IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET';
export const DEFAULT_BROKER_TIMEOUT_MS=5000;
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const WORKER=new URL('./evidence-broker-worker.mjs',import.meta.url);
const clients=new Map();   // socket path -> transport (one connection per process and socket; shared by every Guard on it)

// firstcontact: wait for the answer to request `id`. The worker posts the answer, THEN stores its id in the flag, THEN
// notifies. Return only when the flag holds this id (or -1 = an answer without a usable id) and read the port then; a wake
// for anything else (a late notify of the previous answer, a stale value) waits again. Same deadline as before: one
// timeoutMs from the call, then 'timed-out' (timeout behaviour unchanged).
export function awaitReply(flag,port,id,timeoutMs){
  const deadline=performance.now()+timeoutMs;
  for(;;){
    const v=Atomics.load(flag,0);
    if(v===id||v===-1)break;
    const rem=deadline-performance.now();
    if(rem<=0)return {r:'timed-out',m:undefined};
    Atomics.wait(flag,0,v,rem);
  }
  return {r:'ok',m:receiveMessageOnPort(port)};
}
const brokerDown=(cause)=>{const e=fail('EVIDENCE_BROKER_UNAVAILABLE');e.cause_kind=cause;return e;};
function transport(sock){
  const sab=new SharedArrayBuffer(4);const flag=new Int32Array(sab);
  const {port1,port2}=new MessageChannel();
  const w=new Worker(WORKER,{workerData:{sock,sab,port:port2},transferList:[port2],execArgv:[],argv:[],stdout:false,stderr:false});   // no inherited -e / --input-type
  w.unref();port1.unref?.();
  const t={dead:false,seq:0};
  w.on('error',()=>{t.dead=true;});w.on('exit',()=>{t.dead=true;});
  t.rpc=(req,timeoutMs)=>{
    if(t.dead)throw brokerDown('dead');
    const id=t.seq=t.seq>=0x7ffffffe?1:t.seq+1;   // ids stay positive int32 (they go through the Int32 flag)
    Atomics.store(flag,0,0);
    port1.postMessage({...req,id});
    const {r,m}=awaitReply(flag,port1,id,timeoutMs);
    if(r==='timed-out'){t.dead=true;throw brokerDown('timeout');}
    if(!m||!m.message||m.message.id!==id||m.message.down){t.dead=true;throw brokerDown(!m||!m.message?'no-reply':m.message.down?'down':'id-mismatch');}
    return m.message;
  };
  t.close=()=>{t.dead=true;try{w.terminate().catch(()=>{});}catch{}};
  return t;
}
// firstcontact backstop: ONLY the first contact of a connectEvidenceBroker() call (= before the
// Guard exists: health + one keyed probe) may reconnect, at most FIRST_CONTACT_RECONNECTS times, waiting
// FIRST_CONTACT_WAIT_MS[i] before reconnect i+1, each time on a NEW connection (new worker, new socket, the Broker
// re-checks the peer). Retried causes: a fast transport failure (down / no-reply / id-mismatch / dead) and a keyed probe
// refused PEER_UID_UNKNOWN (the Broker could not read the peer uid for that connection). NOT retried: a timeout (timeout
// behaviour unchanged), a bad health answer, PEER_NOT_ALLOWED or any other refusal. After the bound: the same
// EVIDENCE_BROKER_UNAVAILABLE as (startup refused). Every reconnect is returned in firstContact.reconnects and the
// Guard writes one hash-chained 'broker-reconnect' row per reconnect (+ broker_reconnects on guard-start).
// After the first contact nothing reconnects: any later failure latches this client dead exactly as before.
export const FIRST_CONTACT_RECONNECTS=2;
export const FIRST_CONTACT_WAIT_MS=Object.freeze([25,100]);
const PROBE_RAW='r50c4 first-contact probe v1';
const sleepMs=(ms)=>{if(ms>0)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);};
export function connectEvidenceBroker(sock,{timeoutMs=DEFAULT_BROKER_TIMEOUT_MS}={}){
  if(typeof sock!=='string'||!sock||!isAbsolute(sock)||normalize(sock)!==sock)throw fail('EVIDENCE_BROKER_UNAVAILABLE');
  const ms=Number.isInteger(timeoutMs)&&timeoutMs>0&&timeoutMs<=60000?timeoutMs:DEFAULT_BROKER_TIMEOUT_MS;
  const reconnects=[];let t,h;
  for(let attempt=0;;attempt++){
    t=clients.get(sock);
    if(!t||t.dead){t=transport(sock);clients.set(sock,t);}
    let cause=null;
    try{
      h=t.rpc({op:'health'},ms);
      if(h&&h.ok===true){   // keyed probe: is this connection answered (peer uid known)? only PEER_UID_UNKNOWN is retried
        const p=t.rpc({op:'guard_hmac',domain:'hex',raw:PROBE_RAW},ms);
        if(p&&p.ok===false&&p.error==='PEER_UID_UNKNOWN')cause='peer-uid-unknown';
      }
    }catch(e){if(e?.code!=='EVIDENCE_BROKER_UNAVAILABLE'||e.cause_kind==='timeout'){e.firstContact={reconnects:reconnects.slice()};throw e;}cause=e.cause_kind??'down';}
    if(cause===null)break;
    if(attempt>=FIRST_CONTACT_RECONNECTS){t.close();const e=fail('EVIDENCE_BROKER_UNAVAILABLE');e.cause_kind=cause;e.firstContact={reconnects:reconnects.slice(),exhausted:true};throw e;}
    const wait_ms=FIRST_CONTACT_WAIT_MS[attempt];
    reconnects.push(Object.freeze({attempt:attempt+1,max:FIRST_CONTACT_RECONNECTS,cause,wait_ms}));
    t.close();if(clients.get(sock)===t)clients.delete(sock);
    sleepMs(wait_ms);
  }
  // digestfix: the Broker's key_id is 8 hex again; accept either width (8 or 32 hex). key_id only
  // identifies the key for replay — it is not an authenticator, so its width carries no security (every HMAC still validates).
  if(!h.ok||typeof h.key_id!=='string'||!/^(?:[0-9a-f]{8}|[0-9a-f]{32})$/.test(h.key_id)){t.dead=true;throw fail('EVIDENCE_BROKER_UNAVAILABLE');}
  const id=h.key_id;
  // kidstrict: the Broker also conveys the full 128-bit key commitment key_id32 (first 32 hex of sha256(K), the same value
  //.. wrote to every row). It is NOT the key and is NOT written to evidence here (only the 8-hex id is emitted); the Guard
  // keeps it in memory to match a replayed 32-hex key_id on ALL 32 hex. Fail closed: if the Broker gives no valid 32-hex
  // commitment whose 8-hex prefix is id, id32=null and every 32-hex row stays UNVERIFIABLE.
  const id32=(typeof h.key_id32==='string'&&/^[0-9a-f]{32}$/.test(h.key_id32)&&h.key_id32.slice(0,8)===id.slice(0,8))?h.key_id32:null;
  let dead=false;
  // Answers are kept per (domain, raw) for this client (bounded; cleared when full). The raw inputs are values the Guard
  // already holds in memory; the cache holds no key material, and a dead Broker still fails every later call.
  const memo=new Map();const MEMO_MAX=1<<17,MEMO_RAW_MAX=512;   // short inputs only (value pieces, ids, digests)
  const hmac=(raw,domain='dest')=>{
    if(raw==null)return null;   // same as loadEvidenceKey(): null in, null out (no round trip)
    if(dead)throw fail('EVIDENCE_BROKER_UNAVAILABLE');
    const d=String(domain),x=String(raw),mk=d+'\u0000'+x;
    const hit=memo.get(mk);if(hit!==undefined)return hit;
    let r;try{r=t.rpc({op:'guard_hmac',domain:d,raw:x},ms);}catch(e){dead=true;throw e;}
    if(!r.ok||typeof r.mac!=='string'||!/^[0-9a-f]{64}$/.test(r.mac)){dead=true;throw fail('EVIDENCE_BROKER_UNAVAILABLE');}
    if(x.length<=MEMO_RAW_MAX){if(memo.size>=MEMO_MAX)memo.clear();memo.set(mk,r.mac);}
    return r.mac;
  };
  // warm the answers for a loop of lookups in one round trip (same values; a miss later still asks one by one)
  const BATCH=4096;
  const prefetch=(domain,raws)=>{
    if(dead)throw fail('EVIDENCE_BROKER_UNAVAILABLE');
    const d=String(domain);const want=[...new Set(raws.map(String))].filter(x=>x.length<=MEMO_RAW_MAX&&!memo.has(d+'\u0000'+x));
    for(let i=0;i<want.length;i+=BATCH){
      const part=want.slice(i,i+BATCH);
      let r;try{r=t.rpc({op:'guard_hmac_many',domain:d,raws:part},ms);}catch(e){dead=true;throw e;}
      if(!r.ok||!Array.isArray(r.macs)||r.macs.length!==part.length||!r.macs.every(m=>typeof m==='string'&&/^[0-9a-f]{64}$/.test(m))){dead=true;throw fail('EVIDENCE_BROKER_UNAVAILABLE');}
      if(memo.size+part.length>MEMO_MAX)memo.clear();
      part.forEach((x,j)=>memo.set(d+'\u0000'+x,r.macs[j]));
    }
  };
  // health round trip right before a delivery: a Broker that stopped answering (or now holds another key) refuses it
  const alive=()=>{if(dead)return false;try{const r=t.rpc({op:'health'},ms);if(r.ok&&r.key_id===id)return true;}catch{}dead=true;return false;};
  return Object.freeze({id,id32,hmac,alive,prefetch,firstContact:Object.freeze({reconnects:Object.freeze(reconnects)})});
}
// discord: a SEPARATE, unshared channel to the Broker (own worker + socket), for the Webhook sink. It is never put in
// `clients`, so a slow or failed webhook call can never latch the evidence client used for HMACs (and vice versa). Same
// first-contact rule as connectEvidenceBroker: only the first health may reconnect, at most FIRST_CONTACT_RECONNECTS
// times on fast transport failures, never on a timeout. After that a failure latches this channel dead.
export function openBrokerChannel(sock,{timeoutMs=DEFAULT_BROKER_TIMEOUT_MS,firstOp={op:'webhook_health'}}={}){
  if(typeof sock!=='string'||!sock||!isAbsolute(sock)||normalize(sock)!==sock)throw fail('EVIDENCE_BROKER_UNAVAILABLE');
  const ms=Number.isInteger(timeoutMs)&&timeoutMs>0&&timeoutMs<=ACTUATE_CALL_TIMEOUT_MS?timeoutMs:DEFAULT_BROKER_TIMEOUT_MS;   // up to the actuate call limit: an operation on a real network endpoint takes seconds per step
  const reconnects=[];let t,first;
  for(let attempt=0;;attempt++){
    t=transport(sock);let cause=null;
    try{first=t.rpc(firstOp,Math.min(ms,DEFAULT_BROKER_TIMEOUT_MS));if(first&&first.ok===false&&first.error==='PEER_UID_UNKNOWN')cause='peer-uid-unknown';}
    catch(e){if(e?.code!=='EVIDENCE_BROKER_UNAVAILABLE'||e.cause_kind==='timeout'){t.close();e.firstContact={reconnects:reconnects.slice()};throw e;}cause=e.cause_kind??'down';}
    if(cause===null)break;
    t.close();
    if(attempt>=FIRST_CONTACT_RECONNECTS){const e=fail('EVIDENCE_BROKER_UNAVAILABLE');e.cause_kind=cause;e.firstContact={reconnects:reconnects.slice(),exhausted:true};throw e;}
    const wait_ms=FIRST_CONTACT_WAIT_MS[attempt];reconnects.push(Object.freeze({attempt:attempt+1,max:FIRST_CONTACT_RECONNECTS,cause,wait_ms}));sleepMs(wait_ms);
  }
  return Object.freeze({first,firstContact:Object.freeze({reconnects:Object.freeze(reconnects)}),
    rpc:(req,tmo=ms)=>t.rpc(req,tmo),get dead(){return t.dead;},close:()=>t.close()});
}
