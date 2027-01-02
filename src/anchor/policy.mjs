// The anchor policy: when must the journal's state be confirmed by a Tier 2 (external) anchor sink before an operation runs?
// Config (Broker, key "anchor"): {require:"off"|"high_risk"|"all", timeout_ms?, logged_max_unanchored?, logged_max_age_ms?}
//   off        no Tier 2 confirmation (Tier 1 only; the light default)
//   high_risk  an operation that cannot be undone or that widens authority, run on the owner-card path, is confirmed by EVERY
//              configured Tier 2 sink before it runs; an audited no-card (logged) operation runs while fewer than
//              logged_max_unanchored (default 20) logged operations, and none older than logged_max_age_ms (default 300 s), wait for a
//              confirmation; past either limit the next one is confirmed first (a compromise can hide at most that many). The strict default.
//   all        every operation is confirmed first
// Fail closed: a sink that fails, times out, refuses or returns a receipt that does not match the body -> ANCHOR_EXTERNAL_UNAVAILABLE
// (or the sink's own code: ANCHOR_SEQ_REGRESSION / ANCHOR_FORK / ANCHOR_RECEIPT_INVALID / ANCHOR_EXTERNAL_TIMEOUT); the operation does
// not run. At start, every Tier 2 sink's latest record must be covered by the local chain (same mac at its seq; the local chain not
// shorter): otherwise ANCHOR_ROLLBACK_DETECTED and the engine refuses every request. With require "off" and no sink nothing changes.
import {SINK_CODES,checkSink,bodyOk,receiptMatches,compareWithLocal} from './sink.mjs';
export const ANCHOR_REQUIRE=Object.freeze(['off','high_risk','all']);
export const ANCHOR_DEFAULTS=Object.freeze({timeout_ms:3000,logged_max_unanchored:20,logged_max_age_ms:300000});
const KEYS=['require','timeout_ms','logged_max_unanchored','logged_max_age_ms'];
const fail=(code)=>Object.assign(Error(code),{code});
/** parse the Broker's "anchor" config: {ok:true,cfg} | {ok:false,code:'ANCHOR_CONFIG_BAD'} */
export function parseAnchorConfig(x){
  if(x===undefined||x===null)return {ok:true,cfg:{require:'off',...ANCHOR_DEFAULTS}};
  if(typeof x!=='object'||Array.isArray(x)||Object.keys(x).some((k)=>!KEYS.includes(k))||!ANCHOR_REQUIRE.includes(x.require))return {ok:false,code:'ANCHOR_CONFIG_BAD'};
  const int=(k,lo,hi)=>x[k]===undefined?ANCHOR_DEFAULTS[k]:(Number.isInteger(x[k])&&x[k]>=lo&&x[k]<=hi?x[k]:null);
  const t=int('timeout_ms',100,60000),n=int('logged_max_unanchored',1,10000),a=int('logged_max_age_ms',1000,86400000);
  if(t===null||n===null||a===null)return {ok:false,code:'ANCHOR_CONFIG_BAD'};
  return {ok:true,cfg:{require:x.require,timeout_ms:t,logged_max_unanchored:n,logged_max_age_ms:a}};
}
const withTimeout=(p,ms)=>new Promise((resolve)=>{const t=setTimeout(()=>resolve({ok:false,code:SINK_CODES.TIMEOUT}),ms);
  Promise.resolve().then(()=>p()).then((v)=>{clearTimeout(t);resolve(v);},()=>{clearTimeout(t);resolve({ok:false,code:SINK_CODES.UNAVAILABLE});});});
/**
 * @param {{sinks?:object[], config?:object, now?:()=>number}} o  sinks: Tier 2 sinks (src/anchor/witness.mjs or any object with the sink interface)
 */
export function createAnchorPolicy({sinks=[],config,now=Date.now}={}){
  const p=parseAnchorConfig(config);if(!p.ok)throw fail(p.code);const cfg=p.cfg;
  if(!Array.isArray(sinks))throw fail('ANCHOR_CONFIG_BAD');
  for(const s of sinks){const c=checkSink(s);if(!c.ok||s.tier!==2)throw fail(SINK_CODES.BAD);}
  if(new Set(sinks.map((s)=>s.id)).size!==sinks.length)throw fail(SINK_CODES.BAD);
  if(cfg.require!=='off'&&sinks.length===0)throw fail('ANCHOR_SINK_REQUIRED');   // a required external anchor with nowhere to put it: refuse to start
  let unanchored=0,firstAt=null;
  /** the class of one operation: 'high' (not reversible or widens authority, on the owner-card path), 'logged' (audited, no card), 'low' */
  function classify({reversible,widens_authority,logged}){
    if(widens_authority===true)return 'high';
    if(logged===true)return 'logged';
    return reversible===false?'high':'low';
  }
  function needsPublish(cls){
    if(cfg.require==='all')return true;
    if(cfg.require==='off')return false;
    if(cls==='high')return true;
    if(cls==='logged')return unanchored>=cfg.logged_max_unanchored||(firstAt!==null&&now()-firstAt>=cfg.logged_max_age_ms);
    return false;
  }
  /** confirm body with every sink: {ok:true,receipts} | {ok:false,code,sink} */
  async function publish(body){
    if(!bodyOk(body))return {ok:false,code:SINK_CODES.BODY,sink:null};
    const receipts=[];
    for(const s of sinks){
      const r=await withTimeout(()=>s.publish(body),cfg.timeout_ms);
      if(!r||r.ok!==true){const code=r&&typeof r.code==='string'&&/^ANCHOR_[A-Z_]{1,40}$/.test(r.code)?r.code:SINK_CODES.UNAVAILABLE;return {ok:false,code,sink:s.id};}
      if(!receiptMatches(s,r.receipt,body))return {ok:false,code:SINK_CODES.RECEIPT,sink:s.id};
      receipts.push(r.receipt);
    }
    unanchored=0;firstAt=null;return {ok:true,receipts};
  }
  function noteLogged(){if(unanchored===0)firstAt=now();unanchored++;}
  /** start-time check against the local chain: {ok:true} | {ok:false,code,sink} */
  async function startup({journal,macs}){
    for(const s of sinks){
      const r=await withTimeout(()=>s.latest(journal),cfg.timeout_ms);
      if(!r||r.ok!==true){if(cfg.require==='off')continue;return {ok:false,code:r&&r.code===SINK_CODES.TIMEOUT?SINK_CODES.TIMEOUT:SINK_CODES.UNAVAILABLE,sink:s.id};}
      const c=compareWithLocal(r.body,macs);if(!c.ok)return {ok:false,code:c.code,sink:s.id};
    }
    return {ok:true};
  }
  /** every sink's latest record of journal, failing closed: {ok:true,latest:[{sink,body|null}]} | {ok:false,code,sink} */
  async function latest(journal){const out=[];
    for(const s of sinks){const r=await withTimeout(()=>s.latest(journal),cfg.timeout_ms);
      if(!r||r.ok!==true)return {ok:false,code:r&&r.code===SINK_CODES.TIMEOUT?SINK_CODES.TIMEOUT:SINK_CODES.UNAVAILABLE,sink:s.id};
      const b=r.body??null;if(b!==null&&(!bodyOk(b)||b.journal!==journal))return {ok:false,code:SINK_CODES.BODY,sink:s.id};
      out.push({sink:s.id,body:b});}
    return {ok:true,latest:out};}
  /** a token for where all sinks stand, or null when one cannot say; failing sinks throw nothing and give {ok:false,code} */
  async function stamp(){const parts=[];
    for(const s of sinks){if(typeof s.stamp!=='function')return {ok:true,stamp:null};
      const r=await withTimeout(()=>s.stamp(),cfg.timeout_ms);
      if(!r||r.ok!==true)return {ok:false,code:r&&r.code===SINK_CODES.TIMEOUT?SINK_CODES.TIMEOUT:r&&r.code===SINK_CODES.RECEIPT?SINK_CODES.RECEIPT:SINK_CODES.UNAVAILABLE,sink:s.id};
      if(r.stamp===null)return {ok:true,stamp:null};parts.push(s.id+'='+r.stamp);}
    return {ok:true,stamp:parts.join('|')};}
  return Object.freeze({config:Object.freeze({...cfg}),stamp,classify,needsPublish,publish,noteLogged,startup,latest,
    get unanchored(){return unanchored;},
    describe:()=>({require:cfg.require,sinks:sinks.map((s)=>typeof s.describe==='function'?s.describe():{id:s.id,tier:s.tier,independent:false})})});
}
