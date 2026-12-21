// Every exit the agent can reach needs a delegation that the Broker verifies.
// A sink is BRANDED "delegated" only by the code in THIS module, on the function this module itself builds (the sink that sends through
// the Broker's 'actuate' op with a delegation). There is NO exported call that marks a function you hand it (no claimBrander, no
// markDelegated, no setter, no exported WeakSet): the first caller cannot win anything, because nothing is handed out.
// The brand also records WHICH Broker socket the sink talks to; the Guard accepts the brand only when that socket is the one it uses
// for its own evidence HMAC (a sink pointed at some other socket is not delegated as far as the Guard is concerned).
// -G: the brand is a private class field (`#sock in fn`): syntax, not a WeakMap / Reflect / Function.prototype call,
// so replacing built-ins (before or after this module loads) cannot make a host function delegated. createGuard calls
// assertBrandIntact(): if a built-in in src/intrinsics.mjs is not native at load or was replaced later, the Guard refuses to start
// (DELEGATION_BRAND_TAMPERED), and isDelegated answers false while one is replaced. Code that runs before the Guard in the same process
// is inside the trust boundary (docs/LIMITATIONS.md); this is a cheap hardening, not a claim that such code cannot forge anything.
// The Guard sends to an unbranded host sink, to its in-memory sinks, or to an unbranded fileActuator only when testOnlyUndelegatedExits:true
// is passed explicitly in test mode with a test verifier.
import {openBrokerChannel,BROKER_SOCKET_ENV} from './evidence-broker.mjs';
import {assertIntrinsicsIntact,tamperedIntrinsics} from './intrinsics.mjs';
import {ACTUATE_CALL_TIMEOUT_MS} from './actuate-limits.mjs';
class Stamp{constructor(o){return o;}}   // returns the object it is given, so the subclass's private field lands on that object
class DelegatedBrand extends Stamp{#sock;constructor(fn,sock){super(fn);this.#sock=sock;}
  static sockOf(fn){return typeof fn==='function'&&#sock in fn?fn.#sock:undefined;}}
const brand=(fn,sock)=>{if(typeof fn==='function'&&typeof sock==='string'&&DelegatedBrand.sockOf(fn)===undefined)new DelegatedBrand(fn,sock);return fn;};   // NOT exported
/** is this function a sink built by this module for a delegation, talking to `sock` (the Guard's own Broker socket)? */
export function isDelegated(fn,sock){return typeof sock==='string'&&DelegatedBrand.sockOf(fn)===sock&&tamperedIntrinsics().length===0;}
/** @throws DELEGATION_BRAND_TAMPERED when a built-in the brand checks rely on is not native, or was replaced after load (src/intrinsics.mjs). */
export function assertBrandIntact(){assertIntrinsicsIntact();}
// ---- the Discord webhook sink (re-exported by src/webhook-sink.mjs); it is the only builder of a branded sink
// discord: the Guard-side sink for ONE Discord channel reached through the Broker.
// The Guard (and the agent that starts it) never hold the Webhook URL: this sink names only the destination id (e.g.
// "discord:trial") and sends {dest_id, content, attempt_id} over its OWN Broker channel (openBrokerChannel: not the
// evidence client, so a slow webhook call cannot latch HMACs). The Guard passes the send-intent id as attempt_id.
// Results (createGuard({sinks:{send}}) contract: synchronous {ok, reason?, receipt?}):
//   DELIVERED -> {ok:true, receipt}; OBSERVED -> {ok:false, reason:'OBSERVE_ONLY'}; UNKNOWN_DELIVERY -> {ok:false,
//   reason:'UNKNOWN_DELIVERY'}; NOT_SENT -> {ok:false, reason:<code>}. A lost / timed-out Broker call DURING a send is
//   UNKNOWN_DELIVERY (the Broker may have posted) and latches this sink (every later send: WEBHOOK_CHANNEL_DOWN, not sent).
// receipt fields are codes / numbers / short refs only: attempt_ref, message_id, http_status, tries, wait_ms, mode,
// url_k (HMAC(K,url)[:16] from the Broker), code, duplicate.
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const CODE=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:'WEBHOOK_FAILED';
export const WEBHOOK_SEND_TIMEOUT_MS=30000;   // > the Broker's budget (<= 25 s), so a normal 429 wait never looks lost
// common actuator: with {delegationSha, agent} the sink sends through the Broker's 'actuate' op (op_kind discord.post,
// request_id = the same send-intent id) and the Broker applies the delegation. Without them it uses the legacy webhook_send,
// which the Broker allows only for a loopback test target. The answer mapping to {ok, reason, receipt} is the same.
export function createDiscordWebhookSink({destId,brokerSocket=process.env[BROKER_SOCKET_ENV],timeoutMs=WEBHOOK_SEND_TIMEOUT_MS,delegationSha=null,agent=null}={}){
  if(typeof destId!=='string'||!destId)throw fail('WEBHOOK_DEST_ID_BAD');
  if(delegationSha!==null&&(typeof delegationSha!=='string'||!/^[0-9a-f]{64}$/.test(delegationSha)||typeof agent!=='string'||!agent))throw fail('WEBHOOK_DELEGATION_BAD');
  let ch;try{ch=openBrokerChannel(brokerSocket,{timeoutMs,firstOp:{op:'webhook_health'}});}catch(e){throw Object.assign(fail('WEBHOOK_NOT_READY'),{cause_code:e.code??null,firstContact:e.firstContact??null});}
  const h=ch.first;
  if(!h||h.ok!==true||h.ready!==true||h.dest_id!==destId){ch.close();throw Object.assign(fail('WEBHOOK_NOT_READY'),{cause_code:h&&h.ok===false?CODE(h.error):(h&&h.dest_id!==destId?'WEBHOOK_DEST_MISMATCH':'WEBHOOK_NOT_READY')});}
  let latched=false;
  const local={answers:[],handoffs:[]};
  const receiptOf=(r,aid)=>({attempt_ref:typeof r.attempt_ref==='string'?r.attempt_ref:aid.slice(0,12),message_id:typeof r.message_id==='string'&&/^\d{1,25}$/.test(r.message_id)?r.message_id:null,
    http_status:Number.isInteger(r.http_status)?r.http_status:null,tries:Number.isInteger(r.tries)?r.tries:0,wait_ms:Number.isInteger(r.wait_ms)?r.wait_ms:0,
    mode:r.mode==='observe'||r.mode==='enforce'?r.mode:null,url_k:typeof r.url_k==='string'&&/^[0-9a-f]{16}$/.test(r.url_k)?r.url_k:null,code:r.code?CODE(r.code):null,duplicate:r.duplicate===true});
  // actuate's CommonResult -> the webhook answer shape this sink already maps (verdict/outcome never widen what is reported)
  const fromCommon=(c,aid)=>{
    const ref=typeof c.attempt_ref==='string'?c.attempt_ref:aid.slice(0,12);
    if(c.verdict!=='ADMITTED')return {ok:false,error:CODE(c.reason)};   // DENIED / UNRESOLVED: nothing was sent
    const o={OBSERVED:'OBSERVED',DELIVERED:'DELIVERED',UNKNOWN:'UNKNOWN_DELIVERY',NOT_SENT:'NOT_SENT'}[c.outcome]??'UNKNOWN_DELIVERY';
    return {ok:true,outcome:o,attempt_ref:ref,message_id:c.record_ref??null,http_status:c.http_status??null,code:c.code??null,duplicate:c.duplicate===true,mode:o==='OBSERVED'?'observe':'enforce'};
  };
  function send(req){
    const ch_=req?.channel;
    if(ch_==='answer'){local.answers.push(req.payload);return {ok:true};}     // Guard-internal results to the agent, not a send
    if(ch_==='handoff'){local.handoffs.push(req.payload);return {ok:true};}
    if(ch_!=='partner'||req?.recipient?.id!==destId)return {ok:false,reason:'NO_ROUTE'};   // only the one Discord destination exists
    if(latched)return {ok:false,reason:'WEBHOOK_CHANNEL_DOWN'};
    const aid=req.attempt_id;if(typeof aid!=='string'||!/^[0-9a-f]{16,64}$/.test(aid))return {ok:false,reason:'WEBHOOK_NO_ATTEMPT_ID'};
    if(Array.isArray(req.payload?.files)&&req.payload.files.length)return {ok:false,reason:'WEBHOOK_FILES_UNSUPPORTED'};
    let r;
    const msg=delegationSha?{op:'actuate',request_id:aid,agent,op_kind:'discord.post',delegation_sha:delegationSha,args:{dest_id:destId,content:String(req.payload?.text??'')},...(req.approval_proof&&typeof req.approval_proof==='object'?{proof:{statement:String(req.approval_proof.statement),sig:String(req.approval_proof.sig)}}:{})}
      :{op:'webhook_send',dest_id:destId,content:String(req.payload?.text??''),attempt_id:aid};
    try{r=ch.rpc(msg,timeoutMs);}
    catch{latched=true;return {ok:false,reason:'UNKNOWN_DELIVERY',receipt:{...receiptOf({},aid),code:'WEBHOOK_CHANNEL_LOST'}};}
    if(delegationSha&&r&&r.ok===true)r=fromCommon(r,aid);
    if(!r||r.ok!==true)return {ok:false,reason:CODE(r?.error)};   // refused by the Broker before any send
    const receipt=receiptOf(r,aid);
    if(r.outcome==='DELIVERED')return {ok:true,receipt};
    if(r.outcome==='OBSERVED')return {ok:false,reason:'OBSERVE_ONLY',receipt};
    if(r.outcome==='UNKNOWN_DELIVERY')return {ok:false,reason:'UNKNOWN_DELIVERY',receipt};
    return {ok:false,reason:CODE(r.code??'WEBHOOK_NOT_SENT'),receipt};
  }
  if(delegationSha)brand(send,brokerSocket);   // branded HERE, on the function this module just built (the Broker verifies the delegation on every send); the legacy (undelegated) form is test/demo only
  return Object.freeze({send,health:h,local,get latched(){return latched;},close:()=>ch.close()});
}
// the Guard's channel to the Broker's actuate / actuate_prepare for operations the Broker runs (git_push, ...)
// Built and branded HERE like the webhook sink (the Guard accepts it only for its own evidence Broker socket). It adds the agent
// name and the delegation sha for the op_kind (from the host's configuration, never from the agent's call) and passes only the two
// agent ops. Synchronous {ok, ...answer} like the other sinks. A lost / timed-out call latches the channel (every later call throws
// ACTUATE_CHANNEL_DOWN); the Guard reports a lost actuate as UNKNOWN_DELIVERY (the Broker may have acted), never as not sent.
// the Guard's wait for one actuate answer: above the Broker engine's whole-request budget (src/actuate-limits.mjs), so the answer arrives
export {ACTUATE_CALL_TIMEOUT_MS};
export function createActuatorSink({brokerSocket=process.env[BROKER_SOCKET_ENV],agent,delegations,timeoutMs=ACTUATE_CALL_TIMEOUT_MS}={}){
  if(typeof agent!=='string'||!agent||!delegations||typeof delegations!=='object'||Array.isArray(delegations))throw fail('ACTUATOR_SINK_BAD');
  const D=new Map();for(const [k,v] of Object.entries(delegations)){if(typeof k!=='string'||!/^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*)+$/.test(k)||typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw fail('ACTUATOR_SINK_BAD');D.set(k,v);}
  let ch;try{ch=openBrokerChannel(brokerSocket,{timeoutMs,firstOp:{op:'health'}});}catch(e){throw Object.assign(fail('ACTUATOR_SINK_NOT_READY'),{cause_code:e.code??null});}
  let latched=false;
  function call(msg){
    if(latched)throw fail('ACTUATE_CHANNEL_DOWN');
    const m=msg&&typeof msg==='object'?msg:{};if(m.op!=='actuate'&&m.op!=='actuate_prepare'&&m.op!=='actuate_status')throw fail('ACTUATE_OP_BAD');
    const ds=D.get(m.op_kind);if(!ds)return {ok:true,verdict:'DENIED',reason:'NO_DELEGATION',reasons:['NO_DELEGATION']};
    // a grant id goes only with actuate, never with an owner-signed statement (one or the other), and only in its fixed form
    if(m.grant_id!==undefined&&(m.op!=='actuate'||typeof m.grant_id!=='string'||!/^[0-9a-f]{16,64}$/.test(m.grant_id)))return {ok:true,verdict:'DENIED',reason:'GRANT_ID_BAD',reasons:['GRANT_ID_BAD']};
    if(m.grant_id!==undefined&&m.proof)return {ok:true,verdict:'DENIED',reason:'GRANT_WITH_PROOF',reasons:['GRANT_WITH_PROOF']};
    try{return ch.rpc({op:m.op,request_id:m.request_id,agent,op_kind:m.op_kind,delegation_sha:ds,args:m.args,...(m.proof?{proof:{statement:String(m.proof.statement),sig:String(m.proof.sig)}}:{}),...(m.grant_id!==undefined?{grant_id:m.grant_id}:{})},timeoutMs);}
    catch(e){latched=true;throw Object.assign(fail('ACTUATE_CHANNEL_LOST'),{cause_code:e.code??null});}
  }
  brand(call,brokerSocket);
  return Object.freeze({call,get latched(){return latched;},close:()=>ch.close()});
}
