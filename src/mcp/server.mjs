// IMMUNE Guard MCP shell: protocol + composition (JSON-RPC 2.0, MCP 2025-11-25, hand-written, no SDK).
// Methods: initialize, ping, tools/list, tools/call. Notifications: notifications/initialized, notifications/cancelled (ignored).
// No other capability is declared (no resources, prompts, logging, completions, tasks, elicitation, sampling, roots). The shell
// never sends requests to the client. JSON-RPC batches (arrays) are refused (-32600): MCP removed batching in 2025-06-18.
// Fail-closed: every malformed input gets an error response (or is dropped if it is a notification / a client response) and
// NOTHING is sent to the Guard / Broker. Invariant breaks (a Guard decision other than APPROVE / DENY / SESSION_CLOSED for a
// Broker-routed tool, or a nonce found in an outgoing result) set the DEAD LATCH: every later tools/call is refused with
// SHELL_LATCHED until the process restarts. Nothing un-latches.
import {parseStrict} from './strict-json.mjs';
import {validateArgs} from './validate.mjs';
import {argsSha256,idempotencyKey,bindingOf} from './binding.mjs';
import {interpretGuardResult} from './card.mjs';
import {createPendingStore} from './pending-store.mjs';
import {toolResult,leaks} from './result.mjs';
import {SERVER_NAME,SERVER_VERSION} from './tool-table.mjs';
export const LATEST_PROTOCOL='2025-11-25';
export const SUPPORTED_PROTOCOLS=Object.freeze(['2025-11-25','2025-06-18']);
const VERSION_RE=/^\d{4}-\d{2}-\d{2}$/;
const TOP_KEYS=new Set(['jsonrpc','id','method','params','result','error']);
const ERR=Object.freeze({PARSE:-32700,INVALID_REQUEST:-32600,METHOD_NOT_FOUND:-32601,INVALID_PARAMS:-32602,INTERNAL:-32603,BUSY:-32000});
const MESSAGES=Object.freeze({[-32700]:'Parse error',[-32600]:'Invalid Request',[-32601]:'Method not found',[-32602]:'Invalid params',[-32603]:'Internal error',[-32000]:'Server busy'});
export const DEFAULT_GUARD_TIMEOUT_MS=30000;
export const DEFAULT_MAX_INFLIGHT=16;
const fail=(c)=>Object.assign(new Error(c),{code:c});
const isObj=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const validId=(id)=>(typeof id==='string'&&id.length>=1&&id.length<=256)||(typeof id==='number'&&Number.isSafeInteger(id));
const rpcErr=(id,code,dataCode)=>({jsonrpc:'2.0',id:validId(id)?id:null,error:{code,message:MESSAGES[code]??'Error',...(dataCode?{data:{code:dataCode}}:{})}});
const rpcOk=(id,result)=>({jsonrpc:'2.0',id,result});
const seen=(r)=>({...(r.attempt_ref?{attempt_ref:r.attempt_ref}:{}),...(r.verification?{verification:r.verification}:{})});
function onlyKeys(o,allowed){for(const k of Object.keys(o))if(!allowed.includes(k))return false;return true;}
/**
 * @param {object} o
 * @param {object} o.host   createGuardHost(...) or a test fake with the same surface
 * @param {object} o.table  createToolTable(...)
 * @param {()=>number} [o.now]
 * @param {number} [o.guardTimeoutMs]
 * @param {number} [o.pendingCap]
 * @param {number} [o.maxInflight]
 * @param {()=>string} [o.newId]
 */
export function createMcpServer({host,table,now=Date.now,guardTimeoutMs=DEFAULT_GUARD_TIMEOUT_MS,pendingCap=5,maxInflight=DEFAULT_MAX_INFLIGHT,newId,isRejectedPendingId=null,pollJobStatus=null}={}){
  if(!host||typeof host.request!=='function'||typeof host.isPending!=='function'||typeof host.withdraw!=='function')throw fail('SERVER_HOST_BAD');
  if(!table||typeof table.get!=='function'||typeof table.list!=='function'||typeof table.serverPin!=='string')throw fail('SERVER_TABLE_BAD');
  if(!Number.isInteger(guardTimeoutMs)||guardTimeoutMs<100||guardTimeoutMs>120000)throw fail('SERVER_TIMEOUT_BAD');
  const store=createPendingStore({cap:pendingCap,now,...(newId?{newId}:{}),isStillPending:(r)=>host.isPending(r.nonce)});
  let state='new';          // new -> initialized (initialize answered) -> ready (notifications/initialized); closed
  let latched=null;         // null or a code
  let inflight=0;
  const counters={guardRequests:0,withdrawals:0};
  const latch=(code)=>{if(!latched)latched=code;};

  // F-05: a withdrawal counts only when the host CONFIRMED the card is gone; otherwise the shell latches (fail-closed).
  const withdrawOrLatch=(nonce)=>{
    counters.withdrawals++;
    let ok=false;try{ok=host.withdraw(nonce)===true;}catch{ok=false;}
    if(!ok){latch('WITHDRAW_FAILED');return false;}
    return true;
  };
  async function guardRequestWithTimeout(tool,args,grantId){
    counters.guardRequests++;
    let timer;let timedOut=false;
    const p=Promise.resolve().then(()=>grantId===undefined?host.request(tool,args):host.request(tool,args,{grant_id:grantId}));
    const t=new Promise((resolve)=>{timer=setTimeout(()=>{timedOut=true;resolve({__timeout:true});},guardTimeoutMs);});
    // a late answer after the timeout: if it carries a card, withdraw it (the client was told "unknown"; nobody will poll it)
    p.then((res)=>{if(timedOut&&res&&res.decision==='APPROVE'&&res.pending&&typeof res.pending.nonce==='string'){withdrawOrLatch(res.pending.nonce);}},()=>{});
    try{return await Promise.race([p,t]);}finally{clearTimeout(timer);}
  }

  async function callGated(entry,args){
    const v=validateArgs(entry,args);
    if(!v.ok)return toolResult({status:'refused',code:'ARGS_INVALID',detail:v.code,tool:entry.name});
    const argsSha=argsSha256(v.canonical);
    const key=idempotencyKey({serverPin:table.serverPin,tool:entry.name,inputSchemaSha256:entry.inputSchemaSha256,argsSha});
    const got=await store.getOrCreate(key,entry.name,async()=>{
      let res;
      // grant_id (optional, grantable tools only) goes to the Guard beside the arguments, never inside them
      const grantId=entry.grantable===true&&typeof v.args.grant_id==='string'?v.args.grant_id:undefined;
      const gargs=grantId===undefined?v.args:(({grant_id,...rest})=>rest)(v.args);
      try{res=await guardRequestWithTimeout(entry.guardTool,gargs,grantId);}catch{return {state:'refused',code:'GUARD_CALL_FAILED'};}
      if(res&&res.__timeout===true)return {state:'unknown',code:'GUARD_CALL_TIMEOUT'};
      const c=interpretGuardResult(res,{entry,args:gargs,now,grantId});
      if(c.kind==='refused')return {state:'refused',code:c.code};
      if(c.kind==='executed')return {state:'executed',record_ref:c.attemptRef,attempt_ref:c.attemptRef,verification:c.verification};   // logged git.push: the Broker ran it without a card
      if(c.kind==='unknown')return {state:'unknown',code:c.code,record_ref:c.attemptRef,attempt_ref:c.attemptRef,verification:c.verification};
      if(c.kind==='latch'){latch(c.code);return {state:'refused',code:c.code};}
      if(c.kind==='bad_card'){
        // F-06: a card whose nonce cannot be read cannot be withdrawn; the shell cannot know it is gone -> latch.
        if(!c.nonce){latch('CARD_NO_NONCE');return {state:'refused',code:'CARD_NO_NONCE'};}
        if(!withdrawOrLatch(c.nonce))return {state:'refused',code:'WITHDRAW_FAILED'};
        return {state:'refused',code:c.code};
      }
      let b;
      try{b=bindingOf({serverPin:table.serverPin,tool:entry.name,inputSchemaSha256:entry.inputSchemaSha256,argsSha,targetId:c.targetId,brokerBindSha256:c.brokerBindSha256});}
      catch{if(!withdrawOrLatch(c.nonce))return {state:'refused',code:'WITHDRAW_FAILED'};return {state:'refused',code:'BIND_BAD'};}
      return {state:'pending',nonce:c.nonce,expiresAtMs:c.expiresAtMs,expires_at:c.expires_at,binding_sha256:b.binding_sha256};
    });
    if(got.refused)return toolResult({status:'refused',code:got.refused,tool:entry.name});
    const r=got.record;
    if(!r)return toolResult({status:'refused',code:'INTERNAL',tool:entry.name});
    if(r.state==='pending')return toolResult({status:'pending_approval',pending_id:r.id,tool:entry.name,expires_at:r.expires_at,duplicate:got.duplicate});
    if(r.state==='unknown')return toolResult({status:'unknown',code:r.code,pending_id:r.id,tool:entry.name,...seen(r)});
    if(r.state==='executed')return toolResult({status:'executed',pending_id:r.id,tool:entry.name,record_ref:r.record_ref??undefined,...seen(r)});
    return toolResult({status:'refused',code:r.code??'REFUSED',tool:entry.name});
  }

  function callStatus(entry,args){
    const v=validateArgs(entry,args);
    if(!v.ok)return toolResult({status:'refused',code:'ARGS_INVALID',detail:v.code,tool:entry.name});
    const r=store.get(v.args.pending_id);
    if(!r){
      if(typeof isRejectedPendingId==='function'&&isRejectedPendingId(v.args.pending_id)){
        return toolResult({pending_id:v.args.pending_id,status:'refused',code:'OWNER_DENIED'});
      }
      return toolResult({status:'unknown_id',code:'UNKNOWN_PENDING_ID'});
    }
    if(r.state==='pending'){
      // F-07: host.isPending is true / false / null (null = the Guard's list could not be read). Unknown is not "gone".
      const st=host.isPending(r.nonce);
      if(st===false)store.markNotPending(r);
      else if(st!==true)return toolResult({pending_id:r.id,tool:r.tool,status:'unknown',code:'PENDING_STATE_UNKNOWN'});
    }
    const base={pending_id:r.id,tool:r.tool,...(r.attempt_ref?{attempt_ref:r.attempt_ref}:{})};
    if((r.state==='started'||r.state==='running')&&typeof pollJobStatus==='function'&&r.request_id&&r.op_kind){
      let ps=null;try{ps=pollJobStatus({request_id:r.request_id,op_kind:r.op_kind});}catch{ps=null;}
      if(!ps||ps.ok!==true)return toolResult({...base,status:'unknown',code:ps&&typeof ps.error==='string'?ps.error:'JOB_STATUS_UNAVAILABLE',job_id:r.job_id??undefined,verification:'UNREACHABLE'});
      const extra={
        job_id:ps.job_id??r.job_id??undefined,
        record_ref:ps.job_id??r.record_ref??undefined,
        job_status:ps.job_status??undefined,
        verification:ps.verification??undefined,
        evidence_tier:ps.evidence_tier??undefined,
        expected_env:ps.expected_env??undefined,
        observed_env:ps.observed_env??undefined,
        expected_artifact_sha:ps.expected_artifact_sha??undefined,
        observed_artifact_sha:ps.observed_artifact_sha??undefined,
        readback_at:ps.readback_at??undefined,
      };
      if(ps.verification==='MATCH'){
        r.state='succeeded';r.asyncFinal=extra;
        return toolResult({...base,status:'succeeded',...extra});
      }
      if(ps.verification==='MISMATCH'){
        r.state='mismatch';r.code=ps.code??'ARTIFACT_SHA_MISMATCH';r.asyncFinal=extra;
        return toolResult({...base,status:'mismatch',code:r.code,...extra});
      }
      if(ps.verification==='FAILED'){
        r.state='failed';r.code=ps.code??'JOB_FAILED';r.asyncFinal=extra;
        return toolResult({...base,status:'failed',code:r.code,...extra});
      }
      if(ps.verification==='UNREACHABLE'){
        return toolResult({...base,status:'unknown',code:'VERIFY_UNREACHABLE',...extra});
      }
      const st=ps.job_status==='running'?'running':'started';
      r.state=st;
      return toolResult({...base,status:st,...extra});
    }
    switch(r.state){
      case 'in_flight':return toolResult({...base,status:'unresolved',code:'IN_FLIGHT'});
      case 'pending':return toolResult({...base,status:'pending_approval',expires_at:r.expires_at});
      case 'started':return toolResult({...base,status:'started',job_id:r.job_id??undefined,record_ref:r.record_ref??undefined,job_status:'started',verification:'PENDING'});
      case 'running':return toolResult({...base,status:'running',job_id:r.job_id??undefined,record_ref:r.record_ref??undefined,job_status:'running',verification:'PENDING'});
      case 'succeeded':return toolResult({...base,status:'succeeded',...(r.asyncFinal??{job_id:r.job_id??undefined,record_ref:r.record_ref??undefined})});
      case 'mismatch':return toolResult({...base,status:'mismatch',code:r.code??'ARTIFACT_SHA_MISMATCH',...(r.asyncFinal??{job_id:r.job_id??undefined,record_ref:r.record_ref??undefined})});
      case 'failed':return toolResult({...base,status:'failed',code:r.code??'JOB_FAILED',...(r.asyncFinal??{job_id:r.job_id??undefined,record_ref:r.record_ref??undefined})});
      case 'executed':return toolResult({...base,status:'executed',record_ref:r.record_ref??undefined,...seen(r)});
      case 'refused':return toolResult({...base,status:'refused',code:r.code??'REFUSED'});
      case 'unknown':return toolResult({...base,status:'unknown',code:r.code??'UNKNOWN_DELIVERY',...seen(r)});
      case 'expired':return toolResult({...base,status:'expired',code:'APPROVAL_EXPIRED'});
      default:return toolResult({...base,status:'not_pending',code:r.code??'OUTCOME_NOT_OBSERVED'});
    }
  }

  async function toolsCall(id,params){
    if(!onlyKeys(params,['name','arguments','_meta']))return rpcErr(id,ERR.INVALID_PARAMS,'PARAMS_UNKNOWN_FIELD');   // includes `task` (tasks extension not supported)
    if(typeof params.name!=='string')return rpcErr(id,ERR.INVALID_PARAMS,'TOOL_NAME_BAD');
    if(Object.hasOwn(params,'_meta')&&!isObj(params._meta))return rpcErr(id,ERR.INVALID_PARAMS,'META_BAD');
    const entry=table.get(params.name);
    if(!entry)return rpcErr(id,ERR.INVALID_PARAMS,'UNKNOWN_TOOL');
    const args=Object.hasOwn(params,'arguments')?params.arguments:Object.create(null);
    if(!isObj(args))return rpcOk(id,toolResult({status:'refused',code:'ARGS_INVALID',detail:'ARGS_NOT_OBJECT',tool:entry.name}));
    if(entry.kind==='status')return rpcOk(id,callStatus(entry,args));
    if(latched)return rpcOk(id,toolResult({status:'refused',code:'SHELL_LATCHED',tool:entry.name}));
    const result=await callGated(entry,args);
    if(leaks(result,store.secrets())){latch('RESULT_LEAK');return rpcOk(id,toolResult({status:'refused',code:'SHELL_LATCHED',tool:entry.name}));}
    return rpcOk(id,result);
  }

  function initialize(id,params){
    if(state!=='new')return rpcErr(id,ERR.INVALID_REQUEST,'ALREADY_INITIALIZED');
    if(!onlyKeys(params,['protocolVersion','capabilities','clientInfo','_meta']))return rpcErr(id,ERR.INVALID_PARAMS,'PARAMS_UNKNOWN_FIELD');
    const pv=params.protocolVersion;
    if(typeof pv!=='string'||!VERSION_RE.test(pv))return rpcErr(id,ERR.INVALID_PARAMS,'PROTOCOL_VERSION_BAD');
    if(Object.hasOwn(params,'capabilities')&&!isObj(params.capabilities))return rpcErr(id,ERR.INVALID_PARAMS,'CAPABILITIES_BAD');
    if(Object.hasOwn(params,'clientInfo')&&!isObj(params.clientInfo))return rpcErr(id,ERR.INVALID_PARAMS,'CLIENT_INFO_BAD');
    // client capabilities (sampling, elicitation, roots, tasks) are ignored: the shell never sends requests to the client.
    const chosen=SUPPORTED_PROTOCOLS.includes(pv)?pv:LATEST_PROTOCOL;   // MCP lifecycle: answer the latest we support; the client decides
    state='initialized';
    return rpcOk(id,{protocolVersion:chosen,capabilities:{tools:{listChanged:false}},serverInfo:{name:SERVER_NAME,version:SERVER_VERSION},
      instructions:'ORIMUSU Broker shell. Tools here only REQUEST Broker-routed operations; the owner\'s approval and signature are required before anything runs. A call returns pending_approval and a pending_id; poll guard_status. The one exception: a git_push to a branch the Broker owner has configured as logged may run without a card and return executed (the Broker records it in its audit journal). This shell does not observe the Broker\'s execution beyond what it reports. Do not retry an unknown outcome. If any tool returns human_rejected: true or do_not_retry: true, the human owner explicitly rejected the operation: stop immediately, do NOT retry or rephrase to bypass, and report the rejection to the user.'});
  }

  async function dispatch(msg){
    // classify
    if(Array.isArray(msg))return rpcErr(null,ERR.INVALID_REQUEST,'BATCH_NOT_SUPPORTED');
    if(!isObj(msg))return rpcErr(null,ERR.INVALID_REQUEST,'NOT_AN_OBJECT');
    const hasId=Object.hasOwn(msg,'id');
    const id=hasId&&validId(msg.id)?msg.id:null;
    if(!onlyKeys(msg,[...TOP_KEYS]))return hasId||!Object.hasOwn(msg,'method')?rpcErr(id,ERR.INVALID_REQUEST,'TOP_UNKNOWN_FIELD'):null;
    if(msg.jsonrpc!=='2.0')return rpcErr(id,ERR.INVALID_REQUEST,'JSONRPC_VERSION');
    if(!Object.hasOwn(msg,'method')){
      if(Object.hasOwn(msg,'result')||Object.hasOwn(msg,'error'))return null;   // a client response: we never sent a request; drop
      return rpcErr(id,ERR.INVALID_REQUEST,'NO_METHOD');
    }
    if(typeof msg.method!=='string'||msg.method.length>128)return hasId?rpcErr(id,ERR.INVALID_REQUEST,'METHOD_BAD'):null;
    if(Object.hasOwn(msg,'result')||Object.hasOwn(msg,'error'))return hasId?rpcErr(id,ERR.INVALID_REQUEST,'MIXED_MESSAGE'):null;
    if(!hasId){   // notification: never answered
      if(Object.hasOwn(msg,'params')&&!isObj(msg.params))return null;
      if(msg.method==='notifications/initialized'&&state==='initialized')state='ready';
      return null;   // notifications/cancelled and unknown notifications are ignored (a card already issued stays; it expires)
    }
    if(!validId(msg.id))return rpcErr(null,ERR.INVALID_REQUEST,'ID_BAD');
    if(Object.hasOwn(msg,'params')&&!isObj(msg.params))return rpcErr(id,ERR.INVALID_PARAMS,'PARAMS_NOT_OBJECT');
    const params=Object.hasOwn(msg,'params')?msg.params:Object.create(null);
    if(state==='closed')return rpcErr(id,ERR.INVALID_REQUEST,'CLOSED');
    switch(msg.method){
      case 'ping':return rpcOk(id,{});
      case 'initialize':return initialize(id,params);
      case 'tools/list':
        if(state==='new')return rpcErr(id,ERR.INVALID_REQUEST,'NOT_INITIALIZED');
        if(!onlyKeys(params,['cursor','_meta']))return rpcErr(id,ERR.INVALID_PARAMS,'PARAMS_UNKNOWN_FIELD');
        if(Object.hasOwn(params,'cursor'))return rpcErr(id,ERR.INVALID_PARAMS,'CURSOR_NOT_SUPPORTED');
        return rpcOk(id,{tools:table.list()});
      case 'tools/call':
        if(state==='new')return rpcErr(id,ERR.INVALID_REQUEST,'NOT_INITIALIZED');
        return toolsCall(id,params);
      default:return rpcErr(id,ERR.METHOD_NOT_FOUND);
    }
  }

  async function handleLine(text,err){
    if(err||typeof text!=='string')return rpcErr(null,ERR.PARSE,err==='BAD_UTF8'?'BAD_UTF8':'PARSE_ERROR');
    let msg;
    try{msg=parseStrict(text);}catch(e){return rpcErr(null,ERR.PARSE,typeof e?.code==='string'?e.code:'PARSE_ERROR');}
    if(inflight>=maxInflight){const id=isObj(msg)&&validId(msg.id)?msg.id:null;return isObj(msg)&&Object.hasOwn(msg,'id')?rpcErr(id,ERR.BUSY,'SERVER_BUSY'):null;}
    inflight++;
    try{return await dispatch(msg);}
    catch{return rpcErr(isObj(msg)&&validId(msg.id)?msg.id:null,ERR.INTERNAL,'INTERNAL');}
    finally{inflight--;}
  }
  return Object.freeze({
    handleLine,
    handleOversize:()=>rpcErr(null,ERR.PARSE,'LINE_TOO_LONG'),
    internalErrorResponse:()=>rpcErr(null,ERR.INTERNAL,'INTERNAL'),
    close:()=>{state='closed';store.close();},
    // trusted side only; never reachable through MCP
    trusted:Object.freeze({
      recordOutcome:(nonce,outcome)=>store.recordOutcome(nonce,outcome),
      pendingIdOf:(nonce)=>store.idOf(nonce),
      latched:()=>latched,
      counters:()=>({...counters}),
      state:()=>state,
    }),
  });
}
