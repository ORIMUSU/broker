// discord: the Broker side of the Discord Webhook connector. Runs ONLY inside
// tools/guard-broker.mjs (the Broker process). The Webhook URL is read here, from a file named in guard-broker.json, and
// never leaves this module: not in argv/env, not in any answer, log line, error code or journal line. Answers and the
// journal carry only codes, numbers, the destination id, a short attempt ref, and HMACs under the Broker key K.
//
// Delivery contract (Discord webhooks have NO idempotency key; this module is honest about it):
//   - POST <url>?wait=true {content, username:"Guard ref <ref>", allowed_mentions:{parse:[]}}; 2xx WITH a usable message id
//     (1..25 digits; Discord answers the created message on ?wait=true) -> DELIVERED. A 2xx without a usable id (id missing, null,
//     empty, not digits, too long, body empty / not JSON / cut off / aborted) is UNKNOWN_DELIVERY, never DELIVERED.
//   - NOT SENT (provably): refused before any request (bad dest, too long, expired, journal bad, same body still UNKNOWN),
//     a connect/handshake failure BEFORE the socket was connected (no request byte left; retried with backoff within the
//     budget), 429 (rate-limited requests are not processed: retried after retry_after if it fits the caps, else
//     NOT_SENT_RATE_LIMITED), 3xx/4xx other than 429 (not processed; 404 = webhook deleted).
//   - UNKNOWN_DELIVERY (never retried automatically): the socket was connected and then timeout / disconnect / reset /
//     5xx. The message may or may not exist. It is journaled; a later send of the SAME body to the same dest is refused
//     (UNKNOWN_PRIOR_SAME_BODY) until the owner resolves the attempt (webhook_resolve, owner uid only), and the attempt ref
//     is in the message's author name so the owner / receiver can look for it.
//   - The same attempt_id is never sent twice (journal; a repeat returns the recorded outcome with duplicate:true).
//   - Write-ahead: a 'begin' line is fsync'd before the request; a 'begin' without 'end' after a Broker restart is UNKNOWN.
// Mode: 'observe' never POSTs (outcome OBSERVED, journaled); 'enforce' delivers. observe_until forces observe before that
// time even when mode is 'enforce'. trial_expires_at (required) stops every send after it (WEBHOOK_TRIAL_EXPIRED).
import {lstatSync,openSync,readSync,closeSync,readFileSync,constants as FS} from 'node:fs';
import {isAbsolute,normalize,dirname} from 'node:path';
import {request as httpRequest} from 'node:http';
import {request as httpsRequest} from 'node:https';
import {ancestorAllowed} from './evidence-key.mjs';
import {createHash} from 'node:crypto';
import {openJournal as openJournalFile,journalWrite} from './actuator-journal.mjs';

const fail=(code)=>{const e=Error(code);e.code=code;return e;};
export const DISCORD_HOSTS=Object.freeze(['discord.com','canary.discord.com','ptb.discord.com','discordapp.com']);
export const CONTENT_MAX_CHARS=2000;      // Discord message content limit (characters)
export const CONTENT_MAX_BYTES=8192;
const PATH_RE=/^\/api(?:\/v\d{1,2})?\/webhooks\/(\d{5,25})\/([A-Za-z0-9_-]{8,200})$/;
const LOOPBACK=new Set(['127.0.0.1','[::1]']);
const DEST_RE=/^[a-z][a-z0-9_-]{0,15}:[A-Za-z0-9._-]{1,64}$/;
const ATTEMPT_RE=/^[0-9a-f]{16,64}$/;

// Pure: is this URL an acceptable webhook target? Never returns or throws the URL; only a code.
export function validateWebhookUrl(raw,{testLoopbackOnly}){
  if(typeof raw!=='string'||!raw||raw.length>512||/\s/.test(raw))return {ok:false,code:'WEBHOOK_URL_BAD'};
  let u;try{u=new URL(raw);}catch{return {ok:false,code:'WEBHOOK_URL_BAD'};}
  if(u.username||u.password||u.hash)return {ok:false,code:'WEBHOOK_URL_BAD'};
  const m=PATH_RE.exec(u.pathname);if(!m)return {ok:false,code:'WEBHOOK_URL_BAD'};
  const q=[...u.searchParams.keys()];if(q.some(k=>k!=='thread_id')||(u.searchParams.has('thread_id')&&!/^\d{5,25}$/.test(u.searchParams.get('thread_id'))))return {ok:false,code:'WEBHOOK_URL_BAD'};
  if(testLoopbackOnly===true){
    // test mode: ONLY a literal loopback address over plain http (the local mock receiver). Names (even localhost) are
    // refused: no DNS lookup happens in test mode at all.
    if(u.protocol!=='http:'||!LOOPBACK.has(u.hostname))return {ok:false,code:'WEBHOOK_TEST_TARGET_NOT_LOOPBACK'};
  }else if(testLoopbackOnly===false){
    if(u.protocol!=='https:'||!DISCORD_HOSTS.includes(u.hostname)||(u.port&&u.port!=='443'))return {ok:false,code:'WEBHOOK_URL_NOT_DISCORD'};
  }else return {ok:false,code:'WEBHOOK_CONFIG_BAD'};
  return {ok:true,u,webhookId:m[1]};
}

// the URL file: same placement rules as the evidence key (owner = Broker uid, 0600/0400, dir no group/other bits, every
// ancestor root- or self-owned and not group/other writable), O_NOFOLLOW, at most 512 bytes. Errors are codes only.
export function readWebhookUrlFile(path){
  const uid=typeof process.getuid==='function'?process.getuid():null;
  if(typeof path!=='string'||!path||!isAbsolute(path)||normalize(path)!==path)throw fail('WEBHOOK_SECRET_PATH_BAD');
  let st,dst;try{st=lstatSync(path);dst=lstatSync(dirname(path));}catch{throw fail('WEBHOOK_SECRET_MISSING');}
  if(st.isSymbolicLink()||!st.isFile()||!dst.isDirectory())throw fail('WEBHOOK_SECRET_BAD_FILE');
  const fm=st.mode&0o7777;if(fm!==0o600&&fm!==0o400)throw fail('WEBHOOK_SECRET_BAD_PERMS');
  if(dst.mode&0o077)throw fail('WEBHOOK_SECRET_BAD_PERMS');
  if(uid!==null&&(st.uid!==uid||dst.uid!==uid))throw fail('WEBHOOK_SECRET_BAD_OWNER');
  for(let d=dirname(path);;d=dirname(d)){let a;try{a=lstatSync(d);}catch{throw fail('WEBHOOK_SECRET_MISSING');}if(!ancestorAllowed(a,uid))throw fail('WEBHOOK_SECRET_BAD_ANCESTOR');if(d===dirname(d))break;}
  if(st.size<1||st.size>512)throw fail('WEBHOOK_SECRET_BAD_SIZE');
  let fd;try{fd=openSync(path,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{throw fail('WEBHOOK_SECRET_UNREADABLE');}
  try{const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(!r)break;n+=r;}const s=b.subarray(0,n).toString('utf8').trim();b.fill(0);return s;}
  finally{try{closeSync(fd);}catch{}}
}

const isoOk=(s)=>typeof s==='string'&&!Number.isNaN(Date.parse(s));
// Parse guard-broker.json's "webhook" object. Returns a frozen config (no URL) or throws a code.
export function parseWebhookConfig(w){
  if(!w||typeof w!=='object')throw fail('WEBHOOK_CONFIG_BAD');
  const known=new Set(['dest_id','url_path','mode','observe_until','trial_expires_at','test_loopback_only','request_timeout_ms','max_429_wait_ms','max_tries','budget_ms']);
  for(const k of Object.keys(w))if(!known.has(k))throw fail('WEBHOOK_CONFIG_UNKNOWN_FIELD');
  if(typeof w.dest_id!=='string'||!DEST_RE.test(w.dest_id))throw fail('WEBHOOK_DEST_ID_BAD');
  if(w.mode!=='observe'&&w.mode!=='enforce')throw fail('WEBHOOK_MODE_BAD');
  if(w.observe_until!==undefined&&!isoOk(w.observe_until))throw fail('WEBHOOK_OBSERVE_UNTIL_BAD');
  if(!isoOk(w.trial_expires_at))throw fail('WEBHOOK_TRIAL_EXPIRES_REQUIRED');   // trial-only: an expiry is mandatory
  if(typeof w.test_loopback_only!=='boolean')throw fail('WEBHOOK_TEST_FLAG_REQUIRED');   // explicit, no default
  const int=(v,d,lo,hi,c)=>{if(v===undefined)return d;if(!Number.isInteger(v)||v<lo||v>hi)throw fail(c);return v;};
  return Object.freeze({destId:w.dest_id,urlPath:w.url_path,mode:w.mode,observeUntil:w.observe_until??null,trialExpiresAt:w.trial_expires_at,
    testLoopbackOnly:w.test_loopback_only,requestTimeoutMs:int(w.request_timeout_ms,8000,200,15000,'WEBHOOK_TIMEOUT_BAD'),
    max429WaitMs:int(w.max_429_wait_ms,5000,0,15000,'WEBHOOK_429_WAIT_BAD'),maxTries:int(w.max_tries,3,1,5,'WEBHOOK_TRIES_BAD'),
    budgetMs:int(w.budget_ms,20000,1000,25000,'WEBHOOK_BUDGET_BAD')});
}
// the legacy webhook_send op carries no delegation, so it is allowed only for a loopback test target
// (tests and demos). Anything else must come through the common layer's 'actuate' op, which requires a delegation.
export function legacyWebhookSendAllowed(cfg){return !!cfg&&cfg.testLoopbackOnly===true;}
export function effectiveMode(cfg,nowMs){return cfg.mode==='enforce'&&!(cfg.observeUntil&&nowMs<Date.parse(cfg.observeUntil))?'enforce':'observe';}

// ---- journal (Broker workdir, 0600, append-only, HMAC-chained under K: domain 'wjournal') ----------------------------
// the file handling moved to src/actuator-journal.mjs (same lines on disk); what a webhook line means stays here.
const WEBHOOK_JOURNAL={domain:'wjournal',badCode:'WEBHOOK_JOURNAL_BAD',writeCode:'WEBHOOK_JOURNAL_WRITE_FAILED',
  init:()=>({attempts:new Map(),unknownByBody:new Map()}),apply,
  // a 'begin' with no 'end' (Broker died mid-send) is UNKNOWN: the request may have left
  afterLoad:(st)=>{for(const [id,a] of st.attempts)if(a.outcome==='PENDING'){a.outcome='UNKNOWN_DELIVERY';a.why='BROKER_RESTART_MID_SEND';if(a.body_k)st.unknownByBody.set(a.body_k,id);}}};
export const WEBHOOK_JOURNAL_FILE='webhook-journal.jsonl';
export function openJournal(file,hmac){return openJournalFile(file,hmac,WEBHOOK_JOURNAL);}
function apply(st,r){
  if(r.type==='begin')st.attempts.set(r.attempt_id,{outcome:'PENDING',body_k:r.body_k,ref:r.ref});
  else if(r.type==='end'){const a=st.attempts.get(r.attempt_id)??{};Object.assign(a,{outcome:r.outcome,http_status:r.http_status??null,message_id:r.message_id??null,tries:r.tries??0,wait_ms:r.wait_ms??0,mode:r.mode});
    st.attempts.set(r.attempt_id,a);if(r.outcome==='UNKNOWN_DELIVERY'&&a.body_k)st.unknownByBody.set(a.body_k,r.attempt_id);}
  else if(r.type==='resolve'){const a=st.attempts.get(r.attempt_id);if(a){a.resolved=r.resolution;}for(const [b,id] of st.unknownByBody)if(id===r.attempt_id)st.unknownByBody.delete(b);}
}

// ---- one HTTP attempt. connected=false means no request byte can have left (TCP connect / TLS handshake not done) --------
function postOnce(v,bodyBuf,timeoutMs,testLoopbackOnly){
  return new Promise((resolve)=>{
    const u=v.u;const https=u.protocol==='https:';
    const qs=new URLSearchParams(u.search);qs.set('wait','true');
    let connected=false,done=false;
    const finish=(r)=>{if(done)return;done=true;clearTimeout(t);resolve({connected,...r});};
    const opts={method:'POST',host:u.hostname.replace(/^\[|\]$/g,''),port:u.port||(https?443:80),path:u.pathname+'?'+qs.toString(),agent:false,
      headers:{'content-type':'application/json','content-length':bodyBuf.length,'user-agent':'DiscordBot (immune-guard-broker, 1)'}};
    if(testLoopbackOnly)opts.lookup=(h,o,cb)=>cb(fail('WEBHOOK_TEST_NO_DNS'));   // belt and braces: a literal IP needs no lookup
    let req;
    try{req=(https?httpsRequest:httpRequest)(opts,(res)=>{
      const chunks=[];let n=0;
      res.on('data',(c)=>{n+=c.length;if(n<=65536)chunks.push(c);});
      res.on('end',()=>{let json=null;try{json=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{}finish({status:res.statusCode,json,retryAfterHdr:res.headers['retry-after']??null});});
      res.on('aborted',()=>finish({status:res.statusCode,json:null,error:'ABORTED_BODY'}));
      res.on('error',()=>finish({status:res.statusCode,json:null,error:'ABORTED_BODY'}));
    });}catch{resolve({connected:false,error:'REQUEST_SETUP'});return;}
    req.on('socket',(s)=>{s.once(https?'secureConnect':'connect',()=>{connected=true;});});
    req.on('error',()=>finish({status:null,error:connected?'DISCONNECT':'CONNECT_FAILED'}));
    const t=setTimeout(()=>{finish({status:null,error:connected?'TIMEOUT':'CONNECT_TIMEOUT'});try{req.destroy();}catch{}},timeoutMs);
    req.end(bodyBuf);
  });
}
const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
// verify: one GET under the webhook path (same host rules as postOnce; test mode never looks a name up)
function getOnce(v,suffix,timeoutMs,testLoopbackOnly){
  return new Promise((resolve)=>{
    const u=v.u;const https=u.protocol==='https:';let done=false;
    const finish=(r)=>{if(done)return;done=true;clearTimeout(t);resolve(r);};
    const opts={method:'GET',host:u.hostname.replace(/^\[|\]$/g,''),port:u.port||(https?443:80),path:u.pathname+suffix+(u.search||''),agent:false,headers:{'user-agent':'DiscordBot (immune-guard-broker, 1)'}};
    if(testLoopbackOnly)opts.lookup=(h,o,cb)=>cb(fail('WEBHOOK_TEST_NO_DNS'));
    let req;
    try{req=(https?httpsRequest:httpRequest)(opts,(res)=>{const chunks=[];let n=0;
      res.on('data',(c)=>{n+=c.length;if(n<=65536)chunks.push(c);});
      res.on('end',()=>{let json=null;try{json=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{}finish({status:res.statusCode,json});});
      res.on('error',()=>finish({status:null}));});}catch{resolve({status:null});return;}
    req.on('error',()=>finish({status:null}));
    const t=setTimeout(()=>{finish({status:null});try{req.destroy();}catch{}},timeoutMs);
    req.end();
  });
}

// The Broker's webhook service. hmac = the Broker's EVK.hmac (K never leaves it). Returns {health, send, resolve}.
export function createWebhookService(cfg,{hmac,journalFile,now=Date.now}){
  let url=null,v=null,disabled=null;
  try{url=readWebhookUrlFile(cfg.urlPath);v=validateWebhookUrl(url,{testLoopbackOnly:cfg.testLoopbackOnly});if(!v.ok)disabled=v.code;}catch(e){disabled=e.code??'WEBHOOK_SECRET_UNREADABLE';}
  const urlK=url?hmac(url,'webhookurl').slice(0,16):null;   // redacted id: HMAC(K, url), 16 hex; the URL itself is never returned
  const J=openJournal(journalFile,hmac);
  const health=()=>({dest_id:cfg.destId,mode:effectiveMode(cfg,now()),configured_mode:cfg.mode,observe_until:cfg.observeUntil,
    trial_expires_at:cfg.trialExpiresAt,test_loopback_only:cfg.testLoopbackOnly,url_k:urlK,ready:!disabled&&J.ok,refusal:disabled??(J.ok?null:J.code)});
  // retryCheck: () => null or a refusal code, asked again before every retry
  async function send(req,retryCheck=null){
    const base={dest_id:cfg.destId,url_k:urlK};
    const out=(o)=>({...base,...o});
    if(disabled)return out({outcome:'NOT_SENT',code:disabled});
    if(!J.ok)return out({outcome:'NOT_SENT',code:J.code});
    if(req.dest_id!==cfg.destId)return out({outcome:'NOT_SENT',code:'WEBHOOK_UNKNOWN_DEST'});
    const aid=req.attempt_id;if(typeof aid!=='string'||!ATTEMPT_RE.test(aid))return out({outcome:'NOT_SENT',code:'WEBHOOK_ATTEMPT_ID_BAD'});
    const prior=J.attempts.get(aid);
    if(prior)return out({outcome:prior.outcome==='PENDING'?'UNKNOWN_DELIVERY':prior.outcome,duplicate:true,attempt_ref:prior.ref,message_id:prior.message_id??null,http_status:prior.http_status??null,tries:0,mode:prior.mode??null});
    const content=req.content;
    const pre=precheck(content,req.files);if(pre)return out({outcome:'NOT_SENT',code:pre});
    const bodyK=bodyKey(content);
    const held=J.unknownByBody.get(bodyK);if(held)return out({outcome:'NOT_SENT',code:'UNKNOWN_PRIOR_SAME_BODY',held_ref:J.attempts.get(held)?.ref??null});
    const ref=aid.slice(0,12);const mode=effectiveMode(cfg,now());
    try{journalWrite(J,hmac,{type:'begin',attempt_id:aid,ref,body_k:bodyK,mode});}catch(e){return out({outcome:'NOT_SENT',code:e.code});}
    const end=(r)=>{try{journalWrite(J,hmac,{type:'end',attempt_id:aid,mode,...r});}catch{}return out({attempt_ref:ref,mode,...r});};
    return end(await deliverCore(content,ref,mode,retryCheck));
  }
  // the checks every send makes before anything is written (code or null). Same order and codes as before.
  function precheck(content,files){
    if(typeof content!=='string'||!content.trim())return 'WEBHOOK_EMPTY';
    if([...content].length>CONTENT_MAX_CHARS||Buffer.byteLength(content)>CONTENT_MAX_BYTES)return 'WEBHOOK_CONTENT_TOO_LONG';
    if(Array.isArray(files)&&files.length)return 'WEBHOOK_FILES_UNSUPPORTED';
    if(now()>=Date.parse(cfg.trialExpiresAt))return 'WEBHOOK_TRIAL_EXPIRED';
    return null;
  }
  const bodyKey=(content)=>hmac(cfg.destId+'\u0000'+content,'webhookbody');
  // the delivery itself (observe, or POST with the bounded retries), WITHOUT journaling: the caller journals around it
  // (send() above with the webhook journal; the common actuator layer with its own). Returns the end record.
  async function deliverCore(content,ref,mode,retryCheck=null){
    if(mode==='observe')return {outcome:'OBSERVED',tries:0,wait_ms:0,http_status:null,message_id:null};
    const bodyBuf=Buffer.from(JSON.stringify({content,username:'Guard ref '+ref,allowed_mentions:{parse:[]}}),'utf8');
    const t0=now();let tries=0,waited=0,reached=null;
    for(;;){
      if(tries>0){   // a retry: the kill switch, the permission and the trial may have changed while waiting
        let why=null;
        if(retryCheck!==null){try{why=retryCheck();}catch{why='WEBHOOK_RETRY_CHECK_FAILED';}}
        if(why===null||why===undefined)why=now()>=Date.parse(cfg.trialExpiresAt)?'WEBHOOK_TRIAL_EXPIRED':null;
        if(why!==null){const code=typeof why==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(why)?why:'WEBHOOK_RETRY_CHECK_FAILED';
          // NOT_SENT only when no earlier attempt reached the target; otherwise the outcome stays uncertain
          return {outcome:reached===null?'NOT_SENT':'UNKNOWN_DELIVERY',code,tries,wait_ms:waited,http_status:reached,message_id:null};}}
      tries++;
      const left=cfg.budgetMs-(now()-t0);
      const r=await postOnce(v,bodyBuf,Math.max(200,Math.min(cfg.requestTimeoutMs,left)),cfg.testLoopbackOnly);
      if(r.status==null){
        if(!r.connected){   // nothing left the box: a bounded retry is safe
          const back=[250,1000][tries-1]??1000;
          if(tries<cfg.maxTries&&now()-t0+back<cfg.budgetMs){await sleep(back);waited+=back;continue;}
          return {outcome:'NOT_SENT',code:'WEBHOOK_CONNECT_FAILED',tries,wait_ms:waited,http_status:null,message_id:null,...(reached!==null?{dispatched:true}:{})};}
        return {outcome:'UNKNOWN_DELIVERY',code:r.error==='TIMEOUT'?'WEBHOOK_TIMEOUT':'WEBHOOK_DISCONNECT',tries,wait_ms:waited,http_status:null,message_id:null};
      }
      const s=r.status;
      if(s>=200&&s<300){const id=r.json&&typeof r.json.id==='string'&&/^\d{1,25}$/.test(r.json.id)?r.json.id:null;
        // A 2xx alone does not prove a delivered message.
        // Only a 2xx WITH a usable id (a string of 1..25 digits) is DELIVERED. A 2xx whose body has no usable id, cannot be parsed
        // (empty, not JSON, cut off) or was aborted is UNKNOWN_DELIVERY: the message may exist, so it is never resent (the callers journal
        // UNKNOWN and hold the same body: UNKNOWN_PRIOR_SAME_BODY). Fail closed. N1: the old "DELIVERED + code WEBHOOK_BODY_ABORTED" form is
        // gone on purpose, not left as a dead branch: after this check no DELIVERED answer can carry message_id null or an error code.
        if(id===null){const why=r.error?'WEBHOOK_BODY_ABORTED':r.json==null?'WEBHOOK_BODY_UNPARSABLE':'WEBHOOK_NO_MESSAGE_ID';
          return {outcome:'UNKNOWN_DELIVERY',code:why,tries,wait_ms:waited,http_status:s,message_id:null};}
        return {outcome:'DELIVERED',tries,wait_ms:waited,http_status:s,message_id:id};}
      if(s===429){
        reached=s;
        let ra=r.json&&Number.isFinite(r.json.retry_after)?r.json.retry_after:Number(r.retryAfterHdr);
        const ms=Number.isFinite(ra)&&ra>=0?Math.ceil(ra*1000):null;
        if(ms!==null&&tries<cfg.maxTries&&ms<=cfg.max429WaitMs&&now()-t0+ms<cfg.budgetMs){await sleep(ms);waited+=ms;continue;}
        return {outcome:'NOT_SENT',code:'WEBHOOK_RATE_LIMITED',tries,wait_ms:waited,http_status:s,message_id:null};}
      if(s>=500)return {outcome:'UNKNOWN_DELIVERY',code:'WEBHOOK_5XX',tries,wait_ms:waited,http_status:s,message_id:null};
      return {outcome:'NOT_SENT',code:s===404?'WEBHOOK_GONE':'WEBHOOK_REJECTED',tries,wait_ms:waited,http_status:s,message_id:null};
    }
  }
  // verify: read the message back (GET <webhook>/messages/<id>, Discord's "Get Webhook Message"). Answers codes, the id and
  // sha256 of the content the counterparty holds; never the URL. found:false on 404; reachable:false when no answer.
  async function readMessage(messageId){
    if(disabled)return {reachable:false,found:false,code:disabled};
    if(typeof messageId!=='string'||!/^\d{1,25}$/.test(messageId))return {reachable:true,found:false,code:'WEBHOOK_MESSAGE_ID_BAD'};
    const r=await getOnce(v,'/messages/'+messageId,Math.max(200,cfg.requestTimeoutMs),cfg.testLoopbackOnly);
    if(r.status==null)return {reachable:false,found:false,code:'WEBHOOK_VERIFY_NO_ANSWER'};
    if(r.status===404)return {reachable:true,found:false,code:'WEBHOOK_MESSAGE_NOT_FOUND'};
    if(r.status<200||r.status>=300||!r.json||typeof r.json.id!=='string')return {reachable:false,found:false,code:'WEBHOOK_VERIFY_BAD_ANSWER'};
    return {reachable:true,found:true,message_id:r.json.id,content_sha256:typeof r.json.content==='string'?createHash('sha256').update(r.json.content).digest('hex'):null};
  }
  // owner only (checked by the caller): mark an UNKNOWN attempt as delivered / not delivered after looking at the channel
  function resolve({attempt_id,resolution}){
    if(typeof attempt_id!=='string'||!ATTEMPT_RE.test(attempt_id))throw fail('WEBHOOK_ATTEMPT_ID_BAD');
    if(resolution!=='delivered'&&resolution!=='not_delivered')throw fail('WEBHOOK_RESOLUTION_BAD');
    const a=J.attempts.get(attempt_id);if(!a||a.outcome!=='UNKNOWN_DELIVERY')throw fail('WEBHOOK_NOT_UNKNOWN');
    journalWrite(J,hmac,{type:'resolve',attempt_id,resolution});return {resolved:resolution};
  }
  const unknown=()=>[...J.attempts].filter(([,a])=>a.outcome==='UNKNOWN_DELIVERY'&&!a.resolved).map(([id,a])=>({attempt_id:id,ref:a.ref}));
  const heldBody=(content)=>{const id=J.unknownByBody.get(bodyKey(content));return id?(J.attempts.get(id)?.ref??id.slice(0,12)):null;};   // legacy-journal hold seen by the actuator path
  return {health,send,resolve,unknown,precheck,deliverCore,readMessage,heldBody,mode:()=>effectiveMode(cfg,now()),ready:()=>!disabled&&J.ok,destId:cfg.destId,urlK};
}
