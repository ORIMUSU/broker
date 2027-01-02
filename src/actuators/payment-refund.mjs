// actuator: payment.refund, Stripe-compatible (POST /v1/refunds, GET /v1/refunds/{id}) against a LOOPBACK mock only.
// Config: ctx.config or <Broker state dir>/actuator-config/payment.refund.json:
//   {api_base:"http://127.0.0.1:<port>", key_path:"/abs/0600 file (sk_test_...)", payment_intents:{"pi_...":{currency:"jpy",max_amount:N}}}
// The agent names a configured payment intent, an integer amount (<= max_amount) and a note. Idempotency-Key = the attempt id
// (Stripe returns the same refund for a repeated key). Facts: amount, chars. Binding: payment intent, amount, currency, note sha256.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
// tool: its own name payment_refund. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
export const meta=Object.freeze({op_kind:'payment.refund',reversible:false,widens_authority:false,target_ns:Object.freeze(['stripe:']),tool:'payment_refund',target_kind:'payment_intent',exit:'EXIT-SEND-PARTNER',control:['payment_intent'],destructive:true});
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('payment.refund',null);if(!c)return null;}
  let u;try{u=new URL(c.api_base);}catch{return null;}if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||u.pathname!=='/')return null;
  if(typeof c.key_path!=='string'||!isAbsolute(c.key_path)||!c.payment_intents||typeof c.payment_intents!=='object')return null;
  let st;try{st=lstatSync(c.key_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  return {base:u.origin,key_path:c.key_path,pis:c.payment_intents};}
async function call(c,method,path,form,key){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(c.base+path,{method,headers:{authorization:'Bearer '+readFileSync(c.key_path,'utf8').trim(),...(form?{'content-type':'application/x-www-form-urlencoded'}:{}),...(key?{'idempotency-key':key}:{})},
      body:form?new URLSearchParams(form).toString():undefined,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'PAYMENT_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const pi=typeof a.payment_intent==='string'&&/^pi_[A-Za-z0-9]{1,64}$/.test(a.payment_intent)&&Object.hasOwn(c.pis,a.payment_intent)?c.pis[a.payment_intent]:null;
  if(!pi)return {ok:false,code:'PAYMENT_UNKNOWN_INTENT'};
  if(!Number.isSafeInteger(a.amount)||a.amount<=0)return {ok:false,code:'PAYMENT_AMOUNT_BAD'};if(a.amount>pi.max_amount)return {ok:false,code:'PAYMENT_AMOUNT_OVER_CAPTURED'};
  const note=typeof a.note==='string'?a.note:'';if(note.length>500*4)return {ok:false,code:'PAYMENT_NOTE_TOO_LONG'};
  const currency=String(pi.currency);
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'stripe:'+a.payment_intent,facts:{amount:a.amount,chars:[...note].length},body:{content:note,payment_intent:a.payment_intent,amount:a.amount,currency},
    body_digest:sha(JSON.stringify(['refund',a.payment_intent,a.amount,currency,sha(note)])),deny_key:sha(JSON.stringify([a.payment_intent,a.amount,note.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{payment_intent:a.payment_intent,amount:a.amount,currency,note_sha256:sha(note),api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'PAYMENT_NOT_READY'});const b=plan.body;
  let r;try{r=await call(c,'POST','/v1/refunds',{payment_intent:b.payment_intent,amount:String(b.amount),reason:'requested_by_customer','metadata[note]':b.content},key);}
  catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'PAYMENT_NO_ANSWER'};}
  if(r.status===200&&r.j&&typeof r.j.id==='string'&&/^re_[A-Za-z0-9]{1,64}$/.test(r.j.id))
    return {outcome:'DELIVERED',record_ref:r.j.id,claims:{payment_intent:b.payment_intent,amount:b.amount,note_sha256:sha(b.content)},detail:{http_status:200}};
  if(r.status>=500)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'PAYMENT_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'PAYMENT_REFUSED',detail:{http_status:r.status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!/^re_[A-Za-z0-9]{1,64}$/.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET','/v1/refunds/'+rc.record_ref);}catch{return {reachable:false,found:false,observed:{}};}
  if(r.status!==200||!r.j)return {reachable:true,found:false,observed:{}};
  return {reachable:true,found:true,observed:{payment_intent:r.j.payment_intent,amount:r.j.amount,note_sha256:sha(String(r.j.metadata?.note??''))}};}
