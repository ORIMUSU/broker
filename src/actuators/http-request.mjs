// actuator: http.request to a LOOPBACK mock endpoint the owner configured (the agent names an endpoint id, never a URL).
// Config: ctx.config or <Broker state dir>/actuator-config/http.request.json:
//   {endpoints:{"<id>":"http://127.0.0.1:<port>/<path>"} (loopback only), token_path:"/abs/0600 file"}
// POST <url> {text} with Authorization (token stays in the Broker) and Idempotency-Key = the attempt id; the record is read back
// with GET <url>/<id>. Target "http:<id>". Binding: endpoint URL, method, body sha256 / bytes.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
// tool: its own name http_request. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
export const meta=Object.freeze({op_kind:'http.request',reversible:false,widens_authority:false,target_ns:Object.freeze(['http:']),tool:'http_request',target_kind:'http_endpoint',exit:'EXIT-SEND-PARTNER',control:['endpoint'],destructive:false});
function conf(ctx){let c=ctx&&ctx.config&&ctx.config.endpoints?ctx.config:null;
  if(!c){c=actuatorConfig('http.request',null);if(!c)return null;}
  if(!c||!c.endpoints||typeof c.endpoints!=='object'||typeof c.token_path!=='string'||!isAbsolute(c.token_path))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  const eps=new Map();for(const [id,url] of Object.entries(c.endpoints)){let u;try{u=new URL(url);}catch{continue;}
    if(u.protocol==='http:'&&u.hostname==='127.0.0.1'&&!u.search&&!u.hash&&/^[a-z0-9._-]{1,64}$/.test(id))eps.set(id,u.origin+u.pathname.replace(/\/$/,''));}
  return {eps,token_path:c.token_path};}
async function call(c,method,url,body,key){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(url,{method,headers:{authorization:'Bearer '+readFileSync(c.token_path,'utf8').trim(),'content-type':'application/json',...(key?{'idempotency-key':key}:{})},
      body:body!==undefined?JSON.stringify(body):undefined,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'HTTP_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const url=typeof a.endpoint==='string'?c.eps.get(a.endpoint):null;if(!url)return {ok:false,code:'HTTP_UNKNOWN_ENDPOINT'};
  const text=typeof a.text==='string'?a.text:'';const bytes=Buffer.byteLength(text);if(bytes>64*1024)return {ok:false,code:'HTTP_BODY_TOO_LARGE'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'http:'+a.endpoint,facts:{chars:[...text].length,bytes},body:{content:text,url},
    body_digest:sha(JSON.stringify(['POST',url,sha(text)])),deny_key:sha(JSON.stringify([a.endpoint,text.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{url,method:'POST',body_sha256:sha(text),bytes}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'HTTP_NOT_READY'});
  let r;try{r=await call(c,'POST',plan.body.url,{text:plan.body.content},key);}catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'HTTP_NO_ANSWER'};}
  if(r.status>=200&&r.status<300&&r.j&&typeof r.j.id==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(r.j.id))return {outcome:'DELIVERED',record_ref:r.j.id,claims:{text_sha256:sha(plan.body.content)},detail:{http_status:r.status}};
  if(r.status>=500||r.status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'HTTP_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'HTTP_REFUSED',detail:{http_status:r.status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  for(const url of c.eps.values()){let r;try{r=await call(c,'GET',url+'/'+rc.record_ref);}catch{return {reachable:false,found:false,observed:{}};}
    if(r.status===200&&r.j&&typeof r.j.text==='string')return {reachable:true,found:true,observed:{text_sha256:sha(r.j.text)}};}
  return {reachable:true,found:false,observed:{}};}
