// actuator: resource.delete — one destructive deletion of an EXTERNAL resource (a database, a storage bucket, a repository branch)
// through a LOOPBACK deletion API the owner configured. Config: ctx.config or <Broker state dir>/actuator-config/resource.delete.json:
//   {api_base:"http://127.0.0.1:<port>" (loopback only), token_path:"/abs/0600 file", resources:{"db:<name>":{max_count:N}, "bucket:<name>":{...}, "branch:<name>":{...}}}
// The agent names a configured resource ("db:" / "bucket:" / "branch:" + name), a scope and an estimate of how many items go. The owner's
// card shows one line built here from those values (not agent prose); the bind signs resource type, target, scope and count estimate.
// POST /v1/deletions (Idempotency-Key = the attempt id) -> {id:"del_..."}; read back with GET /v1/deletions/{id}. Not reversible.
// count_estimate is a SIGNED ESTIMATE shown to the owner for review (and refused here above the resource's max_count); it is sent to
// the deletion endpoint but is NOT a hard upper bound that the endpoint enforces: the backend and the scope decide what is deleted.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {deletionLine} from '../actuator-lines.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'resource.delete',reversible:false,widens_authority:false,target_ns:Object.freeze(['db:','bucket:','branch:']),tool:'resource_delete',target_kind:'external_resource',exit:'EXIT-SEND-PARTNER',control:['target'],destructive:true,
  target_from:Object.freeze({arg:'target',prefix:''})});
export const RESOURCE_TYPES=Object.freeze(['db','bucket','branch']);
const TARGET=/^(db|bucket|branch):([A-Za-z0-9._\/-]{1,128})$/, SCOPE=/^[A-Za-z0-9._:\/*=-]{1,128}$/, REC=/^del_[A-Za-z0-9]{1,64}$/;
export const MAX_COUNT=1_000_000_000;
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('resource.delete',null);if(!c)return null;}
  let u;try{u=new URL(c.api_base);}catch{return null;}if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||u.pathname!=='/'||u.search||u.hash)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!c.resources||typeof c.resources!=='object'||Array.isArray(c.resources))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  const res=new Map();for(const [id,v] of Object.entries(c.resources))if(TARGET.test(id)&&v&&Number.isSafeInteger(v.max_count)&&v.max_count>=0&&v.max_count<=MAX_COUNT)res.set(id,{max_count:v.max_count});
  return {base:u.origin,token_path:c.token_path,res};}
async function call(c,method,path,body,key){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(c.base+path,{method,headers:{authorization:'Bearer '+readFileSync(c.token_path,'utf8').trim(),'content-type':'application/json',...(key?{'idempotency-key':key}:{})},
      body:body!==undefined?JSON.stringify(body):undefined,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'RESOURCE_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const m=typeof a.target==='string'?TARGET.exec(a.target):null;const lim=m?c.res.get(a.target):undefined;if(!m||!lim)return {ok:false,code:'RESOURCE_UNKNOWN_TARGET'};
  if(typeof a.scope!=='string'||!SCOPE.test(a.scope))return {ok:false,code:'RESOURCE_SCOPE_BAD'};
  if(!Number.isSafeInteger(a.count_estimate)||a.count_estimate<0)return {ok:false,code:'RESOURCE_COUNT_BAD'};
  if(a.count_estimate>lim.max_count)return {ok:false,code:'RESOURCE_COUNT_OVER_LIMIT'};
  const [type,name]=[m[1],m[2]];const line=deletionLine(type,name,a.scope,a.count_estimate);
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:a.target,facts:{count_estimate:a.count_estimate},body:{content:line,resource_type:type,name,scope:a.scope,count_estimate:a.count_estimate},
    body_digest:sha(JSON.stringify(['resource.delete',type,name,a.scope,a.count_estimate])),deny_key:sha(JSON.stringify([a.target,a.scope])),
    bind:{resource_type:type,target_id:a.target,scope:a.scope,count_estimate:a.count_estimate,api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'RESOURCE_NOT_READY'});const b=plan.body;
  let r;try{r=await call(c,'POST','/v1/deletions',{resource_type:b.resource_type,target_id:b.name,scope:b.scope,count_estimate:b.count_estimate},key);}
  catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'RESOURCE_NO_ANSWER'};}
  if(r.status===200&&r.j&&typeof r.j.id==='string'&&REC.test(r.j.id))return {outcome:'DELIVERED',record_ref:r.j.id,claims:{target_id:plan.target_id,scope:b.scope},detail:{http_status:200}};
  if(r.status>=500||r.status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'RESOURCE_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'RESOURCE_REFUSED',detail:{http_status:r.status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!REC.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET','/v1/deletions/'+rc.record_ref);}catch{return {reachable:false,found:false,observed:{}};}
  if(r.status!==200||!r.j||typeof r.j.resource_type!=='string'||typeof r.j.target_id!=='string')return {reachable:true,found:false,observed:{}};
  return {reachable:true,found:true,observed:{target_id:r.j.resource_type+':'+r.j.target_id,scope:String(r.j.scope??'')}};}
