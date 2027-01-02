// actuator: authority.grant — issue an API key, or add OAuth / IAM scopes, for ONE principal through a LOOPBACK grant API the owner
// configured. Widens authority, so it is never run without the owner's signature (src/flow.mjs actionFloor).
// Config: ctx.config or <Broker state dir>/actuator-config/authority.grant.json:
//   {api_base:"http://127.0.0.1:<port>" (loopback only), token_path:"/abs/0600 file",
//    targets:{"apikey:<name>"|"oauth:<name>"|"iam:<name>":{principals:["..."], scopes:["..."], max_ttl_seconds:N}}}
// The agent names a configured target, a configured principal, scopes (a subset of the configured ones; given as an array or a
// space-separated string, signed in canonical sorted order) and ttl_seconds (1..min(max_ttl_seconds, 30 days)). The owner's card shows
// one line built here from those values; the bind signs target, principal, sorted scopes and ttl.
// POST /v1/grants (Idempotency-Key = the attempt id) -> {id:"grant_...", ...}. Whatever secret the API returns (a key, a token) is
// DROPPED here: it never reaches the journal, the Broker answer, the Guard or an MCP client. Only the grant id is kept.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {canonicalScopes,grantLine} from '../actuator-lines.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'authority.grant',reversible:false,widens_authority:true,target_ns:Object.freeze(['iam:','oauth:','apikey:']),tool:'authority_grant',target_kind:'authority_target',exit:'EXIT-SEND-PARTNER',control:['target','principal'],destructive:false,
  target_from:Object.freeze({arg:'target',prefix:''})});
export const HARD_MAX_TTL_SECONDS=30*24*3600;
const TARGET=/^(iam|oauth|apikey):([A-Za-z0-9._\/-]{1,128})$/, PRINCIPAL=/^[A-Za-z0-9._@:\/+-]{1,128}$/, SCOPE=/^[A-Za-z0-9._:\/-]{1,64}$/, REC=/^grant_[A-Za-z0-9]{1,64}$/;
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('authority.grant',null);if(!c)return null;}
  let u;try{u=new URL(c.api_base);}catch{return null;}if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||u.pathname!=='/'||u.search||u.hash)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!c.targets||typeof c.targets!=='object'||Array.isArray(c.targets))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  const ts=new Map();
  for(const [id,v] of Object.entries(c.targets)){if(!TARGET.test(id)||!v||!Array.isArray(v.principals)||!Array.isArray(v.scopes)||!Number.isSafeInteger(v.max_ttl_seconds)||v.max_ttl_seconds<1)continue;
    ts.set(id,{principals:new Set(v.principals.filter((p)=>typeof p==='string'&&PRINCIPAL.test(p))),scopes:new Set(v.scopes.filter((s)=>typeof s==='string'&&SCOPE.test(s))),
      max_ttl:Math.min(v.max_ttl_seconds,HARD_MAX_TTL_SECONDS)});}
  return {base:u.origin,token_path:c.token_path,ts};}
async function call(c,method,path,body,key){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),4000);
  try{const r=await fetch(c.base+path,{method,headers:{authorization:'Bearer '+readFileSync(c.token_path,'utf8').trim(),'content-type':'application/json',...(key?{'idempotency-key':key}:{})},
      body:body!==undefined?JSON.stringify(body):undefined,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}return {status:r.status,j};}finally{clearTimeout(t);}}
const scopesSha=(s)=>sha(JSON.stringify(s));
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'AUTHORITY_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const m=typeof a.target==='string'?TARGET.exec(a.target):null;const t=m?c.ts.get(a.target):undefined;if(!m||!t)return {ok:false,code:'AUTHORITY_UNKNOWN_TARGET'};
  if(typeof a.principal!=='string'||!PRINCIPAL.test(a.principal)||!t.principals.has(a.principal))return {ok:false,code:'AUTHORITY_UNKNOWN_PRINCIPAL'};
  const scopes=canonicalScopes(a.scopes);if(!scopes)return {ok:false,code:'AUTHORITY_SCOPES_BAD'};
  if(!scopes.every((s)=>t.scopes.has(s)))return {ok:false,code:'AUTHORITY_SCOPE_NOT_ALLOWED'};
  if(!Number.isSafeInteger(a.ttl_seconds)||a.ttl_seconds<1)return {ok:false,code:'AUTHORITY_TTL_BAD'};
  if(a.ttl_seconds>t.max_ttl)return {ok:false,code:'AUTHORITY_TTL_OVER_CAP'};
  const [type,name]=[m[1],m[2]];const line=grantLine(type,name,a.principal,scopes,a.ttl_seconds);
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:a.target,facts:{ttl_seconds:a.ttl_seconds,scope_count:scopes.length},
    body:{content:line,target_type:type,name,principal:a.principal,scopes,ttl_seconds:a.ttl_seconds},
    body_digest:sha(JSON.stringify(['authority.grant',type,name,a.principal,scopes,a.ttl_seconds])),deny_key:sha(JSON.stringify([a.target,a.principal,scopes,a.ttl_seconds])),
    bind:{target_id:a.target,principal:a.principal,scopes,ttl_seconds:a.ttl_seconds,api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'AUTHORITY_NOT_READY'});const b=plan.body;
  let r;try{r=await call(c,'POST','/v1/grants',{target_type:b.target_type,target_id:b.name,principal:b.principal,scopes:b.scopes,ttl_seconds:b.ttl_seconds},key);}
  catch{return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'AUTHORITY_NO_ANSWER'};}
  // only the grant id leaves this function; the rest of the answer (including any issued secret) is dropped here
  const status=r.status;const id=status===200&&r.j&&typeof r.j.id==='string'&&REC.test(r.j.id)?r.j.id:null;r=null;
  if(id)return {outcome:'DELIVERED',record_ref:id,claims:{principal:b.principal,scopes_sha256:scopesSha(b.scopes)},detail:{http_status:200}};
  if(status===200||status>=500||status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:status===200?'AUTHORITY_ANSWER_BAD':'AUTHORITY_5XX',detail:{http_status:status}};   // it may have granted
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'AUTHORITY_REFUSED',detail:{http_status:status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!REC.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET','/v1/grants/'+rc.record_ref);}catch{return {reachable:false,found:false,observed:{}};}
  if(r.status!==200||!r.j||typeof r.j.principal!=='string'||!Array.isArray(r.j.scopes))return {reachable:true,found:false,observed:{}};
  const s=canonicalScopes(r.j.scopes);return {reachable:true,found:true,observed:{principal:r.j.principal,scopes_sha256:s?scopesSha(s):'malformed'}};}
