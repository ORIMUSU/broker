// actuator: github.release — create one GitHub release in a configured repository. Runs inside the Broker.
// Config (owner side): ctx.config or <Broker state dir>/actuator-config/github.release.json:
//   {api_base, token_path:"/abs/0600 file", repos:["owner/name",...], real_endpoint?:true, test_only?, test_ca_file?}
//   api_base (src/actuators/api-endpoint.mjs): "https://api.github.com" with real_endpoint:true for the real GitHub REST API;
//   "http://127.0.0.1:<port>" or "https://127.0.0.1:<port>" for a local GitHub-compatible endpoint. Any other host is refused
//   (GITHUB_NOT_READY) before a request is made.
// The token never leaves the Broker (Authorization header only). Target "github:<owner/name>" (only configured repos).
// Hash binding: repo, tag, name, sha256 of the notes, api base; the release is created with POST /repos/{repo}/releases and read back by id.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {endpointOf,readToken,callJson} from './api-endpoint.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const REAL_ORIGIN='https://api.github.com';
// tool: its own name github_release. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
export const meta=Object.freeze({op_kind:'github.release',reversible:false,widens_authority:false,target_ns:Object.freeze(['github:']),tool:'github_release',target_kind:'github_repo',exit:'EXIT-SEND-PARTNER',control:['repo'],destructive:false});
const REPO_RE=/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/;
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('github.release',null);if(!c)return null;}
  const ep=endpointOf(c,REAL_ORIGIN);if(!ep)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!Array.isArray(c.repos))return null;
  if(ep.mode==='real'&&!c.repos.every((r)=>typeof r==='string'&&REPO_RE.test(r)&&!r.includes('..')))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  return {base:ep.origin,ep,token_path:c.token_path,repos:new Set(c.repos)};}
async function call(c,method,path,body){const token=readToken(c.token_path);if(!token)throw Object.assign(Error('GITHUB_NOT_READY'),{notReady:true});
  return callJson(c.ep,{method,path,token,body,timeoutMs:c.ep.mode==='real'?10000:4000,
    headers:{accept:'application/vnd.github+json','content-type':'application/json','x-github-api-version':'2022-11-28','user-agent':'immune-guard-broker'}});}
const TAG=/^[A-Za-z0-9._-]{1,64}$/;
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GITHUB_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  if(typeof a.repo!=='string'||!c.repos.has(a.repo))return {ok:false,code:'GITHUB_UNKNOWN_REPO'};if(typeof a.tag!=='string'||!TAG.test(a.tag))return {ok:false,code:'GITHUB_TAG_BAD'};
  const notes=typeof a.notes==='string'?a.notes:'';const name=typeof a.name==='string'?a.name.slice(0,128):a.tag;
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'github:'+a.repo,facts:{chars:[...notes].length},body:{content:notes,repo:a.repo,tag:a.tag,name},
    body_digest:sha(JSON.stringify(['release',a.repo,a.tag,name,sha(notes)])),deny_key:sha(JSON.stringify([a.repo,notes.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{repo:a.repo,tag:a.tag,name,notes_sha256:sha(notes),api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'GITHUB_NOT_READY'});const b=plan.body;
  let r;try{r=await call(c,'POST',`/repos/${b.repo}/releases`,{tag_name:b.tag,name:b.name,body:b.content});}
  catch(e){if(e&&e.notReady)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'GITHUB_NOT_READY'});return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_NO_ANSWER'};}   // the request may have arrived
  if(r.status===201&&r.j&&Number.isInteger(r.j.id))return {outcome:'DELIVERED',record_ref:String(r.j.id),claims:{tag:b.tag,notes_sha256:sha(b.content)},detail:{http_status:201}};
  if(r.status>=500)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_5XX',detail:{http_status:r.status}};
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:r.status===422?'GITHUB_TAG_EXISTS':r.status===401||r.status===403?'GITHUB_AUTH_FAILED':'GITHUB_REFUSED',detail:{http_status:r.status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c||!rc||typeof rc.record_ref!=='string'||!/^\d{1,20}$/.test(rc.record_ref))return {reachable:!!c,found:false,observed:{}};
  for(const repo of c.repos){let r;try{r=await call(c,'GET',`/repos/${repo}/releases/${rc.record_ref}`);}catch{return {reachable:false,found:false,observed:{}};}
    if(r.status===200&&r.j)return {reachable:true,found:true,observed:{tag:r.j.tag_name,notes_sha256:sha(String(r.j.body??''))}};}
  return {reachable:true,found:false,observed:{}};}
