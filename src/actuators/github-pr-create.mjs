// actuator: github.pr_create — open one pull request in a configured repository (GitHub REST API). Runs inside the Broker.
// Config (owner side): ctx.config or <Broker state dir>/actuator-config/github.pr_create.json:
//   {api_base, token_path:"/abs/0600 file", repos:["owner/name",...], bases?:["main"], head_patterns?:["feature/*",...],
//    real_endpoint?:true, test_only?, test_ca_file?}
//   api_base follows the rules of src/actuators/api-endpoint.mjs: exactly "https://api.github.com" with real_endpoint:true for the real
//   GitHub REST API (TLS verified with the system trust store, no private CA); "http://127.0.0.1:<port>" or "https://127.0.0.1:<port>"
//   (a private CA only with test_only:true + test_ca_file) for a local GitHub-compatible endpoint. Anything else is refused
//   (GITHUB_NOT_READY) before a request is made. Redirects are never followed.
//   bases: the branches a pull request may target (default ["main"]). head_patterns: when present, the head branch must match one of
//   them (an exact name or "<prefix>/*"); otherwise any well-formed branch name of the same repository other than the base.
// The agent names repo, head, base, title and an optional body; never a URL, an API path or a token. The owner's signed card binds the
// repository, head, base, title and the body's sha256, so a changed field after approval sends nothing.
// POST /repos/{repo}/pulls {title,head,base,body} with Authorization: Bearer <token>, Accept: application/vnd.github+json,
// X-GitHub-Api-Version: 2022-11-28 and a User-Agent; the pull request is read back with GET /repos/{repo}/pulls/{number}.
// The token is read from its 0600 file for each call and only ever put in the Authorization header: never in a card, the journal, an
// answer or an error. Opening a pull request is not reversible (people are notified and can read it), so it always needs the card.
// Codes: GITHUB_NOT_READY, GITHUB_UNKNOWN_REPO, GITHUB_ARGS_BAD, GITHUB_PR_HEAD_BAD, GITHUB_PR_HEAD_NOT_ALLOWED,
// GITHUB_PR_BASE_NOT_ALLOWED, GITHUB_PR_TITLE_BAD, GITHUB_PR_BODY_TOO_LARGE, GITHUB_PR_REFUSED (422: for example a pull request for this
// head already exists, or there is nothing to compare), GITHUB_AUTH_FAILED, GITHUB_REFUSED, GITHUB_5XX, GITHUB_NO_ANSWER, and
// GITHUB_PR_ANSWER_UNCLEAR (UNKNOWN: a success status without a readable pull request number; the pull request may exist already).
// A failure also returns detail.resp: a short summary of the answer without any raw text or secret (src/actuators/response-summary.mjs;
// since rc8 also free of the actuator's own token, compared in the process).
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {endpointOf,readToken,callJson} from './api-endpoint.mjs';
import {summarizeError} from './response-summary.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const REAL_ORIGIN='https://api.github.com';
export const meta=Object.freeze({op_kind:'github.pr_create',reversible:false,widens_authority:false,target_ns:Object.freeze(['github-pr:']),tool:'github_pr_create',target_kind:'github_repo',
  exit:'EXIT-SEND-PARTNER',control:['repo'],destructive:false});
const REPO_RE=/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/;
/** a branch name of the same repository: git's ref rules, a conservative character set, no "owner:branch" form */
const BRANCH_RE=/^[A-Za-z0-9_][A-Za-z0-9._\/-]{0,199}$/;
const branchOk=(b)=>typeof b==='string'&&BRANCH_RE.test(b)&&!b.includes('..')&&!b.includes('//')&&!b.endsWith('/')&&!b.endsWith('.')&&!b.endsWith('.lock')&&
  !b.split('/').some((p)=>p.startsWith('.')||p.endsWith('.lock'))&&b!=='HEAD';
const patOk=(p)=>typeof p==='string'&&(p.endsWith('/*')?branchOk(p.slice(0,-2)):branchOk(p));
const patMatch=(p,b)=>p.endsWith('/*')?b.startsWith(p.slice(0,-1))&&b.length>p.length-1:b===p;
const TITLE_MAX=256,BODY_MAX=65536;
/** characters a title may not hold: controls (also tab and newline), bidi controls and zero-width characters */
const TITLE_BAD=/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;
const ARGS=['repo','head','base','title','body'];
const repoTag=(repo)=>sha('repo:'+repo).slice(0,12);
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('github.pr_create',null);if(!c)return null;}
  if(!c||typeof c!=='object'||Array.isArray(c))return null;
  const ep=endpointOf(c,REAL_ORIGIN);if(!ep)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!Array.isArray(c.repos)||!c.repos.length||!c.repos.every((r)=>typeof r==='string'&&REPO_RE.test(r)&&!r.includes('..')))return null;
  const bases=c.bases===undefined?['main']:c.bases;if(!Array.isArray(bases)||!bases.length||bases.length>32||!bases.every(branchOk))return null;
  const heads=c.head_patterns===undefined?null:c.head_patterns;if(heads!==null&&(!Array.isArray(heads)||!heads.length||heads.length>64||!heads.every(patOk)))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  return {base:ep.origin,ep,token_path:c.token_path,repos:new Set(c.repos),bases:new Set(bases),heads};}
async function call(c,method,path,body){const token=readToken(c.token_path);if(!token)throw Object.assign(Error('GITHUB_NOT_READY'),{notReady:true});
  return callJson(c.ep,{method,path,token,body,timeoutMs:c.ep.mode==='real'?10000:4000,
    headers:{accept:'application/vnd.github+json','content-type':'application/json','x-github-api-version':'2022-11-28','user-agent':'immune-guard-broker'}});}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GITHUB_NOT_READY'};
  const a=req.args&&typeof req.args==='object'&&!Array.isArray(req.args)?req.args:{};
  if(Object.keys(a).some((k)=>!ARGS.includes(k)))return {ok:false,code:'GITHUB_ARGS_BAD'};
  if(typeof a.repo!=='string'||!c.repos.has(a.repo))return {ok:false,code:'GITHUB_UNKNOWN_REPO'};
  if(!branchOk(a.head))return {ok:false,code:'GITHUB_PR_HEAD_BAD'};
  if(typeof a.base!=='string'||!c.bases.has(a.base))return {ok:false,code:'GITHUB_PR_BASE_NOT_ALLOWED'};
  if(a.head===a.base||c.bases.has(a.head)||(c.heads&&!c.heads.some((p)=>patMatch(p,a.head))))return {ok:false,code:'GITHUB_PR_HEAD_NOT_ALLOWED'};
  if(typeof a.title!=='string'||!a.title.trim()||a.title.length>TITLE_MAX||TITLE_BAD.test(a.title))return {ok:false,code:'GITHUB_PR_TITLE_BAD'};
  if(a.body!==undefined&&typeof a.body!=='string')return {ok:false,code:'GITHUB_ARGS_BAD'};
  const body=a.body??'';if(body.length>BODY_MAX)return {ok:false,code:'GITHUB_PR_BODY_TOO_LARGE'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'github-pr:'+a.repo,facts:{chars:[...body].length,title_chars:[...a.title].length},
    body:{content:body,repo:a.repo,head:a.head,base:a.base,title:a.title},
    body_digest:sha(JSON.stringify(['pr_create',a.repo,a.head,a.base,a.title,sha(body)])),
    deny_key:sha(JSON.stringify([a.repo,a.head,(a.title+'\n'+body).normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{repo:a.repo,head:a.head,base:a.base,title:a.title,body_sha256:sha(body),api_base:c.base}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);const no=(code,detail)=>detail?{outcome:'NOT_SENT',record_ref:null,claims:{},code,detail}:unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code});
  if(!c)return no('GITHUB_NOT_READY');const b=plan.body;
  if(!c.repos.has(b.repo)||!c.bases.has(b.base))return no('TARGET_CHANGED');
  let r;try{r=await call(c,'POST',`/repos/${b.repo}/pulls`,{title:b.title,head:b.head,base:b.base,body:b.content});}
  catch(e){if(e&&e.notReady)return no('GITHUB_NOT_READY');return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_NO_ANSWER'};}   // the request may have arrived
  if(r.status===201&&r.j&&Number.isInteger(r.j.number)&&r.j.number>0)
    return {outcome:'DELIVERED',record_ref:'pr-'+r.j.number+'-'+repoTag(b.repo),claims:{head:b.head,base:b.base,title_sha256:sha(b.title),body_sha256:sha(b.content)},detail:{http_status:201,number:r.j.number}};
  // any other success status, or 201 without a positive integer number (or with a body that is not JSON): the server accepted the
  // request and may have opened the pull request, so this is never NOT_SENT
  // every failure keeps a secret-free summary of the answer (src/actuators/response-summary.mjs: a message class from a fixed list, and
  // resource / field / code of errors[]; never the raw text), so a 422 can be told apart later
  // the token is read again only to compare: any identifier that contains exactly the token is dropped (rc8); the value is never recorded
  const resp=summarizeError(r.j,{secrets:[readToken(c.token_path)]});const det={http_status:r.status,...(resp?{resp}:{})};
  if(r.status>=200&&r.status<300)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_PR_ANSWER_UNCLEAR',detail:det};
  if(r.status>=500||r.status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'GITHUB_5XX',detail:det};
  return no(r.status===422?'GITHUB_PR_REFUSED':r.status===401||r.status===403?'GITHUB_AUTH_FAILED':'GITHUB_REFUSED',det);}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};
  const m=rc&&typeof rc.record_ref==='string'?/^pr-(\d{1,12})-([0-9a-f]{12})$/.exec(rc.record_ref):null;if(!m)return {reachable:true,found:false,observed:{}};
  const repo=[...c.repos].find((x)=>repoTag(x)===m[2]);if(!repo)return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET',`/repos/${repo}/pulls/${m[1]}`);}catch{return {reachable:false,found:false,observed:{}};}
  if(r.status!==200||!r.j||r.j.number!==Number(m[1]))return {reachable:r.status<500,found:false,observed:{}};
  return {reachable:true,found:true,observed:{head:r.j.head&&r.j.head.ref,base:r.j.base&&r.j.base.ref,title_sha256:sha(String(r.j.title??'')),body_sha256:sha(String(r.j.body??''))}};}
