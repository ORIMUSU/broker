// actuator: git.push_commits — push EXISTING commits (any number of commits and files, dotfiles included) to a configured git ref,
// fast-forward only. The agent hands over a git bundle (base64) that contains the commits and names the new tip (new_sha). The
// Broker never touches the agent's working tree: it verifies the bundle in its own work repository (transfer.fsckObjects, clean env,
// no hooks, no prompts), checks that the new tip is a fast-forward of the remote tip it read, computes the commit list, the file list
// and the added lines, and shows them on the owner card. new_sha is a content address of the whole tree and history, so the signed
// card binds exactly what is pushed: another bundle, another tip, another ref or another remote tip after approval sends nothing.
// Config: ctx.config or <Broker state dir>/actuator-config/git.push_commits.json:
//   local mode: {bare:"/abs bare repo", work:"/abs Broker-owned git dir (created if absent)", ...}
//   https mode: {remote:"https://<allow_host>/<allow_repo>", allow_host, allow_repo, token_path:"/abs 0600 file", work, ...}
//   refs:           ["refs/heads/main", ...]        exact refs that may be pushed (an existing hard-protected ref only through this list)
//   ref_patterns:   ["refs/heads/feature/*", ...]   refs that may be pushed AND created (create:true); never a protected ref
//   logged_refs / protected_refs                     the branch policy of git-ref-policy.mjs (default logged_refs [] = always a card)
//   protected_paths: [".github/workflows/**", ".gitmodules"] (default)  a push touching one never takes the logged (no-card) path
//   create_base_ref: "refs/heads/main" (default)     a new branch shows the commits that are not on this ref yet
//   max_bundle_bytes (default and at most 4 MiB: the base64 form must fit one 8 MiB Broker line), max_commits (default 200), max_files (default 2000)
//   step_timeout_ms (default 30000, 1000..60000): one git call; total_timeout_ms (default 90000, 5000..120000, not below step_timeout_ms):
//   the whole of one resolve or one push (network and local steps; only the read-back after a lost push answer gets one more step).
//   A real network answers in seconds, not milliseconds; a value outside the range is GIT_TIMEOUT_BAD (the Broker refuses to start the
//   operation). A slow or lost answer is GIT_TIMEOUT, never TARGET_CHANGED. Every git child runs asynchronously (own process group,
//   killed on its limit), so a slow remote never holds up the Broker's other requests.
// Refused before anything is sent: GIT_FORCE_REFUSED (force flag or a "+" in the ref), GIT_UNKNOWN_REF, GIT_CREATE_REFUSED (a new ref
// that is protected or not matched by ref_patterns), GIT_REF_MISSING (no such ref and no create), GIT_REF_EXISTS (create for a ref
// that exists), GIT_BUNDLE_BAD (not base64, too large, fails verify or fsck, prerequisites missing), GIT_BUNDLE_NO_COMMIT (new_sha
// is not a head of the bundle), GIT_NOT_FAST_FORWARD, GIT_TOO_MANY_COMMITS / GIT_TOO_MANY_FILES, GIT_SCAN_TOO_LARGE (more new content than the DLP scan reads), and every https check of git-common.mjs.
// A new_sha that is already on the ref resolves (so a repeated request is matched to its earlier attempt) and runs nothing
// (NOT_SENT GIT_ALREADY_ON_REF). execute() re-imports the bundle, checks the remote tip again right before the push (TOCTOU) and pushes
// <new_sha>:<ref> without force; a lost answer is UNKNOWN unless the ref is read back unchanged.
import {unsent,builtin,publishes} from './unsent.mjs';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,lstatSync,realpathSync,existsSync,rmSync,openSync,writeSync,fsyncSync,closeSync,constants as FC} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {GIT,SHA_RE,gitA,runA,httpsRemote,netA,lsParse} from './git-common.mjs';
import {scanPush} from './git-push-scan.mjs';
import {parseRefPolicy,loggedRefMatch,refNameOk,isProtectedRef} from './git-ref-policy.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'git.push_commits',reversible:false,widens_authority:false,target_ns:Object.freeze(['git-commits:']),tool:'git_push_commits',target_kind:'git_ref',
  exec_timeout_ms:200000,   // outer backstop of the common layer: total_timeout_ms (at most 120 s) + the last read-back (at most 60 s) + LOCAL_SLACK_MS
  exit:'EXIT-SEND-PARTNER',control:['ref'],destructive:false,target_from:Object.freeze({arg:'ref',prefix:'git-commits:',bound_arg:'new_sha'}),resolve_network:true});
export const DEFAULT_PROTECTED_PATHS=Object.freeze(['.github/workflows/**','.gitmodules']);
const LIMITS=Object.freeze({max_bundle_bytes:[4*1024*1024,1024,4*1024*1024],max_commits:[200,1,1000],max_files:[2000,1,10000]});
/** [default, min, max] in ms: real endpoints take seconds per git call (ls-remote / fetch / push) */
export const TIMEOUTS=Object.freeze({step_timeout_ms:[30000,1000,60000],total_timeout_ms:[90000,5000,120000]});
/** room for the local steps around the bounded part (temp refs, bundle file) inside exec_timeout_ms */
export const LOCAL_SLACK_MS=20000;
// fail closed at load: the longest valid push (total + one read-back step + local slack) must end before the common layer's backstop
if(TIMEOUTS.total_timeout_ms[2]+TIMEOUTS.step_timeout_ms[2]+LOCAL_SLACK_MS>meta.exec_timeout_ms)throw Error('GIT_TIMEOUT_LIMITS_INCONSISTENT');
export const PREVIEW_MAX=24000;
const ZERO40='0'.repeat(40);
const B64_RE=/^[A-Za-z0-9+/]+={0,2}$/;
const PPATH_RE=/^[A-Za-z0-9._-][A-Za-z0-9._\/-]{0,199}$/;
/** the raw config object (inline ctx.config, else <cwd>/actuator-config/git.push_commits.json) or null */
function rawConf(ctx){let c=ctx&&ctx.config&&(typeof ctx.config.bare==='string'||ctx.config.remote!==undefined)?ctx.config:null;
  if(!c){c=actuatorConfig('git.push_commits',null);if(!c)return null;}
  return c&&typeof c==='object'&&!Array.isArray(c)?c:null;}
/** the ref part of the config (no git, no network): {ok:true,...} | {ok:false,code} */
function parsePolicy(c){
  const pol=parseRefPolicy(c);if(!pol.ok)return {ok:false,code:pol.code};
  const refs=c.refs===undefined?[]:c.refs,pats=c.ref_patterns===undefined?[]:c.ref_patterns;
  if(!Array.isArray(refs)||refs.length>64||!refs.every((r)=>refNameOk(r)&&r.startsWith('refs/heads/')&&r!=='refs/heads/HEAD'))return {ok:false,code:'GIT_REF_POLICY_BAD'};
  if(!Array.isArray(pats)||pats.length>64)return {ok:false,code:'GIT_REF_POLICY_BAD'};
  const patterns=[];
  for(const p of pats){
    // the logged_refs rules give exactly the check a create pattern needs: a well-formed ref or "<prefix>/*" below refs/heads/ that
    // cannot match a hard-protected ref or a protected_refs entry
    const t=parseRefPolicy({logged_refs:[p],protected_refs:c.protected_refs});
    if(!t.ok)return {ok:false,code:t.code==='PROTECTED_REF_IN_LOGGED_REFS'?'GIT_REF_PATTERN_PROTECTED':'GIT_REF_POLICY_BAD'};
    patterns.push(t.logged[0]);
  }
  const pp=c.protected_paths===undefined?[...DEFAULT_PROTECTED_PATHS]:c.protected_paths;
  if(!Array.isArray(pp)||pp.length>64||!pp.every((x)=>typeof x==='string'&&PPATH_RE.test(x.endsWith('/**')?x.slice(0,-3):x)&&!x.split('/').includes('..')&&(!x.includes('*')||(x.endsWith('/**')&&!x.slice(0,-3).includes('*')))))return {ok:false,code:'GIT_PATH_POLICY_BAD'};
  const base=c.create_base_ref===undefined?'refs/heads/main':c.create_base_ref;if(!refNameOk(base)||!base.startsWith('refs/heads/'))return {ok:false,code:'GIT_REF_POLICY_BAD'};
  const lim={};for(const [k,[d,lo,hi]] of Object.entries(LIMITS)){const v=c[k]===undefined?d:c[k];if(!Number.isInteger(v)||v<lo||v>hi)return {ok:false,code:'GIT_LIMIT_BAD'};lim[k]=v;}
  const tm={};for(const [k,[d,lo,hi]] of Object.entries(TIMEOUTS)){const v=c[k]===undefined?d:c[k];if(!Number.isInteger(v)||v<lo||v>hi)return {ok:false,code:'GIT_TIMEOUT_BAD'};tm[k]=v;}
  if(tm.total_timeout_ms<tm.step_timeout_ms)return {ok:false,code:'GIT_TIMEOUT_BAD'};
  return {ok:true,policy:pol,refs:new Set(refs),patterns,protectedPaths:pp,base,lim,tm};
}
const patMatch=(p,ref)=>p.exact?p.exact===ref:ref.startsWith(p.prefix)&&ref.length>p.prefix.length;
/** may this ref be pushed (exact refs, or a pattern on an unprotected ref)? may it be created? */
function refAllowed(P,ref){
  if(!refNameOk(ref)||!ref.startsWith('refs/heads/')||ref==='refs/heads/HEAD')return {push:false,create:false};   // never a tag, never HEAD
  const exact=P.refs.has(ref),pat=!isProtectedRef(ref,P.policy)&&P.patterns.some((p)=>patMatch(p,ref));
  return {push:exact||pat,create:pat};
}
const pathProtected=(P,path)=>P.protectedPaths.some((x)=>x.endsWith('/**')?path.startsWith(x.slice(0,-2)):path===x);
function conf(ctx){const c=rawConf(ctx);if(!c)return null;
  const P=parsePolicy(c);if(!P.ok)return {err:P.code};
  if(typeof c.work!=='string'||!isAbsolute(c.work))return null;
  const seams={fault:c.test_only===true&&typeof c.test_fault_file==='string'?c.test_fault_file:null,
    stepMs:c.test_only===true&&Number.isInteger(c.test_git_timeout_ms)&&c.test_git_timeout_ms>=50&&c.test_git_timeout_ms<=60000?c.test_git_timeout_ms:P.tm.step_timeout_ms,
    totalMs:c.test_only===true&&Number.isInteger(c.test_total_ms)&&c.test_total_ms>=100&&c.test_total_ms<=60000?c.test_total_ms:P.tm.total_timeout_ms};
  if(c.remote!==undefined){if(c.bare!==undefined)return null;const h=httpsRemote(c);if(h.err)return {err:h.err};return {...h,work:c.work,P,...seams};}
  if(typeof c.bare!=='string'||!isAbsolute(c.bare))return null;
  let real;try{real=realpathSync(c.bare);if(!lstatSync(real).isDirectory())return null;}catch{return null;}
  return {bare:real,work:c.work,P,...seams};
}
/** startup check of the config (no git, no network): {ok:true} | {ok:false,code}. No config at all is fine. */
function checkConfig(ctx){const c=rawConf(ctx);if(!c)return {ok:true};const P=parsePolicy(c);return P.ok?{ok:true}:{ok:false,code:P.code};}
const ensureWork=async(c,ms=5000)=>{if(existsSync(c.work))return true;return (await gitA(null,['init','-q','--bare',c.work],{timeoutMs:ms})).ok;};
/** the remote tip: sha | null (no such ref) | {err} */
async function remoteTip(c,ref,ms=c.stepMs){
  if(ms<=0)return {err:'GIT_TIMEOUT'};
  if(c.https){const r=await netA(c,['ls-remote',c.url,ref],ms);if(!r.ok)return {err:r.code??(r.timedOut?'GIT_TIMEOUT':'GIT_REMOTE_FAILED')};return lsParse(r.out,ref);}
  const r=await gitA(c.bare,['rev-parse','--verify','--quiet',ref+'^{commit}'],{timeoutMs:Math.min(ms,5000)});if(r.timedOut)return {err:'GIT_TIMEOUT'};return r.ok&&SHA_RE.test(r.out)?r.out:null;}
/** fetch one remote ref into a Broker work ref: null (done) | the failure code (GIT_TIMEOUT when the time ran out, else GIT_FETCH_FAILED) */
async function fetchRef(c,ref,dst,ms=c.stepMs){
  if(ms<=0)return 'GIT_TIMEOUT';
  const r=c.https?await netA(c,['-c','gc.auto=0','fetch','-q','--no-tags',c.url,'+'+ref+':'+dst],ms,c.work)
    :await gitA(c.work,['-c','gc.auto=0','fetch','-q','--no-tags',c.bare,'+'+ref+':'+dst],{timeoutMs:ms});
  return r.ok?null:r.timedOut?'GIT_TIMEOUT':'GIT_FETCH_FAILED';}
function writeBundle(c,bytes,tag){const f=join(c.work,'bundle-'+tag+'.bundle');let fd=null;
  try{fd=openSync(f,FC.O_WRONLY|FC.O_CREAT|FC.O_EXCL|FC.O_NOFOLLOW,0o600);writeSync(fd,bytes);fsyncSync(fd);}catch{return null;}finally{if(fd!==null)try{closeSync(fd);}catch{}}
  return f;}
/** the heads a bundle advertises: [{sha,ref}] | null */
const bundleHeads=async(c,f,ms)=>{const r=await gitA(c.work,['bundle','list-heads',f],{timeoutMs:ms});if(!r.ok)return null;
  return r.out.split('\n').filter(Boolean).map((l)=>{const m=/^([0-9a-f]{40,64}) (\S+)$/.exec(l);return m?{sha:m[1],ref:m[2]}:null;}).filter(Boolean);};
const FSCK=['-c','fetch.fsckObjects=true','-c','transfer.fsckObjects=true','-c','gc.auto=0'];
/** decode and size-check the bundle argument: Buffer | {err} */
function decodeBundle(P,b64){
  if(typeof b64!=='string'||b64.length<16||b64.length>Math.ceil(P.lim.max_bundle_bytes/3)*4+4||!B64_RE.test(b64))return {err:'GIT_BUNDLE_BAD'};
  const buf=Buffer.from(b64,'base64');if(buf.toString('base64')!==b64||buf.length>P.lim.max_bundle_bytes)return {err:'GIT_BUNDLE_BAD'};
  if(!buf.subarray(0,20).toString('latin1').startsWith('# v2 git bundle')&&!buf.subarray(0,20).toString('latin1').startsWith('# v3 git bundle'))return {err:'GIT_BUNDLE_BAD'};
  return buf;}
/** import the bundle's head new_sha into dst (Broker work repo): {ok:true,head} | {err}. lim() = the ms left for one git call */
async function importBundle(c,buf,newSha,dst,tag,lim){
  const f=writeBundle(c,buf,tag);if(!f)return {err:'GIT_WORK_FAILED'};
  const step=async(args)=>{const ms=lim();if(ms<=0)return {ok:false,timedOut:true,out:''};return gitA(c.work,args,{timeoutMs:ms});};
  try{const v=await step(['bundle','verify','-q',f]);if(!v.ok)return {err:v.timedOut?'GIT_TIMEOUT':'GIT_BUNDLE_BAD'};
    const hm=lim();if(hm<=0)return {err:'GIT_TIMEOUT'};
    const heads=await bundleHeads(c,f,hm);if(!heads)return {err:'GIT_BUNDLE_BAD'};const h=heads.find((x)=>x.sha===newSha);if(!h)return {err:'GIT_BUNDLE_NO_COMMIT'};
    const fe=await step([...FSCK,'fetch','-q','--no-tags',f,h.ref+':'+dst]);if(!fe.ok)return {err:fe.timedOut?'GIT_TIMEOUT':'GIT_BUNDLE_BAD'};
    const rv=await step(['rev-parse','--verify','--quiet',dst+'^{commit}']);if(rv.timedOut)return {err:'GIT_TIMEOUT'};if(!rv.ok||rv.out!==newSha)return {err:'GIT_BUNDLE_NO_COMMIT'};
    return {ok:true,head:h.ref};}
  finally{try{rmSync(f,{force:true});}catch{}}}
const delRef=async(c,r)=>{try{await gitA(c.work,['update-ref','-d',r],{timeoutMs:2000});}catch{}};
const isAnc=async(c,a,b,ms=5000)=>(await gitA(c.work,['merge-base','--is-ancestor',a,b],{timeoutMs:ms})).ok;
/** the change from..to in the work repo: commits, files, added text. from null = the empty tree. lim() = the ms left for one git call */
async function describe(c,from,to,P,lim=()=>5000){
  const G=async(args,o={})=>{const ms=lim();if(ms<=0)return {ok:false,timedOut:true,out:'',raw:Buffer.alloc(0)};return gitA(c.work,args,{...o,timeoutMs:ms});};
  const bad=(r)=>({err:r.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED'});
  const range=from?[from+'..'+to]:[to];
  const cnt=await G(['rev-list','--count',...range]);if(!cnt.ok)return bad(cnt);const commits=Number(cnt.out);
  if(commits>P.lim.max_commits)return {err:'GIT_TOO_MANY_COMMITS'};
  const log=await G(['log','--no-decorate','--format=%H%x09%s','-n','51',...range]);if(!log.ok)return bad(log);
  const subjects=log.out.split('\n').filter(Boolean).map((l)=>{const i=l.indexOf('\t');return {sha:l.slice(0,i),subject:l.slice(i+1)};});
  let base=from;if(!base){const e=await G(['mktree'],{input:''});if(!e.ok)return bad(e);base=e.out;}
  const ns=await G(['diff','--no-renames','--no-ext-diff','--numstat','-z',base,to]);if(!ns.ok)return bad(ns);
  const st=await G(['diff','--no-renames','--no-ext-diff','--name-status','-z',base,to]);if(!st.ok)return bad(st);
  const status=new Map();{const a=String(st.raw.toString('utf8')).split('\0').filter((x)=>x!=='');for(let i=0;i+1<a.length;i+=2)status.set(a[i+1],a[i]);}
  const files=[];{const a=String(ns.raw.toString('utf8')).split('\0').filter((x)=>x!=='');
    for(const e of a){const m=/^(-|\d+)\t(-|\d+)\t(.+)$/s.exec(e);if(!m)continue;files.push({path:m[3],status:status.get(m[3])??'M',add:m[1]==='-'?null:Number(m[1]),del:m[2]==='-'?null:Number(m[2])});}}
  if(files.length>P.lim.max_files)return {err:'GIT_TOO_MANY_FILES'};
  const patch=await G(['diff','--no-renames','--no-ext-diff','--no-color','--unified=0',base,to]);if(!patch.ok)return bad(patch);
  const added=[];let chars=0;
  for(const l of patch.raw.toString('utf8').split('\n')){if(l.startsWith('+')&&!l.startsWith('+++ ')){const t=l.slice(1);chars+=t.length+(added.length?1:0);added.push(t);}}
  const tree=await G(['rev-parse',to+'^{tree}']);if(!tree.ok)return bad(tree);
  return {commits,subjects,files,added,chars,tree:tree.out,insertions:files.reduce((s,f)=>s+(f.add??0),0),deletions:files.reduce((s,f)=>s+(f.del??0),0),
    protectedHits:files.filter((f)=>pathProtected(P,f.path)).map((f)=>f.path)};
}
/** the card text (what the owner reads and the Guard's information-flow check scans); agent-controlled text is shown as is */
function previewText(ref,newSha,d,{create,upToDate}){
  const L=[];
  L.push(upToDate?`Push to ${ref}: already on the ref (nothing to send)`:`Push ${d.commits} commit${d.commits===1?'':'s'} to ${ref} (${create?'new branch':'fast-forward'})`);
  L.push('new_sha: '+newSha);
  if(d.subjects.length){L.push('commits:');for(const s of d.subjects.slice(0,50))L.push('  '+s.sha.slice(0,12)+' '+s.subject);if(d.commits>50)L.push(`  ... ${d.commits-50} more`);}
  L.push(`files: ${d.files.length} changed, +${d.insertions} -${d.deletions}`);
  for(const f of d.files.slice(0,200))L.push(`  ${f.status} ${f.path} (${f.add===null?'binary':'+'+f.add+' -'+f.del})`);
  if(d.files.length>200)L.push(`  ... ${d.files.length-200} more files`);
  if(d.protectedHits.length)L.push('protected paths touched: '+d.protectedHits.slice(0,20).join(', '));
  L.push('added lines:');
  let text=L.join('\n')+'\n';const body=d.added.join('\n');
  if(text.length+body.length<=PREVIEW_MAX)return {text:text+body,truncated:false};
  const room=Math.max(0,PREVIEW_MAX-text.length-80);
  return {text:text+body.slice(0,room)+`
[truncated: ${body.length-room} more characters of added lines are not shown]`,truncated:true};
}
function nextFault(c){if(!c.fault)return null;try{const a=JSON.parse(readFileSync(c.fault,'utf8'));const b=a.shift()??null;writeFileSync(c.fault,JSON.stringify(a),{mode:0o600});return b;}catch{return null;}}
export async function resolveTarget(req,ctx){
  const c=conf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};if(c.err)return {ok:false,code:c.err};
  const a=req.args&&typeof req.args==='object'&&!Array.isArray(req.args)?req.args:{};
  if((a.force!==undefined&&a.force!==false)||(typeof a.ref==='string'&&a.ref.includes('+')))return {ok:false,code:'GIT_FORCE_REFUSED'};
  if(Object.keys(a).some((k)=>!['ref','new_sha','bundle','create'].includes(k)))return {ok:false,code:'GIT_ARGS_BAD'};
  if(typeof a.ref!=='string')return {ok:false,code:'GIT_UNKNOWN_REF'};
  const allow=refAllowed(c.P,a.ref);if(!allow.push)return {ok:false,code:'GIT_UNKNOWN_REF'};
  if(typeof a.new_sha!=='string'||!SHA_RE.test(a.new_sha))return {ok:false,code:'GIT_ARGS_BAD'};
  if(a.create!==undefined&&typeof a.create!=='boolean')return {ok:false,code:'GIT_ARGS_BAD'};
  const create=a.create===true;
  const buf=decodeBundle(c.P,a.bundle);if(buf.err)return {ok:false,code:buf.err};
  const t0=Date.now();const rest=()=>c.totalMs-(Date.now()-t0);const left=()=>Math.min(c.stepMs,rest());   // one resolve is bounded as a whole
  const local=()=>Math.min(5000,rest());
  const old=await remoteTip(c,a.ref,left());if(old&&old.err)return {ok:false,code:old.err};
  if(old===null&&!create)return {ok:false,code:'GIT_REF_MISSING'};
  if(old!==null&&create)return {ok:false,code:'GIT_REF_EXISTS'};
  if(create&&!allow.create)return {ok:false,code:'GIT_CREATE_REFUSED'};
  if(rest()<=0)return {ok:false,code:'GIT_TIMEOUT'};
  if(!(await ensureWork(c,local())))return {ok:false,code:rest()<=0?'GIT_TIMEOUT':'GIT_WORK_FAILED'};
  const tag=sha(String(req.request_id)+':'+randomBytes(8).toString('hex')).slice(0,16);const dBase='refs/broker/r-'+tag+'-base',dNew='refs/broker/r-'+tag+'-new';
  try{
    let base=null;
    if(old){const fe=await fetchRef(c,a.ref,dBase,left());if(fe)return {ok:false,code:fe};base=old;}
    else{const bt=await remoteTip(c,c.P.base,left());if(bt&&bt.err)return {ok:false,code:bt.err};if(bt){const fe=await fetchRef(c,c.P.base,dBase,left());if(fe)return {ok:false,code:fe};base=bt;}}
    const im=await importBundle(c,buf,a.new_sha,dNew,tag,left);if(im.err)return {ok:false,code:im.err};
    let upToDate=false;
    if(old){if(old===a.new_sha||await isAnc(c,a.new_sha,old,local()))upToDate=true;else if(!(await isAnc(c,old,a.new_sha,local())))return {ok:false,code:rest()<=0?'GIT_TIMEOUT':'GIT_NOT_FAST_FORWARD'};}
    // a new branch shows what is not on the base ref yet (or, with no base ref, the whole history of new_sha)
    const from=upToDate?a.new_sha:(old??(base&&(await gitA(c.work,['merge-base',base,a.new_sha],{timeoutMs:Math.max(1,local())})).out)??null)||null;
    const d=await describe(c,from,a.new_sha,c.P,local);if(d.err)return {ok:false,code:d.err};
    const pv=previewText(a.ref,a.new_sha,d,{create,upToDate});
    const files_sha256=sha(JSON.stringify(d.files.map((f)=>[f.status,f.path,f.add,f.del])));
    const where=c.https?{remote:c.url}:{bare:c.bare};
    const plan={target_kind:meta.target_kind,target_id:'git-commits:'+a.ref,
      facts:{chars:d.chars,commits:d.commits,files:d.files.length,insertions:d.insertions,deletions:d.deletions,bytes:buf.length,new_branch:create?1:0,protected_paths:d.protectedHits.length,preview_truncated:pv.truncated?1:0},
      body:{content:pv.text,ref:a.ref,new_sha:a.new_sha},bundle:a.bundle,bundle_head:im.head,
      body_digest:sha(JSON.stringify(['push_commits',a.ref,a.new_sha])),deny_key:sha(JSON.stringify(['push_commits',a.ref,d.tree])),
      bind:{...where,ref:a.ref,old_sha:old,base_sha:old?null:(base??null),new_sha:a.new_sha,commits:d.commits,files_sha256,create,up_to_date:upToDate}};
    // the objects stay in the work repository, so actuate can scan them after this resolve
    return {ok:true,plan:upToDate?plan:publishes(plan,(scan)=>scanPush(c.work,base,a.new_sha,left,scan))};
  }finally{await delRef(c,dBase);await delRef(c,dNew);}
}
/** the logged (no-card, audited) path for a resolved plan: only a valid branch policy whose logged_refs match the ref, no protected
 *  ref or path, a complete card text (not truncated) and something to send. {ok:true,...audit fields} | {ok:false,code} */
function loggedPush(plan,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};if(c.err)return {ok:false,code:c.err};
  const b=plan&&plan.bind&&typeof plan.bind==='object'?plan.bind:null,f=plan&&plan.facts&&typeof plan.facts==='object'?plan.facts:null;
  if(!b||!f||typeof b.ref!=='string'||plan.target_id!=='git-commits:'+b.ref||typeof b.new_sha!=='string'||!SHA_RE.test(b.new_sha)||
    !(b.old_sha===null||(typeof b.old_sha==='string'&&SHA_RE.test(b.old_sha)))||typeof b.files_sha256!=='string'||!/^[0-9a-f]{64}$/.test(b.files_sha256))return {ok:false,code:'GIT_PLAN_BAD'};
  if(c.https?b.remote!==c.url:b.bare!==c.bare)return {ok:false,code:'TARGET_CHANGED'};
  const allow=refAllowed(c.P,b.ref);if(!allow.push||(b.create===true&&!allow.create))return {ok:false,code:'GIT_UNKNOWN_REF'};
  if(b.up_to_date===true)return {ok:false,code:'GIT_ALREADY_ON_REF'};
  if(f.protected_paths!==0)return {ok:false,code:'GIT_PROTECTED_PATH'};
  if(f.preview_truncated!==0)return {ok:false,code:'GIT_PREVIEW_TRUNCATED'};
  const m=loggedRefMatch(b.ref,c.P.policy);if(!m.ok)return {ok:false,code:m.code};
  return {ok:true,ref:b.ref,commit:b.old_sha??ZERO40,path:'',content_sha256:b.files_sha256,pattern:m.pattern,new_sha:b.new_sha,commits:b.commits,files:f.files,created:b.create===true};}
/** may this ref take the logged path at all (config only: allowed ref, logged_refs, not protected)? {ok:true,pattern}|{ok:false,code} */
function loggedRef(ref,ctx){const c=rawConf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};const P=parsePolicy(c);if(!P.ok)return {ok:false,code:P.code};
  if(typeof ref!=='string'||!refAllowed(P,ref).push)return {ok:false,code:'GIT_UNKNOWN_REF'};
  return loggedRefMatch(ref,P.policy);}
export async function execute(plan,key,ctx){const no=(code)=>unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code});
  const c=conf(ctx);if(!c)return no('GIT_NOT_READY');if(c.err)return no(c.err);const b=plan.bind;
  if(c.https?b.remote!==c.url:b.bare!==c.bare)return no('TARGET_CHANGED');
  if(b.up_to_date===true)return no('GIT_ALREADY_ON_REF');
  const unknown=()=>({outcome:'UNKNOWN',record_ref:null,claims:{},code:'GIT_PUSH_ANSWER_LOST'});
  const deadline=Date.now()+c.totalMs;const left=()=>Math.min(c.stepMs,deadline-Date.now());const local=()=>Math.min(5000,deadline-Date.now());   // one push is bounded as a whole
  const tipA=async(ref)=>{if(c.https){const r=await netA(c,['ls-remote',c.url,ref],left());return r.ok?{sha:lsParse(r.out,ref)}:{err:r.timedOut?'GIT_TIMEOUT':(r.code??'GIT_REMOTE_FAILED')};}
    const r=await runA(GIT(['--git-dir='+c.bare,'rev-parse','--verify','--quiet',ref+'^{commit}']),{timeoutMs:left()});
    return {sha:r.ok&&SHA_RE.test(r.out)?r.out:null};};
  if(!(await ensureWork(c,local())))return no(Date.now()>=deadline?'GIT_TIMEOUT':'GIT_WORK_FAILED');
  const tag='x-'+key.slice(0,16);const dBase='refs/broker/'+tag+'-base',dNew='refs/broker/'+tag+'-new';
  try{
    const buf=decodeBundle(c.P,plan.bundle);if(buf.err)return no(buf.err);
    const im=await importBundle(c,buf,b.new_sha,dNew,tag,left);if(im.err)return no(im.err==='GIT_BUNDLE_NO_COMMIT'?'TARGET_CHANGED':im.err);
    if(b.old_sha){const fe=await fetchRef(c,b.ref,dBase,left());if(fe)return no(fe);const lm=local();if(lm<=0)return no('GIT_TIMEOUT');
      const bb=await gitA(c.work,['rev-parse',dBase],{timeoutMs:lm});if(bb.timedOut)return no('GIT_TIMEOUT');if(bb.out!==b.old_sha)return no('TARGET_CHANGED');
      if(!(await isAnc(c,b.old_sha,b.new_sha,Math.max(1,local()))))return no(Date.now()>=deadline?'GIT_TIMEOUT':'GIT_NOT_FAST_FORWARD');}
    // last check before the push (TOCTOU): the ref is still the tip the owner approved (absent, for a new branch)
    const now0=await tipA(b.ref);if(now0.err)return no(now0.err);   // a slow or failed read is its own code; only a different tip is TARGET_CHANGED
    if(now0.sha!==(b.old_sha??null))return no('TARGET_CHANGED');
    if(Date.now()>=deadline)return no('GIT_TIMEOUT');
    const p=c.https?await netA(c,['push','-q','--porcelain',c.url,b.new_sha+':'+b.ref],left(),c.work)
      :await runA(GIT(['--git-dir='+c.work,'push','-q','--porcelain',c.bare,b.new_sha+':'+b.ref]),{timeoutMs:left()});   // no force
    if(!p.ok&&p.code)return no(p.code);
    if(!p.ok){
      const after=await (async()=>{if(c.https){const r=await netA(c,['ls-remote',c.url,b.ref],c.stepMs);return r.ok?{sha:lsParse(r.out,b.ref)}:{err:true};}
        const r=await runA(GIT(['--git-dir='+c.bare,'rev-parse','--verify','--quiet',b.ref+'^{commit}']),{timeoutMs:c.stepMs});return {sha:r.ok&&SHA_RE.test(r.out)?r.out:null};})();
      if(after.err||after.sha===b.new_sha)return unknown();
      if(after.sha===null&&b.old_sha!==null)return unknown();
      if(p.timedOut&&after.sha!==(b.old_sha??null))return unknown();
      return {...no(p.timedOut?'GIT_TIMEOUT':'GIT_PUSH_REJECTED')};
    }
    {const f2=nextFault(c);if(f2==='error_created')return unknown();if(f2==='hang_created')return new Promise(()=>{});}
    return {outcome:'DELIVERED',record_ref:b.new_sha,claims:{on_ref:true,new_sha:b.new_sha}};
  }finally{await delRef(c,dBase);await delRef(c,dNew);}
}
// verify (0.3.0-rc10.3): did new_sha land on the APPROVED target ref? The common layer hands over the resolved target in the receipt
// (rc.target_id = 'git-commits:<ref>', the one resolveTarget determined and the owner signed); on_ref is true only when that ref's tip
// EQUALS new_sha (local: rev-parse of the ref in the bare repo; https: ls-remote of the ref). Design: an exact tip match, not ancestry.
// Why: verify runs right after the push, and the approval binds one new_sha to one ref. Accepting "contained in any branch" or "an
// ancestor of the tip" would let a later or unrelated commit, or a push that went to another branch, read back as MATCH. A concurrent
// push by someone else between our push and this read gives a false MISMATCH; that fails closed (the attempt is listed for the
// owner), which is acceptable. No target in the receipt, or a target this config does not allow: on_ref false (MISMATCH), never true.
// found keeps its meaning (the commit exists on the counterparty), so "pushed, but not on the approved ref" is MISMATCH, not NOT_FOUND.
const targetRefOf=(rc,P)=>{const t=rc&&typeof rc.target_id==='string'&&rc.target_id.startsWith('git-commits:')?rc.target_id.slice('git-commits:'.length):null;
  return t&&refNameOk(t)&&refAllowed(P,t).push?t:null;};
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c||c.err)return {reachable:false,found:false,observed:{}};
  if(!rc||typeof rc.record_ref!=='string'||!SHA_RE.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  const s=rc.record_ref;const tr=targetRefOf(rc,c.P);
  if(!c.https){
    const G=(args)=>runA(GIT(['--git-dir='+c.bare,...args]),{timeoutMs:c.stepMs});
    const t=await G(['cat-file','-t',s]);if(t.out!=='commit')return {reachable:true,found:false,observed:{}};
    let on=false;if(tr){const tp=await G(['rev-parse','--verify','--quiet',tr+'^{commit}']);on=tp.ok===true&&tp.out===s;}
    return {reachable:true,found:true,observed:{on_ref:on,new_sha:s}};}
  if(!(await ensureWork(c)))return {reachable:false,found:false,observed:{}};
  const ls=await netA(c,['ls-remote',c.url,'refs/heads/*'],c.stepMs);if(!ls.ok)return {reachable:false,found:false,observed:{}};
  const tips=ls.out.split('\n').map((l)=>/^([0-9a-f]{40,64})\t(refs\/heads\/\S+)$/.exec(l)).filter(Boolean).map((m)=>({sha:m[1],ref:m[2]}));
  if(tr&&tips.some((t)=>t.ref===tr&&t.sha===s))return {reachable:true,found:true,observed:{on_ref:true,new_sha:s}};
  // not the target's tip: only whether the commit exists on the remote is still asked (found), on_ref stays false
  if(tips.some((t)=>t.sha===s))return {reachable:true,found:true,observed:{on_ref:false,new_sha:s}};
  const mine=[];const tag='refs/broker/v-'+sha(s+':'+randomBytes(8).toString('hex')).slice(0,16);
  try{let i=0;for(const t of tips.filter((x)=>refAllowed(c.P,x.ref).push).slice(0,16)){const dst=tag+'-'+(i++);const f=await netA(c,['-c','gc.auto=0','fetch','-q','--no-tags',c.url,'+'+t.ref+':'+dst],c.stepMs,c.work);if(f.ok)mine.push(dst);}
    const has=(await gitA(c.work,['cat-file','-t',s])).out==='commit';if(!has)return {reachable:true,found:false,observed:{}};
    return {reachable:true,found:true,observed:{on_ref:false,new_sha:s}};}
  finally{for(const d of mine)await delRef(c,d);}
}
// policy helpers in one object, so the module keeps exactly the three operation functions (resolveTarget, execute, verify)
/** the effective time limits of the config in ms: {step_ms,total_ms} | {err:code} (the config of a ready Broker only) */
function timeouts(ctx){const c=conf(ctx);if(!c)return {err:'GIT_NOT_READY'};if(c.err)return {err:c.err};return {step_ms:c.stepMs,total_ms:c.totalMs};}
export const policy=Object.freeze({checkConfig,loggedPush,loggedRef,timeouts});
