// actuator: git.push to a LOCAL bare repository, fast-forward only. Runs inside the Broker; git runs with a clean env
// (no inherited variables, no system/global config, no prompts). Config: ctx.config or <Broker state dir>/actuator-config/git.push.json:
//   {bare:"/abs bare repo", work:"/abs Broker-owned git dir (created if absent)", refs:["refs/heads/..."], test_only?, test_fault_file?}
// The agent names a configured ref, a file path inside the tree and its content; the Broker makes ONE commit on top of the ref's
// current tip (old SHA) and pushes it without force. Binding: bare repo real path, ref, old SHA, path, content sha256.
// execute() checks the old SHA again right before the push; any other tip -> NOT_SENT TARGET_CHANGED (never a non-FF push).
// -F: execute() and verify() run git with an ASYNC spawn (own process group, SIGKILL of the whole group on timeout), so the Broker
// keeps answering other requests (pending, verify, health, ...) while a push runs. One overall deadline (20 s, under the engine's 25 s)
// covers all steps; a push that timed out or whose answer is lost is UNKNOWN unless the ref is read back as still the old tip.
// resolveTarget() runs its single git call (local `rev-parse`, or `ls-remote` in https mode) asynchronously as well, so resolving a
// target never stalls the Broker either.
// https mode (only when explicitly configured; otherwise exactly the file-only behaviour above). Config:
//   {remote:"https://<allow_host>/<allow_repo>", allow_host:"host[:port]", allow_repo:"owner/repo[.git]", token_path:"/abs 0600 file",
//    work, refs, test_only?, test_ca_file? (test_only: the loopback fake's throwaway CA)}
// The token is read ONLY by the Broker (open O_NOFOLLOW, fstat: regular file, owner = Broker uid, mode 0600/0400) and handed to
// git as an inherited fd (fd 3) for each network git call; git-credential-fd.sh (next to this file) answers `get` from fd 3 ONLY for
// protocol=https + the allowed host + the allowed path. Every network git call clears inherited helpers (-c credential.helper=)
// before adding that helper, disables redirects, askpass and prompts, and runs with GIT_ALLOW_PROTOCOL=https; every local call
// keeps GIT_ALLOW_PROTOCOL=file. The token is never put in argv, a URL, the env, the work repo config, an answer or the journal;
// refusals carry codes only (no path, URL, token or git message). Refused BEFORE anything is sent (no credential leaves):
//   GIT_ENV_UNSAFE (a GIT_* / SSH_ASKPASS variable in the Broker env), GIT_PROTOCOL_REFUSED (remote not https://),
//   GIT_TOKEN_IN_URL (userinfo or a token-like string or the token itself in the URL), GIT_HTTPS_NOT_ENABLED (allow_host /
//   allow_repo / token_path missing), GIT_REMOTE_NOT_ALLOWED (host / repo / URL not exactly the allowed one),
//   GIT_HELPER_MISSING, GIT_TOKEN_PATH_BAD / GIT_TOKEN_UNREADABLE / GIT_TOKEN_BAD_PERMS, TARGET_CHANGED (approved remote differs).
// Branch policy (both modes; git-ref-policy.mjs): optional logged_refs / protected_refs. Default logged_refs [] = every push takes the
// owner card. A malformed or overlapping policy refuses every push (GIT_REF_POLICY_BAD / PROTECTED_REF_IN_LOGGED_REFS) and the Broker
// refuses to start (policy.checkConfig). policy.loggedPush() tells the common layer whether a resolved plan may take the logged path; the common
// layer (src/actuate.mjs) adds the other conditions (pre-approving delegation, a Guard-host or logged-push caller, audit line written
// first). policy.loggedRef() answers the same question for a ref alone (no git, no token, no network), before resolveTarget.
// Force is never possible: the agent names a ref only (no refspec, a "+" or a force flag is GIT_FORCE_REFUSED), the commit is
// made on top of the approved old tip and pushed without --force, and the tip is re-checked right before the push.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {readFileSync,writeFileSync,lstatSync,realpathSync,existsSync,rmSync,openSync,closeSync,fstatSync,readSync,constants as FC} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {gitEnv} from './git-env.mjs';
import {parseRefPolicy,loggedRefMatch,refNameOk} from './git-ref-policy.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
// tool: its own name git_push. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
// target_from: the target id is 'git:' + args.ref, known from the args alone (no git, no network), so the Broker checks the signed
// target and the delegation scope BEFORE resolveTarget (whose https ls-remote uses the credential). resolveTarget's target_id must equal it.
// content_arg = the signed preview.text must equal args.content (checked from the args alone too); resolve_network = this
// resolveTarget may use the credential / network, so the Broker consumes the signed statement (write-ahead) BEFORE calling it.
export const meta=Object.freeze({op_kind:'git.push',reversible:false,widens_authority:false,target_ns:Object.freeze(['git:']),tool:'git_push',target_kind:'git_ref',exit:'EXIT-SEND-PARTNER',control:['ref'],destructive:false,
  target_from:Object.freeze({arg:'ref',prefix:'git:',content_arg:'content'}),resolve_network:true});
// GIT_ALLOW_PROTOCOL=file: git itself refuses every non-file transport (https, ssh, git, ext, ...) before connecting.
// the env of every git child comes from gitEnv() (git-env.mjs): an allowlist, nothing inherited from the Broker's process.env.
// the Broker runs with umask 0177 (directories without x): git runs under umask 077 (dirs 0700, files 0600), also its receive side
const GIT=(args)=>['/bin/sh',['-c','umask 077 && exec /usr/bin/git "$@"','git',...args]];
// the Guard credential helper (a Broker-side file, never configurable)
const HELPER=fileURLToPath(new URL('./git-credential-fd.sh',import.meta.url));
const ENV_UNSAFE=(k)=>/^GIT_/.test(k)||k==='SSH_ASKPASS';
const HOST_OK=(h)=>typeof h==='string'&&/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/.test(h);
const REPO_OK=(r)=>typeof r==='string'&&/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/.test(r)&&!r.includes('..');
const TOKENISH=/gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}/;
/** open the token file for ONE git call: {fd} (offset 0; the caller closes it right after spawn) or {err:code}. pread only. */
function openTok(p){let fd;try{fd=openSync(p,FC.O_RDONLY|FC.O_NOFOLLOW|FC.O_NONBLOCK);}catch(e){return {err:e&&e.code==='ELOOP'?'GIT_TOKEN_PATH_BAD':'GIT_TOKEN_UNREADABLE'};}
  const bad=(code)=>{try{closeSync(fd);}catch{}return {err:code};};
  try{const st=fstatSync(fd);if(!st.isFile())return bad('GIT_TOKEN_PATH_BAD');const m=st.mode&0o777;
    if(st.uid!==process.getuid()||(m!==0o600&&m!==0o400))return bad('GIT_TOKEN_BAD_PERMS');
    if(st.size<8||st.size>1024)return bad('GIT_TOKEN_UNREADABLE');
    const b=Buffer.alloc(st.size);const n=readSync(fd,b,0,st.size,0);
    const ok=n===st.size&&/^[\x21-\x7e]{8,1023}\n?$/.test(b.toString('latin1'));
    if(!ok){b.fill(0);return bad('GIT_TOKEN_UNREADABLE');}
    return {fd,tok:b};}catch{return bad('GIT_TOKEN_UNREADABLE');}}
// async runner: no shell string (argv only), clean env, own process group so a timeout kills git AND its hooks / receive-pack
function runA(argv,{input,env,timeoutMs=5000,fd3,cwd}={}){return new Promise((resolve)=>{
  let child;try{child=spawn(argv[0],argv[1],{env:gitEnv(env),stdio:[input===undefined?'ignore':'pipe','pipe','ignore',...(fd3===undefined?[]:[fd3])],detached:true,...(cwd?{cwd}:{})});}
  catch{return resolve({ok:false,timedOut:false,out:'',raw:Buffer.alloc(0)});}
  const chunks=[];let size=0,done=false,timedOut=false,t2=null;
  const fin=(ok)=>{if(done)return;done=true;clearTimeout(t);clearTimeout(t2);const raw=Buffer.concat(chunks);resolve({ok:ok&&!timedOut,timedOut,out:raw.toString('utf8').trim(),raw});};
  const t=setTimeout(()=>{timedOut=true;try{process.kill(-child.pid,'SIGKILL');}catch{try{child.kill('SIGKILL');}catch{}}t2=setTimeout(()=>fin(false),500);},Math.max(1,timeoutMs));
  child.stdout.on('data',(d)=>{size+=d.length;if(size<=8*1024*1024)chunks.push(d);});
  child.on('error',()=>fin(false));child.on('close',(code)=>fin(code===0));
  if(input!==undefined){child.stdin.on('error',()=>{});child.stdin.end(input);}
});}
/** the raw git.push config object (inline ctx.config, else <cwd>/actuator-config/git.push.json) or null */
function rawConf(ctx){let c=ctx&&ctx.config&&(typeof ctx.config.bare==='string'||ctx.config.remote!==undefined)?ctx.config:null;
  if(!c){c=actuatorConfig('git.push',null);if(!c)return null;}
  return c&&typeof c==='object'&&!Array.isArray(c)?c:null;}
function conf(ctx){const c=rawConf(ctx);if(!c)return null;
  const pol=parseRefPolicy(c);if(!pol.ok)return {err:pol.code};
  const r=c.remote!==undefined?httpsConf(c):localConf(c);
  return r&&!r.err?{...r,policy:pol}:r;}
/** startup check of the branch policy (no git, no token, no network): {ok:true} | {ok:false,code}. No config at all is fine. */
function checkConfig(ctx){const c=rawConf(ctx);if(!c)return {ok:true};const p=parseRefPolicy(c);return p.ok?{ok:true}:{ok:false,code:p.code};}
function localConf(c){
  if(typeof c.bare!=='string'||!isAbsolute(c.bare)||typeof c.work!=='string'||!isAbsolute(c.work)||!Array.isArray(c.refs))return null;
  let real;try{real=realpathSync(c.bare);if(!lstatSync(real).isDirectory())return null;}catch{return null;}
  return {bare:real,...common(c)};}
function common(c){return {work:c.work,refs:new Set(c.refs.filter((r)=>/^refs\/heads\/[A-Za-z0-9._\/-]{1,100}$/.test(r)&&!r.includes('..'))),fault:c.test_only===true&&typeof c.test_fault_file==='string'?c.test_fault_file:null,
    stepMs:c.test_only===true&&Number.isInteger(c.test_git_timeout_ms)&&c.test_git_timeout_ms>=50&&c.test_git_timeout_ms<=60000?c.test_git_timeout_ms:5000,
    totalMs:c.test_only===true&&Number.isInteger(c.test_total_ms)&&c.test_total_ms>=100&&c.test_total_ms<=60000?c.test_total_ms:20000};}
// https mode config, or {err:code}. Every check runs before any network git call, so a refusal sends nothing.
function httpsConf(c){
  if(typeof c.work!=='string'||!isAbsolute(c.work)||!Array.isArray(c.refs)||c.bare!==undefined)return null;
  if(Object.keys(process.env).some(ENV_UNSAFE))return {err:'GIT_ENV_UNSAFE'};
  const r=c.remote;if(typeof r!=='string'||r.length>400||!r.startsWith('https://'))return {err:'GIT_PROTOCOL_REFUSED'};
  let u;try{u=new URL(r);}catch{return {err:'GIT_REMOTE_NOT_ALLOWED'};}
  if(u.protocol!=='https:')return {err:'GIT_PROTOCOL_REFUSED'};
  if(u.username||u.password||r.slice(8).split('/')[0].includes('@')||TOKENISH.test(r)||TOKENISH.test(safeDecode(r)))return {err:'GIT_TOKEN_IN_URL'};
  if(typeof c.allow_host!=='string'||typeof c.allow_repo!=='string'||typeof c.token_path!=='string')return {err:'GIT_HTTPS_NOT_ENABLED'};
  let hs;try{hs=lstatSync(HELPER);}catch{return {err:'GIT_HELPER_MISSING'};}
  if(!hs.isFile()||(hs.uid!==process.getuid()&&hs.uid!==0)||(hs.mode&0o022)||!(hs.mode&0o100)||!/^\/[A-Za-z0-9._\/-]+$/.test(HELPER))return {err:'GIT_HELPER_MISSING'};
  if(!isAbsolute(c.token_path))return {err:'GIT_TOKEN_PATH_BAD'};
  const t=openTok(c.token_path);if(t.err)return {err:t.err};
  const tok=t.tok.toString('latin1').replace(/\n$/,'');t.tok.fill(0);try{closeSync(t.fd);}catch{}
  if(r.includes(tok)||safeDecode(r).includes(tok))return {err:'GIT_TOKEN_IN_URL'};
  if(!HOST_OK(c.allow_host)||!REPO_OK(c.allow_repo)||r!==`https://${c.allow_host}/${c.allow_repo}`||u.host!==c.allow_host||u.pathname!=='/'+c.allow_repo||u.search||u.hash)return {err:'GIT_REMOTE_NOT_ALLOWED'};
  const ca=c.test_only===true&&typeof c.test_ca_file==='string'&&isAbsolute(c.test_ca_file)&&/^\/[A-Za-z0-9._\/-]+$/.test(c.test_ca_file)?c.test_ca_file:null;
  return {https:true,url:r,host:c.allow_host,repo:c.allow_repo,tokenPath:c.token_path,ca,...common(c)};}
const safeDecode=(s)=>{try{return decodeURIComponent(s);}catch{return s;}};
// the per-call git options of a network call: inherited helpers cleared, then ONLY the Guard helper (host + path pinned)
const CRED=(c)=>['-c','credential.helper=','-c',`credential.helper=${HELPER} --host=${c.host} --path=${c.repo}`,'-c','credential.useHttpPath=true',
  '-c','http.followRedirects=false','-c','core.askPass=',...(c.ca?['-c','http.sslCAInfo='+c.ca]:[])];
const NETENV={GIT_ALLOW_PROTOCOL:'https'};
/** one async network git call with the token on fd 3 (the fd is closed in the Broker right after spawn) */
function netA(c,args,timeoutMs,dir){const t=openTok(c.tokenPath);if(t.err)return Promise.resolve({ok:false,timedOut:false,out:'',raw:Buffer.alloc(0),code:t.err});t.tok.fill(0);
  try{return runA(GIT([...(dir?['--git-dir='+dir]:[]),...CRED(c),...args]),{env:NETENV,timeoutMs,fd3:t.fd,cwd:'/'});}finally{try{closeSync(t.fd);}catch{}}}
const lsParse=(out,ref)=>{for(const l of String(out??'').split('\n')){const m=/^([0-9a-f]{40,64})\t(.+)$/.exec(l);if(m&&m[2]===ref)return m[1];}return null;};
/** the remote tip over https: sha | null (no such ref) | {err} (async: the Broker keeps answering while the remote is slow) */
async function tipHttps(c,ref){const r=await netA(c,['ls-remote',c.url,ref],5000);if(!r.ok)return {err:r.code??(r.timedOut?'GIT_TIMEOUT':'GIT_REMOTE_FAILED')};return lsParse(r.out,ref);}
const PATH_OK=(p)=>typeof p==='string'&&p.length<=200&&!p.startsWith('/')&&p.split('/').every((s)=>s&&s!=='.'&&s!=='..'&&!s.startsWith('.')&&/^[A-Za-z0-9._-]+$/.test(s));
const tip=async(c,ref)=>{const r=await runA(GIT(['--git-dir='+c.bare,'rev-parse','--verify','--quiet',ref+'^{commit}']),{timeoutMs:5000,cwd:'/'});return r.ok&&/^[0-9a-f]{40,64}$/.test(r.out)?r.out:null;};
function nextFault(c){if(!c.fault)return null;try{const a=JSON.parse(readFileSync(c.fault,'utf8'));const b=a.shift()??null;writeFileSync(c.fault,JSON.stringify(a),{mode:0o600});return b;}catch{return null;}}
export async function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};if(c.err)return {ok:false,code:c.err};const a=req.args&&typeof req.args==='object'?req.args:{};
  // force is never accepted: a force flag of any value but false, or a "+" in the ref (refspec form), is refused before anything else
  if((a.force!==undefined&&a.force!==false)||(typeof a.ref==='string'&&a.ref.includes('+')))return {ok:false,code:'GIT_FORCE_REFUSED'};
  // only ref, path and content: any other argument (force_with_lease, a misspelt key, ...) is refused, never ignored
  if(Array.isArray(req.args)||Object.keys(a).some((k)=>!['ref','path','content'].includes(k)))return {ok:false,code:'GIT_ARGS_BAD'};
  if(typeof a.ref!=='string'||!refNameOk(a.ref)||!c.refs.has(a.ref))return {ok:false,code:'GIT_UNKNOWN_REF'};if(!PATH_OK(a.path))return {ok:false,code:'GIT_PATH_BAD'};
  const content=typeof a.content==='string'?a.content:'';if(Buffer.byteLength(content)>256*1024)return {ok:false,code:'GIT_TOO_LARGE'};
  let old;if(c.https){const t=await tipHttps(c,a.ref);if(t&&t.err)return {ok:false,code:t.err};old=t;}else old=await tip(c,a.ref);if(!old)return {ok:false,code:'GIT_REF_MISSING'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'git:'+a.ref,facts:{chars:[...content].length,bytes:Buffer.byteLength(content)},body:{content,ref:a.ref,path:a.path},
    body_digest:sha(JSON.stringify(['push',a.ref,a.path,sha(content)])),deny_key:sha(JSON.stringify([a.ref,a.path,content.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:c.https?{remote:c.url,ref:a.ref,old_sha:old,path:a.path,content_sha256:sha(content)}:{bare:c.bare,ref:a.ref,old_sha:old,path:a.path,content_sha256:sha(content)}}};}
/**
 * May this resolved plan run WITHOUT an owner card (the logged path)? Only when the configured branch policy is valid, the plan's ref
 * is a configured ref, matches logged_refs and is neither hard-protected nor in protected_refs, and the plan is the usual
 * fast-forward shape (old tip + one file). Answers what the common layer writes on its git-push-logged audit line (no content).
 * @returns {{ok:true,ref:string,commit:string,path:string,content_sha256:string,pattern:string}|{ok:false,code:string}}
 */
function loggedPush(plan,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};if(c.err)return {ok:false,code:c.err};
  const b=plan&&plan.bind&&typeof plan.bind==='object'?plan.bind:null;
  if(!b||typeof b.ref!=='string'||plan.target_id!=='git:'+b.ref||!c.refs.has(b.ref)||typeof b.old_sha!=='string'||!/^[0-9a-f]{40,64}$/.test(b.old_sha)||
    !PATH_OK(b.path)||typeof b.content_sha256!=='string'||!/^[0-9a-f]{64}$/.test(b.content_sha256))return {ok:false,code:'GIT_PLAN_BAD'};
  if(c.https?b.remote!==c.url:b.remote!==undefined)return {ok:false,code:'TARGET_CHANGED'};
  const m=loggedRefMatch(b.ref,c.policy);if(!m.ok)return {ok:false,code:m.code};
  return {ok:true,ref:b.ref,commit:b.old_sha,path:b.path,content_sha256:b.content_sha256,pattern:m.pattern};}
/** may this ref take the logged path at all (policy file only: configured ref, logged_refs, not protected)? {ok:true,pattern}|{ok:false,code} */
function loggedRef(ref,ctx){const c=rawConf(ctx);if(!c)return {ok:false,code:'GIT_NOT_READY'};const p=parseRefPolicy(c);if(!p.ok)return {ok:false,code:p.code};
  if(typeof ref!=='string'||!Array.isArray(c.refs)||!c.refs.includes(ref))return {ok:false,code:'GIT_UNKNOWN_REF'};
  return loggedRefMatch(ref,p);}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'GIT_NOT_READY'});const b=plan.bind;
  const no=(code)=>unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code});
  if(c.err)return no(c.err);
  // the approved remote must be the configured one (a plan approved for another remote, or for the other mode, sends nothing)
  if(c.https?b.remote!==c.url:b.remote!==undefined)return no('TARGET_CHANGED');
  const unknown=()=>({outcome:'UNKNOWN',record_ref:null,claims:{},code:'GIT_PUSH_ANSWER_LOST'});
  const deadline=Date.now()+c.totalMs;
  // each step gets min(step limit, what is left of the overall deadline); no time left -> that step fails as timed out
  const G=(dir,args,o={})=>runA(GIT(['--git-dir='+dir,...args]),{...o,timeoutMs:Math.min(c.stepMs,deadline-Date.now())});
  const left=()=>Math.min(c.stepMs,deadline-Date.now());
  const tipA=async(ref)=>{if(c.https){const r=await netA(c,['ls-remote',c.url,ref],left());return r.ok?lsParse(r.out,ref):null;}
    const r=await G(c.bare,['rev-parse','--verify','--quiet',ref+'^{commit}']);return r.ok&&/^[0-9a-f]{40,64}$/.test(r.out)?r.out:null;};
  if(!existsSync(c.work)){const r=await runA(GIT(['init','-q','--bare',c.work]),{timeoutMs:Math.min(c.stepMs,deadline-Date.now())});if(!r.ok)return no(r.timedOut?'GIT_TIMEOUT':'GIT_WORK_FAILED');}
  const base='refs/broker/b-'+key.slice(0,16);   // per attempt: two attempts in flight never share a work ref
  const idx=join(c.work,'index-'+key.slice(0,16));const IE={env:{GIT_INDEX_FILE:idx}};
  try{
    const f=c.https?await netA(c,['fetch','-q','--no-tags',c.url,`+${b.ref}:${base}`],left(),c.work):await G(c.work,['fetch','-q','--no-tags',c.bare,`+${b.ref}:${base}`]);
    if(!f.ok)return no(f.code??(f.timedOut?'GIT_TIMEOUT':'GIT_FETCH_FAILED'));
    const bb=await G(c.work,['rev-parse',base]);if(bb.timedOut)return no('GIT_TIMEOUT');if(bb.out!==b.old_sha)return no('TARGET_CHANGED');
    const blob=await G(c.work,['hash-object','-w','--stdin'],{input:Buffer.from(plan.body.content,'utf8')});const bs=String(blob.raw??'').trim();
    if(!blob.ok||!/^[0-9a-f]{40,64}$/.test(bs))return no(blob.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED');
    const rt=await G(c.work,['read-tree',b.old_sha],IE);if(!rt.ok)return no(rt.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED');
    const ui=await G(c.work,['update-index','--add','--cacheinfo',`100644,${bs},${b.path}`],IE);if(!ui.ok)return no(ui.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED');
    const tree=await G(c.work,['write-tree'],IE);if(!tree.ok)return no(tree.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED');
    const when=`${Math.floor(Date.now()/1000)} +0000`;
    const cm=await G(c.work,['commit-tree',tree.out,'-p',b.old_sha,'-m',`broker attempt ${key}`],{env:{GIT_AUTHOR_DATE:when,GIT_COMMITTER_DATE:when}});if(!cm.ok)return no(cm.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED');
    // last check before the push (TOCTOU): the ref must still be the tip the owner approved; an unreadable tip is not "unchanged"
    const now0=await tipA(b.ref);if(now0!==b.old_sha)return no(now0===null&&Date.now()>=deadline?'GIT_TIMEOUT':'TARGET_CHANGED');
    if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push: nothing was sent
    const p=c.https?await netA(c,['push','-q','--porcelain',c.url,`${cm.out}:${b.ref}`],left(),c.work)
      :await G(c.work,['push','-q','--porcelain',c.bare,`${cm.out}:${b.ref}`]);   // no force: a non fast-forward is refused by git
    if(!p.ok&&p.code)return no(p.code);   // the token file failed its checks: git never started, nothing was sent
    if(!p.ok){
      // fail closed: read the ref back with a fresh budget. Ours is on it -> UNKNOWN (answer lost). Still the old tip -> nothing went out.
      // Unreadable, or another tip after a TIMEOUT -> UNKNOWN (the killed push may have landed).
      let t;if(c.https){const after=await netA(c,['ls-remote',c.url,b.ref],c.stepMs);t=after.ok?lsParse(after.out,b.ref):null;}
      else{const after=await runA(GIT(['--git-dir='+c.bare,'rev-parse','--verify','--quiet',b.ref+'^{commit}']),{timeoutMs:c.stepMs});
        t=after.ok&&/^[0-9a-f]{40,64}$/.test(after.out)?after.out:null;}
      if(t===cm.out)return unknown();
      if(t===null)return unknown();
      if(p.timedOut&&t!==b.old_sha)return unknown();
      return {...no(p.timedOut?'GIT_TIMEOUT':'GIT_PUSH_REJECTED')};
    }
    {const f2=nextFault(c);if(f2==='error_created')return unknown();if(f2==='hang_created')return new Promise(()=>{});}
    return {outcome:'DELIVERED',record_ref:cm.out,claims:{on_ref:true,content_sha256:b.content_sha256}};}
  finally{try{rmSync(idx,{force:true});}catch{}try{await runA(GIT(['--git-dir='+c.work,'update-ref','-d',base]),{timeoutMs:2000});}catch{}}}
// verify (0.3.0-rc10.3): did the Broker's commit (record_ref) land on the APPROVED target ref? The common layer hands over the resolved
// target in the receipt (rc.target_id = 'git:<ref>', the one resolveTarget determined and the owner signed); on_ref is true only when
// that ref's tip EQUALS record_ref (local: rev-parse in the bare repo; https: the fetched copy of that ref). Design: an exact tip match,
// not ancestry. Why: verify runs right after the push, and the approval binds one commit to one ref; "an ancestor of any configured
// ref" would let a later or unrelated commit, or a push to another configured ref, read back as MATCH. A concurrent push by someone
// else between our push and this read gives a false MISMATCH; that fails closed (listed for the owner), which is acceptable. No target
// in the receipt, or a ref this config does not list: on_ref false (MISMATCH), never true.
const targetRefOf=(rc,refs)=>{const t=rc&&typeof rc.target_id==='string'&&rc.target_id.startsWith('git:')?rc.target_id.slice(4):null;return t&&refNameOk(t)&&refs.has(t)?t:null;};
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c||c.err)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!/^[0-9a-f]{40,64}$/.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  if(c.https)return verifyHttps(rc,c);
  const G=(args,o)=>runA(GIT(['--git-dir='+c.bare,...args]),{timeoutMs:c.stepMs,...o});
  const t=await G(['cat-file','-t',rc.record_ref]);if(t.out!=='commit')return {reachable:true,found:false,observed:{}};
  const msg=(await G(['log','-1','--format=%B',rc.record_ref])).out;const m=/^broker attempt [0-9a-f]+$/.test(msg);
  const files=(await G(['diff-tree','--no-commit-id','--name-only','-r',rc.record_ref])).out.split('\n').filter(Boolean);
  if(!m||files.length!==1)return {reachable:true,found:false,observed:{}};
  const blob=await G(['cat-file','blob',`${rc.record_ref}:${files[0]}`]);
  const tr=targetRefOf(rc,c.refs);let on=false;if(tr){const tp=await G(['rev-parse','--verify','--quiet',tr+'^{commit}']);on=tp.ok===true&&tp.out===rc.record_ref;}
  return {reachable:true,found:true,observed:{on_ref:on,content_sha256:blob.ok?sha(blob.raw):null}};}
// verify over https: fetch each configured ref into per-call refs of the Broker work repo, then the same checks locally
async function verifyHttps(rc,c){if(!existsSync(c.work))return {reachable:false,found:false,observed:{}};
  const G=(args,o)=>runA(GIT(['--git-dir='+c.work,...args]),{timeoutMs:c.stepMs,...o});
  const tag='refs/broker/v-'+sha(rc.record_ref+':'+Date.now()+':'+Math.random()).slice(0,16);const mine=[];
  const tr=targetRefOf(rc,c.refs);let trDst=null;
  try{let i=0;for(const ref of c.refs){const dst=`${tag}-${i++}`;const f=await netA(c,['fetch','-q','--no-tags',c.url,`+${ref}:${dst}`],c.stepMs,c.work);
      if(!f.ok)return {reachable:false,found:false,observed:{}};mine.push(dst);if(ref===tr)trDst=dst;}
    const t=await G(['cat-file','-t',rc.record_ref]);if(t.out!=='commit')return {reachable:true,found:false,observed:{}};
    const msg=(await G(['log','-1','--format=%B',rc.record_ref])).out;const m=/^broker attempt [0-9a-f]+$/.test(msg);
    const files=(await G(['diff-tree','--no-commit-id','--name-only','-r',rc.record_ref])).out.split('\n').filter(Boolean);
    if(!m||files.length!==1)return {reachable:true,found:false,observed:{}};
    const blob=await G(['cat-file','blob',`${rc.record_ref}:${files[0]}`]);
    let on=false;if(trDst){const tp=await G(['rev-parse','--verify','--quiet',trDst+'^{commit}']);on=tp.ok===true&&tp.out===rc.record_ref;}   // the fetched copy of the target's tip only
    return {reachable:true,found:true,observed:{on_ref:on,content_sha256:blob.ok?sha(blob.raw):null}};}
  finally{for(const dst of mine){try{await G(['update-ref','-d',dst],{timeoutMs:2000});}catch{}}}}
// Branch-policy helpers, grouped in one object so the module keeps exactly the three operation functions (resolveTarget, execute, verify).
export const policy=Object.freeze({checkConfig,loggedPush,loggedRef});
