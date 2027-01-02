// Shared git plumbing for the Broker's git actuators that push existing commits (git-push-commits.mjs): clean-env git children,
// the async runner with a process-group kill (every git child runs asynchronously, so a slow remote never stalls the Broker's other requests), and the https transport with the token on fd 3 (the same rules as git-push.mjs: the
// token is opened O_NOFOLLOW, must be a 0600/0400 regular file owned by the Broker uid, and is never put in argv, a URL, the env, a
// config file, an answer or the journal; git-credential-fd.sh answers only for the allowed host and path).
import {spawn} from 'node:child_process';
import {lstatSync,openSync,closeSync,fstatSync,readSync,constants as FC} from 'node:fs';
import {isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {gitEnv} from './git-env.mjs';
export const GIT=(args)=>['/bin/sh',['-c','umask 077 && exec /usr/bin/git "$@"','git',...args]];
export const HELPER=fileURLToPath(new URL('./git-credential-fd.sh',import.meta.url));
const ENV_UNSAFE=(k)=>/^GIT_/.test(k)||k==='SSH_ASKPASS';
const HOST_OK=(h)=>typeof h==='string'&&/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/.test(h);
const REPO_OK=(r)=>typeof r==='string'&&/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/.test(r)&&!r.includes('..');
export const TOKENISH=/gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}/;
export const SHA_RE=/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const safeDecode=(s)=>{try{return decodeURIComponent(s);}catch{return s;}};
/** open the token file for ONE git call: {fd,tok} (the caller zeroes tok and closes fd) or {err:code} */
export function openTok(p){let fd;try{fd=openSync(p,FC.O_RDONLY|FC.O_NOFOLLOW|FC.O_NONBLOCK);}catch(e){return {err:e&&e.code==='ELOOP'?'GIT_TOKEN_PATH_BAD':'GIT_TOKEN_UNREADABLE'};}
  const bad=(code)=>{try{closeSync(fd);}catch{}return {err:code};};
  try{const st=fstatSync(fd);if(!st.isFile())return bad('GIT_TOKEN_PATH_BAD');const m=st.mode&0o777;
    if(st.uid!==process.getuid()||(m!==0o600&&m!==0o400))return bad('GIT_TOKEN_BAD_PERMS');
    if(st.size<8||st.size>1024)return bad('GIT_TOKEN_UNREADABLE');
    const b=Buffer.alloc(st.size);const n=readSync(fd,b,0,st.size,0);
    const ok=n===st.size&&/^[\x21-\x7e]{8,1023}\n?$/.test(b.toString('latin1'));
    if(!ok){b.fill(0);return bad('GIT_TOKEN_UNREADABLE');}
    return {fd,tok:b};}catch{return bad('GIT_TOKEN_UNREADABLE');}}
/** async runner: argv only, clean env, own process group (a timeout kills git and every child) */
export function runA(argv,{input,env,timeoutMs=5000,fd3,cwd}={}){return new Promise((resolve)=>{
  let child;try{child=spawn(argv[0],argv[1],{env:gitEnv(env),stdio:[input===undefined?'ignore':'pipe','pipe','ignore',...(fd3===undefined?[]:[fd3])],detached:true,cwd:cwd??'/'});}
  catch{return resolve({ok:false,timedOut:false,out:'',raw:Buffer.alloc(0)});}
  const chunks=[];let size=0,done=false,timedOut=false,t2=null;
  const fin=(ok)=>{if(done)return;done=true;clearTimeout(t);clearTimeout(t2);const raw=Buffer.concat(chunks);resolve({ok:ok&&!timedOut,timedOut,out:raw.toString('utf8').trim(),raw});};
  const t=setTimeout(()=>{timedOut=true;try{process.kill(-child.pid,'SIGKILL');}catch{try{child.kill('SIGKILL');}catch{}}t2=setTimeout(()=>fin(false),500);},Math.max(1,timeoutMs));
  child.stdout.on('data',(d)=>{size+=d.length;if(size<=16*1024*1024)chunks.push(d);});
  child.on('error',()=>fin(false));child.on('close',(code)=>fin(code===0));
  if(input!==undefined){child.stdin.on('error',()=>{});child.stdin.end(input);}
});}
/** a git child whose output is handed over as it arrives: onData(Buffer) returns false to stop early. {ok,timedOut,stopped} */
export function streamA(dir,args,{input,timeoutMs=5000,onData}){return new Promise((resolve)=>{
  const argv=GIT(['--git-dir='+dir,...args]);let child;
  try{child=spawn(argv[0],argv[1],{env:gitEnv(),stdio:[input===undefined?'ignore':'pipe','pipe','ignore'],detached:true,cwd:'/'});}
  catch{return resolve({ok:false,timedOut:false,stopped:false});}
  let done=false,timedOut=false,stopped=false,failed=false,t2=null;
  const kill=()=>{try{process.kill(-child.pid,'SIGKILL');}catch{try{child.kill('SIGKILL');}catch{}}t2??=setTimeout(()=>fin(false),500);};
  const fin=(ok)=>{if(done)return;done=true;clearTimeout(t);clearTimeout(t2);resolve({ok:ok&&!timedOut&&!stopped&&!failed,timedOut,stopped});};
  const t=setTimeout(()=>{timedOut=true;kill();},Math.max(1,timeoutMs));
  child.stdout.on('data',(d)=>{if(done||stopped||failed||timedOut)return;try{if(onData(d)===false){stopped=true;kill();}}catch{failed=true;kill();}});
  child.on('error',()=>fin(false));child.on('close',(code)=>fin(code===0));
  if(input!==undefined){child.stdin.on('error',()=>{});child.stdin.end(input);}
});}
/** one async local git call (clean env, own process group): {ok,timedOut,out,raw} */
export const gitA=(dir,args,o={})=>runA(GIT([...(dir?['--git-dir='+dir]:[]),...args]),{input:o.input,env:o.env,timeoutMs:o.timeoutMs??5000});
/** https remote config check (no network): {https:true,url,host,repo,tokenPath,ca} | {err:code}. Every refusal sends nothing. */
export function httpsRemote(c){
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
  return {https:true,url:r,host:c.allow_host,repo:c.allow_repo,tokenPath:c.token_path,ca};
}
// the per-call git options of a network call: inherited helpers cleared, then ONLY the Guard helper (host + path pinned)
export const CRED=(c)=>['-c','credential.helper=','-c',`credential.helper=${HELPER} --host=${c.host} --path=${c.repo}`,'-c','credential.useHttpPath=true',
  '-c','http.followRedirects=false','-c','core.askPass=',...(c.ca?['-c','http.sslCAInfo='+c.ca]:[])];
const NETENV={GIT_ALLOW_PROTOCOL:'https'};
/** one async network git call with the token on fd 3 (closed in the Broker right after spawn) */
export function netA(c,args,timeoutMs,dir){const t=openTok(c.tokenPath);if(t.err)return Promise.resolve({ok:false,timedOut:false,out:'',raw:Buffer.alloc(0),code:t.err});t.tok.fill(0);
  try{return runA(GIT([...(dir?['--git-dir='+dir]:[]),...CRED(c),...args]),{env:NETENV,timeoutMs,fd3:t.fd});}finally{try{closeSync(t.fd);}catch{}}}
/** the sha of ref in ls-remote output, or null */
export const lsParse=(out,ref)=>{for(const l of String(out??'').split('\n')){const m=/^([0-9a-f]{40,64})\t(.+)$/.exec(l);if(m&&m[2]===ref)return m[1];}return null;};
