// Tier 2 anchor sink: an anchor repository (git). Each confirmed anchor body is one line appended to <journal>.jsonl on one branch
// (default refs/heads/anchors) of a dedicated, private repository, as a new commit on top of the remote tip, pushed WITHOUT force and
// read back (ls-remote must show exactly the new commit). Lines are hash-linked: {v,n,prev,journal,seq,last_mac,body_sha256,body,at},
// prev = sha256 of the previous line (64 zeros for the first). Fail closed (nothing runs) when:
//   the remote cannot be reached, a call times out, the push is refused or the read-back differs   ANCHOR_EXTERNAL_UNAVAILABLE / _TIMEOUT
//   the remote branch went back or elsewhere: it no longer contains the last commit this sink pushed, or vanished   ANCHOR_ROLLBACK_DETECTED / ANCHOR_FORK
//   a lower seq than the last line                                                                     ANCHOR_SEQ_REGRESSION
//   another last_mac or body at the seq of the last line, or a broken line chain                       ANCHOR_FORK / ANCHOR_BODY_BAD
// Transport: a local bare repository (bare: "/abs/path.git"), or HTTPS through the same hardened path as the git actuators
// (src/actuators/git-common.mjs: token on fd 3 through the pinned credential helper, never in argv, a URL, the env, config or an answer;
// redirects off; asynchronous children in their own process group with bounded timeouts). The remote should refuse force pushes and
// branch deletion (a repository rule); this sink never asks for either.
// The Broker-side cache "work" is a bare repository this sink creates; refs/guard-anchor/last records the last commit pushed.
import {lstatSync,existsSync} from 'node:fs';
import {isAbsolute,normalize} from 'node:path';
import {createHash} from 'node:crypto';
import {gitA,netA,httpsRemote,lsParse,SHA_RE} from '../actuators/git-common.mjs';
import {SINK_CODES,bodyOk,bodySha256} from './sink.mjs';
const ZERO='0'.repeat(64);
const HEX64=/^[0-9a-f]{64}$/;
const BRANCH_RE=/^refs\/heads\/[A-Za-z0-9][A-Za-z0-9._\/-]{0,99}$/;
const JOURNAL_RE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const LAST='refs/guard-anchor/last',REMOTE='refs/guard-anchor/remote';
const KEYS=['sink','seq','last_mac','body_sha256','commit','line_sha256','n'].sort().join(',');
const fail=(code)=>Object.assign(Error(code),{code});
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const absNorm=(p)=>typeof p==='string'&&isAbsolute(p)&&normalize(p)===p&&/^\/[A-Za-z0-9._\/-]+$/.test(p);
/** parse and check an anchor file: {ok:true,rows,lastHash} | {ok:false,code} (rows: the parsed lines in order) */
export function parseAnchorFile(text,journal){
  const lines=String(text??'').split('\n');if(lines.at(-1)==='')lines.pop();
  let prev=ZERO;const rows=[];
  for(const ln of lines){let o;try{o=JSON.parse(ln);}catch{return {ok:false,code:SINK_CODES.BODY};}
    if(!o||typeof o!=='object'||Array.isArray(o)||o.v!==1||o.n!==rows.length+1||o.prev!==prev||o.journal!==journal||!bodyOk(o.body)||o.body.journal!==journal||
      o.seq!==o.body.seq||o.last_mac!==o.body.last_mac||o.body_sha256!==bodySha256(o.body))return {ok:false,code:SINK_CODES.BODY};
    if(rows.length&&o.seq<=rows.at(-1).seq)return {ok:false,code:SINK_CODES.FORK};
    rows.push(o);prev=sha(ln);}
  return {ok:true,rows,lastHash:prev};
}
const lineOf=(n,prev,body)=>JSON.stringify({v:1,n,prev,journal:body.journal,seq:body.seq,last_mac:body.last_mac,body_sha256:bodySha256(body),body,at:new Date().toISOString()});
/**
 * @param {{id?:string, work:string, branch?:string, bare?:string, remote?:string, allow_host?:string, allow_repo?:string, token_path?:string,
 *          test_only?:boolean, test_ca_file?:string, step_timeout_ms?:number}} cfg
 */
export function createGitAnchorSink(cfg){
  if(!cfg||typeof cfg!=='object'||Array.isArray(cfg))throw fail(SINK_CODES.BAD);
  const id=cfg.id??'git-anchor',branch=cfg.branch??'refs/heads/anchors',step=cfg.step_timeout_ms??30000;
  if(typeof id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(id)||typeof branch!=='string'||!BRANCH_RE.test(branch)||branch.includes('..')||!absNorm(cfg.work)||
    !Number.isInteger(step)||step<1000||step>60000||((cfg.bare===undefined)===(cfg.remote===undefined)))throw fail(SINK_CODES.BAD);
  const work=cfg.work;let T;
  if(cfg.bare!==undefined){if(!absNorm(cfg.bare))throw fail(SINK_CODES.BAD);const bare=cfg.bare;
    T={transport:'local',ls:()=>gitA(null,['ls-remote',bare,branch],{timeoutMs:step}),
      fetch:()=>gitA(work,['fetch','--no-tags','--quiet',bare,'+'+branch+':'+REMOTE],{timeoutMs:step}),
      push:(c)=>gitA(work,['push','--quiet','--no-verify',bare,c+':'+branch],{timeoutMs:step})};}
  else{const h=httpsRemote(cfg);if(h.err)throw fail(h.err);
    T={transport:'https',ls:()=>netA(h,['ls-remote',h.url,branch],step),
      fetch:()=>netA(h,['fetch','--no-tags','--quiet',h.url,'+'+branch+':'+REMOTE],step,work),
      push:(c)=>netA(h,['push','--quiet','--no-verify',h.url,c+':'+branch],step,work)};}
  const net=(r)=>({ok:false,code:r&&r.timedOut?SINK_CODES.TIMEOUT:SINK_CODES.UNAVAILABLE});
  const g=(args,o)=>gitA(work,args,{timeoutMs:step,...o});
  async function ensure(){
    if(existsSync(work)){const l=lstatSync(work);if(!l.isDirectory()||l.isSymbolicLink()||l.uid!==process.getuid()||(l.mode&0o022))return false;return true;}
    const r=await gitA(null,['init','--quiet','--bare',work],{timeoutMs:step});return r.ok;}
  const refOf=async(ref)=>{const r=await g(['rev-parse','--verify','--quiet',ref+'^{commit}']);return r.ok&&SHA_RE.test(r.out)?r.out:null;};
  /** the remote tip, fetched and checked against the last commit this sink pushed: {ok:true,tip,last} | {ok:false,code} */
  async function remoteState(){
    if(!(await ensure()))return {ok:false,code:SINK_CODES.UNAVAILABLE};
    const ls=await T.ls();if(!ls.ok)return net(ls);
    const tip=lsParse(ls.out,branch);const last=await refOf(LAST);
    if(!tip){if(last)return {ok:false,code:SINK_CODES.ROLLBACK};return {ok:true,tip:null,last:null};}
    const f=await T.fetch();if(!f.ok)return net(f);
    if((await refOf(REMOTE))!==tip)return {ok:false,code:SINK_CODES.UNAVAILABLE};
    if(last&&last!==tip){const a=await g(['merge-base','--is-ancestor',last,tip]);if(!a.ok)return {ok:false,code:a.timedOut?SINK_CODES.TIMEOUT:SINK_CODES.ROLLBACK};}
    return {ok:true,tip,last};}
  async function fileAt(tip,journal){if(!tip)return {ok:true,text:''};
    const e=await g(['cat-file','-e',tip+':'+journal+'.jsonl']);if(!e.ok)return {ok:true,text:''};
    const r=await g(['cat-file','blob',tip+':'+journal+'.jsonl']);return r.ok?{ok:true,text:r.raw.toString('utf8')}:{ok:false,code:SINK_CODES.UNAVAILABLE};}
  let chain=Promise.resolve();const serial=(fn)=>{const p=chain.then(fn,fn);chain=p.then(()=>{},()=>{});return p;};
  const receiptOf=(row,commit,lineSha)=>({sink:id,seq:row.seq,last_mac:row.last_mac,body_sha256:row.body_sha256,commit,line_sha256:lineSha,n:row.n});
  async function publish(body){
    if(!bodyOk(body)||!JOURNAL_RE.test(body.journal))return {ok:false,code:SINK_CODES.BODY};
    const S=await remoteState();if(!S.ok)return S;
    const F=await fileAt(S.tip,body.journal);if(!F.ok)return F;
    const P=parseAnchorFile(F.text,body.journal);if(!P.ok)return P;
    const last=P.rows.at(-1);
    if(last){if(body.seq<last.seq)return {ok:false,code:SINK_CODES.REGRESSION};
      if(body.seq===last.seq){if(body.last_mac!==last.last_mac||bodySha256(body)!==last.body_sha256)return {ok:false,code:SINK_CODES.FORK};
        const lines=F.text.split('\n').filter(Boolean);await g(['update-ref',LAST,S.tip]);return {ok:true,receipt:receiptOf(last,S.tip,sha(lines.at(-1)))};}}
    const line=lineOf(P.rows.length+1,P.lastHash,body);const text=F.text+(F.text&&!F.text.endsWith('\n')?'\n':'')+line+'\n';
    const name=body.journal+'.jsonl';
    const blob=await g(['hash-object','-w','--stdin'],{input:text});if(!blob.ok||!SHA_RE.test(blob.out))return {ok:false,code:SINK_CODES.UNAVAILABLE};
    let entries=[];if(S.tip){const lt=await g(['ls-tree',S.tip]);if(!lt.ok)return {ok:false,code:SINK_CODES.UNAVAILABLE};entries=lt.out.split('\n').filter(Boolean).filter((l)=>l.split('\t')[1]!==name);}
    entries.push('100644 blob '+blob.out+'\t'+name);
    const tree=await g(['mktree'],{input:entries.join('\n')+'\n'});if(!tree.ok||!SHA_RE.test(tree.out))return {ok:false,code:SINK_CODES.UNAVAILABLE};
    const ct=await g(['commit-tree',tree.out,...(S.tip?['-p',S.tip]:[]),'-m','anchor '+body.journal+' seq '+body.seq]);if(!ct.ok||!SHA_RE.test(ct.out))return {ok:false,code:SINK_CODES.UNAVAILABLE};
    const ps=await T.push(ct.out);if(!ps.ok)return net(ps);
    const rb=await T.ls();if(!rb.ok)return net(rb);
    if(lsParse(rb.out,branch)!==ct.out)return {ok:false,code:SINK_CODES.FORK};   // read back: the remote must show exactly this commit
    await g(['update-ref',LAST,ct.out]);
    return {ok:true,receipt:receiptOf({seq:body.seq,last_mac:body.last_mac,body_sha256:bodySha256(body),n:P.rows.length+1},ct.out,sha(line))};}
  async function latest(journal){
    if(typeof journal!=='string'||!JOURNAL_RE.test(journal))return {ok:false,code:SINK_CODES.BODY};
    const S=await remoteState();if(!S.ok)return S;const F=await fileAt(S.tip,journal);if(!F.ok)return F;
    const P=parseAnchorFile(F.text,journal);if(!P.ok)return P;const last=P.rows.at(-1);return {ok:true,body:last?last.body:null};}
  return Object.freeze({id,tier:2,kind:'git',
    publish:(b)=>serial(()=>publish(b)),latest:(j)=>serial(()=>latest(j)),
    stamp:()=>serial(async()=>{const ls=await T.ls();if(!ls.ok)return net(ls);return {ok:true,stamp:lsParse(ls.out,branch)??'none'};}),
    health:()=>serial(async()=>{const S=await remoteState();return S.ok?{ok:true}:{ok:false,code:S.code};}),
    checkReceipt(rc){return !!rc&&Object.keys(rc).sort().join(',')===KEYS&&typeof rc.commit==='string'&&SHA_RE.test(rc.commit)&&typeof rc.line_sha256==='string'&&HEX64.test(rc.line_sha256)&&Number.isInteger(rc.n)&&rc.n>=1;},
    describe:()=>({id,tier:2,kind:'git',transport:T.transport,independent:T.transport==='https'})});
}
