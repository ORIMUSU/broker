// IMMUNE Guard MCP shell: the trusted production approval receiver. Trusted side only; never reachable through an MCP tool.
// The MCP client can ask for a gated operation and read its pending state (pending_id, status). It cannot approve: approving needs the
// owner's SSH signature over the exact statement of the card, and the receiver hands that signature to the ONE trusted wrapper
// (session.approveAndRecord), which records the outcome durably before anything else. The authority is the owner's signature, not access
// to this socket: the socket only carries requests the owner has already signed.
// Protocol: one JSON object per line on a Unix socket (mode 0600 in a directory only the shell's user can enter), one answer per line.
//   {"v":1,"op":"list"}                                   -> {ok:true, cards:[{pending_id, op_kind, target, expires_at, statement_sha256, statement}]}
//                                                         (statement = the exact text the owner signs; it includes the card's signed nonce, so the
//                                                         owner's tool can show and sign it. The nonce is not an approval: approving needs the owner's key.)
//   {"v":1,"op":"approve","pending_id","op_kind","target","statement_sha256","sig"}
//                                                         -> {ok:true, status:"executed"|"refused"|"unknown", code?, attempt_ref?, verification?} | {ok:false, code}
//   {"v":1,"op":"deny","pending_id"}                      -> {ok:true, status:"withdrawn"} | {ok:false, code}
// Checks for approve, in order (each failure is final; a mismatch also withdraws the card, so a misused card can never be approved later):
//   shape (only these keys, sizes, an SSH signature block)                     M8_RECEIVER_BAD_REQUEST
//   the pending_id names a live card this session issued                       M8_RECEIVER_NO_PENDING / M8_RECEIVER_REPLAY (already used)
//   the signature was not used before (for this or any other card)             M8_RECEIVER_REPLAY
//   op_kind, target and statement_sha256 equal the card's statement            M8_RECEIVER_BINDING_MISMATCH
//   the statement's signed expires_at is still in the future                   M8_RECEIVER_EXPIRED
//   then the Guard verifies the signature over the stored statement bytes (owner key, namespace, binding, nonce, expiry) and runs the
//   Broker operation at most once. An approve or deny answer never carries the nonce, the signature or a counterparty secret; only a
//   list answer carries the nonce, inside each card's statement. No answer ever carries a signature.
// Optional receiver journal (JSON Lines, 0600, hash-chained: each line's `chain` = sha256(previous chain + the line without `chain`)):
//   card (first time the owner lists it), approve_intent (written BEFORE the operation runs; if it cannot be written the approval is
//   refused with M8_RECEIVER_JOURNAL_FAILED and nothing runs), approve (executed), reject (owner denied), burn (refused / mismatch /
//   expired / replay). guard-metrics counts approve_intent as neither a card nor an outcome.
//   Each line has only type, at, op_kind (card), deadline (card), request_id (sha256 of the pending_id, 32 hex) and chain: never a
//   statement, body, target, nonce or signature. tools/guard-metrics.mjs reads it for owner response times.
import {createServer} from 'node:net';
import {socketPathMax} from '../platform.mjs';
import {outcomeFields} from './outcome-view.mjs';
import {createHash} from 'node:crypto';
import {lstatSync,unlinkSync,chmodSync,openSync,writeSync,closeSync,fsyncSync,readFileSync,realpathSync,constants as FC} from 'node:fs';
import {dirname,isAbsolute,normalize,resolve} from 'node:path';
export const RECEIVER_CODES=Object.freeze({BAD:'M8_RECEIVER_BAD_REQUEST',NO_PENDING:'M8_RECEIVER_NO_PENDING',REPLAY:'M8_RECEIVER_REPLAY',
  MISMATCH:'M8_RECEIVER_BINDING_MISMATCH',EXPIRED:'M8_RECEIVER_EXPIRED',DEAD:'M8_RECEIVER_CLOSED',INTERNAL:'M8_RECEIVER_INTERNAL',
  SOCKET:'M8_RECEIVER_SOCKET_UNSAFE',LISTEN:'M8_RECEIVER_LISTEN_FAILED',JOURNAL:'M8_RECEIVER_JOURNAL_FAILED'});
const C=RECEIVER_CODES;
const MAGIC='IMMUNE-APPROVAL-v1\n';
const MAX_LINE=64*1024,MAX_SIG=16*1024,MAX_CONSUMED=4096,MAX_CONN=8;
const HEX64=/^[0-9a-f]{64}$/;
const PID_RE=/^p_[0-9a-f]{32}$/;
const SIG_RE=/^-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]{16,16000}-----END SSH SIGNATURE-----\n?$/;
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const isObj=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const onlyKeys=(o,ks)=>Object.keys(o).every((k)=>ks.includes(k))&&ks.every((k)=>Object.hasOwn(o,k));
/** {op_kind, target, expires_at, expiresAtMs} of a statement, or null */
export function statementFacts(statement){
  if(typeof statement!=='string'||!statement.startsWith(MAGIC))return null;
  let j;try{j=JSON.parse(statement.slice(MAGIC.length));}catch{return null;}
  if(!isObj(j)||typeof j.op_kind!=='string'||!isObj(j.recipient)||typeof j.recipient.id!=='string'||typeof j.expires_at!=='string')return null;
  const t=Date.parse(j.expires_at);if(!Number.isFinite(t))return null;
  return {op_kind:j.op_kind,target:j.recipient.id,expires_at:j.expires_at,expiresAtMs:t};
}
/** an append-only, hash-chained receiver journal at `path` (created 0600 if missing; O_NOFOLLOW) -> {append(row)} ; throws on failure */
export function openReceiverJournal(path){
  let prev='0'.repeat(64);
  const rejectedIds=new Set();
  try{
    const t=readFileSync(path,{encoding:'utf8',flag:FC.O_RDONLY|FC.O_NOFOLLOW});
    const rows=t.trim().split('\n').filter(Boolean);
    for(const line of rows){const j=JSON.parse(line);if(j&&j.type==='reject'&&typeof j.request_id==='string')rejectedIds.add(j.request_id);}
    const last=rows.at(-1);
    if(last){const j=JSON.parse(last);if(typeof j.chain!=='string'||!HEX64.test(j.chain))throw new Error('chain');prev=j.chain;}
  }
  catch(e){if(!e||e.code!=='ENOENT')throw Object.assign(new Error(C.JOURNAL),{code:C.JOURNAL});}
  return Object.freeze({
    append(row){const body=JSON.stringify(row);const chain=sha(Buffer.from(prev+'\n'+body));const line=JSON.stringify({...row,chain})+'\n';
      const fd=openSync(path,FC.O_WRONLY|FC.O_APPEND|FC.O_CREAT|FC.O_NOFOLLOW,0o600);try{writeSync(fd,line);fsyncSync(fd);}finally{closeSync(fd);}prev=chain;
      if(row&&row.type==='reject'&&typeof row.request_id==='string')rejectedIds.add(row.request_id);},
    isRejectedPendingId(pid){if(typeof pid!=='string'||!PID_RE.test(pid))return false;return rejectedIds.has(sha(Buffer.from('m8-request\n'+pid)).slice(0,32));},
  });
}
/** check a receiver journal's text -> {ok, rows} */
export function checkReceiverJournal(text){
  const rows=[];let prev='0'.repeat(64);
  if(text&&!text.endsWith('\n'))return {ok:false,rows};
  for(const l of text.split('\n').filter(Boolean)){let o;try{o=JSON.parse(l);}catch{return {ok:false,rows};}
    if(!isObj(o))return {ok:false,rows};const {chain,...row}=o;
    if(chain!==sha(Buffer.from(prev+'\n'+JSON.stringify(row))))return {ok:false,rows};rows.push(o);prev=chain;}
  return {ok:true,rows};
}
/**
 * @param {object} d trusted dependencies from the launcher
 * @param {()=>Array<{nonce:string,pending_id:string,statement:string}>} d.cards  live cards this session issued
 * @param {(nonce:string,sig:string,opts:object)=>Promise<object>} d.approve       session.approveAndRecord
 * @param {(nonce:string)=>boolean} d.withdraw                                     withdraw a card (confirmed)
 * @param {(nonce:string,code:string)=>void} d.refused                             record the refusal for guard_status
 * @param {()=>number} d.now
 * @param {{append:(row:object)=>void}|null} [d.journal]
 */
export function createApprovalReceiver({cards,approve,withdraw,deny=withdraw,refused,now=Date.now,journal=null,expired=()=>false}){
  if(typeof cards!=='function'||typeof approve!=='function'||typeof withdraw!=='function'||typeof refused!=='function')throw Object.assign(new Error(C.INTERNAL),{code:C.INTERNAL});
  // usedIds: approved / denied / refused through this receiver; burnedIds: a card on which a misuse was seen. Both are checked BEFORE the
  // card is looked up, so a card whose withdrawal failed (still listed by the Guard) can never be approved afterwards.
  const usedIds=new Set(),usedSigs=new Set(),burnedIds=new Set(),rejectedTargets=new Set();let closed=false;const shown=new Set();
  const rid=(pid)=>sha(Buffer.from('m8-request\n'+pid)).slice(0,32);
  const done=new Set();   // shown cards whose outcome line is written
  const OUTCOME=new Set(['approve','reject','burn']);
  const jot=(row)=>{if(!journal)return true;if(OUTCOME.has(row.type)){if(done.has(row.request_id))return true;remember(done,row.request_id);}
    try{journal.append({...row,at:new Date(now()).toISOString()});return true;}catch{return false;}};
  // a shown card that is no longer live and has no outcome line (burned by the Guard, for example by a redirected signature) -> burn
  const settle=()=>{if(!journal||!shown.size)return;const ids=new Set(live().map((c)=>c.pending_id));for(const p of shown)if(!ids.has(p)&&!done.has(rid(p)))jot({type:'burn',request_id:rid(p)});};
  const remember=(set,v)=>{set.add(v);if(set.size>MAX_CONSUMED)set.delete(set.values().next().value);};
  const live=()=>{let l;try{l=cards();}catch{l=[];}return Array.isArray(l)?l.filter((c)=>c&&typeof c.nonce==='string'&&typeof c.pending_id==='string'&&typeof c.statement==='string'):[];};
  const burn=(c,code)=>{remember(burnedIds,c.pending_id);remember(usedIds,c.pending_id);try{withdraw(c.nonce);}catch{}try{refused(c.nonce,code);}catch{}remember(usedIds,c.pending_id);jot({type:'burn',request_id:rid(c.pending_id)});return {ok:false,code};};
  function list(){
    const l=live();
    for(const c of l)if(!shown.has(c.pending_id)){const f=statementFacts(c.statement);if(jot({type:'card',request_id:rid(c.pending_id),op_kind:f?f.op_kind:null,deadline:f?f.expiresAtMs:null}))remember(shown,c.pending_id);}
    return {ok:true,cards:l.map((c)=>{const f=statementFacts(c.statement);
      return {pending_id:c.pending_id,op_kind:f?f.op_kind:null,target:f?f.target:null,expires_at:f?f.expires_at:null,statement_sha256:sha(Buffer.from(c.statement)),statement:c.statement,...(f&&rejectedTargets.has(f.op_kind+'\u0000'+f.target)?{recent_target_rejection:true}:{})};})};
  }
  async function approveOne(m){
    if(!onlyKeys(m,['v','op','pending_id','op_kind','target','statement_sha256','sig']))return {ok:false,code:C.BAD};
    const {pending_id:pid,op_kind,target,statement_sha256:ssha,sig}=m;
    if(typeof pid!=='string'||!PID_RE.test(pid)||typeof op_kind!=='string'||op_kind.length>64||typeof target!=='string'||target.length>512||typeof ssha!=='string'||!HEX64.test(ssha)
      ||typeof sig!=='string'||sig.length>MAX_SIG||!SIG_RE.test(sig))return {ok:false,code:C.BAD};
    if(usedIds.has(pid)||burnedIds.has(pid)){const again=live().find((x)=>x.pending_id===pid);if(again){try{withdraw(again.nonce);}catch{}}return {ok:false,code:C.REPLAY};}
    const c=live().find((x)=>x.pending_id===pid);
    if(!c)return {ok:false,code:C.NO_PENDING};
    const sigSha=sha(Buffer.from(sig));
    if(usedSigs.has(sigSha))return burn(c,C.REPLAY);
    const f=statementFacts(c.statement);
    if(!f||f.op_kind!==op_kind||f.target!==target||sha(Buffer.from(c.statement))!==ssha)return burn(c,C.MISMATCH);
    if(now()>=f.expiresAtMs)return burn(c,C.EXPIRED);
    if(expired())return burn(c,'CHARTER_EXPIRED');
    // fail closed: the intent line is written before anything runs; no journal line, no run (the card stays pending and unused)
    if(journal){try{journal.append({type:'approve_intent',request_id:rid(pid),at:new Date(now()).toISOString()});}catch{return {ok:false,code:C.JOURNAL};}}
    remember(usedIds,pid);remember(usedSigs,sigSha);   // single use, before any await
    let r;try{r=await approve(c.nonce,sig,{screenSha:ssha});}catch{r=null;}
    if(!r||typeof r!=='object')return {ok:false,code:C.INTERNAL};
    if(r.ok!==true)return {ok:false,code:typeof r.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(r.code)?r.code:C.INTERNAL};
    const st=r.status==='executed'||r.status==='started'||r.status==='refused'||r.status==='unknown'?r.status:'unknown';
    if(st==='executed'||st==='started')jot({type:'approve',request_id:rid(pid)});else if(st==='refused')jot({type:'burn',request_id:rid(pid)});
    return {ok:true,status:st,...(st==='started'&&typeof r.job_id==='string'?{job_id:r.job_id}:{}),...outcomeFields(r)};
  }
  function denyOne(m){
    if(!onlyKeys(m,['v','op','pending_id'])||typeof m.pending_id!=='string'||!PID_RE.test(m.pending_id))return {ok:false,code:C.BAD};
    if(usedIds.has(m.pending_id))return {ok:false,code:C.REPLAY};
    const c=live().find((x)=>x.pending_id===m.pending_id);if(!c)return {ok:false,code:C.NO_PENDING};
    const f=statementFacts(c.statement);
    let ok=false;try{ok=deny(c.nonce)===true;}catch{ok=false;}
    try{refused(c.nonce,'OWNER_DENIED');}catch{}remember(usedIds,c.pending_id);if(f)remember(rejectedTargets,f.op_kind+'\u0000'+f.target);jot({type:'reject',request_id:rid(c.pending_id)});
    return ok?{ok:true,status:'withdrawn'}:{ok:false,code:C.INTERNAL};
  }
  /** one request object -> one answer object. Never throws. */
  async function handle(m){
    if(closed)return {ok:false,code:C.DEAD};
    try{
      if(!isObj(m)||m.v!==1||typeof m.op!=='string')return {ok:false,code:C.BAD};
      settle();
      let out;
      if(m.op==='list')out=onlyKeys(m,['v','op'])?list():{ok:false,code:C.BAD};
      else if(m.op==='approve')out=await approveOne(m);
      else if(m.op==='deny')out=denyOne(m);
      else out={ok:false,code:C.BAD};
      settle();return out;
    }catch{return {ok:false,code:C.INTERNAL};}
  }
  return Object.freeze({handle,close:()=>{closed=true;}});
}
/** the socket's directory must be a real directory owned by this uid with no group/other access; the socket itself must not exist yet
 *  (a stale socket of this uid is removed). -> null | code */
export function checkSocketPath(p,uid=process.getuid()){
  if(typeof p!=='string'||!isAbsolute(p)||normalize(p)!==p||p.includes('\0')||Buffer.byteLength(p)>SOCKET_PATH_MAX)return C.SOCKET;   // too long: socketPathTooLong says so
  let d;try{d=lstatSync(dirname(p));}catch{return C.SOCKET;}
  // no component of the directory (ancestors included) may be a symlink: its real path must be exactly its absolute path
  let real;try{real=realpathSync(dirname(p));}catch{return C.SOCKET;}
  if(real!==resolve(dirname(p)))return C.SOCKET;
  if(d.isSymbolicLink()||!d.isDirectory()||d.uid!==uid||(d.mode&0o077)!==0)return C.SOCKET;
  let s=null;try{s=lstatSync(p);}catch(e){if(e&&e.code!=='ENOENT')return C.SOCKET;}
  if(s){if(!s.isSocket()||s.uid!==uid)return C.SOCKET;try{unlinkSync(p);}catch{return C.SOCKET;}}
  return null;
}
/** a Unix socket path must fit sockaddr_un.sun_path: 107 bytes plus the NUL on Linux */
export const SOCKET_PATH_MAX=socketPathMax();
/** why a socket path is refused for its length (naming the length and the limit), or null when it fits */
export function socketPathTooLong(p,what='the socket path'){const n=typeof p==='string'?Buffer.byteLength(p):0;
  return n>SOCKET_PATH_MAX?what+' is too long: '+n+' bytes (the Unix-socket limit is '+SOCKET_PATH_MAX+' bytes); use a shorter path':null;}
/** listen on socketPath -> Promise<{ok:true,close}|{ok:false,code,detail?}> (detail: a socket path that is too long) */
export function listenApprovalReceiver(receiver,socketPath,{uid=process.getuid()}={}){
  const bad=checkSocketPath(socketPath,uid);
  if(bad){const why=socketPathTooLong(socketPath,'approval_receiver.socket_path');return Promise.resolve({ok:false,code:bad,...(why?{detail:why}:{})});}
  const conns=new Set();
  const srv=createServer({allowHalfOpen:false},(sock)=>{
    if(conns.size>=MAX_CONN){sock.destroy();return;}
    conns.add(sock);sock.on('close',()=>conns.delete(sock));sock.on('error',()=>{});sock.setTimeout(30000,()=>sock.destroy());
    let buf='';let chain=Promise.resolve();
    sock.on('data',(d)=>{buf+=d.toString('utf8');if(buf.length>MAX_LINE){sock.end(JSON.stringify({ok:false,code:C.BAD})+'\n');buf='';return;}
      let i;while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i);buf=buf.slice(i+1);
        chain=chain.then(async()=>{let m;try{m=JSON.parse(line);}catch{m=null;}const out=await receiver.handle(m);if(!sock.destroyed)sock.write(JSON.stringify(out)+'\n');});}});
  });
  return new Promise((resolve)=>{
    srv.once('error',()=>resolve({ok:false,code:C.LISTEN}));
    srv.listen(socketPath,()=>{
      try{chmodSync(socketPath,0o600);}catch{try{srv.close();}catch{}resolve({ok:false,code:C.LISTEN});return;}
      srv.on('error',()=>{});
      resolve({ok:true,close:()=>{receiver.close();for(const s of conns)s.destroy();try{srv.close();}catch{}try{unlinkSync(socketPath);}catch{}}});
    });
  });
}
