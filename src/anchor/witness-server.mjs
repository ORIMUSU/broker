// The witness daemon's core: a Tier 2 anchor witness that runs as its OWN OS user and answers over a local Unix socket.
// Its directory (0700, the witness user's) holds:
//   witness.key    the witness's HMAC key (0600, 32 bytes; never the journal key; never sent anywhere; only its key id is shown)
//   witness.jsonl  the append-only log of every anchor body it confirmed, HMAC-chained under its key (src/anchor/witness.mjs)
//   witness.state  the log's length and last MAC, MAC'd under the key, rewritten atomically after every append
//   witness.init   the sentinel written once by "init": from then on the log and the state are expected to exist
// Start-up refuses (fail closed) when the sentinel is missing (WITNESS_NOT_INITIALIZED), when the state is missing while the sentinel
// exists (WITNESS_STATE_MISSING: covers the log and the state deleted together), when the log is shorter than the state says or gone
// (WITNESS_ROLLBACK_DETECTED / WITNESS_LOG_MISSING), when the last MAC differs (WITNESS_STATE_BAD), or when a chain or MAC is bad.
// One record ahead of the state is the crash window between the append and the state write: accepted and the state is rewritten.
// A receipt {v, sink, witness_key_id, wseq, journal, seq, last_mac, body_sha256, ts, witness_mac} is MAC'd under the witness key, so
// only the witness key's holder can confirm it (tools/guard-anchor.mjs verify --witness-receipt). Requests are served one at a time.
// Protocol: one JSON line per connection, {v:1, op:"publish", body} | {v:1, op:"latest", journal} | {v:1, op:"health"}; one JSON line back.
import {openSync,writeSync,fsyncSync,closeSync,readFileSync,lstatSync,existsSync,renameSync,fstatSync,readSync,unlinkSync,chmodSync,constants as FS} from 'node:fs';
import {join} from 'node:path';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createServer,createConnection} from 'node:net';
import {spawn} from 'node:child_process';
import {canonLine} from '../actuator-journal.mjs';
import {createWitnessAnchorSink,readWitnessLog} from './witness.mjs';
import {socketPathMax} from '../platform.mjs';
import {SINK_CODES,bodyOk} from './sink.mjs';
export const WITNESS_FILES=Object.freeze({key:'witness.key',log:'witness.jsonl',state:'witness.state',init:'witness.init'});
export const WCODES=Object.freeze({NOT_INIT:'WITNESS_NOT_INITIALIZED',STATE_MISSING:'WITNESS_STATE_MISSING',LOG_MISSING:'WITNESS_LOG_MISSING',
  ROLLBACK:'WITNESS_ROLLBACK_DETECTED',STATE_BAD:'WITNESS_STATE_BAD',LOG_BAD:'WITNESS_LOG_BAD',KEY_BAD:'WITNESS_KEY_BAD',DIR_BAD:'WITNESS_DIR_BAD',
  EXISTS:'WITNESS_ALREADY_INITIALIZED',PEER:'WITNESS_PEER_DENIED',REQ:'WITNESS_REQUEST_BAD',SOCKET:'WITNESS_SOCKET_BAD',HALTED:'WITNESS_HALTED'});
const ZERO='0'.repeat(64);
const HEX64=/^[0-9a-f]{64}$/;
const fail=(code)=>Object.assign(Error(code),{code});
const macOf=(key,domain,raw)=>createHmac('sha256',key).update(domain+'\u0000'+raw).digest('hex');
/** the public id of a witness key (sha256 of a fixed prefix and the key, 32 hex): safe to show and to pin in the Broker config */
export const keyIdOf=(key)=>createHash('sha256').update('immune-guard-witness-key-id-v1\u0000').update(key).digest('hex').slice(0,32);
// owner: the uid the directory and its files must belong to (this process's uid for the daemon; the directory's own owner for a
// read-only check run by another user, for example root, that can read them)
function checkDir(dir,owner=process.getuid()){let l;try{l=lstatSync(dir);}catch{throw fail(WCODES.DIR_BAD);}
  if(!l.isDirectory()||l.isSymbolicLink()||l.uid!==owner||(l.mode&0o077))throw fail(WCODES.DIR_BAD);return l;}
/** read a small private file of this uid (O_NOFOLLOW, regular, mode 0600 or 0400): Buffer | undefined (absent); throws code when unsafe */
function readPrivate(p,max,code,owner=process.getuid()){let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch(e){if(e&&e.code==='ENOENT')return undefined;throw fail(code);}
  try{const st=fstatSync(fd);const m=st.mode&0o777;if(!st.isFile()||st.uid!==owner||(m!==0o600&&m!==0o400)||st.size>max)throw fail(code);
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}if(n!==st.size)throw fail(code);return b;}
  finally{try{closeSync(fd);}catch{}}}
/** the witness key of dir: 32..4096 bytes, 0600/0400, this uid */
export function readWitnessKey(dir,owner){const b=readPrivate(join(dir,WITNESS_FILES.key),4096,WCODES.KEY_BAD,owner);if(b===undefined||b.length<32)throw fail(WCODES.KEY_BAD);return b;}
function writeAtomic(dir,name,text){const tmp=join(dir,'.'+name+'.tmp');try{unlinkSync(tmp);}catch{}
  const fd=openSync(tmp,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);try{writeSync(fd,text);fsyncSync(fd);}finally{closeSync(fd);}
  renameSync(tmp,join(dir,name));const d=openSync(dir,FS.O_RDONLY|FS.O_DIRECTORY);try{fsyncSync(d);}finally{closeSync(d);}}
const signed=(key,domain,o)=>JSON.stringify({...o,smac:macOf(key,domain,canonLine(o))})+'\n';
function readSigned(key,domain,buf,code){let o;try{o=JSON.parse(buf.toString('utf8'));}catch{throw fail(code);}
  if(!o||typeof o!=='object'||Array.isArray(o)||typeof o.smac!=='string')throw fail(code);const {smac,...rest}=o;if(macOf(key,domain,canonLine(rest))!==smac)throw fail(code);return rest;}
/** the state file text for {wseq, last_wmac} */
const stateText=(key,wseq,last_wmac)=>signed(key,'awstate',{v:1,key_id:keyIdOf(key),wseq,last_wmac});
/** check a parsed state against the log: {ok:true,wseq,last_wmac,repair?} | {ok:false,code} */
export function checkState(key,state,log){
  if(state.v!==1||state.key_id!==keyIdOf(key)||!Number.isInteger(state.wseq)||state.wseq<0||typeof state.last_wmac!=='string'||!HEX64.test(state.last_wmac))return {ok:false,code:WCODES.STATE_BAD};
  const n=log.rows.length;
  if(n<state.wseq)return {ok:false,code:WCODES.ROLLBACK};
  if(n>state.wseq+1)return {ok:false,code:WCODES.STATE_BAD};
  const at=state.wseq===0?ZERO:log.wmacs[state.wseq-1];
  if(at!==state.last_wmac)return {ok:false,code:WCODES.STATE_BAD};
  return n===state.wseq+1?{ok:true,wseq:n,last_wmac:log.wmacs[n-1],repair:true}:{ok:true,wseq:n,last_wmac:state.last_wmac};
}
/** "init": a NEW witness directory (empty, 0700, this uid): key, sentinel, state. Refuses when any witness file already exists. */
export function initWitness(dir){checkDir(dir);
  for(const f of Object.values(WITNESS_FILES))if(existsSync(join(dir,f)))throw fail(WCODES.EXISTS);
  const key=randomBytes(32);const kf=join(dir,WITNESS_FILES.key);
  const fd=openSync(kf,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);try{writeSync(fd,key);fsyncSync(fd);}finally{closeSync(fd);}chmodSync(kf,0o600);
  writeAtomic(dir,WITNESS_FILES.init,signed(key,'awinit',{v:1,key_id:keyIdOf(key),created_at:new Date().toISOString()}));
  writeAtomic(dir,WITNESS_FILES.state,stateText(key,0,ZERO));
  return {key_id:keyIdOf(key)};
}
/** the start-up integrity check: {ok:true,key,key_id,wseq,last_wmac} | {ok:false,code}. The daemon repairs only the one-record
 * crash window; readOnly (offline checks) never writes and accepts the files of the directory's own owner. */
export function openWitness(dir,{readOnly=false}={}){
  let owner=process.getuid();if(readOnly){try{owner=lstatSync(dir).uid;}catch{return {ok:false,code:WCODES.DIR_BAD};}}
  try{checkDir(dir,owner);}catch(e){return {ok:false,code:e.code};}
  let key;const has=(f)=>existsSync(join(dir,f));
  if(!has(WITNESS_FILES.init))return {ok:false,code:has(WITNESS_FILES.log)||has(WITNESS_FILES.state)?WCODES.STATE_BAD:WCODES.NOT_INIT};
  try{key=readWitnessKey(dir,owner);}catch(e){return {ok:false,code:e.code};}
  try{const ib=readPrivate(join(dir,WITNESS_FILES.init),4096,WCODES.STATE_BAD,owner);const i=readSigned(key,'awinit',ib,WCODES.STATE_BAD);if(i.v!==1||i.key_id!==keyIdOf(key))return {ok:false,code:WCODES.STATE_BAD};}
  catch(e){return {ok:false,code:e.code??WCODES.STATE_BAD};}
  let sb;try{sb=readPrivate(join(dir,WITNESS_FILES.state),4096,WCODES.STATE_BAD,owner);}catch(e){return {ok:false,code:e.code};}
  if(sb===undefined)return {ok:false,code:WCODES.STATE_MISSING};
  let st;try{st=readSigned(key,'awstate',sb,WCODES.STATE_BAD);}catch(e){return {ok:false,code:e.code};}
  if(!has(WITNESS_FILES.log)&&st.wseq>0)return {ok:false,code:WCODES.LOG_MISSING};
  const log=readWitnessLog({dir,key});if(!log.ok)return {ok:false,code:WCODES.LOG_BAD};
  const c=checkState(key,st,log);if(!c.ok)return c;
  if(c.repair&&!readOnly){try{writeAtomic(dir,WITNESS_FILES.state,stateText(key,c.wseq,c.last_wmac));}catch{return {ok:false,code:WCODES.STATE_BAD};}}
  return {ok:true,key,key_id:keyIdOf(key),wseq:c.wseq,last_wmac:c.last_wmac};
}
/** the receipt of one log row */
export function receiptOfRow(key,id,row){const base={v:1,sink:id,witness_key_id:keyIdOf(key),wseq:row.wseq,journal:row.journal,seq:row.seq,last_mac:row.last_mac,body_sha256:row.body_sha256,ts:row.at};
  return {...base,witness_mac:macOf(key,'awreceipt',canonLine(base))};}
/** true when receipt carries a valid witness_mac under key and names a row of the log with the same facts */
export function checkWitnessReceipt(key,receipt,rows){
  if(!receipt||typeof receipt!=='object'||Array.isArray(receipt)||typeof receipt.witness_mac!=='string')return false;
  const {witness_mac,...base}=receipt;if(macOf(key,'awreceipt',canonLine(base))!==witness_mac||base.witness_key_id!==keyIdOf(key))return false;
  const r=Array.isArray(rows)?rows[base.wseq-1]:null;
  return !!r&&r.wseq===base.wseq&&r.journal===base.journal&&r.seq===base.seq&&r.last_mac===base.last_mac&&r.body_sha256===base.body_sha256;}
/**
 * the witness service over an opened directory (no socket): publish / latest / health, serialised.
 * @param {{dir:string, id?:string}} o
 */
export function createWitnessService({dir,id='witness'}){
  const O=openWitness(dir);if(!O.ok)throw fail(O.code);
  const key=O.key;const sink=createWitnessAnchorSink({dir,key,id});
  let wseq=O.wseq,lastW=O.last_wmac,halted=null,chain=Promise.resolve();
  const serial=(fn)=>{const p=chain.then(fn,fn);chain=p.then(()=>{},()=>{});return p;};
  // the log as it is now must still be the log this process wrote: a shorter or different log while running halts the witness
  const current=()=>{const L=readWitnessLog({dir,key});if(!L.ok){halted=WCODES.LOG_BAD;return null;}
    if(L.rows.length!==wseq||(wseq?L.wmacs[wseq-1]:ZERO)!==lastW){halted=L.rows.length<wseq?WCODES.ROLLBACK:WCODES.STATE_BAD;return null;}return L;};
  const latestRow=(rows,journal)=>{for(let i=rows.length-1;i>=0;i--)if(rows[i].journal===journal)return rows[i];return null;};
  return Object.freeze({key_id:O.key_id,
    publish:(body)=>serial(async()=>{
      if(halted)return {ok:false,code:halted};
      if(!bodyOk(body))return {ok:false,code:SINK_CODES.BODY};
      if(!current())return {ok:false,code:halted};
      const r=await sink.publish(body);if(!r.ok)return {ok:false,code:r.code};
      const L=readWitnessLog({dir,key});if(!L.ok){halted=WCODES.LOG_BAD;return {ok:false,code:halted};}
      if(L.rows.length===wseq+1){try{writeAtomic(dir,WITNESS_FILES.state,stateText(key,L.rows.length,L.wmacs[L.rows.length-1]));}catch{halted=WCODES.STATE_BAD;return {ok:false,code:halted};}
        wseq=L.rows.length;lastW=L.wmacs[wseq-1];}
      else if(L.rows.length!==wseq){halted=WCODES.STATE_BAD;return {ok:false,code:halted};}
      const row=L.rows[r.receipt.wseq-1];if(!row||row.seq!==body.seq||row.last_mac!==body.last_mac){halted=WCODES.STATE_BAD;return {ok:false,code:halted};}
      return {ok:true,receipt:receiptOfRow(key,id,row)};}),
    latest:(journal)=>serial(async()=>{if(halted)return {ok:false,code:halted};
      if(typeof journal!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(journal))return {ok:false,code:WCODES.REQ};
      const L=current();if(!L)return {ok:false,code:halted};const row=latestRow(L.rows,journal);
      return {ok:true,body:row?row.body:null,receipt:row?receiptOfRow(key,id,row):null};}),
    health:()=>serial(async()=>{if(halted)return {ok:false,code:halted};const L=current();return L?{ok:true,key_id:O.key_id,wseq}:{ok:false,code:halted};}),
    get halted(){return halted;}});
}
// SO_PEERCRED through the stand-alone helper (src/broker-peercred.c), as the Broker does: the accepted fd as fd 3, an empty environment
function peerUid(helper,c){return new Promise((resolve)=>{
  const fd=c&&c._handle&&typeof c._handle.fd==='number'&&c._handle.fd>=0?c._handle.fd:null;if(!helper||fd===null)return resolve(null);
  let child,out='',done=false;const fin=(u)=>{if(done)return;done=true;clearTimeout(t);try{if(child&&child.exitCode===null)child.kill('SIGKILL');}catch{}resolve(u);};
  const t=setTimeout(()=>fin(null),2000);
  try{child=spawn(helper,[],{stdio:['ignore','pipe','ignore',fd],env:{}});}catch{return fin(null);}
  child.on('error',()=>fin(null));if(!child.stdout)return fin(null);child.stdout.setEncoding('utf8');
  child.stdout.on('data',(d)=>{out+=d;if(out.length>256)fin(null);});
  child.on('close',(code)=>{if(code!==0)return fin(null);const u=Number(out.trim().split(/\s+/)[1]);fin(Number.isInteger(u)&&u>=0?u:null);});});}
const MAX_REQ=256*1024;
/**
 * serve the witness on a Unix socket. allowedUids: null = any peer that can open the socket (its mode 0660 and directory decide);
 * an array = only those uids, checked with SO_PEERCRED (needs peercredHelper; without it every request is refused).
 * @returns {Promise<{close:()=>Promise<void>, key_id:string}>}
 */
export async function serveWitness({dir,socket,id='witness',allowedUids=null,peercredHelper=null,socketMode=0o660}){
  const svc=createWitnessService({dir,id});
  if(typeof socket!=='string'||!socket.startsWith('/')||Buffer.byteLength(socket)>socketPathMax())throw fail(WCODES.SOCKET);
  if(existsSync(socket)){const l=lstatSync(socket);if(!l.isSocket())throw fail(WCODES.SOCKET);
    const live=await new Promise((r)=>{const c=createConnection(socket);c.on('connect',()=>{c.destroy();r(true);});c.on('error',()=>r(false));});
    if(live)throw fail(WCODES.SOCKET);unlinkSync(socket);}
  const server=createServer((c)=>{let buf='',answered=false;c.setEncoding('utf8');c.on('error',()=>{});
    const reply=(o)=>{if(answered)return;answered=true;try{c.end(JSON.stringify(o)+'\n');}catch{}};
    const t=setTimeout(()=>{reply({ok:false,code:WCODES.REQ});c.destroy();},10000);c.on('close',()=>clearTimeout(t));
    const peer=allowedUids===null?Promise.resolve(true):peerUid(peercredHelper,c).then((u)=>u!==null&&allowedUids.includes(u));
    c.on('data',async(d)=>{if(answered)return;buf+=d;if(buf.length>MAX_REQ){reply({ok:false,code:WCODES.REQ});return;}
      const i=buf.indexOf('\n');if(i<0)return;const line=buf.slice(0,i);buf='';
      if(!(await peer))return reply({ok:false,code:WCODES.PEER});
      let q;try{q=JSON.parse(line);}catch{return reply({ok:false,code:WCODES.REQ});}
      if(!q||typeof q!=='object'||q.v!==1)return reply({ok:false,code:WCODES.REQ});
      try{if(q.op==='publish')return reply(await svc.publish(q.body));
        if(q.op==='latest')return reply(await svc.latest(q.journal));
        if(q.op==='health')return reply(await svc.health());}catch{return reply({ok:false,code:SINK_CODES.UNAVAILABLE});}
      reply({ok:false,code:WCODES.REQ});});});
  const old=process.umask(0o177);
  try{await new Promise((res,rej)=>{server.once('error',rej);server.listen(socket,()=>{server.off('error',rej);res();});});}finally{process.umask(old);}
  chmodSync(socket,socketMode);
  return {key_id:svc.key_id,service:svc,close:()=>new Promise((r)=>server.close(()=>{try{unlinkSync(socket);}catch{}r();}))};
}
