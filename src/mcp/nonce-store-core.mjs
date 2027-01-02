// IMMUNE Guard MCP shell: durable nonce record. Trusted side; never reachable from an MCP tool.
// An append-only, hash-chained line record at config.nonce_store.path, one used clear-statement nonce per line (only its sha256; the nonce itself is never written):
//   nonce {v,seq,type,nonce_h,at,h}     h = sha256(previous h + "\n" + body JSON), first previous h = 64 zeros (the same chain as the block store)
// NONCES ARE NEVER DELETED: not by time, not when the clock moves, not at the cap. NONCE_CAP = 4096; the boundary is `count >= 4096`:
// with 4096 nonces recorded the store is FULL and the next record is refused (4095 recorded -> one more is still allowed).
// record(): one append, fsync(file), fsync(directory) — in that order. Any failure (short write, file fsync, directory fsync) LATCHES the store for the life of
// the process (a later fsync that succeeds proves nothing about the earlier data); only a restart that passes the start-up checks trusts the file again.
// Start-up refuses (ok:false, rc 2, ONE code line; the fd opened so far is closed first) on: a symlink, a store dir or file of the wrong type/owner/mode, nlink>1, an lstat/fstat mismatch, a missing
// file the config said exists, an unreadable / oversized file, a torn last line, a bad line, a broken chain or sequence, a duplicate nonce, more than the cap.
// A live store checks lstat+fstat before every write and re-reads the whole file (and compares with memory) before every record and in verify().
// env: {ownerUid (integer, or TEST-ONLY function path->uid), now () => ms, lock (optional), fs (TEST-ONLY partial override of the fs calls)}.
import {openSync,readSync,writeSync,fsyncSync,closeSync,fstatSync,lstatSync,constants as C} from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname} from 'node:path';
import {parseStrict} from './strict-json.mjs';
export const NONCE_CAP=4096,NONCE_MAX_BYTES=NONCE_CAP*256;
export const NONCE_STORE_CODES=Object.freeze({UNREADABLE:'STARTUP_NONCE_UNREADABLE',SYMLINK:'STARTUP_NONCE_SYMLINK',WRONG_TYPE:'STARTUP_NONCE_WRONG_TYPE',
  NOT_OWNER:'STARTUP_NONCE_NOT_OWNER',BAD_MODE:'STARTUP_NONCE_BAD_MODE',HARDLINK:'STARTUP_NONCE_HARDLINK',CHANGED:'STARTUP_NONCE_CHANGED',MISSING:'STARTUP_NONCE_MISSING',
  TOO_LARGE:'STARTUP_NONCE_TOO_LARGE',TORN_TAIL:'STARTUP_NONCE_TORN_TAIL',LINE_BAD:'STARTUP_NONCE_LINE_BAD',CHAIN_BAD:'STARTUP_NONCE_CHAIN_BAD',SEQ_BAD:'STARTUP_NONCE_SEQ_BAD',
  DUP:'STARTUP_NONCE_DUPLICATE',TOO_MANY:'STARTUP_NONCE_TOO_MANY',CREATE_FAILED:'STARTUP_NONCE_CREATE_FAILED',INTERNAL:'STARTUP_NONCE_INTERNAL'});
export const NONCE_RUNTIME_CODES=Object.freeze({INTEGRITY:'M8_NONCE_INTEGRITY',FULL:'NONCE_STORE_FULL',DUP:'NONCE_DUPLICATE',BAD:'NONCE_BAD_EVENT',
  WRITE:'NONCE_WRITE_FAILED',FSYNC:'NONCE_FSYNC_FAILED'});
const S=NONCE_STORE_CODES,R=NONCE_RUNTIME_CODES;
const REAL_FS={openSync,readSync,writeSync,fsyncSync,closeSync,fstatSync,lstatSync};
const ZERO='0'.repeat(64),HEX64=/^[0-9a-f]{64}$/,AT_RE=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const uidOf=(spec,p)=>Number.isInteger(spec)?spec:typeof spec==='function'?spec(p):NaN;
const isAt=(s)=>typeof s==='string'&&AT_RE.test(s)&&new Date(s).toISOString()===s;
const fresh=()=>({set:new Set(),n:0,lastH:ZERO,size:0,hw:0});
function lineOf(seq,nonce_h,at,prevH){const body={v:1,seq,type:'nonce',nonce_h,at};const bj=JSON.stringify(body);const h=sha(prevH+'\n'+bj);return {line:JSON.stringify({...body,h})+'\n',h};}
function replay(buf){
  const st=fresh();if(buf.length===0)return {state:st};
  if(buf[buf.length-1]!==0x0a)return {code:S.TORN_TAIL};
  const lines=buf.toString('utf8').split('\n');lines.pop();
  if(Buffer.byteLength(lines.join('\n')+'\n')!==buf.length)return {code:S.LINE_BAD};
  for(const text of lines){
    const seq=st.n+1;
    if(seq>NONCE_CAP)return {code:S.TOO_MANY};
    let o;try{o=parseStrict(text);}catch{return {code:S.LINE_BAD};}
    if(o===null||typeof o!=='object'||Array.isArray(o)||o.v!==1||o.type!=='nonce')return {code:S.LINE_BAD};
    if(o.seq!==seq)return {code:S.SEQ_BAD};
    if(typeof o.nonce_h!=='string'||!HEX64.test(o.nonce_h)||!isAt(o.at)||typeof o.h!=='string'||!HEX64.test(o.h))return {code:S.LINE_BAD};
    const b=lineOf(seq,o.nonce_h,o.at,st.lastH);
    if(JSON.stringify({v:1,seq,type:'nonce',nonce_h:o.nonce_h,at:o.at,h:o.h})!==text)return {code:S.LINE_BAD};
    if(b.h!==o.h)return {code:S.CHAIN_BAD};
    if(st.set.has(o.nonce_h))return {code:S.DUP};
    st.set.add(o.nonce_h);st.n=seq;st.lastH=o.h;st.size+=Buffer.byteLength(text)+1;const t=Date.parse(o.at);if(t>st.hw)st.hw=t;
  }
  return {state:st};
}
function readAll(fs,fd,size){const buf=Buffer.alloc(size);let n=0;while(n<size){const r=fs.readSync(fd,buf,n,size-n,n);if(r<=0)break;n+=r;}return n===size?buf:null;}
const summary=(st)=>JSON.stringify({n:st.n,h:st.lastH,size:st.size,hw:st.hw,set:[...st.set].sort()});
function fsyncDir(fs,dir){let d=null;try{d=fs.openSync(dir,C.O_RDONLY|C.O_DIRECTORY);fs.fsyncSync(d);return true;}catch{return false;}finally{if(d!==null)try{fs.closeSync(d);}catch{}}}
/** check stored bytes -> {ok, last_h, code?} */
export function checkNonceStoreBytes(buf){const r=replay(buf);return r.code?{ok:false,code:r.code}:{ok:true,last_h:r.state.lastH};}
/** Opens (or creates) the nonce store. cfgStore = config.nonce_store {path,dir,exists}. Never throws: {ok:true,store} | {ok:false,rc:2,code,stderr}. */
export function openNonceStoreCore(cfgStore,env){
  let fd=null;const fs={...REAL_FS,...(env&&env.fs?env.fs:{})};
  const refuse=(code)=>{if(fd!==null){try{fs.closeSync(fd);}catch{}fd=null;}return {ok:false,rc:2,code,stderr:code+'\n'};};
  try{
    if(!cfgStore||typeof cfgStore.path!=='string'||!env||typeof env.now!=='function')return refuse(S.INTERNAL);
    const path=cfgStore.path,dir=dirname(path);const owner=uidOf(env.ownerUid,path),ownerDir=uidOf(env.ownerUid,dir);
    if(!Number.isInteger(owner)||!Number.isInteger(ownerDir))return refuse(S.INTERNAL);
    const ds=fs.lstatSync(dir);
    if(ds.isSymbolicLink())return refuse(S.SYMLINK);
    if(!ds.isDirectory())return refuse(S.WRONG_TYPE);
    if(ds.uid!==ownerDir)return refuse(S.NOT_OWNER);
    if((ds.mode&0o7777)!==0o700)return refuse(S.BAD_MODE);
    let lst=null;try{lst=fs.lstatSync(path);}catch(e){if(!(e&&e.code==='ENOENT'))return refuse(S.UNREADABLE);}
    let created=false;
    if(lst===null){
      if(cfgStore.exists===true)return refuse(S.MISSING);
      try{fd=fs.openSync(path,C.O_RDWR|C.O_APPEND|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW,0o600);created=true;}catch{return refuse(S.CREATE_FAILED);}
      lst=fs.lstatSync(path);
    }else{
      if(lst.isSymbolicLink())return refuse(S.SYMLINK);
      if(!lst.isFile())return refuse(S.WRONG_TYPE);
      try{fd=fs.openSync(path,C.O_RDWR|C.O_APPEND|C.O_NOFOLLOW);}catch{return refuse(S.UNREADABLE);}
    }
    const fst=fs.fstatSync(fd);
    if(fst.ino!==lst.ino||fst.dev!==lst.dev)return refuse(S.CHANGED);
    if(!fst.isFile())return refuse(S.WRONG_TYPE);
    if(fst.nlink!==1||lst.nlink!==1)return refuse(S.HARDLINK);
    if(fst.uid!==owner)return refuse(S.NOT_OWNER);
    if((fst.mode&0o7777)!==0o600)return refuse(S.BAD_MODE);
    if(fst.size>NONCE_MAX_BYTES)return refuse(S.TOO_LARGE);
    if(created&&!fsyncDir(fs,dir))return refuse(S.CREATE_FAILED);
    const buf=readAll(fs,fd,fst.size);if(buf===null)return refuse(S.UNREADABLE);
    const rp=replay(buf);if(rp.code)return refuse(rp.code);
    const st=rp.state;if(st.size!==fst.size)return refuse(S.LINE_BAD);
    const ident={ino:fst.ino,dev:fst.dev};let latch=null;
    const doLatch=(why,code=R.INTEGRITY)=>{if(latch===null)latch=why;return {ok:false,code};};
    const live=()=>{
      let l=null;try{l=fs.lstatSync(path);}catch{}
      if(l===null)return 'MISSING';
      if(l.isSymbolicLink())return 'SYMLINK';
      if(!l.isFile()||l.ino!==ident.ino||l.dev!==ident.dev)return 'REPLACED';
      if(l.nlink!==1)return 'HARDLINK';
      let f;try{f=fs.fstatSync(fd);}catch{return 'MISSING';}
      if(f.nlink!==1)return 'HARDLINK';
      if(f.uid!==owner)return 'OWNER';
      if((f.mode&0o7777)!==0o600)return 'MODE';
      if(f.size!==st.size)return 'SIZE';
      try{const d=fs.lstatSync(dir);if(d.isSymbolicLink()||!d.isDirectory()||d.uid!==ownerDir||(d.mode&0o7777)!==0o700)return 'DIR';}catch{return 'DIR';}
      if(env.lock&&env.lock.stillHeld()!==true)return 'LOCK_LOST';
      return null;
    };
    const reread=()=>{
      const b=readAll(fs,fd,st.size);if(b===null)return 'CHAIN';
      const r2=replay(b);if(r2.code)return 'CHAIN';
      if(summary(r2.state)!==summary(st))return 'MEMORY_MISMATCH';
      return null;
    };
    const record=(nonce_h)=>{
      if(latch!==null)return {ok:false,code:R.INTEGRITY};
      const w=live()??reread();if(w!==null)return doLatch(w);
      if(typeof nonce_h!=='string'||!HEX64.test(nonce_h))return {ok:false,code:R.BAD};
      if(st.set.has(nonce_h))return {ok:false,code:R.DUP};
      if(st.n>=NONCE_CAP)return {ok:false,code:R.FULL};   // count >= 4096 -> full, nothing written, nothing deleted
      const seq=st.n+1;const b=lineOf(seq,nonce_h,new Date(env.now()).toISOString(),st.lastH);const bytes=Buffer.from(b.line);
      let wrote=-1;try{wrote=fs.writeSync(fd,bytes);}catch{}
      if(wrote!==bytes.length)return doLatch('WRITE_FAILED',R.WRITE);
      try{fs.fsyncSync(fd);}catch{return doLatch('FSYNC_FAILED',R.FSYNC);}
      if(!fsyncDir(fs,dir))return doLatch('DIR_FSYNC_FAILED',R.FSYNC);
      st.set.add(nonce_h);st.n=seq;st.lastH=b.h;st.size+=bytes.length;const t=Date.parse(JSON.parse(b.line).at);if(t>st.hw)st.hw=t;
      return {ok:true,seq};
    };
    const store=Object.freeze({
      record,
      has:(nonce_h)=>st.set.has(nonce_h),
      count:()=>st.n,
      full:()=>st.n>=NONCE_CAP,
      highWater:()=>st.hw,
      latched:()=>latch,
      verify:()=>{if(latch!==null)return latch;const w=live()??reread();if(w!==null)doLatch(w);return latch;},
      close:()=>{try{fs.closeSync(fd);}catch{}fd=null;},
    });
    return {ok:true,store};
  }catch{
    return refuse(S.INTERNAL);   // refuse() closes the fd
  }
}
