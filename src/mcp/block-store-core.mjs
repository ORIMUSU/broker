// IMMUNE Guard MCP shell: durable block record. Trusted side; never reachable from an MCP tool.
// An append-only, hash-chained line record at config.block_store.path. One JSON object per line, one event per line, fixed field order, LF-terminated:
//   start   {v,seq,type,at,h}                                        one per start of the shell
//   block   {v,seq,type,key,cause,nh,at,tool,h}                      cause: OUTCOME_NOT_OBSERVED | OUTCOME_UNKNOWN | HUMAN_REJECTED; block_sha256 = sha256 of the line body without h
//   outcome {v,seq,type,nh,status,code,attempt_ref,at,h}             status: executed | refused | unknown; the FIRST outcome per nh is the only one (write-once)
//   clear   {v,seq,type,key,block_sha256,nonce_h,at,h}               the only way to remove an OUTCOME_UNKNOWN block
//   lock_release {v,seq,type,pid,proc_start,boot_id,reason,at,h}: one line per manual release of a stale lock (changes no state)
// h = sha256(previous h + "\n" + body JSON), first previous h = 64 zeros. The chain finds a torn LAST line (a cut inside a line, a missing LF), an edited line, a line
// removed from the middle. It does NOT find lines cut off the END of the file exactly at a line boundary: the shorter file is a valid chain, so start-up opens it and those blocks / outcomes
// are simply gone. It does not stop an attacker
// of the same uid who rebuilds the whole chain either. A line must equal its canonical form exactly (no extra field, no reorder, no spaces).
// decisions: events cap 16384, blocks cap 1024, block store file at most 16 MiB (a line is bounded by its field shapes: it must equal its canonical form).
// Startup refuses (ok:false, rc 2, ONE code line) on: a symlink anywhere, a store dir or file of the wrong type/owner/mode, nlink>1, an lstat/fstat mismatch,
// a missing file that the config said exists, an unreadable / oversized file, a torn last line, a bad line, a broken chain or sequence, an impossible state.
// A live store checks lstat+fstat (not replaced / not missing / not a symlink / nlink===1 / owner / 0600 / size == the sum of its own appends / the lock still
// ours) before EVERY write, and re-reads the whole file and compares it with memory before every outcome and clear. Any failure latches M8_STORE_INTEGRITY
// for the life of the process; nothing is written after that. Writes: one append, then fsync; a short write or a failed fsync latches.
// env: {ownerUid (integer, or TEST-ONLY function path->uid), now () => ms, lock (optional, from instance-lock.mjs), fs (TEST-ONLY partial override of fs calls)}.
import {openSync,readSync,writeSync,fsyncSync,closeSync,fstatSync,lstatSync,constants as C} from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname} from 'node:path';
import {parseStrict} from './strict-json.mjs';

export const BLOCK_CAP=1024,EVENT_CAP=16384,MAX_BYTES=16*1024*1024;
// the last 64 events and the last 64 KiB are reserved for clear records ONLY. A normal event (start, block, outcome) is refused once it would
// pass cap-reserve; a clear may go up to the exact cap; past the cap everything is refused.
export const RESERVE_EVENTS=64,RESERVE_BYTES=64*1024;
export const STORE_CODES=Object.freeze({
  UNREADABLE:'STARTUP_STORE_UNREADABLE',SYMLINK:'STARTUP_STORE_SYMLINK',WRONG_TYPE:'STARTUP_STORE_WRONG_TYPE',NOT_OWNER:'STARTUP_STORE_NOT_OWNER',BAD_MODE:'STARTUP_STORE_BAD_MODE',
  HARDLINK:'STARTUP_STORE_HARDLINK',CHANGED:'STARTUP_STORE_CHANGED',MISSING:'STARTUP_STORE_MISSING',TOO_LARGE:'STARTUP_STORE_TOO_LARGE',TORN_TAIL:'STARTUP_STORE_TORN_TAIL',
  LINE_BAD:'STARTUP_STORE_LINE_BAD',CHAIN_BAD:'STARTUP_STORE_CHAIN_BAD',SEQ_BAD:'STARTUP_STORE_SEQ_BAD',EVENT_CAP:'STARTUP_STORE_TOO_MANY_EVENTS',BLOCK_CAP:'STARTUP_STORE_BLOCK_CAP',
  STATE_BAD:'STARTUP_STORE_STATE_BAD',CREATE_FAILED:'STARTUP_STORE_CREATE_FAILED',WRITE_FAILED:'STARTUP_STORE_WRITE_FAILED',INTERNAL:'STARTUP_STORE_INTERNAL'});
export const RUNTIME_CODES=Object.freeze({INTEGRITY:'M8_STORE_INTEGRITY',OUTCOME_CONFLICT:'M8_OUTCOME_CONFLICT',BLOCK_CAP:'STORE_BLOCK_CAP',EVENT_CAP:'STORE_EVENT_CAP',BAD_EVENT:'STORE_BAD_EVENT',
  DUP_BLOCK:'STORE_DUP_BLOCK',SIZE_CAP:'STORE_SIZE_CAP',NO_SUCH_BLOCK:'STORE_NO_SUCH_BLOCK',TARGET_MISMATCH:'STORE_TARGET_MISMATCH',OUTCOME_NO_BLOCK:'STORE_OUTCOME_NO_BLOCK',BLOCK_AFTER_OUTCOME:'STORE_BLOCK_AFTER_OUTCOME'});
const S=STORE_CODES,R=RUNTIME_CODES;
const REAL_FS={openSync,readSync,writeSync,fsyncSync,closeSync,fstatSync,lstatSync};
const ZERO='0'.repeat(64);
const HEX64=/^[0-9a-f]{64}$/,TOOL_RE=/^[a-z][a-z0-9_]{0,63}$/,CODE_RE=/^[A-Z][A-Z0-9_]{0,63}$/,REF_RE=/^[A-Za-z0-9._:-]{1,64}$/,AT_RE=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const CAUSES=['OUTCOME_NOT_OBSERVED','OUTCOME_UNKNOWN','HUMAN_REJECTED'],STATUSES=['executed','refused','unknown'];
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const uidOf=(spec,p)=>Number.isInteger(spec)?spec:typeof spec==='function'?spec(p):NaN;
const isAt=(s)=>typeof s==='string'&&AT_RE.test(s)&&new Date(s).toISOString()===s;
const FIELDS={start:['at'],block:['key','cause','nh','at','tool'],outcome:['nh','status','code','attempt_ref','at'],clear:['key','block_sha256','nonce_h','at'],lock_release:['pid','proc_start','boot_id','reason','at']};
const BOOT_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,RELEASE_REASONS=['DEAD','START_TIME','BOOT'];
const fieldOk={
  at:isAt,key:(x)=>typeof x==='string'&&HEX64.test(x),nh:(x)=>typeof x==='string'&&HEX64.test(x),block_sha256:(x)=>typeof x==='string'&&HEX64.test(x),nonce_h:(x)=>typeof x==='string'&&HEX64.test(x),
  cause:(x)=>CAUSES.includes(x),tool:(x)=>typeof x==='string'&&TOOL_RE.test(x),status:(x)=>STATUSES.includes(x),code:(x)=>typeof x==='string'&&CODE_RE.test(x),
  attempt_ref:(x)=>typeof x==='string'&&REF_RE.test(x),
  pid:(x)=>Number.isInteger(x)&&x>=1&&x<=4194304,proc_start:(x)=>typeof x==='string'&&/^[0-9]{1,20}$/.test(x),boot_id:(x)=>typeof x==='string'&&BOOT_RE.test(x),reason:(x)=>RELEASE_REASONS.includes(x)};
/** the ordered body of an event, or null when a field is missing / extra / of the wrong shape */
function bodyOf(type,seq,ev){
  const names=FIELDS[type];if(!names)return null;
  const b={v:1,seq,type};
  for(const n of names){if(!fieldOk[n](ev[n]))return null;b[n]=ev[n];}
  return b;
}
const hOf=(prevH,bodyJson)=>sha(prevH+'\n'+bodyJson);
function lineOf(type,seq,ev,prevH){
  const body=bodyOf(type,seq,ev);if(body===null)return null;
  const bj=JSON.stringify(body);const h=hOf(prevH,bj);
  return {line:JSON.stringify({...body,h})+'\n',block_sha256:sha(bj),at:body.at};
}
const freshState=()=>({blocks:new Map(),byNh:new Map(),outcomes:new Map(),clearNonces:new Set(),nEvents:0,lastH:ZERO,size:0,hw:0});
const DEFAULT_CAPS=Object.freeze({events:EVENT_CAP,bytes:MAX_BYTES,reserveEvents:RESERVE_EVENTS,reserveBytes:RESERVE_BYTES});
/** TEST-ONLY seam env.caps (small caps); null when a value is not an integer or the reserve does not fit under the cap */
function capsOf(x){
  if(x===undefined)return DEFAULT_CAPS;
  if(x===null||typeof x!=='object')return null;
  const c={...DEFAULT_CAPS,...x};
  for(const k of ['events','bytes','reserveEvents','reserveBytes'])if(!Number.isInteger(c[k])||c[k]<0)return null;
  if(c.reserveEvents>=c.events||c.reserveBytes>=c.bytes)return null;
  return Object.freeze(c);
}
/** pure: null when the event may be applied to this state, else a RUNTIME code. lineBytes = the bytes of the line that would be appended. */
function checkEvent(st,type,ev,lineBytes,caps){
  if(st.nEvents>=caps.events)return R.EVENT_CAP;
  if(type!=='clear'&&st.nEvents>=caps.events-caps.reserveEvents)return R.EVENT_CAP;
  if(st.size+lineBytes>caps.bytes)return R.SIZE_CAP;
  if(type!=='clear'&&st.size+lineBytes>caps.bytes-caps.reserveBytes)return R.SIZE_CAP;
  if(type==='block'){
    const ex=st.blocks.get(ev.key);
    if(st.outcomes.has(ev.nh))return R.BLOCK_AFTER_OUTCOME;
    if(st.byNh.has(ev.nh)&&st.byNh.get(ev.nh)!==ev.key)return R.DUP_BLOCK;
    // supersede: an existing block of this key may be replaced ONLY in the stricter direction, NOT_OBSERVED -> UNKNOWN, with the same nh.
    // UNKNOWN -> NOT_OBSERVED (or anything weaker, or the same strength again) is refused; each condition is its own line so each has its own control.
    if(ex&&ex.cause!=='OUTCOME_NOT_OBSERVED')return R.DUP_BLOCK;
    if(ex&&ev.cause!=='OUTCOME_UNKNOWN')return R.DUP_BLOCK;
    if(ex&&ex.nh!==ev.nh)return R.DUP_BLOCK;
    if(!ex&&st.blocks.size>=BLOCK_CAP)return R.BLOCK_CAP;
  }else if(type==='outcome'){
    if(st.outcomes.has(ev.nh))return R.OUTCOME_CONFLICT;
    const ub=ev.status==='unknown'?st.blocks.get(st.byNh.get(ev.nh)):undefined;
    if(ev.status==='unknown'&&(!ub||ub.cause!=='OUTCOME_UNKNOWN'))return R.OUTCOME_NO_BLOCK;
  }else if(type==='clear'){
    const b=st.blocks.get(ev.key);
    if(!b)return R.NO_SUCH_BLOCK;
    if(b.block_sha256!==ev.block_sha256)return R.TARGET_MISMATCH;
  }
  return null;
}
function applyEvent(st,type,ev,seq,lineBytes,h,blockSha){
  if(type==='block'){const ex=st.blocks.get(ev.key);if(ex)st.byNh.delete(ex.nh);
    st.blocks.set(ev.key,{key:ev.key,cause:ev.cause,nh:ev.nh,tool:ev.tool,at:ev.at,seq,block_sha256:blockSha});st.byNh.set(ev.nh,ev.key);}
  else if(type==='outcome'){st.outcomes.set(ev.nh,ev.status);
    if(ev.status!=='unknown'){const k=st.byNh.get(ev.nh);const b=k===undefined?undefined:st.blocks.get(k);
      if(b&&b.cause==='OUTCOME_NOT_OBSERVED'){st.blocks.delete(k);st.byNh.delete(ev.nh);}}}            // executed/refused remove only an OUTCOME_NOT_OBSERVED block
  else if(type==='clear'){const b=st.blocks.get(ev.key);st.blocks.delete(ev.key);if(b)st.byNh.delete(b.nh);st.clearNonces.add(ev.nonce_h);}   // the nonce hash of every clear, for the start-up cross-check with the nonce store
  st.nEvents=seq;st.lastH=h;st.size+=lineBytes;const t=Date.parse(ev.at);if(t>st.hw)st.hw=t;
}
/** parse + verify one stored line against the chain; returns {type,ev,h,blockSha} or {code} */
function parseLine(text,seq,prevH){
  let o;try{o=parseStrict(text);}catch{return {code:S.LINE_BAD};}
  if(o===null||typeof o!=='object'||Array.isArray(o)||o.v!==1||typeof o.type!=='string'||!FIELDS[o.type])return {code:S.LINE_BAD};
  if(o.seq!==seq)return {code:S.SEQ_BAD};
  const body=bodyOf(o.type,seq,o);if(body===null)return {code:S.LINE_BAD};
  if(typeof o.h!=='string'||!HEX64.test(o.h))return {code:S.LINE_BAD};
  if(JSON.stringify({...body,h:o.h})!==text)return {code:S.LINE_BAD};
  const bj=JSON.stringify(body);
  if(hOf(prevH,bj)!==o.h)return {code:S.CHAIN_BAD};
  return {type:o.type,ev:body,h:o.h,blockSha:sha(bj)};
}
/** replay a whole file text; returns {state} or {code} */
function replay(buf,caps){
  const st=freshState();
  if(buf.length===0)return {state:st};
  if(buf[buf.length-1]!==0x0a)return {code:S.TORN_TAIL};
  const lines=buf.toString('utf8').split('\n');lines.pop();
  if(Buffer.byteLength(lines.join('\n')+'\n')!==buf.length)return {code:S.LINE_BAD};                       // utf-8 that does not round-trip
  for(const text of lines){
    const seq=st.nEvents+1;
    if(seq>caps.events)return {code:S.EVENT_CAP};
    const p=parseLine(text,seq,st.lastH);if(p.code)return {code:p.code};
    const why=checkEvent({...st,nEvents:st.nEvents},p.type,p.ev,Buffer.byteLength(text)+1,caps);
    if(why!==null)return {code:why===R.BLOCK_CAP?S.BLOCK_CAP:why===R.EVENT_CAP?S.EVENT_CAP:why===R.SIZE_CAP?S.TOO_LARGE:S.STATE_BAD};
    applyEvent(st,p.type,p.ev,seq,Buffer.byteLength(text)+1,p.h,p.blockSha);
  }
  return {state:st};
}
const summary=(st)=>JSON.stringify({n:st.nEvents,h:st.lastH,size:st.size,hw:st.hw,blocks:[...st.blocks.values()].sort((a,b)=>a.key<b.key?-1:1),outcomes:[...st.outcomes.entries()].sort()});
function readAll(fs,fd,size){
  const buf=Buffer.alloc(size);let n=0;
  while(n<size){const r=fs.readSync(fd,buf,n,size-n,n);if(r<=0)break;n+=r;}
  return n===size?buf:null;
}
/** check stored bytes -> {ok, last_h, code?} */
export function checkBlockStoreBytes(buf){const r=replay(buf,DEFAULT_CAPS);return r.code?{ok:false,code:r.code}:{ok:true,last_h:r.state.lastH};}
/** Opens (or creates) the block store. cfgStore = config.block_store {path,dir,exists}. Never throws: {ok:true,store} | {ok:false,rc:2,code,stderr}. */
export function openBlockStoreCore(cfgStore,env){
  const refuse=(code)=>({ok:false,rc:2,code,stderr:code+'\n'});
  let fd=null;const fs={...REAL_FS,...(env&&env.fs?env.fs:{})};
  try{
    if(!cfgStore||typeof cfgStore.path!=='string'||typeof env.now!=='function')return refuse(S.INTERNAL);
    const caps=capsOf(env.caps);if(caps===null)return refuse(S.INTERNAL);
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
    if(fst.size>caps.bytes)return refuse(S.TOO_LARGE);
    if(created){let dfd=null;try{dfd=fs.openSync(dir,C.O_RDONLY|C.O_DIRECTORY);fs.fsyncSync(dfd);}catch{return refuse(S.CREATE_FAILED);}finally{if(dfd!==null)try{fs.closeSync(dfd);}catch{}}}
    const buf=readAll(fs,fd,fst.size);if(buf===null)return refuse(S.UNREADABLE);
    const rp=replay(buf,caps);if(rp.code)return refuse(rp.code);
    const st=rp.state;if(st.size!==fst.size)return refuse(S.LINE_BAD);
    // ---- live store
    const ident={ino:fst.ino,dev:fst.dev};let latch=null;
    const doLatch=(why)=>{if(latch===null)latch=why;return {ok:false,code:R.INTEGRITY};};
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
      const r2=replay(b,caps);
      if(r2.code)return 'CHAIN';
      if(summary(r2.state??freshState())!==summary(st))return 'MEMORY_MISMATCH';
      return null;
    };
    const append=(type,ev)=>{
      if(latch!==null)return {ok:false,code:R.INTEGRITY};
      const w=live();if(w!==null)return doLatch(w);
      if(type==='outcome'||type==='clear'){const rr=reread();if(rr!==null)return doLatch(rr);}
      if(ev===null||typeof ev!=='object'||!FIELDS[type])return {ok:false,code:R.BAD_EVENT};
      const seq=st.nEvents+1;const built=lineOf(type,seq,ev,st.lastH);
      if(built===null)return {ok:false,code:R.BAD_EVENT};
      const bytes=Buffer.from(built.line);
      const why=checkEvent(st,type,ev,bytes.length,caps);if(why!==null)return {ok:false,code:why};
      let wrote=-1;try{wrote=fs.writeSync(fd,bytes);}catch{}
      if(wrote!==bytes.length)return doLatch('WRITE_FAILED');
      try{fs.fsyncSync(fd);}catch{return doLatch('FSYNC_FAILED');}
      const body=JSON.parse(built.line);
      applyEvent(st,type,body,seq,bytes.length,body.h,built.block_sha256);
      return {ok:true,seq,block_sha256:built.block_sha256};
    };
    const first=append('start',{at:new Date(env.now()).toISOString()});
    if(!first.ok)return refuse(first.code===R.EVENT_CAP?S.EVENT_CAP:first.code===R.SIZE_CAP?S.TOO_LARGE:latch!==null?S.WRITE_FAILED:S.STATE_BAD);   // a store already inside the reserve cannot take its start line (a start is a normal event)
    const pick=(b)=>Object.freeze({...b});
    const store=Object.freeze({
      recordBlock:(x)=>append('block',{key:x?.key,cause:x?.cause,nh:x?.nh,at:new Date(env.now()).toISOString(),tool:x?.tool}),
      recordOutcome:(x)=>append('outcome',{nh:x?.nh,status:x?.status,code:x?.code,attempt_ref:x?.attempt_ref,at:new Date(env.now()).toISOString()}),
      recordClear:(x)=>append('clear',{key:x?.key,block_sha256:x?.block_sha256,nonce_h:x?.nonce_h,at:new Date(env.now()).toISOString()}),
      recordLockRelease:(x)=>append('lock_release',{pid:x?.pid,proc_start:x?.proc_start,boot_id:x?.boot_id,reason:x?.reason,at:new Date(env.now()).toISOString()}),
      isBlocked:(key)=>{const b=st.blocks.get(key);return b?pick(b):null;},
      blocks:()=>[...st.blocks.values()].map(pick),
      outcomeOf:(nh)=>st.outcomes.get(nh)??null,
      /** the nonce hashes named by the clear events of this store (a clear whose nonce is not in the nonce store is STARTUP_CLEAR_WITHOUT_NONCE) */
      clearNonces:()=>[...st.clearNonces],
      full:()=>st.blocks.size>=BLOCK_CAP||st.nEvents>=caps.events-caps.reserveEvents||st.size>=caps.bytes-caps.reserveBytes,   // true when a NORMAL event is no longer possible; a clear still fits until the exact cap
      highWater:()=>st.hw,
      events:()=>st.nEvents,
      latched:()=>latch,
      /** counts only: events now (the start line of this open included), the events cap, the reserve, and the usable events (cap - reserve) */
      usage:()=>Object.freeze({events:st.nEvents,cap:caps.events,reserve:caps.reserveEvents,usable:caps.events-caps.reserveEvents}),
      /** the integrity checks of a write, without writing: null or the latched reason */
      verify:()=>{if(latch!==null)return latch;const w=live()??reread();if(w!==null)doLatch(w);return latch;},
      close:()=>{try{fs.closeSync(fd);}catch{}fd=null;try{env.lock&&env.lock.release();}catch{}},
    });
    return {ok:true,store};
  }catch{
    try{if(fd!==null)fs.closeSync(fd);}catch{}
    return refuse(S.INTERNAL);
  }
}

/** Read-only counts of a store: the same path checks and the same replay as start-up, but the file is
 *  opened READ-ONLY, no start line is written, nothing is created, no lock is taken. A missing file is refused (MISSING): a count must not invent an empty store.
 *  Never throws: {ok:true,usage:{events,cap,reserve,usable}} | {ok:false,rc:2,code,stderr}. env: {ownerUid, fs (TEST-ONLY), caps (TEST-ONLY)}. */
function inspectState(cfgStore,env){
  const refuse=(code)=>({ok:false,rc:2,code,stderr:code+'\n'});
  let fd=null;const fs={...REAL_FS,...(env&&env.fs?env.fs:{})};
  try{
    if(!cfgStore||typeof cfgStore.path!=='string'||!env)return refuse(S.INTERNAL);
    const caps=capsOf(env.caps);if(caps===null)return refuse(S.INTERNAL);
    const path=cfgStore.path,dir=dirname(path);const owner=uidOf(env.ownerUid,path),ownerDir=uidOf(env.ownerUid,dir);
    if(!Number.isInteger(owner)||!Number.isInteger(ownerDir))return refuse(S.INTERNAL);
    const ds=fs.lstatSync(dir);
    if(ds.isSymbolicLink())return refuse(S.SYMLINK);
    if(!ds.isDirectory())return refuse(S.WRONG_TYPE);
    if(ds.uid!==ownerDir)return refuse(S.NOT_OWNER);
    if((ds.mode&0o7777)!==0o700)return refuse(S.BAD_MODE);
    let lst=null;try{lst=fs.lstatSync(path);}catch(e){if(!(e&&e.code==='ENOENT'))return refuse(S.UNREADABLE);}
    if(lst===null)return refuse(S.MISSING);
    if(lst.isSymbolicLink())return refuse(S.SYMLINK);
    if(!lst.isFile())return refuse(S.WRONG_TYPE);
    try{fd=fs.openSync(path,C.O_RDONLY|C.O_NOFOLLOW);}catch{return refuse(S.UNREADABLE);}
    const fst=fs.fstatSync(fd);
    if(fst.ino!==lst.ino||fst.dev!==lst.dev)return refuse(S.CHANGED);
    if(!fst.isFile())return refuse(S.WRONG_TYPE);
    if(fst.nlink!==1||lst.nlink!==1)return refuse(S.HARDLINK);
    if(fst.uid!==owner)return refuse(S.NOT_OWNER);
    if((fst.mode&0o7777)!==0o600)return refuse(S.BAD_MODE);
    if(fst.size>caps.bytes)return refuse(S.TOO_LARGE);
    const buf=readAll(fs,fd,fst.size);if(buf===null)return refuse(S.UNREADABLE);
    const rp=replay(buf,caps);if(rp.code)return refuse(rp.code);
    const st=rp.state;if(st.size!==fst.size)return refuse(S.LINE_BAD);
    return {ok:true,st,caps};
  }catch{return refuse(S.INTERNAL);}
  finally{if(fd!==null)try{fs.closeSync(fd);}catch{}}
}
export function inspectBlockStoreCore(cfgStore,env){
  const r=inspectState(cfgStore,env);if(!r.ok)return r;
  return {ok:true,usage:Object.freeze({events:r.st.nEvents,cap:r.caps.events,reserve:r.caps.reserveEvents,usable:r.caps.events-r.caps.reserveEvents})};
}

/** N1: can the admin release still be LOGGED? The admin session opens the store (one start line) and then appends one lock_release line; both are NORMAL
 *  events, so both are refused once the store is inside the reserve. Read-only (same checks and replay as store-usage); nothing is created, no lock is taken.
 *  A margin of ADMIN_LOG_BYTES covers the two lines.
 * N1 rest: `writable` says whether the file can be opened for append (O_WRONLY|O_APPEND|O_NOFOLLOW, the same inode as the lstat; no byte is
 *  written, nothing is truncated). A file that does not exist is NOT a failure only when the config says it does not exist yet (exists !== true): the admin session would
 *  create it in the checked 0700 directory, so the room is counted on an empty store. Never throws: {ok:true,room:boolean,writable:boolean} | {ok:false,rc:2,code,stderr}
 *  (the store cannot be inspected; the caller refuses). */
export const ADMIN_LOG_EVENTS=2,ADMIN_LOG_BYTES=1024;
function canAppend(path,env){
  const fs={...REAL_FS,...(env&&env.fs?env.fs:{})};let fd=null;
  try{
    const l=fs.lstatSync(path);fd=fs.openSync(path,C.O_WRONLY|C.O_APPEND|C.O_NOFOLLOW);const f=fs.fstatSync(fd);
    return !l.isSymbolicLink()&&f.isFile()&&f.ino===l.ino&&f.dev===l.dev;
  }catch{return false;}
  finally{if(fd!==null)try{fs.closeSync(fd);}catch{}}
}
export function adminLogRoom(cfgStore,env){
  let r=inspectState(cfgStore,env);let fresh=false;
  if(!r.ok&&r.code===S.MISSING&&cfgStore&&cfgStore.exists!==true){const caps=capsOf(env&&env.caps);if(caps!==null){r={ok:true,st:freshState(),caps};fresh=true;}}
  if(!r.ok)return r;
  const {st,caps}=r;
  const room=st.nEvents+ADMIN_LOG_EVENTS<=caps.events-caps.reserveEvents&&st.size+ADMIN_LOG_BYTES<=caps.bytes-caps.reserveBytes;
  const writable=fresh?true:canAppend(cfgStore.path,env);
  return {ok:true,room,writable};
}
