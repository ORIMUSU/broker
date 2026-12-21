// IMMUNE Guard MCP shell: single-instance lock. Trusted side; never reachable from an MCP tool.
// The shell takes the lock before it opens the block store and holds it until close(); the offline admin command calls the SAME function and is refused
// while the lock exists. The lock file is created with O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600, and holds {pid, started_at, proc_start, boot_id}:
// proc_start = field 22 of /proc/<pid>/stat (the process start time in clock ticks since boot), boot_id = /proc/sys/kernel/random/boot_id.
// the acquire code NEVER reads a lock back and NEVER removes a lock it did not create: there is NO auto-reclaim. A stale lock is released
// only by the admin command (lock-admin.mjs, `mcp-shell-admin release-stale-lock`), by hand, through removeLockIfSame below (the same function the holder's
// release() uses), and only when the recorded pid is NOT alive with the same start time and the same boot_id.
// Fail-closed: any problem -> {ok:false, code}. The code is the only text.
// env: {ownerUid (integer, or TEST-ONLY a function path->uid), now (ms), pid, proc (TEST-ONLY {readStat(pid), readBootId()}), fs (TEST-ONLY partial override of the fs calls)}.
import {openSync,writeSync,readSync,fsyncSync,closeSync,fstatSync,lstatSync,unlinkSync,readFileSync,constants as C} from 'node:fs';
import {dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {darwinProcStart} from '../platform.mjs';
export const LOCK_CODES=Object.freeze({HELD:'STARTUP_LOCK_HELD',PARENT:'STARTUP_LOCK_PARENT',CREATE_FAILED:'STARTUP_LOCK_CREATE_FAILED',BAD:'STARTUP_LOCK_BAD',WRITE_FAILED:'STARTUP_LOCK_WRITE_FAILED',PROC:'STARTUP_LOCK_PROC_UNREADABLE'});
const L=LOCK_CODES;
const REAL_FS={openSync,writeSync,readSync,fsyncSync,closeSync,fstatSync,lstatSync,unlinkSync};
export const BOOT_ID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,PROC_START_RE=/^[0-9]{1,20}$/;
/** the real process-start and boot-id reads (Linux: /proc; macOS: ps + sysctl kern.bootsessionuuid); both throw when unreadable */
export const REAL_PROC=Object.freeze(process.platform==='darwin'?{
  readStat:(pid)=>{
    const start=darwinProcStart(Number(pid));
    if(start===null)throw Object.assign(new Error('ESRCH'),{code:'ESRCH'});
    return pid+' (p) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 '+start;
  },
  readBootId:()=>{
    const r=spawnSync('/usr/sbin/sysctl',['-n','kern.bootsessionuuid'],{encoding:'utf8',env:{PATH:'/usr/sbin:/usr/bin:/bin',LC_ALL:'C'}});
    if(r.status!==0)throw new Error('sysctl kern.bootsessionuuid failed');
    const id=String(r.stdout||'').trim().toLowerCase();
    if(!BOOT_ID_RE.test(id))throw new Error('invalid kern.bootsessionuuid');
    return id;
  }
}:{readStat:(pid)=>readFileSync('/proc/'+pid+'/stat','utf8'),readBootId:()=>readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim()});
/** field 22 of a /proc/<pid>/stat text, or null. The comm field (2) may contain spaces and parentheses, so the fields are counted after the LAST ')'. */
export function parseProcStart(text){
  if(typeof text!=='string')return null;
  const i=text.lastIndexOf(')');if(i<0)return null;
  const rest=text.slice(i+1).trim().split(' ');                                                         // rest[0] is field 3 (state)
  const v=rest[19];return typeof v==='string'&&PROC_START_RE.test(v)&&rest.length>=20?v:null;           // field 22 = rest[19]
}
const uidOf=(spec,p)=>Number.isInteger(spec)?spec:typeof spec==='function'?spec(p):NaN;
/** true when lockPath is still the file {ino,dev} we mean (not a symlink, one link) */
function sameFile(fs,lockPath,mine){try{const s=fs.lstatSync(lockPath);return !s.isSymbolicLink()&&s.ino===mine.ino&&s.dev===mine.dev&&s.nlink===1;}catch{return false;}}
/** THE removal function: unlinks lockPath only if it is still the file {ino,dev}; true when removed. Used by the holder's release() and by the admin release. */
export function removeLockIfSame(fs,lockPath,mine){
  if(!sameFile(fs,lockPath,mine))return false;
  try{fs.unlinkSync(lockPath);return true;}catch{return false;}
}
export function acquireInstanceLock(lockPath,env){
  const fs={...REAL_FS,...(env.fs??{})};const dir=dirname(lockPath);
  let fd=null,created=false;
  const bail=(code)=>{try{if(fd!==null)fs.closeSync(fd);}catch{}if(created){try{fs.unlinkSync(lockPath);}catch{}}return {ok:false,code};};
  try{
    const ds=fs.lstatSync(dir);
    if(ds.isSymbolicLink()||!ds.isDirectory())return {ok:false,code:L.PARENT};
    if(ds.uid!==uidOf(env.ownerUid,dir))return {ok:false,code:L.PARENT};
    if((ds.mode&0o022)!==0)return {ok:false,code:L.PARENT};
    // what the lock records about its holder; if we cannot read it we do not take the lock (a stale lock could never be told from a live one)
    const pid=env.pid??process.pid,proc=env.proc??REAL_PROC;let procStart=null,bootId=null;
    try{procStart=parseProcStart(proc.readStat(pid));bootId=proc.readBootId();}catch{return {ok:false,code:L.PROC};}
    if(procStart===null||typeof bootId!=='string'||!BOOT_ID_RE.test(bootId))return {ok:false,code:L.PROC};
    let exclErr=null;try{fd=fs.openSync(lockPath,C.O_WRONLY|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW,0o600);created=true;}catch(e){exclErr=e;}
    if(!created)return {ok:false,code:exclErr&&exclErr.code==='EEXIST'?L.HELD:L.CREATE_FAILED};
    const lst=fs.lstatSync(lockPath),fst=fs.fstatSync(fd);
    if(lst.isSymbolicLink()||!fst.isFile()||lst.ino!==fst.ino||lst.dev!==fst.dev)return bail(L.BAD);
    if(fst.nlink!==1)return bail(L.BAD);
    if(fst.uid!==uidOf(env.ownerUid,lockPath)||(fst.mode&0o7777)!==0o600)return bail(L.BAD);
    const body=Buffer.from(JSON.stringify({pid,started_at:new Date(env.now()).toISOString(),proc_start:procStart,boot_id:bootId})+'\n');
    if(fs.writeSync(fd,body)!==body.length)return bail(L.WRITE_FAILED);
    fs.fsyncSync(fd);
    let dfd=null;try{dfd=fs.openSync(dir,C.O_RDONLY|C.O_DIRECTORY);fs.fsyncSync(dfd);}finally{if(dfd!==null)try{fs.closeSync(dfd);}catch{}}
    const mine={ino:fst.ino,dev:fst.dev};let released=false;
    return {ok:true,
      /** false when the lock file was removed / replaced / got another link since we created it */
      stillHeld:()=>!released&&sameFile(fs,lockPath,mine),
      /** removes the file only if it is still the one we created; true when removed */
      release:()=>{if(released)return false;released=true;try{fs.closeSync(fd);}catch{}fd=null;return removeLockIfSame(fs,lockPath,mine);}};
  }catch{return bail(L.CREATE_FAILED);}
}
