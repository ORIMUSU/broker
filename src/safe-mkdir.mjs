// One guard in front of every recursive mkdir that takes a user-supplied path: a path under /proc or /sys is refused before mkdir is called.
// Node's recursive mkdir does not return for some paths in these pseudo file systems (it keeps retrying a parent that can never be
// created), so a typo such as --dir /proc/x/ws would hang the command. The check resolves the path the way the kernel will: component by
// component, following every existing symlink with realpath and applying ".." to the resolved directory (not to the text), in a bounded
// number of steps. Both the textual absolute path and that resolved path must lie outside /proc and /sys. safeMkdirSync then creates
// exactly the resolved path it checked, so a symlink followed by ".." cannot lead mkdir somewhere the check did not look.
// The check itself never creates, opens or follows anything beyond lstat and realpath of existing components; safeMkdirSync then makes
// the directories level by level (see below), so that a name swapped after the check cannot redirect it.
import {mkdirSync,lstatSync,realpathSync,openSync,closeSync,writeSync,fstatSync,statfsSync,rmdirSync,constants as FSC} from 'node:fs';
import {resolve,dirname,join,isAbsolute} from 'node:path';
export const PSEUDO_FS_ROOTS=Object.freeze(['/proc','/sys']);
const MAX_STEPS=4096;   // more than the number of components any path within PATH_MAX can have
const under=(p)=>PSEUDO_FS_ROOTS.some((r)=>p===r||p.startsWith(r+'/'));
const refuse=(code,path,extra={})=>Object.assign(new Error(code+': '+path),{code,path,...extra});
const exists=(p)=>{try{lstatSync(p);return true;}catch{return false;}};
/** the nearest existing ancestor of an absolute path (the path itself if it exists), found in a bounded walk */
export function nearestExistingAncestor(abs){let d=abs;
  for(let i=0;i<=MAX_STEPS;i++){if(exists(d))return d;const up=dirname(d);if(up===d)return d;d=up;}
  throw refuse('PATH_TOO_DEEP',abs);}
/** the path as the kernel will resolve it: existing components through realpath, ".." applied to the resolved parent */
export function physicalPath(p){
  const parts=p.split('/');if(parts.length>MAX_STEPS)throw refuse('PATH_TOO_DEEP',p);
  let cur=isAbsolute(p)?'/':realpathSync(process.cwd());let real=true;   // real: cur exists and is already resolved
  for(const c of parts){if(c===''||c==='.')continue;
    if(c==='..'){cur=dirname(cur);real=exists(cur);continue;}   // cur is a resolved prefix plus not-yet-existing names, so an existing cur is resolved
    const next=join(cur,c);
    if(real&&exists(next)){try{cur=realpathSync(next);}catch(e){throw refuse('PATH_BAD',p);}}else{cur=next;real=false;}}
  return cur;}
/** throws {code:'PATH_PSEUDO_FS'} for a path under /proc or /sys (also through a symlink, with or without ".."), {code:'PATH_AMBIGUOUS'} for a
 *  ".." after a symlink (the kernel and path.resolve would disagree); returns the resolved path */
export function checkMkdirTarget(p){
  if(typeof p!=='string'||p.length===0||p.includes('\0'))throw refuse('PATH_BAD',String(p));
  const abs=resolve(p);if(under(abs))throw refuse('PATH_PSEUDO_FS',abs);
  const phys=physicalPath(p);if(under(phys))throw refuse('PATH_PSEUDO_FS',abs);
  // ".." after a symlink means one directory to the kernel and another to path.resolve/join (which most callers use afterwards):
  // refuse it rather than let the checked path and the used path differ
  if(phys!==physicalPath(abs))throw refuse('PATH_AMBIGUOUS',abs);
  return phys;}
// ---------------------------------------------------------------- creating the checked path, one level at a time
// The check above runs before anything is made, so a name could be swapped for a symlink in between (by another process of the same
// user). safeMkdirSync therefore never hands the whole path to one recursive mkdir:
//  1. It walks the checked path from "/", opening every existing level with O_DIRECTORY | O_NOFOLLOW (a symlink in place of a directory
//     is refused, never followed) and reaching the next level through the open directory (/proc/self/fd/N/NAME: the nearest thing Node
//     has to openat). A name swapped higher up cannot redirect anything made below, and nothing is made outside the checked path.
//  2. With trustedUids, every existing ancestor must belong to one of those users or to root and not be writable by group or others
//     (a sticky directory only when a trusted user owns it). This is decided before the first directory is made, so a failure creates nothing.
//  3. Each created level is opened again (a directory, not on /proc or /sys, by statfs); at the end the whole path must still resolve to
//     itself and to the directory that was made. A mismatch fails with PATH_CHANGED and removes what this call created, each only while
//     it is still the same directory and empty.
//  4. Only when /proc/self/fd cannot be used, levels are addressed by path; then the same-directory check (device and inode of every open
//     level against its path) runs before each step, and what was created is cleaned up and recorded (see journal).
// Limits: PATH_TOO_DEEP (levels), PATH_TIMEOUT (time); symlink hops are bounded by the kernel in checkMkdirTarget. A failure never hangs.
const DEADLINE_MS=10000,MAX_NEW_LEVELS=128;
/** a single path component this module will create or open: not empty, not "." or "..", no "/" and no NUL */
export const isValidName=(n)=>typeof n==='string'&&n.length>0&&n!=='.'&&n!==('..')&&!n.includes('/')&&!n.includes('\0');
const PSEUDO_FS_MAGIC=new Set([0x9fa0,0x62656572]);   // statfs f_type of procfs and sysfs
const O_PATH_GENERIC=0o10000000;                      // Linux O_PATH on these architectures: a directory that may be entered but not read
const O_PATH_ARCH=new Set(['x64','ia32','arm','arm64','riscv64']);
const CLOEXEC=FSC.O_CLOEXEC??0;
function openDir(p){
  try{return openSync(p,FSC.O_RDONLY|FSC.O_DIRECTORY|FSC.O_NOFOLLOW|CLOEXEC);}
  catch(e){if(e&&e.code==='EACCES'&&O_PATH_ARCH.has(process.arch))return openSync(p,O_PATH_GENERIC|FSC.O_DIRECTORY|FSC.O_NOFOLLOW|CLOEXEC);throw e;}}
/** why a directory may not be an ancestor of what is created, or null: not owned by a trusted user or root, or writable by group/others */
function untrustedBecause(st,uids){const own=uids.includes(st.uid);
  if(!own&&st.uid!==0)return 'owned by uid '+st.uid+', not by a trusted user or root';
  if(st.mode&0o022&&!((st.mode&0o1000)&&own))return 'writable by group or others (mode '+(st.mode&0o7777).toString(8)+')';
  return null;}
function journalWrite(file,rec){let fd=null;try{fd=openSync(file,FSC.O_WRONLY|FSC.O_APPEND|FSC.O_CREAT|FSC.O_NOFOLLOW|CLOEXEC,0o600);writeSync(fd,JSON.stringify(rec)+'\n');return null;}
  catch(e){return String(e&&e.code||'JOURNAL_WRITE_FAILED');}finally{if(fd!==null)try{closeSync(fd);}catch{}}}
/** mkdir -p of the path checkMkdirTarget(p) resolved and checked. Returns the first directory it created (undefined when all existed), like
 *  mkdirSync(..,{recursive:true}); opts.mode is the mode of each directory it creates. Fails with PATH_CHANGED (the path stopped meaning what
 *  was checked; what this call made is removed, .leftover lists any it could not remove), PATH_UNTRUSTED, PATH_PSEUDO_FS, PATH_TOO_DEEP,
 *  PATH_TIMEOUT, or the system error (EACCES, EEXIST, ENOTDIR, ...) as mkdir would.
 *  extra: trustedUids (array of uids; see 2.), journal (absolute file; one JSON line per cleanup, appended 0600, never through a symlink);
 *  for tests only: hook(event) {phase:'before-open'|'before-mkdir'|'before-mkdir-final'|'after-mkdir'|'before-verify',dir,name,path}, now(), deadlineMs,
 *  noProc (act as if /proc/self/fd were unusable), stat(path,st) (returns {uid,mode} to use for the ancestor policy). */
export function safeMkdirSync(p,opts={},extra={}){
  const phys=checkMkdirTarget(p);
  const hook=typeof extra.hook==='function'?extra.hook:()=>{},now=typeof extra.now==='function'?extra.now:Date.now,limit=extra.deadlineMs??DEADLINE_MS,t0=now();
  const trusted=Array.isArray(extra.trustedUids)?extra.trustedUids:null;
  const names=phys.split('/').filter(Boolean);
  if(names.length>MAX_STEPS)throw refuse('PATH_TOO_DEEP',phys);
  const mk=opts.mode===undefined?{}:{mode:opts.mode};
  const fds=[],paths=['/'],made=[];   // fds[i] is the open directory paths[i] (closed once nothing needs it); made: what this call created
  let viaProc=false;
  const at=(i,name)=>viaProc?'/proc/self/fd/'+fds[i]+'/'+name:join(paths[i],name);
  const shown=(e,i)=>{if(!viaProc)return e;const from='/proc/self/fd/'+fds[i]+'/',to=paths[i]==='/'?'/':paths[i]+'/';
    if(e&&typeof e.path==='string')e.path=e.path.split(from).join(to);if(e&&typeof e.message==='string')e.message=e.message.split(from).join(to);return e;};
  const sysErr=(code,errno,child)=>Object.assign(new Error(code+': '+(code==='EEXIST'?'file already exists':'not a directory')+', mkdir '+child),{code,errno,syscall:'mkdir',path:child});
  const changed=(detail)=>refuse('PATH_CHANGED',phys,{detail});
  const policy=(path,st)=>{if(!trusted)return;const o={uid:st.uid,mode:st.mode,...(typeof extra.stat==='function'?extra.stat(path,st)??{}:{})};
    const why=untrustedBecause(o,trusted);if(why)throw refuse('PATH_UNTRUSTED',phys,{detail:path+' is '+why});};
  const sameDir=(i)=>{const a=fstatSync(fds[i]),b=lstatSync(paths[i]);if(!b.isDirectory()||a.dev!==b.dev||a.ino!==b.ino)throw changed(paths[i]+' is no longer the directory that was opened');};
  const rollback=()=>{const removed=[],left=[];
    for(const m of [...made].reverse()){try{const s=lstatSync(at(m.parent,m.name));
        if(!s.isDirectory()||s.isSymbolicLink()||s.dev!==m.dev||s.ino!==m.ino){left.push(m.path);continue;}
        rmdirSync(at(m.parent,m.name));removed.push(m.path);}catch{left.push(m.path);}}
    return {removed,left};};
  try{
    // strict (trustedUids): checkMkdirTarget resolves a symbolic link that already exists, and the walk below sees only the resolved path, so
    // a link planted in a folder another user can write would be followed and only its target checked. The path as given must therefore pass
    // through no symbolic link, and every existing folder above it must pass the same policy. Decided before anything is created.
    if(trusted){const parts=resolve(p).split('/').filter(Boolean);let cur='/';policy('/',lstatSync('/'));
      for(let i=0;i<parts.length;i++){const next=join(cur,parts[i]);let st=null;
        try{st=lstatSync(next);}catch(e){if(e&&e.code==='ENOENT')break;throw refuse('PATH_UNTRUSTED',phys,{detail:next+' cannot be inspected ('+String(e&&e.code||'error')+')'});}
        if(st.isSymbolicLink())throw refuse('PATH_UNTRUSTED',phys,{detail:next+' is a symbolic link; a strict path must not pass through one'});
        if(i<parts.length-1)policy(next,st);cur=next;}
      // phys is what checkMkdirTarget resolved; with no link on the way it equals the path as given. A link seen there and gone again by the
      // walk above makes them differ: refused too, so a link swapped in and out between the two looks cannot redirect anything.
      if(phys!==resolve(p))throw refuse('PATH_UNTRUSTED',phys,{detail:resolve(p)+' resolved through a symbolic link; a strict path must not pass through one'});}
    fds[0]=openDir('/');
    if(!extra.noProc){try{const probe=openSync('/proc/self/fd/'+fds[0],FSC.O_RDONLY|FSC.O_DIRECTORY|CLOEXEC);const a=fstatSync(probe),b=fstatSync(fds[0]);closeSync(probe);viaProc=a.ino===b.ino&&a.dev===b.dev;}catch{viaProc=false;}}
    if(names.length)policy('/',fstatSync(fds[0]));
    for(let i=0;i<names.length;i++){
      const name=names[i];if(!isValidName(name))throw refuse('PATH_BAD',phys);   // checked again for every level, whatever the caller gave
      if(now()-t0>limit)throw refuse('PATH_TIMEOUT',phys);
      const child=join(paths[i],name),ev={dir:paths[i],name,path:child},last=i===names.length-1;
      const tryOpen=()=>{try{return openDir(at(i,name));}
        catch(e){const c=e&&e.code;if(c==='ENOENT')return null;
          if(c==='ELOOP'||c==='ENOTDIR'){let s=null;try{s=lstatSync(at(i,name));}catch{}
            if(!s||s.isSymbolicLink())throw changed(child+' is now a symbolic link or gone');
            throw sysErr(last?'EEXIST':'ENOTDIR',last?-17:-20,child);}
          throw shown(e,i);}};
      hook({...ev,phase:'before-open'});
      if(!viaProc)sameDir(i);
      let fd=tryOpen(),existed=true,mine=false;
      if(fd===null){existed=false;
        if(made.length>=MAX_NEW_LEVELS)throw refuse('PATH_TOO_DEEP',phys);
        hook({...ev,phase:'before-mkdir'});
        if(!viaProc)sameDir(i);
        hook({...ev,phase:'before-mkdir-final'});   // the last moment before the system call (tests: shows what a swap here can and cannot do)
        try{mkdirSync(at(i,name),mk);mine=true;}catch(e){if(!(e&&e.code==='EEXIST'))throw shown(e,i);}   // EEXIST: made by someone else meanwhile; it is opened (never followed) next
        // recorded at once: a swap right after mkdir must not hide a directory this call made (it is then removed, or reported as left over)
        if(mine){let id=null;try{const s=lstatSync(at(i,name));if(s.isDirectory()&&!s.isSymbolicLink())id=s;}catch{}
          made.push({parent:i,name,path:child,dev:id?id.dev:null,ino:id?id.ino:null});}
        hook({...ev,phase:'after-mkdir'});
        fd=tryOpen();if(fd===null)throw changed(child+' disappeared while it was being created');
        if(mine){const m=made[made.length-1],s=fstatSync(fd);if(m.dev===null||s.dev!==m.dev||s.ino!==m.ino){try{closeSync(fd);}catch{}throw changed(child+' is not the directory that was made');}}}
      fds[i+1]=fd;paths.push(child);
      const st=fstatSync(fd);if(!st.isDirectory())throw changed(child+' is not a directory');
      let fsType=null;try{fsType=statfsSync(viaProc?'/proc/self/fd/'+fd:child).type;}catch{}
      if(fsType!==null&&PSEUDO_FS_MAGIC.has(Number(fsType)))throw refuse('PATH_PSEUDO_FS',phys);
      if(existed&&!last)policy(child,st);
      if(existed&&made.length===0){try{closeSync(fds[i]);}catch{}fds[i]=null;}   // nothing made yet: the parent is not needed any more
      if(!existed&&!mine)made.push({parent:i,name,path:child,dev:st.dev,ino:st.ino});
    }
    hook({phase:'before-verify',dir:phys,name:'',path:phys});
    if(names.length){const lastSt=fstatSync(fds[names.length]);let real=null,ls=null;try{real=realpathSync(phys);ls=lstatSync(phys);}catch{}
      if(real!==phys||!ls||!ls.isDirectory()||ls.dev!==lastSt.dev||ls.ino!==lastSt.ino)throw changed(phys+' no longer resolves to the directory that was made');}
    return made.length?made[0].path:undefined;
  }catch(e){
    const r=made.length?rollback():{removed:[],left:[]};
    if(e&&typeof e==='object'){if(r.left.length)e.leftover=r.left;
      if(['PATH_CHANGED','PATH_TIMEOUT','PATH_PSEUDO_FS','PATH_UNTRUSTED','PATH_TOO_DEEP'].includes(e.code))
        e.message=e.code+': '+phys+(e.detail?' ('+e.detail+')':'')+(made.length?(r.left.length?'; could not remove: '+r.left.join(', '):'; what it created was removed'):'; nothing was created');
      if(made.length&&typeof extra.journal==='string'){const je=journalWrite(extra.journal,{at:new Date().toISOString(),event:'mkdir-cleanup',target:phys,code:String(e.code??'ERROR'),via:viaProc?'fd':'path',removed:r.removed,leftover:r.left});if(je)e.journalError=je;}}
    throw e;
  }finally{for(const f of fds.splice(0))if(f!==null&&f!==undefined)try{closeSync(f);}catch{}}
}
