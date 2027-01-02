// the per-operation owner config, loaded ONCE in the common layer for every registered kind alike, so a new
// operation needs no config code of its own: the Broker config's actuators[<kind>] when it is a non-empty object, else
// <Broker cwd>/actuator-config/<kind>.json (before, only the built-in modules read that file themselves; a new module that used
// ctx.config got the empty {} from actuators[<kind>]). The file must be a regular file (opened without following a symlink) owned by the Broker uid,
// without group/other write, at most 64 KiB, one JSON object. Anything else gives null and the operation refuses (fail closed).
// Read on every call, as the modules did; nothing is cached. This is the only reader of these files: actuator modules use ctx.config
// and, without one, fall back to this same loader (never a direct read).
import {openSync,fstatSync,readSync,closeSync,constants as FS} from 'node:fs';
import {join} from 'node:path';
const KIND_RE=/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*)+$/;
/** ownedByOwner: only for `guard doctor`, which may inspect files of another Broker user; the Broker itself uses its own uid */
export function actuatorConfig(kind,inline,dir=process.cwd(),ownedByOwner=(st)=>st.uid===process.getuid()){
  if(inline&&typeof inline==='object'&&!Array.isArray(inline)&&Object.keys(inline).length)return inline;
  if(typeof kind!=='string'||!KIND_RE.test(kind))return null;
  const f=join(dir,'actuator-config',kind+'.json');let fd;
  try{fd=openSync(f,FS.O_RDONLY|FS.O_NOFOLLOW|FS.O_NONBLOCK);}catch(e){return e&&(e.code==='ENOENT'||e.code==='ENOTDIR')?inline??null:null;}   // no file: as before
  try{const st=fstatSync(fd);if(!st.isFile()||!ownedByOwner(st)||(st.mode&0o022)||st.size>65536)return null;
    const b=Buffer.alloc(st.size);let n=0;while(n<b.length){const r=readSync(fd,b,n,b.length-n,n);if(!r)break;n+=r;}
    if(n!==b.length)return null;
    const c=JSON.parse(b.toString('utf8'));return c&&typeof c==='object'&&!Array.isArray(c)?c:null;}catch{return null;}finally{closeSync(fd);}
}
