// common actuator: where the Broker finds delegations. A request names a delegation by sha256 only; the record itself
// comes from a file the Broker reads (owner = Broker uid, 0600/0400, directory without group/other bits, every ancestor
// root- or self-owned and not group/other writable, O_NOFOLLOW, <= 64 KiB, JSON array). An agent cannot hand the Broker a
// delegation. Re-read when the file changes (mtime/size/ino), so the owner can add one without a restart. Any problem with
// the file -> an empty store (every request DELEGATION_MISSING): fail closed.
import {lstatSync,openSync,readSync,closeSync,fstatSync,constants as FS} from 'node:fs';
import {isAbsolute,normalize,dirname} from 'node:path';
import {ancestorAllowed} from './evidence-key.mjs';
import {delegationSha} from './delegation.mjs';
import {createHash} from 'node:crypto';
const MAX=65536;
export function createDelegationStore(path){
  let cache=null,stamp=null,lastCode=null,lastSha=null,lastFile=null;
  const empty=(code)=>{cache=new Map();stamp=null;lastCode=code;lastSha=null;lastFile=null;return cache;};
  function load(){
    if(path==null)return empty('DELEGATIONS_NOT_CONFIGURED');
    const uid=typeof process.getuid==='function'?process.getuid():null;
    if(typeof path!=='string'||!isAbsolute(path)||normalize(path)!==path)return empty('DELEGATIONS_PATH_BAD');
    let st,dst;try{st=lstatSync(path);dst=lstatSync(dirname(path));}catch{return empty('DELEGATIONS_MISSING');}
    if(st.isSymbolicLink()||!st.isFile()||!dst.isDirectory())return empty('DELEGATIONS_BAD_FILE');
    const fm=st.mode&0o7777;if((fm!==0o600&&fm!==0o400)||(dst.mode&0o077))return empty('DELEGATIONS_BAD_PERMS');
    if(uid!==null&&(st.uid!==uid||dst.uid!==uid))return empty('DELEGATIONS_BAD_OWNER');
    for(let d=dirname(path);;d=dirname(d)){let a;try{a=lstatSync(d);}catch{return empty('DELEGATIONS_MISSING');}if(!ancestorAllowed(a,uid))return empty('DELEGATIONS_BAD_ANCESTOR');if(d===dirname(d))break;}
    const s=`${st.ino}:${st.size}:${st.mtimeMs}`;if(cache&&stamp===s)return cache;
    if(st.size>MAX)return empty('DELEGATIONS_TOO_LARGE');
    let fd;try{fd=openSync(path,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{return empty('DELEGATIONS_UNREADABLE');}
    let txt;try{const f=fstatSync(fd);if(f.ino!==st.ino)return empty('DELEGATIONS_RACE');const b=Buffer.alloc(f.size);let n=0;while(n<f.size){const r=readSync(fd,b,n,f.size-n,n);if(!r)break;n+=r;}txt=b.subarray(0,n).toString('utf8');}
    finally{try{closeSync(fd);}catch{}}
    let arr;try{arr=JSON.parse(txt);}catch{return empty('DELEGATIONS_BAD_JSON');}
    if(!Array.isArray(arr))return empty('DELEGATIONS_BAD_JSON');
    const m=new Map();for(const d of arr)m.set(delegationSha(d),d);   // a malformed record is kept: naming it gives DELEGATION_MALFORMED
    cache=m;stamp=s;lastCode=null;lastSha=createHash('sha256').update(txt).digest('hex');lastFile={uid:st.uid,mtime:new Date(st.mtimeMs).toISOString(),size:st.size};return m;
  }
  return {get:(sha)=>typeof sha==='string'&&/^[0-9a-f]{64}$/.test(sha)?(load().get(sha)??null):null,size:()=>load().size,status:()=>{load();return lastCode;},
    // what the Broker journals as a policy change: the file's sha256 (null when it cannot be used), its records, owner uid and mtime
    snapshot:()=>{const m=load();return {code:lastCode,sha256:lastSha,records:[...m.entries()],file:lastFile};}};
}
