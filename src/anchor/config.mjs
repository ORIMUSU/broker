// The Tier 2 sinks named in the Broker's "anchor" config (tools/guard-broker.mjs), built and checked before the Broker serves anything:
//   witness_socket: {path:"/abs/witness.sock", key_id:"<32 hex>", id?, timeout_ms?}   the witness daemon (tools/guard-anchor-witness.mjs)
//   git:            {work:"/abs/anchor-work.git", branch?, bare:"/abs/remote.git"}    a local anchor repository, or
//                   {work, branch?, remote:"https://host/owner/repo", allow_host, allow_repo, token_path, step_timeout_ms?}   over HTTPS
//   witness:        {dir:"/abs/dir", key_path:"/abs/key", id?}   an in-process witness directory (buildWitnessSink)
// A bad entry throws {code}: ANCHOR_CONFIG_BAD, or the transport's own code (GIT_TOKEN_BAD_PERMS, GIT_REMOTE_NOT_ALLOWED, ...).
import {isAbsolute,normalize} from 'node:path';
import {openSync,fstatSync,readSync,closeSync,constants as FS} from 'node:fs';
import {createWitnessAnchorSink} from './witness.mjs';
import {createWitnessSocketSink} from './witness-client.mjs';
import {createGitAnchorSink} from './git-sink.mjs';
export const TIER2_KEYS=Object.freeze(['witness','witness_socket','git']);
const fail=(code)=>Object.assign(Error(code),{code});
const obj=(x)=>x&&typeof x==='object'&&!Array.isArray(x);
const abs=(p)=>typeof p==='string'&&isAbsolute(p)&&normalize(p)===p;
const GIT_KEYS=['id','work','branch','bare','remote','allow_host','allow_repo','token_path','test_only','test_ca_file','step_timeout_ms'];
/** sinks for witness_socket and git (in that order); [] when neither is named */
export function buildTier2Sinks(a){const sinks=[];
  if(a.witness_socket!==undefined){const w=a.witness_socket;
    if(!obj(w)||Object.keys(w).some((k)=>!['path','key_id','id','timeout_ms'].includes(k))||!abs(w.path))throw fail('ANCHOR_CONFIG_BAD');
    try{sinks.push(createWitnessSocketSink({socket:w.path,keyId:w.key_id,...(w.id!==undefined?{id:w.id}:{}),...(w.timeout_ms!==undefined?{timeoutMs:w.timeout_ms}:{})}));}
    catch(e){throw Object.assign(fail('ANCHOR_CONFIG_BAD'),typeof e?.detail==='string'?{detail:'anchor.witness_socket.path: '+e.detail}:{});}}
  if(a.git!==undefined){const g=a.git;
    if(!obj(g)||Object.keys(g).some((k)=>!GIT_KEYS.includes(k)))throw fail('ANCHOR_CONFIG_BAD');
    try{sinks.push(createGitAnchorSink(g));}catch(e){throw fail(typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:'ANCHOR_CONFIG_BAD');}}
  return sinks;}
const failD=(code,detail)=>Object.assign(fail(code),{detail});
/** the in-process witness sink; its key is a regular file of this uid, mode 0600 or 0400, 32 to 4096 bytes */
export function buildWitnessSink(witness){
  if(!obj(witness)||Object.keys(witness).some((k)=>!['dir','key_path','id'].includes(k)))throw failD('ANCHOR_CONFIG_BAD','witness takes dir, key_path and id');
  for(const k of ['dir','key_path'])if(!abs(witness[k]))throw failD('ANCHOR_CONFIG_BAD','witness.'+k+' must be an absolute normalised path');
  let key=null;{let fd;try{fd=openSync(witness.key_path,FS.O_RDONLY|FS.O_NOFOLLOW);}catch(e){throw fail('WITNESS_KEY_UNREADABLE');}
    try{const st=fstatSync(fd);const m=st.mode&0o777;if(!st.isFile()||st.uid!==process.getuid()||(m!==0o600&&m!==0o400)||st.size<32||st.size>4096)throw failD('WITNESS_KEY_BAD','a regular file of this uid, mode 0600 or 0400, 32 to 4096 bytes');
      const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(!r)break;n+=r;}if(n!==st.size)throw fail('WITNESS_KEY_UNREADABLE');key=b;}
    finally{try{closeSync(fd);}catch{}}}
  return createWitnessAnchorSink({dir:witness.dir,key,...(witness.id!==undefined?{id:witness.id}:{})});}
