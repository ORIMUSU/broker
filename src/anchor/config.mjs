// The Tier 2 sinks named in the Broker's "anchor" config (tools/guard-broker.mjs), built and checked before the Broker serves anything:
//   witness_socket: {path:"/abs/witness.sock", key_id:"<32 hex>", id?, timeout_ms?}   the witness daemon (tools/guard-anchor-witness.mjs)
//   git:            {work:"/abs/anchor-work.git", branch?, bare:"/abs/remote.git"}    a local anchor repository, or
//                   {work, branch?, remote:"https://host/owner/repo", allow_host, allow_repo, token_path, step_timeout_ms?}   over HTTPS
// ("witness", the in-process witness directory, is built by the Broker itself because it reads a key file.)
// A bad entry throws {code}: ANCHOR_CONFIG_BAD, or the transport's own code (GIT_TOKEN_BAD_PERMS, GIT_REMOTE_NOT_ALLOWED, ...).
import {isAbsolute,normalize} from 'node:path';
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
