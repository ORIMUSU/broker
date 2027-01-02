// IMMUNE Guard MCP shell: real Guard wiring (the s4 and mcp-shell repositories stay separate). Trusted side only.
// The config may name the wiring (top-level `guard_wiring`, optional; without it the launcher keeps refusing with HOST_WIRING_NOT_IMPLEMENTED):
//   {"s4_dir": "/abs/s4-checkout", "s4_src_sha256": "<64 hex>", "host_module": "/abs/host.mjs", "host_options": {...plain JSON, optional}}
// loadGuardWiring(w, {rootUid, requireProdGuard}) runs at launcher step 5, BEFORE the lock or a store is touched, and refuses with ONE code:
//   1 shape: only the 4 keys, the 3 required ones present, pin 64 lowercase hex, host_options a plain JSON object <= 16 KiB   WIRING_CONFIG_BAD
//   2 every path absolute, normalised, no NUL, no trailing slash, <= 4096                                                  WIRING_PATH_BAD / WIRING_PATH_NOT_ABSOLUTE
//   3 every path component from / : no symlink; ancestors owned by root (or rootUid) and not g/o writable; the s4 dir, every entry of
//     s4_dir/src (recursive: only directories and regular files, nlink 1 for files) and the host module owned by rootUid, not g/o writable
//                                                                                     WIRING_PATH_UNREADABLE / WIRING_PATH_SYMLINK / WIRING_PATH_UNTRUSTED
//   4 the s4 src tree matches the pin: sha256 of the manifest "<sha256(file)>  src/<rel>\n" over every file, sorted by path    WIRING_S4_PIN_MISMATCH
//   5 import s4 src/guard.mjs, src/external-send.mjs, src/nonoverridable.mjs and the host module                             WIRING_LOAD_FAILED
//   6 the s4 API surface: createGuard, isExternalSend, EXTERNAL_SEND_TOOLS, NON_OVERRIDABLE                                   WIRING_S4_API_MISSING
//   7 the host module exports createShellGuard(ctx)                                                                         WIRING_HOST_API_MISSING
// It returns {ok:true, createGuard} where createGuard({config}) is the launcher's Guard factory (step 9, after the stores are open). The host module
// builds the s4 Guard for this deployment (registry, verifier, actuatorSink with the Broker socket, task, session) from ctx = {s4, options, expose, evidencePath}:
//   evidencePath = guard-evidence.jsonl in the block store's directory, where the host may keep the Guard's evidence (the shell holds its lock).
//   s4.guard = the loaded guard.mjs namespace; s4.load(name) = import of ONE pinned file src/<name>.mjs (nothing outside the pinned tree).
// The factory keeps the decisions that matter on the s4 side and NOT in the host module: isExternalSend is s4's src/external-send.mjs, and the
// non-overridable identifier is s4's NON_OVERRIDABLE. The returned Guard must have call / approve / pendingList / withdraw / closeSession and a session
// id string; with requireProdGuard (the production launcher) it must also be mode 'prod' with ownership not mocked. Any miss throws -> STARTUP_GUARD_FAILED.
// Known limits (not closed here): files are hashed, then imported (a root-owned tree is trusted between the two reads, like the signer files);
// the host module is trusted like the config (root-owned); a factory that throws after it opened a Broker connection relies on the process exit.
import {lstatSync,readdirSync,readFileSync} from 'node:fs';
import {isAbsolute,normalize,join,dirname} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {EVIDENCE_FILE} from '../evidence.mjs';
export const WIRING_CODES=Object.freeze({BAD:'WIRING_CONFIG_BAD',PATH:'WIRING_PATH_BAD',NOT_ABS:'WIRING_PATH_NOT_ABSOLUTE',UNREADABLE:'WIRING_PATH_UNREADABLE',
  SYMLINK:'WIRING_PATH_SYMLINK',UNTRUSTED:'WIRING_PATH_UNTRUSTED',PIN:'WIRING_S4_PIN_MISMATCH',LOAD:'WIRING_LOAD_FAILED',API:'WIRING_S4_API_MISSING',
  HOST_API:'WIRING_HOST_API_MISSING',INTERNAL:'WIRING_INTERNAL'});
const W=WIRING_CODES;
const KEYS=['s4_dir','s4_src_sha256','host_module','host_options'];
const REQUIRED=['s4_dir','s4_src_sha256','host_module'];
const PIN_RE=/^[0-9a-f]{64}$/;
const CODE_RE=/^[A-Z][A-Z0-9_]{0,63}$/;
const NAME_RE=/^[a-z0-9][a-z0-9-]{0,63}$/;
const MAX_FILES=512,MAX_BYTES=16*1024*1024,MAX_OPTIONS=16384;
const GUARD_FNS=['call','approve','pendingList','withdraw','closeSession'];
const fail=(c)=>Object.assign(new Error(c),{code:c});
/** the Guard evidence file beside the block store; null when the config has no block store or that name is taken */
export function evidencePathOf(config){
  const b=config?.block_store?.path;if(typeof b!=='string'||!isAbsolute(b))return null;
  const p=join(dirname(b),EVIDENCE_FILE);
  const taken=[b,config.nonce_store?.path,config.lock_path,config.approval_receiver?.journal_path,config.approval_receiver?.socket_path,config.actuator_manifest,config.owner_clear?.allowed_signers,config.owner_clear?.profile,config.owner_clear?.krl];
  return taken.includes(p)?null:p;
}
const isPlainObj=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const deepFreeze=(o)=>{if(o&&typeof o==='object'&&!Object.isFrozen(o)){Object.freeze(o);for(const v of Object.values(o))deepFreeze(v);}return o;};
function absPath(p){
  if(typeof p!=='string'||p===''||p.includes('\0')||p.length>4096||normalize(p)!==p||(p.length>1&&p.endsWith('/')))throw fail(W.PATH);
  if(!isAbsolute(p))throw fail(W.NOT_ABS);
  return p;
}
function lst(p){try{return lstatSync(p);}catch{throw fail(W.UNREADABLE);}}
const notOthersWritable=(st)=>(st.mode&0o022)===0;
/** every ancestor of p (from /): no symlink, a directory, owned by root or rootUid, not g/o writable */
function checkAncestors(p,rootUid){
  const comps=p.split('/').filter(Boolean);let cur='';
  const top=lst('/');if(!top.isDirectory()||![0,rootUid].includes(top.uid)||!notOthersWritable(top))throw fail(W.UNTRUSTED);
  for(let i=0;i<comps.length-1;i++){
    cur+='/'+comps[i];const st=lst(cur);
    if(st.isSymbolicLink())throw fail(W.SYMLINK);
    if(!st.isDirectory())throw fail(W.UNTRUSTED);
    if(![0,rootUid].includes(st.uid)||!notOthersWritable(st))throw fail(W.UNTRUSTED);
  }
}
/** the entry itself: no symlink, the right type, owned by rootUid, not g/o writable, a file has one link */
function checkEntry(p,rootUid,kind){
  const st=lst(p);
  if(st.isSymbolicLink())throw fail(W.SYMLINK);
  if(kind==='dir'?!st.isDirectory():!st.isFile())throw fail(W.UNTRUSTED);
  if(st.uid!==rootUid)throw fail(W.UNTRUSTED);
  if(!notOthersWritable(st))throw fail(W.UNTRUSTED);
  if(kind==='file'&&st.nlink!==1)throw fail(W.UNTRUSTED);
  return st;
}
/** the s4 src tree: [{rel, abs, sha}] sorted by rel (every entry checked; only directories and regular files) */
function walkSrc(s4Dir,rootUid){
  const out=[];let bytes=0;
  const walk=(dirAbs,dirRel)=>{
    checkEntry(dirAbs,rootUid,'dir');
    let names;try{names=readdirSync(dirAbs).sort();}catch{throw fail(W.UNREADABLE);}
    for(const n of names){
      const abs=join(dirAbs,n),rel=dirRel+'/'+n;const st=lst(abs);
      if(st.isSymbolicLink())throw fail(W.SYMLINK);
      if(st.isDirectory()){walk(abs,rel);continue;}
      checkEntry(abs,rootUid,'file');
      let b;try{b=readFileSync(abs);}catch{throw fail(W.UNREADABLE);}
      bytes+=b.length;out.push({rel,abs,sha:sha(b)});
      if(out.length>MAX_FILES||bytes>MAX_BYTES)throw fail(W.UNTRUSTED);
    }
  };
  walk(join(s4Dir,'src'),'src');
  return out.sort((a,b)=>a.rel<b.rel?-1:a.rel>b.rel?1:0);
}
/** the pin over an s4 checkout's src tree (also what an installer writes into the config) */
export function s4SrcManifestSha256(files){return sha(files.map((f)=>`${f.sha}  ${f.rel}\n`).join(''));}
export function s4SrcPin(s4Dir,{rootUid}){return s4SrcManifestSha256(walkSrc(s4Dir,rootUid));}
/** shape + path syntax only (no file access). -> frozen copy. Throws a coded error. */
export function checkWiringShape(w){
  if(!isPlainObj(w))throw fail(W.BAD);
  for(const k of Object.keys(w))if(!KEYS.includes(k))throw fail(W.BAD);
  for(const k of REQUIRED)if(!Object.hasOwn(w,k))throw fail(W.BAD);
  if(typeof w.s4_src_sha256!=='string'||!PIN_RE.test(w.s4_src_sha256))throw fail(W.BAD);
  let opts={};
  if(Object.hasOwn(w,'host_options')){
    if(!isPlainObj(w.host_options))throw fail(W.BAD);
    let t;try{t=JSON.stringify(w.host_options);}catch{throw fail(W.BAD);}
    if(typeof t!=='string'||Buffer.byteLength(t)>MAX_OPTIONS)throw fail(W.BAD);
    opts=JSON.parse(t);
  }
  const s4Dir=absPath(w.s4_dir),host=absPath(w.host_module);
  if(!host.endsWith('.mjs'))throw fail(W.PATH);
  return deepFreeze({s4_dir:s4Dir,s4_src_sha256:w.s4_src_sha256,host_module:host,host_options:opts});
}
async function imp(abs){try{return await import(pathToFileURL(abs).href);}catch{throw fail(W.LOAD);}}
/** -> {ok:true, createGuard, s4:{pin, files}} | {ok:false, code}. Never throws. */
export async function loadGuardWiring(w,{rootUid,requireProdGuard=true}={}){
  try{
    if(!Number.isInteger(rootUid)||rootUid<0)return {ok:false,code:W.INTERNAL};
    const c=checkWiringShape(w);
    checkAncestors(c.s4_dir,rootUid);checkEntry(c.s4_dir,rootUid,'dir');
    checkAncestors(c.host_module,rootUid);checkEntry(c.host_module,rootUid,'file');
    const files=walkSrc(c.s4_dir,rootUid);
    if(s4SrcManifestSha256(files)!==c.s4_src_sha256)return {ok:false,code:W.PIN};
    const byRel=new Map(files.map((f)=>[f.rel,f]));
    const need=(n)=>{const f=byRel.get('src/'+n);if(!f)throw fail(W.API);return f.abs;};
    const guardNs=await imp(need('guard.mjs')),extNs=await imp(need('external-send.mjs')),noNs=await imp(need('nonoverridable.mjs'));
    if(typeof guardNs.createGuard!=='function')return {ok:false,code:W.API};
    if(typeof extNs.isExternalSend!=='function'||!Array.isArray(extNs.EXTERNAL_SEND_TOOLS))return {ok:false,code:W.API};
    if(typeof noNs.NON_OVERRIDABLE!=='string'||!CODE_RE.test(noNs.NON_OVERRIDABLE))return {ok:false,code:W.API};
    const hostNs=await imp(c.host_module);
    if(typeof hostNs.createShellGuard!=='function')return {ok:false,code:W.HOST_API};
    const s4ExtSend=extNs.isExternalSend,NONOV=noNs.NON_OVERRIDABLE,createShellGuard=hostNs.createShellGuard;
    const load=(name)=>{if(typeof name!=='string'||!name.endsWith('.mjs')||!NAME_RE.test(name.slice(0,-4)))return Promise.reject(fail(W.LOAD));
      const f=byRel.get('src/'+name);if(!f)return Promise.reject(fail(W.LOAD));return imp(f.abs);};
    const s4=Object.freeze({guard:guardNs,load,pin:c.s4_src_sha256});
    const createGuard=async({config,extraTools}={})=>{
      const expose=Object.freeze([...(config&&Array.isArray(config.expose)?config.expose:[])]);
      const isExternalSend=(t)=>{try{if(s4ExtSend(t)===true)return true;return !!(extraTools&&Object.hasOwn(extraTools,t)&&extraTools[t]?.exit==='EXIT-SEND-PARTNER');}catch{return false;}};
      const h=await createShellGuard(Object.freeze({s4,options:c.host_options,expose,evidencePath:evidencePathOf(config),...(extraTools?{extraTools}:{})}));
      const close=()=>{try{h.guard.closeSession(h.sessionId,'mcp-shell-close');}catch{}try{if(typeof h.close==='function')h.close();}catch{}};
      const bad=()=>{try{if(h&&h.guard&&typeof h.guard.closeSession==='function')close();else if(h&&typeof h.close==='function')h.close();}catch{}throw fail('STARTUP_GUARD_FAILED');};
      if(!h||typeof h!=='object'||!h.guard||typeof h.guard!=='object')bad();
      for(const f of GUARD_FNS)if(typeof h.guard[f]!=='function')bad();
      if(typeof h.sessionId!=='string'||h.sessionId.length<1||h.sessionId.length>512)bad();
      if(h.evidenceStore!==undefined&&!(h.evidenceStore&&['intact','latched','full'].every((k)=>typeof h.evidenceStore[k]==='function')))bad();
      if(requireProdGuard&&(h.guard.mode!=='prod'||h.guard.ownershipMocked!==false))bad();
      const charterExpiresAt=h.charter===undefined?undefined:Date.parse(h.charter&&h.charter.expires_at);
      if(charterExpiresAt!==undefined&&!Number.isFinite(charterExpiresAt))bad();
      return Object.freeze({guard:h.guard,sessionId:h.sessionId,isExternalSend,nonOverridable:NONOV,close,...(charterExpiresAt!==undefined?{charterExpiresAt}:{}),...(h.evidenceStore!==undefined?{evidenceStore:h.evidenceStore}:{})});
    };
    return {ok:true,createGuard,s4:Object.freeze({pin:c.s4_src_sha256,files:files.length})};
  }catch(e){return {ok:false,code:typeof e?.code==='string'&&CODE_RE.test(e.code)&&e.code.startsWith('WIRING_')?e.code:W.INTERNAL};}
}
