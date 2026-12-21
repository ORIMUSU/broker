// IMMUNE Guard MCP shell: launcher config loader, CORE (trusted side; never reachable from an MCP tool).
// The production entry points are in config.mjs (loadConfig / loadConfigForStartup): they take NO options. This core takes an explicit
// env {ownerUid, fileOwnerUid, ancestorUids, afterLstat} as a plain argument; production passes productionEnv() and nothing else.
// Tests inject other values through test/helpers/config-seams.mjs, a module no production file imports.
// Fail-closed: any problem throws ConfigError(code). loadConfigForStartup() turns that into {ok:false, rc:2, stderr:'<CODE>\n'};
// the launcher prints that one line to stderr, nothing to stdout, and exits 2. The error text is the code only (no path, no value).
// Rules: every path is absolute and normalised; no symlink anywhere in a path; every
// directory the loader names is owned by the owner and not group/other writable; ancestors are owned by the owner or root and not
// group/other writable; the store directories are exactly 0700; the config, the store files and the allowed-signers file are
// exactly 0600 and owned by the owner. The loader reads ONLY the config file. It never opens a store file or the allowed-signers
// file (it only lstat()s them), so no key material is ever read.
// an optional top-level `profile` ("light" | "strict"; absent = strict) selects who must own the signer files: "strict" (the default)
// keeps every rule above (root-owned signer files); "light" is a one-user install where the signer files and their directory belong to the
// shell's own uid instead. Every other rule is the same. The light profile is not isolation (a process of this uid can edit those files),
// and the launcher says so on stderr.
// an optional top-level `guard_wiring` object is passed through (type checked here only); its paths, pin and modules are checked by
// guard-wiring.mjs at launcher step 5 (before the lock or a store is touched). Without it the loaded config has no guard_wiring key.
import {lstatSync,openSync,fstatSync,readSync,closeSync,constants} from 'node:fs';
import {isAbsolute,dirname,normalize} from 'node:path';
import {parseStrict} from './strict-json.mjs';
import {socketPathMax} from '../platform.mjs';
import {KNOWN_GATED_TOOLS} from './tool-table.mjs';

export const CONFIG_MAX_BYTES=65536;
export const CONFIG_CODES=Object.freeze({
  PATH_NOT_ABSOLUTE:'STARTUP_CONFIG_PATH_NOT_ABSOLUTE',PATH_BAD:'STARTUP_CONFIG_PATH_BAD',
  SYMLINK:'STARTUP_CONFIG_SYMLINK',UNREADABLE:'STARTUP_CONFIG_UNREADABLE',WRONG_TYPE:'STARTUP_CONFIG_WRONG_TYPE',
  NOT_OWNER:'STARTUP_CONFIG_NOT_OWNER',ANCESTOR_NOT_TRUSTED:'STARTUP_CONFIG_ANCESTOR_NOT_TRUSTED',
  WRITABLE_BY_OTHERS:'STARTUP_CONFIG_WRITABLE_BY_OTHERS',BAD_MODE:'STARTUP_CONFIG_BAD_MODE',CHANGED:'STARTUP_CONFIG_CHANGED',
  TOO_LARGE:'STARTUP_CONFIG_TOO_LARGE',JSON:'STARTUP_CONFIG_JSON',UNKNOWN_KEY:'STARTUP_CONFIG_UNKNOWN_KEY',
  MISSING_FIELD:'STARTUP_CONFIG_MISSING_FIELD',BAD_TYPE:'STARTUP_CONFIG_BAD_TYPE',BAD_VALUE:'STARTUP_CONFIG_BAD_VALUE',
  STORE_COLLISION:'STARTUP_CONFIG_STORE_COLLISION',INTERNAL:'STARTUP_CONFIG_INTERNAL'});
const E=CONFIG_CODES;
export class ConfigError extends Error{constructor(code,field,detail){super(code);this.code=code;if(field!==undefined)this.field=field;if(typeof detail==='string')this.detail=detail;}}
const fail=(code,field)=>{throw new ConfigError(code,field);};

const TOP_KEYS=['version','expose','tool_table_pin','guard_host_uids','guard_uid_enabled','block_store_path','nonce_store_path','owner_clear','lock_path','guard_wiring','approval_receiver','profile','actuator_manifest'];
const TOP_REQUIRED=['version','expose','tool_table_pin','guard_host_uids','block_store_path','nonce_store_path','owner_clear','lock_path'];
// the signer paths live under owner_clear only (no second signers path). No testSigners key in the production config.
const OC_KEYS=['namespace','principal','allowed_signers','profile','krl'];
const EXPOSE_ALLOWED=KNOWN_GATED_TOOLS;                 // RC: every gated tool of the fixed table (src/mcp/tool-table.mjs); the trusted launcher config chooses
// Exact match to NS.CLEAR. Defined locally; mcp-shell does not import the Guard body.
const NS_CLEAR='immune-guard-mcp-clear-v1';
// Principal form. The low-variety rule is NOT implemented (still open).
const PRINCIPAL_RE=/^owner-[0-9a-f]{32}@deploy\.invalid$/;
const PRINCIPAL_RESERVED=['founder@orimusu','test-approver@orimusu'];   // explicit double guard 
const PIN_RE=/^[0-9a-f]{64}$/;
const UID_MAX=4294967294;

function splitAbs(p,field){
  if(typeof p!=='string')fail(E.BAD_TYPE,field);
  if(p===''||p.includes('\0')||p.length>4096||normalize(p)!==p||(p.length>1&&p.endsWith('/')))fail(E.PATH_BAD,field);
  if(!isAbsolute(p))fail(E.PATH_NOT_ABSOLUTE,field);
  return p.split('/').filter(Boolean);
}
/** Owner-uid seams. A seam (ownerUid, fileOwnerUid, rootUid) is an integer, or — TEST-ONLY, reachable only through
 *  the test-only seams helper — a function (path)=>uid or a Map path->uid, so that a test can give ONE path a foreign expected uid
 *  while every other path keeps the right one. Production passes integers only (productionEnv); an unknown form is refused (INTERNAL). */
const isUidSpec=(v)=>Number.isInteger(v)||typeof v==='function'||v instanceof Map;
function uidFor(spec,path){
  const v=Number.isInteger(spec)?spec:typeof spec==='function'?spec(path):spec instanceof Map?spec.get(path):undefined;
  if(!Number.isInteger(v))fail(E.INTERNAL);
  return v;
}
function lstatOrFail(p,field){try{return lstatSync(p);}catch{fail(E.UNREADABLE,field);}}
/** every component from the top: no symlink, a directory, owner-or-root + not g/o writable; the LAST one is owned by the owner,
 *  not g/o writable and (when requiredMode is given) exactly that mode. */
function checkDir(dirPath,{field,requiredMode,ownerUid,ancestorUids}){
  const comps=splitAbs(dirPath,field);let cur='';
  for(let i=0;i<comps.length;i++){
    cur+='/'+comps[i];const last=i===comps.length-1;const st=lstatOrFail(cur,field);
    if(st.isSymbolicLink())fail(E.SYMLINK,field);
    if(!st.isDirectory())fail(E.WRONG_TYPE,field);
    if(last){
      if(st.uid!==uidFor(ownerUid,cur))fail(E.NOT_OWNER,field);
      if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
      if(requiredMode!==null&&(st.mode&0o7777)!==requiredMode)fail(E.BAD_MODE,field);
    }else{
      if(!ancestorUids.includes(st.uid))fail(E.ANCESTOR_NOT_TRUSTED,field);
      if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
    }
  }
}
function assertFileStat(st,field,fileOwnerUid,path){
  if(st.isSymbolicLink())fail(E.SYMLINK,field);
  if(!st.isFile())fail(E.WRONG_TYPE,field);
  if(st.uid!==uidFor(fileOwnerUid,path))fail(E.NOT_OWNER,field);
  if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
  if((st.mode&0o7777)!==0o600)fail(E.BAD_MODE,field);
}
/** directory rules, then the file (lstat only unless read:true). Returns {exists, text?}. */
function checkFile(filePath,{field,dirMode,ownerUid,fileOwnerUid,ancestorUids,allowMissing=false,read=false,hook=null}){
  splitAbs(filePath,field);
  checkDir(dirname(filePath),{field,requiredMode:dirMode,ownerUid,ancestorUids});
  let st;try{st=lstatSync(filePath);}catch(e){if(allowMissing&&e&&e.code==='ENOENT')return {exists:false};fail(E.UNREADABLE,field);}
  assertFileStat(st,field,fileOwnerUid,filePath);
  if(!read)return {exists:true};
  if(typeof hook==='function')hook(filePath);
  let fd;try{fd=openSync(filePath,constants.O_RDONLY|constants.O_NOFOLLOW);}catch{fail(E.UNREADABLE,field);}
  try{
    const fst=fstatSync(fd);
    if(fst.ino!==st.ino||fst.dev!==st.dev)fail(E.CHANGED,field);
    assertFileStat(fst,field,fileOwnerUid,filePath);
    const buf=Buffer.alloc(CONFIG_MAX_BYTES+1);let n=0;
    for(;;){const r=readSync(fd,buf,n,buf.length-n,null);if(r===0)break;n+=r;if(n>CONFIG_MAX_BYTES)break;}
    if(n>CONFIG_MAX_BYTES)fail(E.TOO_LARGE,field);
    return {exists:true,text:new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n))};
  }catch(e){if(e instanceof ConfigError)throw e;if(e instanceof TypeError)fail(E.JSON,field);fail(E.UNREADABLE,field);}
  finally{try{closeSync(fd);}catch{}}
}
/** A signer file (owner_clear.allowed_signers / profile / krl) must exist, be a regular file, not a symlink,
 *  be owned by root (rootUid; production 0) and not be group/other writable. No exact-0600 rule: a non-root shell has to read it, so a
 *  root-owned 0600 file would be unreadable. Its parent directory: not a symlink, a directory,
 *  root-owned, not group/other writable. Ancestors above the parent: symlink / type checked only. lstat only; the content is never read. */
function checkRootOwnedSigner(filePath,field,rootUid){
  const comps=splitAbs(filePath,field);let cur='';
  for(let i=0;i<comps.length-1;i++){
    cur+='/'+comps[i];const parent=i===comps.length-2;const st=lstatOrFail(cur,field);
    if(st.isSymbolicLink())fail(E.SYMLINK,field);
    if(!st.isDirectory())fail(E.WRONG_TYPE,field);
    if(parent){
      if(st.uid!==uidFor(rootUid,cur))fail(E.NOT_OWNER,field);
      if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
    }
  }
  const st=lstatOrFail(filePath,field);
  if(st.isSymbolicLink())fail(E.SYMLINK,field);
  if(!st.isFile())fail(E.WRONG_TYPE,field);
  if(st.uid!==uidFor(rootUid,filePath))fail(E.NOT_OWNER,field);
  if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
}
/** lock_path. Only its parent directory is checked: it must exist, be a directory, not be a symlink, be owned by the
 *  shell's own uid and not be group/other writable. The lock file itself is not checked here. */
function checkLockParent(lockPath,field,ownerUid){
  splitAbs(lockPath,field);
  const st=lstatOrFail(dirname(lockPath),field);
  if(st.isSymbolicLink())fail(E.SYMLINK,field);
  if(!st.isDirectory())fail(E.WRONG_TYPE,field);
  // 09:05: the parent must be owned by the shell's own uid (production: process.getuid(); tests: the ownerUid seam), so that
  // another uid cannot pre-create or replace the lock and block or spoof a clear.
  if(st.uid!==uidFor(ownerUid,dirname(lockPath)))fail(E.NOT_OWNER,field);
  if((st.mode&0o022)!==0)fail(E.WRITABLE_BY_OTHERS,field);
}
const isPlainObj=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v);
function validateFields(c){
  if(!isPlainObj(c))fail(E.BAD_TYPE,'root');
  for(const k of Object.keys(c))if(!TOP_KEYS.includes(k))fail(E.UNKNOWN_KEY,k);
  for(const k of TOP_REQUIRED)if(!Object.hasOwn(c,k))fail(E.MISSING_FIELD,k);
  if(typeof c.version!=='number')fail(E.BAD_TYPE,'version');
  if(c.version!==1)fail(E.BAD_VALUE,'version');
  if(!Array.isArray(c.expose)||c.expose.some((x)=>typeof x!=='string'))fail(E.BAD_TYPE,'expose');
  const hasManifest=Object.hasOwn(c,'actuator_manifest');
  if(hasManifest){if(typeof c.actuator_manifest!=='string')fail(E.BAD_TYPE,'actuator_manifest');splitAbs(c.actuator_manifest,'actuator_manifest');}
  const exposeOk=(x)=>EXPOSE_ALLOWED.includes(x)||(hasManifest&&/^[a-z][a-z0-9_]{0,39}$/.test(x)&&x!=='guard_status');
  if(c.expose.length===0||new Set(c.expose).size!==c.expose.length||c.expose.some((x)=>!exposeOk(x)))fail(E.BAD_VALUE,'expose');
  if(typeof c.tool_table_pin!=='string')fail(E.BAD_TYPE,'tool_table_pin');
  if(!PIN_RE.test(c.tool_table_pin))fail(E.BAD_VALUE,'tool_table_pin');
  if(!Array.isArray(c.guard_host_uids)||c.guard_host_uids.some((x)=>typeof x!=='number'))fail(E.BAD_TYPE,'guard_host_uids');
  if(c.guard_host_uids.some((x)=>!Number.isInteger(x)||x<0||x>UID_MAX)||new Set(c.guard_host_uids).size!==c.guard_host_uids.length)fail(E.BAD_VALUE,'guard_host_uids');
  if(Object.hasOwn(c,'guard_uid_enabled')&&typeof c.guard_uid_enabled!=='boolean')fail(E.BAD_TYPE,'guard_uid_enabled');
  if(c.guard_uid_enabled===true&&c.guard_host_uids.length===0)fail(E.BAD_VALUE,'guard_uid_enabled');
  if(Object.hasOwn(c,'guard_wiring')&&!isPlainObj(c.guard_wiring))fail(E.BAD_TYPE,'guard_wiring');
  if(Object.hasOwn(c,'profile')){if(typeof c.profile!=='string')fail(E.BAD_TYPE,'profile');if(c.profile!=='light'&&c.profile!=='strict')fail(E.BAD_VALUE,'profile');}
  if(Object.hasOwn(c,'approval_receiver')){const ar=c.approval_receiver;if(!isPlainObj(ar))fail(E.BAD_TYPE,'approval_receiver');
    for(const k of Object.keys(ar))if(k!=='socket_path'&&k!=='journal_path')fail(E.UNKNOWN_KEY,'approval_receiver.'+k);
    if(Object.hasOwn(ar,'journal_path')){if(typeof ar.journal_path!=='string')fail(E.BAD_TYPE,'approval_receiver.journal_path');splitAbs(ar.journal_path,'approval_receiver.journal_path');}
    if(typeof ar.socket_path!=='string')fail(E.MISSING_FIELD,'approval_receiver.socket_path');
    splitAbs(ar.socket_path,'approval_receiver.socket_path');
    // a Unix socket path must fit sockaddr_un.sun_path (107 bytes plus the NUL on Linux): refused here, with its length, before anything starts
    {const sm=socketPathMax(),n=Buffer.byteLength(ar.socket_path);if(n>sm)throw new ConfigError(E.BAD_VALUE,'approval_receiver.socket_path','approval_receiver.socket_path is too long: '+n+' bytes (the Unix-socket limit is '+sm+' bytes); use a shorter path');}}
  const oc=c.owner_clear;
  if(!isPlainObj(oc))fail(E.BAD_TYPE,'owner_clear');
  for(const k of Object.keys(oc))if(!OC_KEYS.includes(k))fail(E.UNKNOWN_KEY,'owner_clear.'+k);
  for(const k of OC_KEYS)if(!Object.hasOwn(oc,k))fail(E.MISSING_FIELD,'owner_clear.'+k);
  if(typeof oc.namespace!=='string'||typeof oc.principal!=='string')fail(E.BAD_TYPE,'owner_clear');
  if(oc.namespace!==NS_CLEAR)fail(E.BAD_VALUE,'owner_clear.namespace');
  if(!PRINCIPAL_RE.test(oc.principal))fail(E.BAD_VALUE,'owner_clear.principal');
  if(PRINCIPAL_RESERVED.includes(oc.principal)||oc.principal.endsWith('@orimusu'))fail(E.BAD_VALUE,'owner_clear.principal');
  // Path syntax of the four new/kept paths: absolute, normalised, no '..' (existing splitAbs)
  for(const k of ['allowed_signers','profile','krl'])splitAbs(oc[k],'owner_clear.'+k);
  splitAbs(c.lock_path,'lock_path');
}
export function productionEnv(){const u=process.getuid();return {ownerUid:u,fileOwnerUid:u,ancestorUids:[u,0],afterLstat:null,rootUid:0};}
/** Load and fully check the config under an explicit env. Returns a deeply frozen object; throws ConfigError. */
export function loadConfigCore(configPath,env){
  const {ownerUid,fileOwnerUid,ancestorUids,afterLstat,rootUid}=env;
  if(!isUidSpec(ownerUid)||!isUidSpec(fileOwnerUid)||!Array.isArray(ancestorUids)||ancestorUids.some((x)=>!Number.isInteger(x))||(afterLstat!==null&&typeof afterLstat!=='function')||!isUidSpec(rootUid))fail(E.INTERNAL);
  const base={ownerUid,fileOwnerUid,ancestorUids};
  const got=checkFile(configPath,{...base,field:'config',dirMode:null,read:true,hook:afterLstat});
  let c;try{c=parseStrict(got.text);}catch{fail(E.JSON,'config');}
  validateFields(c);
  const oc=c.owner_clear;
  // string-level collision check BEFORE the file checks, so that a path used twice is reported as STORE_COLLISION even when
  // the two uses have different mode rules (a signer file may be 0644, a store file must be 0600).
  const named=[configPath,c.block_store_path,c.nonce_store_path,oc.allowed_signers,oc.profile,oc.krl,c.lock_path,...(c.approval_receiver?[c.approval_receiver.socket_path,...(c.approval_receiver.journal_path?[c.approval_receiver.journal_path]:[])]:[])];
  if(new Set(named).size!==named.length)fail(E.STORE_COLLISION,'paths');
  // absolute / normalised / symlink-free / owner / mode checks for every path the config names
  const block=checkFile(c.block_store_path,{...base,field:'block_store_path',dirMode:0o700,allowMissing:true});
  const nonce=checkFile(c.nonce_store_path,{...base,field:'nonce_store_path',dirMode:0o700,allowMissing:true});
  const signerUid=c.profile==='light'?ownerUid:rootUid;   // light: one-user install, the signer files belong to the shell's own uid
  checkRootOwnedSigner(oc.allowed_signers,'owner_clear.allowed_signers',signerUid);
  checkRootOwnedSigner(oc.profile,'owner_clear.profile',signerUid);
  checkRootOwnedSigner(oc.krl,'owner_clear.krl',signerUid);
  checkLockParent(c.lock_path,'lock_path',ownerUid);
  if(c.approval_receiver){checkLockParent(c.approval_receiver.socket_path,'approval_receiver.socket_path',ownerUid);if(c.approval_receiver.journal_path)checkLockParent(c.approval_receiver.journal_path,'approval_receiver.journal_path',ownerUid);}   // the socket's own 0700 rule is checked when it listens
  const same=(a,b)=>a===b;
  const out={version:c.version,expose:Object.freeze([...c.expose]),tool_table_pin:c.tool_table_pin,
    guard_host_uids:Object.freeze([...c.guard_host_uids]),guard_uid_enabled:c.guard_uid_enabled===true,
    block_store:Object.freeze({path:c.block_store_path,dir:dirname(c.block_store_path),exists:block.exists}),
    nonce_store:Object.freeze({path:c.nonce_store_path,dir:dirname(c.nonce_store_path),exists:nonce.exists}),
    owner_clear:Object.freeze({namespace:oc.namespace,principal:oc.principal,allowed_signers:oc.allowed_signers,profile:oc.profile,krl:oc.krl}),
    lock_path:c.lock_path};
  if(Object.hasOwn(c,'approval_receiver'))out.approval_receiver=Object.freeze({socket_path:c.approval_receiver.socket_path,...(c.approval_receiver.journal_path?{journal_path:c.approval_receiver.journal_path}:{})});
  if(Object.hasOwn(c,'guard_wiring'))out.guard_wiring=JSON.parse(JSON.stringify(c.guard_wiring));
  if(Object.hasOwn(c,'profile'))out.profile=c.profile;   // a copy; guard-wiring.mjs freezes its own
  if(Object.hasOwn(c,'actuator_manifest'))out.actuator_manifest=c.actuator_manifest;
  return Object.freeze(out);
}
/** Never throws. On any failure (including an unexpected error) -> rc 2 and ONE code line for stderr. env undefined = production. */
export function startupCore(configPath,env){
  try{const e=env===undefined?productionEnv():env;return {ok:true,rc:0,config:loadConfigCore(configPath,e)};}
  catch(err){
    const code=err instanceof ConfigError?err.code:E.INTERNAL;const detail=err instanceof ConfigError&&typeof err.detail==='string'?err.detail:null;
    return {ok:false,rc:2,code,...(detail?{detail}:{}),stderr:code+'\n'+(detail?'GUARD_HINT: '+detail+'\n':'')};
  }
}
