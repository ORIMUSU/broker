// Budgeted temporary delegation (a grant): ONE owner signature lets one agent run one operation kind on targets matching a pattern,
// at most max_uses times (optionally at most per_window.max times per window), until expires_at. The signed bytes are
// GRANT_MAGIC + canonical JSON; the SSH signature namespace is immune-guard-grant-v1 and it is checked against the owner's own signer
// file (owner_signers), never against an agent-controlled key.
// The Broker registers a grant only through an owner-only operation (peer uid = the Broker's uid); no MCP tool can issue one. Every use
// is a journal line written BEFORE the operation starts, so a restart can never give back spent budget (the count is rebuilt from the
// journal at open).
// Hard rules (fail closed, checked when the grant is registered AND again on every use):
//   - an operation that widens authority (keys, scopes, roles) is never grantable (GRANT_FORBIDDEN_OP), nor a high-risk kind
//     (payment.refund, resource.delete);
//   - a hard-protected git ref (main, master, release/*, tags, HEAD) or a configured protected_refs entry is never covered
//     (GRANT_PROTECTED_TARGET); for git operations the pattern must be an exact branch or "<prefix>/*" below refs/heads/.
import {spawn} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync,fstatSync,chmodSync,openSync,closeSync,constants as FSC} from 'node:fs';
import {join,isAbsolute,normalize,dirname} from 'node:path';
import {canon,sha256} from './canon.mjs';
import {parseRefPolicy,isProtectedRef} from './actuators/git-ref-policy.mjs';
import {parseSigners,SSH_KEYGEN} from './sshsig.mjs';
export const GRANT_NS='immune-guard-grant-v1';
export const GRANT_MAGIC='IMMUNE-GUARD-GRANT-v1\n';
export const GRANT_LIMITS=Object.freeze({max_uses:1000,ttl_ms:7*86400000,skew_ms:300000,window_s_min:60,window_s_max:86400,max_bytes_max:16*1024*1024});
/** kinds a grant may never cover even though they do not widen authority (money and external deletion) */
export const GRANT_HIGH_RISK_OPS=Object.freeze(new Set(['payment.refund','resource.delete','authority.grant','mcp.call']));
const GIT_PREFIX=Object.freeze({'git.push':'git:','git.push_commits':'git-commits:'});
const ID_RE=/^[0-9a-f]{16,64}$/;
const AGENT_RE=/^[A-Za-z0-9._:@+-]{1,128}$/;
const KIND_RE=/^[a-z][a-z0-9_.-]{0,31}$/;
const OP_RE=/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/;
const PAT_RE=/^[A-Za-z0-9._:@\/+*-]{2,256}$/;
const FP_RE=/^SHA256:[A-Za-z0-9+/]{43}$/;
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const REQ=['v','kind','grant_id','agent','op_kind','target_kind','target_pattern','max_uses','issued_at','expires_at','issuer_fingerprint'];
const OPT=['per_window','max_bytes'];
const isObj=(x)=>!!x&&typeof x==='object'&&!Array.isArray(x);
/** the exact bytes the owner signs */
export function buildGrantStatement(f){
  const o={v:1,kind:'grant',grant_id:f.grant_id,agent:f.agent,op_kind:f.op_kind,target_kind:f.target_kind,target_pattern:f.target_pattern,max_uses:f.max_uses,
    issued_at:f.issued_at,expires_at:f.expires_at,issuer_fingerprint:f.issuer_fingerprint};
  if(f.per_window!==undefined)o.per_window=f.per_window;
  if(f.max_bytes!==undefined)o.max_bytes=f.max_bytes;
  return Buffer.from(GRANT_MAGIC+canon(o)+'\n','utf8');
}
/** strict parse: exact keys, types and bounds; the text must be byte-identical to buildGrantStatement of its own fields.
 *  -> {ok:true,g} | {ok:false,code} */
export function parseGrantStatement(text){
  const bad=(code='GRANT_BAD')=>({ok:false,code});
  if(typeof text!=='string'||text.length>4096||!text.startsWith(GRANT_MAGIC)||!text.endsWith('\n'))return bad();
  let g;try{g=JSON.parse(text.slice(GRANT_MAGIC.length));}catch{return bad();}
  if(!isObj(g))return bad();
  const ks=Object.keys(g);if(!REQ.every((k)=>ks.includes(k))||!ks.every((k)=>REQ.includes(k)||OPT.includes(k)))return bad();
  if(g.v!==1||g.kind!=='grant'||typeof g.grant_id!=='string'||!ID_RE.test(g.grant_id))return bad();
  if(typeof g.agent!=='string'||!AGENT_RE.test(g.agent)||typeof g.op_kind!=='string'||!OP_RE.test(g.op_kind))return bad();
  if(typeof g.target_kind!=='string'||!KIND_RE.test(g.target_kind)||typeof g.target_pattern!=='string'||!PAT_RE.test(g.target_pattern))return bad('GRANT_TARGET_BAD');
  if(!Number.isInteger(g.max_uses)||g.max_uses<1||g.max_uses>GRANT_LIMITS.max_uses)return bad('GRANT_BUDGET_BAD');
  if(g.per_window!==undefined){const w=g.per_window;if(!isObj(w)||Object.keys(w).length!==2||!Number.isInteger(w.window_s)||w.window_s<GRANT_LIMITS.window_s_min||w.window_s>GRANT_LIMITS.window_s_max
    ||!Number.isInteger(w.max)||w.max<1||w.max>g.max_uses)return bad('GRANT_BUDGET_BAD');}
  if(g.max_bytes!==undefined&&(!Number.isInteger(g.max_bytes)||g.max_bytes<1||g.max_bytes>GRANT_LIMITS.max_bytes_max))return bad('GRANT_BUDGET_BAD');
  if(typeof g.issued_at!=='string'||!ISO_RE.test(g.issued_at)||typeof g.expires_at!=='string'||!ISO_RE.test(g.expires_at))return bad('GRANT_TIME_BAD');
  const ia=Date.parse(g.issued_at),ea=Date.parse(g.expires_at);
  if(!Number.isFinite(ia)||!Number.isFinite(ea)||ea<=ia||ea-ia>GRANT_LIMITS.ttl_ms)return bad('GRANT_TIME_BAD');
  if(typeof g.issuer_fingerprint!=='string'||!FP_RE.test(g.issuer_fingerprint))return bad();
  if(buildGrantStatement(g).toString('utf8')!==text)return bad();   // one canonical form only
  return {ok:true,g:Object.freeze({...g,issued_ms:ia,expires_ms:ea})};
}
const globRe=(p)=>new RegExp('^'+p.split('*').map((s)=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('.*')+'$');
/** does the grant's pattern cover this target? (same glob rule as a delegation's id_pattern: "*" is any run of characters) */
export function grantCovers(g,target_kind,target_id){
  return !!g&&typeof target_id==='string'&&target_kind===g.target_kind&&target_id.length<=512&&globRe(g.target_pattern).test(target_id);
}
/** registration-time check of the pattern against the operation's namespace and protected targets -> null | code */
export function grantTargetProblem(op_kind,pattern,{target_ns,config}={}){
  if(typeof pattern!=='string'||!PAT_RE.test(pattern))return 'GRANT_TARGET_BAD';
  const ns=Array.isArray(target_ns)?target_ns:[];
  if(!ns.some((p)=>typeof p==='string'&&p&&pattern.startsWith(p)&&pattern.length>p.length))return 'GRANT_TARGET_BAD';
  const gp=GIT_PREFIX[op_kind];
  if(gp){if(!pattern.startsWith(gp))return 'GRANT_TARGET_BAD';
    const ref=pattern.slice(gp.length);
    // the same rule a logged_refs entry obeys: never overlapping a hard-protected ref or a protected_refs entry
    const t=parseRefPolicy({logged_refs:[ref],protected_refs:protectedOf(config)});
    if(!t.ok)return t.code==='PROTECTED_REF_IN_LOGGED_REFS'?'GRANT_PROTECTED_TARGET':(protectedOf(config)===null?'GRANT_PROTECTED_TARGET':'GRANT_TARGET_BAD');}
  return null;
}
const protectedOf=(config)=>{const p=config&&typeof config==='object'?config.protected_refs:undefined;return p===undefined?[]:(Array.isArray(p)?p:null);};
/** use-time check of one resolved target: true when it is a protected git ref (hard-protected or configured; a bad policy counts as protected) */
export function grantTargetProtected(op_kind,target_id,config){
  const gp=GIT_PREFIX[op_kind];if(!gp)return false;
  if(typeof target_id!=='string'||!target_id.startsWith(gp))return true;
  const pol=parseRefPolicy({protected_refs:protectedOf(config)??['refs/*']});if(!pol.ok)return true;
  return isProtectedRef(target_id.slice(gp.length),pol);
}
/** is this kind grantable at all? axes = {reversible, widens_authority} (missing = strictest) -> null | code */
export function grantOpProblem(op_kind,axes){
  if(!axes||axes.widens_authority!==false)return 'GRANT_FORBIDDEN_OP';
  if(GRANT_HIGH_RISK_OPS.has(op_kind))return 'GRANT_FORBIDDEN_OP';
  return null;
}
/** the budget state of a registered grant at time t -> null (usable) | code */
export function grantBudgetProblem(g,t){
  if(!g)return 'GRANT_UNKNOWN';
  if(g.revoked)return 'GRANT_REVOKED';
  if(!(t<g.expires_ms))return 'GRANT_EXPIRED';
  if(t+GRANT_LIMITS.skew_ms<g.issued_ms)return 'GRANT_NOT_YET_VALID';
  if(g.uses>=g.max_uses)return 'GRANT_BUDGET_EXHAUSTED';
  if(g.per_window){const from=t-g.per_window.window_s*1000;if(g.times.filter((x)=>x>from).length>=g.per_window.max)return 'GRANT_RATE_LIMITED';}
  return null;
}
/** a short, non-secret summary of a grant for the owner (list) and for metrics */
export function grantSummary(g,t){
  return {grant_id:g.grant_id,agent:g.agent,op_kind:g.op_kind,target_kind:g.target_kind,target_pattern:g.target_pattern,max_uses:g.max_uses,uses:g.uses,
    remaining:Math.max(0,g.max_uses-g.uses),...(g.per_window?{per_window:g.per_window}:{}),...(g.max_bytes!==undefined?{max_bytes:g.max_bytes}:{}),
    issued_at:g.issued_at,expires_at:g.expires_at,state:g.revoked?'revoked':!(t<g.expires_ms)?'expired':g.uses>=g.max_uses?'exhausted':'active'};
}
export const grantStatementSha=(text)=>sha256(Buffer.from(String(text),'utf8'));
// ---------------------------------------------------------------- owner signature check
const SIG_RE=/^-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----\r?\n?$/;
const PRINCIPAL_RE=/^[a-z0-9][a-z0-9._-]*@[a-z0-9.-]+$/;
const err=(c)=>Object.assign(Error(c),{code:c});
function run(argv,input){return new Promise((res)=>{const p=spawn(SSH_KEYGEN,argv,{env:{},stdio:['pipe','ignore','ignore'],shell:false});
  let done=false;const t=setTimeout(()=>{if(!done)p.kill('SIGKILL');},10000);
  p.on('error',()=>{done=true;clearTimeout(t);res(-1);});p.on('close',(c)=>{done=true;clearTimeout(t);res(c);});
  p.stdin.on('error',()=>{});p.stdin.end(input);});}
/** one owner file, read once: a regular file (never a symlink, opened with O_NOFOLLOW), owned by this user or root, and neither the file
 *  nor its directory writable by group or others. Returns its bytes; throws GRANT_CONFIG_MISSING / GRANT_FILE_UNSAFE. */
function readOwnerFile(f){
  const me=typeof process.getuid==='function'?process.getuid():null;
  const safe=(st,dir)=>!st.isSymbolicLink()&&(dir?st.isDirectory():st.isFile())&&!(st.mode&0o022)&&(me===null||st.uid===me||st.uid===0);
  let pst;try{pst=lstatSync(dirname(f));}catch{throw err('GRANT_CONFIG_MISSING');}
  if(!safe(pst,true))throw err('GRANT_FILE_UNSAFE');
  let st;try{st=lstatSync(f);}catch{throw err('GRANT_CONFIG_MISSING');}
  if(!safe(st,false))throw err('GRANT_FILE_UNSAFE');
  let fd;try{fd=openSync(f,FSC.O_RDONLY|FSC.O_NOFOLLOW);}catch{throw err('GRANT_FILE_UNSAFE');}
  try{const fs2=fstatSync(fd);if(!fs2.isFile()||fs2.dev!==st.dev||fs2.ino!==st.ino||(fs2.mode&0o022))throw err('GRANT_FILE_UNSAFE');
    if(fs2.size>1<<20)throw err('GRANT_FILE_UNSAFE');
    return readFileSync(fd);}
  finally{closeSync(fd);}
}
/** the scratch directory for one verification: an existing directory, not a symlink, owned by this user, not group/other writable */
function scratchOk(d){
  try{const st=lstatSync(d);const me=typeof process.getuid==='function'?process.getuid():null;
    return !st.isSymbolicLink()&&st.isDirectory()&&!(st.mode&0o022)&&(me===null||st.uid===me);}catch{return false;}
}
/** the owner-signature check for grants: ssh-keygen -Y verify against owner_signers, namespace immune-guard-grant-v1 ONLY.
 *  owner_signers: every line names the configured principal and namespaces="immune-guard-grant-v1" exactly (a key that may sign
 *  grants signs nothing else through this file). Throws a code when the configuration is not acceptable (fail closed at start).
 *  owner_signers and krl are checked (no symlink, no group/other write on the file or its directory) and read ONCE, here: every later
 *  verification uses these in-memory copies, written to a fresh private scratch directory, so replacing either file on disk after start
 *  can neither add a signer nor drop a revocation. The scratch directory is sigDir, or TMPDIR only when it is set and private (0700-like,
 *  this user); the system temporary directory is never used. */
/** a revocation list ssh-keygen -Y verify -r can read: a binary KRL (magic "SSHKRL\n\0", as ssh-keygen -k writes it), or a text list of
 *  public keys (one per line, comments and blank lines allowed; an empty file revokes nothing). Anything else is refused at start. */
export function krlWellFormed(b){if(!Buffer.isBuffer(b))return false;if(b.length>=8&&b.subarray(0,8).equals(Buffer.from('SSHKRL\n\0','latin1')))return b.length>=44;
  if(b.includes(0))return false;
  return b.toString('utf8').split('\n').every((l)=>{const t=l.trim();return !t||t.startsWith('#')||/^(ssh-[a-z0-9-]+|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]+) [A-Za-z0-9+/]+={0,2}( .*)?$/.test(t);});}
export function createGrantVerifier({ownerSigners,krl,principal,sigDir}={}){
  for(const f of [ownerSigners,krl]){if(typeof f!=='string'||!isAbsolute(f)||normalize(f)!==f)throw err('GRANT_CONFIG_BAD');try{lstatSync(f);}catch{throw err('GRANT_CONFIG_MISSING');}}
  if(typeof principal!=='string'||!PRINCIPAL_RE.test(principal))throw err('GRANT_CONFIG_BAD');
  if(sigDir!==undefined&&(typeof sigDir!=='string'||!isAbsolute(sigDir)||normalize(sigDir)!==sigDir))throw err('GRANT_CONFIG_BAD');
  const signersBytes=readOwnerFile(ownerSigners),krlBytes=readOwnerFile(krl);
  if(!krlWellFormed(krlBytes))throw err('GRANT_KRL_BAD');   // a damaged revocation list stops the start instead of failing every later check
  let lines;try{lines=parseSigners(signersBytes.toString('utf8'));}catch{throw err('GRANT_SIGNERS_BAD');}
  if(!lines.length)throw err('GRANT_SIGNERS_BAD');
  for(const l of lines){const ps=Array.isArray(l.principals)?l.principals:String(l.principals??'').split(',');
    if(!ps.every((p)=>p===principal))throw err('GRANT_SIGNERS_BAD');
    if(!l.options||l.options.namespaces!==GRANT_NS||Object.keys(l.options).some((k)=>!['namespaces','valid-before','valid-after'].includes(k)))throw err('GRANT_SIGNERS_BAD');}
  let scratch=sigDir;
  if(scratch===undefined){const t=process.env.TMPDIR;
    if(typeof t!=='string'||!isAbsolute(t)||normalize(t.replace(/\/+$/,'')||'/')!==(t.replace(/\/+$/,'')||'/'))throw err('GRANT_SIG_DIR_REQUIRED');
    scratch=t.replace(/\/+$/,'')||'/';
    let st;try{st=lstatSync(scratch);}catch{throw err('GRANT_SIG_DIR_REQUIRED');}
    if(st.isSymbolicLink()||!st.isDirectory()||(st.mode&0o077)||(typeof process.getuid==='function'&&st.uid!==process.getuid()))throw err('GRANT_SIG_DIR_REQUIRED');}
  else{let st=null;try{st=lstatSync(scratch);}catch{}
    if(st&&!scratchOk(scratch))throw err('GRANT_SIG_DIR_BAD');}
  const pinnedSigners=Buffer.from(signersBytes),pinnedKrl=Buffer.from(krlBytes);
  const verify=async function verifyGrant(bytes,signature){
    if(typeof signature!=='string'||signature.length>4096||!SIG_RE.test(signature))return false;
    if(!scratchOk(scratch))return false;
    let d=null;
    // chmod is not affected by the process umask (a Broker runs with 0177, which would leave the scratch directory without its x bit)
    try{d=mkdtempSync(join(scratch,'grant-verify-'));chmodSync(d,0o700);
      const sig=join(d,'sig'),sf=join(d,'signers'),kf=join(d,'krl');
      writeFileSync(sf,pinnedSigners,{mode:0o600,flag:'wx'});writeFileSync(kf,pinnedKrl,{mode:0o600,flag:'wx'});writeFileSync(sig,signature,{mode:0o600,flag:'wx'});
      return (await run(['-Y','verify','-f',sf,'-I',principal,'-n',GRANT_NS,'-r',kf,'-s',sig],Buffer.from(bytes)))===0;}
    catch{return false;}
    finally{if(d)rmSync(d,{recursive:true,force:true});}
  };
  // the key fingerprints the file lists: a grant naming another issuer_fingerprint is refused before the signature is checked
  Object.defineProperty(verify,'fingerprints',{value:Object.freeze(new Set(lines.map((l)=>l.fingerprint))),enumerable:true});
  return Object.freeze(verify);
}
