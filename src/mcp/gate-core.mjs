// Shared pieces of the generic MCP gate and the mcp.call operation: the four-level tool policy, the tool-definition digests that an
// owner-signed pin fixes, upstream environment construction (secrets from 0600 files only), redaction, and SSH signing helpers.
// Pure functions except the file and ssh-keygen helpers at the end. Nothing here prints a secret value.
import {openSync,fstatSync,readSync,fsyncSync,closeSync,lstatSync,constants as FS,writeSync,rmSync,mkdirSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {dirname,isAbsolute,join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {canon,sha256} from '../canon.mjs';
import {safeMkdirSync} from '../safe-mkdir.mjs';
export {canon,sha256};

/** signature namespaces: the owner-signed tool pin and the owner-signed card for one APPROVE-level call */
export const NS_PIN='immune-guard-mcp-pin-v1';
export const IDEMPOTENCY_META='io.immune-guard/idempotency_key';
export const NS_CALL='immune-guard-mcp-call-v1';
export const PIN_FORMAT='immune-guard-mcp-pin-v2';
/** a pin written by an earlier version (no per-definition decisions): refused with MCP_PIN_OUTDATED, never accepted silently */
export const PIN_FORMAT_V1='immune-guard-mcp-pin-v1';
export const CARD_FORMAT='immune-guard-mcp-call-v1';
export const TIERS=Object.freeze(['ALLOW','LOGGED','APPROVE','DENY']);
const RANK={ALLOW:0,LOGGED:1,APPROVE:2,DENY:3};
/** what the owner decided for one pinned tool definition; UNDECIDED: not decided for this definition (a card shows the change) */
export const DECISIONS=Object.freeze(['ALLOW','LOGGED','APPROVE','DENY','UNDECIDED']);
/** the stricter of two levels (ALLOW < LOGGED < APPROVE < DENY) */
export const stricter=(a,b)=>RANK[a]>=RANK[b]?a:b;
export const SERVER_ID=/^[a-z0-9][a-z0-9_-]{0,31}$/;
export const TOOL_NAME=/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const ENV_NAME=/^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** variables an upstream gets from the caller's environment when its spec names none (nothing that looks like a credential) */
export const DEFAULT_ENV_ALLOWLIST=Object.freeze(['PATH','HOME','LANG','LC_ALL','TZ','USER','LOGNAME']);

const bad=(code,detail)=>Object.assign(Error(code),{code,detail});

/** the text a card shows for one call (and the content an owner-signed statement names): the canonical JSON of its arguments */
export const callContent=(args)=>canon(args);
/** digest of one tool definition as the upstream lists it: name, title, description, inputSchema, outputSchema, annotations.
 *  Any change to the description (tool poisoning) or the schema changes it. */
export function toolDefSha256(t){
  if(!t||typeof t!=='object'||typeof t.name!=='string')throw bad('MCP_TOOL_DEF_BAD');
  return sha256(canon({name:t.name,title:t.title,description:t.description,inputSchema:t.inputSchema,outputSchema:t.outputSchema,annotations:t.annotations}));
}
/** the six fields of a definition that its digest covers */
export const DEF_FIELDS=Object.freeze(['name','title','description','inputSchema','outputSchema','annotations']);
export const defOf=(t)=>({name:t.name,title:t.title,description:t.description,inputSchema:t.inputSchema,outputSchema:t.outputSchema,annotations:t.annotations});
/** what changed between two definitions: the changed fields and, for each, the canonical JSON before and after (before null when unknown) */
export function defDiff(before,after){const changed_fields=[];const fields={};
  for(const f of DEF_FIELDS){const a=canon(after?.[f]??null);const b=before?canon(before[f]??null):null;if(b!==a){changed_fields.push(f);fields[f]={before:b,after:a};}}
  return {changed_fields,fields};}
/** sha256-chained JSON lines, fsynced: each line is {seq, prev, at, ...rec, hash} with hash = sha256(prev + NUL + canonical body); returns the seq */
export function chainAppend(file,rec){
  let prev='0'.repeat(64),seq=0,text='';
  try{text=readFileSync(file,'utf8');}catch(e){if(!e||e.code!=='ENOENT')throw bad('MCP_POLICY_JOURNAL_BAD',file);}
  const lines=text.split('\n').filter(Boolean);if(lines.length){let last;try{last=JSON.parse(lines[lines.length-1]);}catch{throw bad('MCP_POLICY_JOURNAL_BAD',file);}prev=last.hash;seq=last.seq;}
  if(typeof prev!=='string'||!/^[0-9a-f]{64}$/.test(prev)||!Number.isInteger(seq))throw bad('MCP_POLICY_JOURNAL_BAD',file);
  const body={seq:seq+1,prev,at:new Date().toISOString(),...rec};const hash=sha256(prev+'\u0000'+canon(body));
  const fd=openSync(file,FS.O_WRONLY|FS.O_APPEND|FS.O_CREAT|FS.O_NOFOLLOW,0o600);
  try{const b=Buffer.from(JSON.stringify({...body,hash})+'\n','utf8');let n=0;while(n<b.length)n+=writeSync(fd,b,n,b.length-n);fsyncSync(fd);}finally{closeSync(fd);}
  if(seq===0){const dfd=openSync(dirname(file),'r');try{fsyncSync(dfd);}finally{closeSync(dfd);}}
  return body.seq;}
/** check a chained journal's text: {ok, rows, bad_seq} (bad_seq: the first line that does not follow from the one before) */
export function chainCheck(text){const rows=[];let prev='0'.repeat(64),seq=0;
  for(const l of String(text).split('\n').filter(Boolean)){let r;try{r=JSON.parse(l);}catch{return {ok:false,rows,bad_seq:seq+1};}
    const {hash,...body}=r;if(body.seq!==seq+1||body.prev!==prev||hash!==sha256(prev+'\u0000'+canon(body)))return {ok:false,rows,bad_seq:seq+1};
    rows.push(r);prev=hash;seq=body.seq;}
  return {ok:true,rows,bad_seq:null};}
/** {name: sha256} for a tools/list answer; duplicate or malformed names refuse */
export function toolDigests(tools){
  const out={};for(const t of tools){if(!t||typeof t.name!=='string'||!TOOL_NAME.test(t.name)||Object.hasOwn(out,t.name))throw bad('MCP_TOOL_DEF_BAD');out[t.name]=toolDefSha256(t);}
  return Object.fromEntries(Object.keys(out).sort().map((k)=>[k,out[k]]));
}
/** one digest for the whole tool set of a server (sorted names with their digests) */
export const serverDigest=(digests)=>sha256(canon(digests));
/** digest of how an upstream is started (command, args, cwd, which variables it gets): a pin is bound to it */
export function upstreamSha256(spec){
  return sha256(canon({command:spec.command,args:spec.args??[],cwd:spec.cwd??null,env_allowlist:spec.env_allowlist??null,env_files:Object.keys(spec.env_files??{}).sort()}));
}

/** check one upstream spec; returns a normalised copy or throws MCP_CONFIG_BAD */
export function checkUpstream(id,s){
  if(!SERVER_ID.test(id)||!s||typeof s!=='object'||Array.isArray(s))throw bad('MCP_CONFIG_BAD','upstream '+id);
  if((s.transport??'stdio')!=='stdio')throw bad('MCP_CONFIG_BAD','upstream '+id+': only stdio upstreams are supported');
  if(typeof s.command!=='string'||!s.command||s.command.includes('\0'))throw bad('MCP_CONFIG_BAD','upstream '+id+': command');
  const args=s.args??[];if(!Array.isArray(args)||!args.every((a)=>typeof a==='string'&&!a.includes('\0')))throw bad('MCP_CONFIG_BAD','upstream '+id+': args');
  if(s.cwd!==undefined&&(typeof s.cwd!=='string'||!isAbsolute(s.cwd)))throw bad('MCP_CONFIG_BAD','upstream '+id+': cwd must be absolute');
  if(s.env_allowlist!==undefined&&(!Array.isArray(s.env_allowlist)||!s.env_allowlist.every((v)=>typeof v==='string'&&ENV_NAME.test(v))))throw bad('MCP_CONFIG_BAD','upstream '+id+': env_allowlist');
  const ef=s.env_files??{};if(typeof ef!=='object'||Array.isArray(ef)||!Object.entries(ef).every(([k,v])=>ENV_NAME.test(k)&&typeof v==='string'&&isAbsolute(v)))throw bad('MCP_CONFIG_BAD','upstream '+id+': env_files');
  return {command:s.command,args:[...args],...(s.cwd?{cwd:s.cwd}:{}),...(s.env_allowlist?{env_allowlist:[...s.env_allowlist]}:{}),env_files:{...ef}};
}
/** the class table: keys "*" (required, must be DENY), "server/tool" or "server/prefix*"; values one of TIERS */
export function checkClasses(classes){
  if(!classes||typeof classes!=='object'||Array.isArray(classes))throw bad('MCP_CONFIG_BAD','classes');
  if(classes['*']!=='DENY')throw bad('MCP_CONFIG_BAD','classes must end with "*": "DENY" (unknown tools are refused)');
  for(const [k,v] of Object.entries(classes)){if(!TIERS.includes(v))throw bad('MCP_CONFIG_BAD','class '+k);
    if(k!=='*'&&!/^[a-z0-9][a-z0-9_-]{0,31}\/[A-Za-z0-9_.-]{0,127}\*?$/.test(k))throw bad('MCP_CONFIG_BAD','class key '+k);}
  return classes;
}
/** the strictest level among every rule naming this tool; a tool only "*" matches is unknown: DENY (MCP_TOOL_UNKNOWN) */
export function classify(classes,server,tool){
  const key=server+'/'+tool;let tier=null;
  for(const [k,v] of Object.entries(classes)){if(k==='*')continue;const hit=k.endsWith('*')?key.startsWith(k.slice(0,-1)):key===k;if(hit&&(tier===null||RANK[v]>RANK[tier]))tier=v;}
  if(tier===null)return {tier:'DENY',code:'MCP_TOOL_UNKNOWN'};
  return tier==='DENY'?{tier,code:'MCP_TOOL_DENIED'}:{tier,code:null};
}
/** digest of the class rules that concern one server (plus the "*" rule) and, from 0.3.0-rc7, that server's normalised "memory" settings
 *  when it has any (src/mcp/memory-ops.mjs): the pin is bound to it, so a policy edit needs a new pin. A server without memory settings
 *  has the same digest as before rc7, so existing pins stay valid. */
export function policySha256(classes,server,memory,argRules){
  const cls=Object.fromEntries(Object.entries(classes).filter(([k])=>k==='*'||k.startsWith(server+'/')).sort(([a],[b])=>a<b?-1:1));
  const m=memory&&typeof memory==='object'?memory[server]:undefined;
  let ar=null;
  if(argRules&&typeof argRules==='object'&&!Array.isArray(argRules)){
    const ks=Object.keys(argRules).filter((k)=>k.startsWith(server+'/')).sort();
    if(ks.length){ar={};for(const k of ks)ar[k]=argRules[k];}
  }
  if(!m&&!ar)return sha256(canon(cls));
  return sha256(canon({classes:cls,...(m?{memory:m}:{}),...(ar?{arg_rules:ar}:{})}));
}

/** the gate's own files and directories are trusted only when they are not symlinks, belong to this uid and are not writable by
 *  group or others; a "private" one (the gate directory, the secrets directory) must have no group or other bits at all.
 *  kind: 'dir' | 'file'. Throws MCP_CONFIG_MISSING / MCP_CONFIG_SYMLINK / MCP_CONFIG_NOT_OWNER / MCP_CONFIG_BAD_MODE (fail closed). */
export function checkGatePath(p,{kind='file',priv=false,uid=process.getuid()}={}){
  let st;try{st=lstatSync(p);}catch{throw bad('MCP_CONFIG_MISSING',p);}
  if(st.isSymbolicLink())throw bad('MCP_CONFIG_SYMLINK',p+' is a symlink (not followed)');
  if(kind==='dir'?!st.isDirectory():!st.isFile())throw bad('MCP_CONFIG_BAD_MODE',p+' is not a '+(kind==='dir'?'directory':'regular file'));
  if(st.uid!==uid)throw bad('MCP_CONFIG_NOT_OWNER',p+' belongs to uid '+st.uid+', not to this user');
  if(st.mode&(priv?0o077:0o022))throw bad('MCP_CONFIG_BAD_MODE',p+' has mode '+(st.mode&0o777).toString(8).padStart(4,'0')+' (needs '+(priv?'0700 / 0600':'no group or other write')+')');
  return st;
}
/** read one small gate file without following a symlink, after checkGatePath; returns its bytes */
export function readGateFile(p,{max=1024*1024,priv=false}={}){
  checkGatePath(p,{kind:'file',priv});
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch(e){throw bad(e&&e.code==='ELOOP'?'MCP_CONFIG_SYMLINK':'MCP_CONFIG_MISSING',p);}
  try{const st=fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid()||(st.mode&(priv?0o077:0o022)))throw bad('MCP_CONFIG_BAD_MODE',p);
    if(st.size>max)throw bad('MCP_CONFIG_BAD',p+' is too large');
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const k=readSync(fd,b,n,st.size-n,null);if(k<=0)break;n+=k;}return b.subarray(0,n);}
  finally{closeSync(fd);}
}

/** the largest argument text (canonical JSON, in UTF-16 code units) a card may carry: the owner sees all of it before signing */
export const REVIEW_MAX=64*1024;
/** characters that hide text or change its displayed order: bidi controls, zero-width and invisible characters, C0 / C1 controls */
// Also: line and paragraph separators (U+2028, U+2029), blank fillers (U+034F, U+115F, U+1160, U+17B4, U+17B5, U+2800, U+3164, U+FFA0),
// Mongolian selectors (U+180B..U+180F), invisible operators (U+2061..U+2064), variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF),
// Unicode tag characters (U+E0000..U+E007F) and musical formatting controls (U+1D173..U+1D17A).
const HIDDEN=/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}\u{1d173}-\u{1d17a}]/gu;
/** the argument text as a reviewer sees it: every hidden or direction-changing character as a visible escape, \uXXXX or \u{XXXXX} */
export const reviewText=(s)=>String(s).replace(HIDDEN,(c)=>{const n=c.codePointAt(0);return n>0xffff?'\\u{'+n.toString(16)+'}':'\\u'+n.toString(16).padStart(4,'0');});

/** read a secret from a regular 0600 (or tighter) file of this uid, opened without following a symlink; returns the value without a
 *  trailing newline. Throws MCP_SECRET_FILE_BAD (the value never appears in an error). */
export function readSecretFile(p){
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{throw bad('MCP_SECRET_FILE_BAD',p);}
  try{const st=fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o077)||st.size>65536)throw bad('MCP_SECRET_FILE_BAD',p);
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const k=readSync(fd,b,n,st.size-n,null);if(k<=0)break;n+=k;}
    return b.subarray(0,n).toString('utf8').replace(/\r?\n$/,'');}
  finally{closeSync(fd);}
}
/** the environment an upstream starts with: only the allow-listed variables of base, plus the secrets read from env_files.
 *  Everything else of the caller's environment (tokens, webhook URLs, preload settings) is left out. */
export function upstreamEnv(spec,base=process.env){
  const env={};for(const k of spec.env_allowlist??DEFAULT_ENV_ALLOWLIST)if(typeof base[k]==='string')env[k]=base[k];
  if(!env.PATH)env.PATH='/usr/local/bin:/usr/bin:/bin';
  const secrets=[];for(const [k,f] of Object.entries(spec.env_files??{})){const v=readSecretFile(f);env[k]=v;if(v.length>=4)secrets.push(v);}
  return {env,secrets};
}
/** replace every occurrence of a secret value in a JSON-able value (used on everything relayed back from an upstream) */
export function redact(value,secrets){
  if(!secrets||!secrets.length)return value;let s=JSON.stringify(value);let hit=false;
  for(const x of secrets){const j=JSON.stringify(x).slice(1,-1);if(j&&s.includes(j)){s=s.split(j).join('[REDACTED]');hit=true;}}
  return hit?JSON.parse(s):value;
}

/** ssh-keygen -Y sign over bytes with a namespace; returns the armored signature text */
export function sshSign(key,ns,bytes){
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n',ns,'-q'],{input:bytes,stdio:['pipe','pipe','pipe']});
  if(r.status!==0||!r.stdout||!r.stdout.length)throw bad('MCP_SIGN_FAILED');return r.stdout.toString('utf8');
}
/** create a new private file (0600, O_EXCL, never through a symlink) and write data into it */
function writeNew(p,data){const fd=openSync(p,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);
  try{const b=Buffer.isBuffer(data)?data:Buffer.from(String(data),'utf8');let n=0;while(n<b.length)n+=writeSync(fd,b,n,b.length-n);}finally{closeSync(fd);}}
/** ssh-keygen -Y verify of sigText over bytes for principal / namespace. The allowed signers are either signersBytes (preferred: the
 *  content the caller checked and kept in memory when it started) or the path signers. With signersBytes, a fresh 0600 copy is written
 *  next to the signature, so a file swapped in at the original path after start (a symlink or another key) is never consulted.
 *  Both files go to a private scratch directory under scratchDir (0700, never /tmp) and are removed. */
export function sshVerify({signers,signersBytes,principal,ns,bytes,sigText,scratchDir}){
  if(typeof sigText!=='string'||!sigText.includes('BEGIN SSH SIGNATURE')||sigText.length>8192)return false;
  if(signersBytes!==undefined&&(!Buffer.isBuffer(signersBytes)||!signersBytes.length))return false;
  if(signersBytes===undefined&&typeof signers!=='string')return false;
  try{safeMkdirSync(scratchDir,{mode:0o700});checkGatePath(scratchDir,{kind:'dir',priv:true});}catch{return false;}
  const tag=randomBytes(8).toString('hex');const f=join(scratchDir,'v-'+tag+'.sig'),sf=signersBytes?join(scratchDir,'s-'+tag+'.signers'):null;
  try{writeNew(f,sigText);if(sf)writeNew(sf,signersBytes);
    const r=spawnSync('/usr/bin/ssh-keygen',['-Y','verify','-f',sf??signers,'-I',principal,'-n',ns,'-s',f],{input:bytes,stdio:['pipe','pipe','pipe']});
    return r.status===0;}
  catch{return false;}
  finally{rmSync(f,{force:true});if(sf)rmSync(sf,{force:true});}
}
