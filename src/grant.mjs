// Budgeted temporary delegation (a grant): ONE owner signature lets one agent run one operation kind on targets matching a pattern.
// Grant v1 (rc10.3 compatible): count budget (max_uses, optional per_window, optional max_bytes), MAGIC IMMUNE-GUARD-GRANT-v1, NS immune-guard-grant-v1.
// Grant v2 (Common Spec v2): cumulative amount/unit budget (budget:{metric,unit,max_total,max_per_op,per_window?}), MAGIC IMMUNE-GUARD-GRANT-v2, NS immune-guard-grant-v2.
// v1 and v2 use distinct MAGIC and SSH signature namespaces so a v1 signature never verifies as v2 and vice versa.
// Hard rules (H-2, D2=B, fail closed):
//   - widens_authority !== false -> GRANT_FORBIDDEN_OP (permanently forbidden, even with allow_high_risk)
//   - built-in GRANT_HIGH_RISK_OPS -> GRANT_FORBIDDEN_OP (rc10.3 compatibility)
//   - external operations: must have owner-pinned ownerSpec; high-risk (reversible !== true OR risk_class in {money, delete})
//     requires owner-signed Grant v2 with allow_high_risk:true + budget.max_per_op + budget.max_total + budget.per_window + finite TTL
//     + ownerSpec.budget_source; otherwise -> GRANT_FORBIDDEN_OP (fail closed)
//   - hard-protected / configured protected git refs -> GRANT_PROTECTED_TARGET
import {spawn} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,lstatSync,fstatSync,chmodSync,openSync,closeSync,constants as FSC} from 'node:fs';
import {join,isAbsolute,normalize,dirname} from 'node:path';
import {canon,sha256} from './canon.mjs';
import {parseRefPolicy,isProtectedRef} from './actuators/git-ref-policy.mjs';
import {parseSigners,SSH_KEYGEN} from './sshsig.mjs';
import {OP_KINDS} from './actuator-types.mjs';
import {patternWithin,CHAIN_MAX_DEPTH} from './delegation.mjs';
export const GRANT_NS='immune-guard-grant-v1';
export const GRANT_MAGIC='IMMUNE-GUARD-GRANT-v1\n';
export const GRANT_V2_NS='immune-guard-grant-v2';
export const GRANT_V2_MAGIC='IMMUNE-GUARD-GRANT-v2\n';
export const GRANT_LIMITS=Object.freeze({max_uses:1000,ttl_ms:7*86400000,skew_ms:300000,window_s_min:60,window_s_max:86400,max_bytes_max:16*1024*1024});
/** built-in kinds a grant may never cover even though they do not widen authority (money and external deletion) */
export const GRANT_HIGH_RISK_OPS=Object.freeze(new Set(['payment.refund','resource.delete','authority.grant','mcp.call']));
const BUILTIN_OPS_SET=new Set(OP_KINDS);
const GIT_PREFIX=Object.freeze({'git.push':'git:','git.push_commits':'git-commits:'});
const ID_RE=/^[0-9a-f]{16,64}$/;
const AGENT_RE=/^[A-Za-z0-9._:@+-]{1,128}$/;
const KIND_RE=/^[a-z][a-z0-9_.-]{0,31}$/;
const OP_RE=/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/;
const PAT_RE=/^[A-Za-z0-9._:@\/+*-]{2,256}$/;
const FP_RE=/^SHA256:[A-Za-z0-9+/]{43}$/;
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const METRIC_RE=/^[a-z][a-z0-9_]{0,31}$/;
const UNIT_RE=/^[A-Za-z0-9_.-]{1,32}$/;
const REQ=['v','kind','grant_id','agent','op_kind','target_kind','target_pattern','max_uses','issued_at','expires_at','issuer_fingerprint'];
const OPT=['per_window','max_bytes','parent_grant_id'];
const REQ_V2=['v','kind','grant_id','agent','op_kind','target_kind','target_pattern','max_uses','budget','issued_at','expires_at','issuer_fingerprint'];
const OPT_V2=['per_window','max_bytes','allow_high_risk','parent_grant_id'];
const BUDGET_KEYS=new Set(['metric','unit','max_total','max_per_op','per_window']);
const isObj=(x)=>!!x&&typeof x==='object'&&!Array.isArray(x);

/** the exact bytes the owner signs (v1 by default; v2 when f.v===2 or f.budget!==undefined) */
export function buildGrantStatement(f){
  const isV2=f.v===2||f.budget!==undefined;
  const o={v:isV2?2:1,kind:'grant',grant_id:f.grant_id,agent:f.agent,op_kind:f.op_kind,target_kind:f.target_kind,target_pattern:f.target_pattern,max_uses:f.max_uses,
    ...(isV2?{budget:f.budget}:{}),issued_at:f.issued_at,expires_at:f.expires_at,issuer_fingerprint:f.issuer_fingerprint};
  if(isV2&&f.allow_high_risk!==undefined)o.allow_high_risk=f.allow_high_risk;
  if(f.per_window!==undefined)o.per_window=f.per_window;
  if(f.max_bytes!==undefined)o.max_bytes=f.max_bytes;
  if(f.parent_grant_id!==undefined)o.parent_grant_id=f.parent_grant_id;
  return Buffer.from((isV2?GRANT_V2_MAGIC:GRANT_MAGIC)+canon(o)+'\n','utf8');
}

function parseBudgetObj(b){
  if(!isObj(b))return null;
  const ks=Object.keys(b);
  if(!ks.every((k)=>BUDGET_KEYS.has(k)))return null;
  if(typeof b.metric!=='string'||!METRIC_RE.test(b.metric))return null;
  if(typeof b.unit!=='string'||!UNIT_RE.test(b.unit))return null;
  if(typeof b.max_total!=='number'||!Number.isSafeInteger(b.max_total)||b.max_total<1)return null;
  if(typeof b.max_per_op!=='number'||!Number.isSafeInteger(b.max_per_op)||b.max_per_op<1||b.max_per_op>b.max_total)return null;
  if(b.per_window!==undefined){
    const w=b.per_window;
    if(!isObj(w)||Object.keys(w).length!==2||!Number.isInteger(w.window_s)||w.window_s<GRANT_LIMITS.window_s_min||w.window_s>GRANT_LIMITS.window_s_max
      ||typeof w.max_amount!=='number'||!Number.isSafeInteger(w.max_amount)||w.max_amount<1||w.max_amount>b.max_total)return null;
  }
  return Object.freeze({...b,...(b.per_window?{per_window:Object.freeze({...b.per_window})}:{})});
}

/** strict parse: exact keys, types and bounds; the text must be byte-identical to buildGrantStatement of its own fields.
 *  Supports v1 (GRANT_MAGIC) and v2 (GRANT_V2_MAGIC) with strict separation. -> {ok:true,g} | {ok:false,code} */
export function parseGrantStatement(text){
  const bad=(code='GRANT_BAD')=>({ok:false,code});
  if(typeof text!=='string'||text.length>4096||!text.endsWith('\n'))return bad();
  let isV2=false,magic=null;
  if(text.startsWith(GRANT_MAGIC)){magic=GRANT_MAGIC;isV2=false;}
  else if(text.startsWith(GRANT_V2_MAGIC)){magic=GRANT_V2_MAGIC;isV2=true;}
  else return bad();
  let g;try{g=JSON.parse(text.slice(magic.length));}catch{return bad();}
  if(!isObj(g))return bad();
  const req=isV2?REQ_V2:REQ,opt=isV2?OPT_V2:OPT;
  const ks=Object.keys(g);if(!req.every((k)=>ks.includes(k))||!ks.every((k)=>req.includes(k)||opt.includes(k)))return bad();
  if(g.v!==(isV2?2:1)||g.kind!=='grant'||typeof g.grant_id!=='string'||!ID_RE.test(g.grant_id))return bad();
  if(typeof g.agent!=='string'||!AGENT_RE.test(g.agent)||typeof g.op_kind!=='string'||!OP_RE.test(g.op_kind))return bad();
  if(typeof g.target_kind!=='string'||!KIND_RE.test(g.target_kind)||typeof g.target_pattern!=='string'||!PAT_RE.test(g.target_pattern))return bad('GRANT_TARGET_BAD');
  if(!Number.isInteger(g.max_uses)||g.max_uses<1||g.max_uses>GRANT_LIMITS.max_uses)return bad('GRANT_BUDGET_BAD');
  let budget=undefined;
  if(isV2){budget=parseBudgetObj(g.budget);if(!budget)return bad('GRANT_BUDGET_BAD');
    if(g.allow_high_risk!==undefined&&typeof g.allow_high_risk!=='boolean')return bad();}
  if(g.per_window!==undefined){const w=g.per_window;if(!isObj(w)||Object.keys(w).length!==2||!Number.isInteger(w.window_s)||w.window_s<GRANT_LIMITS.window_s_min||w.window_s>GRANT_LIMITS.window_s_max
    ||!Number.isInteger(w.max)||w.max<1||w.max>g.max_uses)return bad('GRANT_BUDGET_BAD');}
  if(g.max_bytes!==undefined&&(!Number.isInteger(g.max_bytes)||g.max_bytes<1||g.max_bytes>GRANT_LIMITS.max_bytes_max))return bad('GRANT_BUDGET_BAD');
  if(typeof g.issued_at!=='string'||!ISO_RE.test(g.issued_at)||typeof g.expires_at!=='string'||!ISO_RE.test(g.expires_at))return bad('GRANT_TIME_BAD');
  const ia=Date.parse(g.issued_at),ea=Date.parse(g.expires_at);
  if(!Number.isFinite(ia)||!Number.isFinite(ea)||ea<=ia||ea-ia>GRANT_LIMITS.ttl_ms)return bad('GRANT_TIME_BAD');
  if(typeof g.issuer_fingerprint!=='string'||!FP_RE.test(g.issuer_fingerprint))return bad();
  if(g.parent_grant_id!==undefined&&(typeof g.parent_grant_id!=='string'||!ID_RE.test(g.parent_grant_id)||g.parent_grant_id===g.grant_id))return bad();
  if(buildGrantStatement(g).toString('utf8')!==text)return bad();   // one canonical form only
  return {ok:true,g:Object.freeze({...g,...(isV2?{budget}:{}),issued_ms:ia,expires_ms:ea})};
}
const globRe=(p)=>new RegExp('^'+p.split('*').map((s)=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('.*')+'$');
export function grantCovers(g,target_kind,target_id){
  return !!g&&typeof target_id==='string'&&target_kind===g.target_kind&&target_id.length<=512&&globRe(g.target_pattern).test(target_id);
}
export function grantTargetProblem(op_kind,pattern,{target_ns,config}={}){
  if(typeof pattern!=='string'||!PAT_RE.test(pattern))return 'GRANT_TARGET_BAD';
  const ns=Array.isArray(target_ns)?target_ns:[];
  if(!ns.some((p)=>typeof p==='string'&&p&&pattern.startsWith(p)&&pattern.length>p.length))return 'GRANT_TARGET_BAD';
  const gp=GIT_PREFIX[op_kind];
  if(gp){if(!pattern.startsWith(gp))return 'GRANT_TARGET_BAD';
    const ref=pattern.slice(gp.length);
    const t=parseRefPolicy({logged_refs:[ref],protected_refs:protectedOf(config)});
    if(!t.ok)return t.code==='PROTECTED_REF_IN_LOGGED_REFS'?'GRANT_PROTECTED_TARGET':(protectedOf(config)===null?'GRANT_PROTECTED_TARGET':'GRANT_TARGET_BAD');}
  return null;
}
const protectedOf=(config)=>{const p=config&&typeof config==='object'?config.protected_refs:undefined;return p===undefined?[]:(Array.isArray(p)?p:null);};
export function grantTargetProtected(op_kind,target_id,config){
  const gp=GIT_PREFIX[op_kind];if(!gp)return false;
  if(typeof target_id!=='string'||!target_id.startsWith(gp))return true;
  const pol=parseRefPolicy({protected_refs:protectedOf(config)??['refs/*']});if(!pol.ok)return true;
  return isProtectedRef(target_id.slice(gp.length),pol);
}
export const isHighRiskOwnerSpec=(ownerSpec)=>!!ownerSpec&&(ownerSpec.reversible!==true||ownerSpec.risk_class==='money'||ownerSpec.risk_class==='delete');
/** D2=B: verify a parsed grant v2 carries explicit allow_high_risk:true + all three budget caps (max_per_op, max_total, per_window) + finite TTL */
export function hasCompleteHighRiskGrant(g){
  if(!g||g.v!==2||g.allow_high_risk!==true)return false;
  const b=g.budget;
  if(!isObj(b))return false;
  if(typeof b.max_per_op!=='number'||!Number.isSafeInteger(b.max_per_op)||b.max_per_op<1)return false;
  if(typeof b.max_total!=='number'||!Number.isSafeInteger(b.max_total)||b.max_total<1||b.max_per_op>b.max_total)return false;
  const w=b.per_window;
  if(!isObj(w)||!Number.isInteger(w.window_s)||w.window_s<GRANT_LIMITS.window_s_min||w.window_s>GRANT_LIMITS.window_s_max)return false;
  if(typeof w.max_amount!=='number'||!Number.isSafeInteger(w.max_amount)||w.max_amount<1||w.max_amount>b.max_total)return false;
  if(!Number.isFinite(g.issued_ms)||!Number.isFinite(g.expires_ms)||g.expires_ms<=g.issued_ms||g.expires_ms-g.issued_ms>GRANT_LIMITS.ttl_ms)return false;
  return true;
}
/** H-2 & D2=B: is this kind grantable (for this grant)?
 *  axes = {reversible, widens_authority}; ownerSpec = owner-pinned manifest spec for external ops; grant = parsed/registered grant.
 *  - widens_authority !== false is PERMANENTLY forbidden (even with allow_high_risk:true).
 *  - built-in GRANT_HIGH_RISK_OPS remain forbidden (rc10.3 compatibility).
 *  - external ops without ownerSpec are unclassified -> fail closed.
 *  - external high-risk ops (money, delete, reversible:false) require ownerSpec.budget_source AND an owner-signed Grant v2
 *    with allow_high_risk:true + max_per_op + max_total + per_window + finite TTL; all other cases fail closed. */
export function grantOpProblem(op_kind,axes,ownerSpec=null,grant=null){
  if(!axes||axes.widens_authority!==false)return 'GRANT_FORBIDDEN_OP';
  if(GRANT_HIGH_RISK_OPS.has(op_kind))return 'GRANT_FORBIDDEN_OP';
  if(ownerSpec){
    if(isHighRiskOwnerSpec(ownerSpec)){
      if(!ownerSpec.budget_source)return 'GRANT_FORBIDDEN_OP';
      if(!hasCompleteHighRiskGrant(grant))return 'GRANT_FORBIDDEN_OP';
      return null;
    }
    return null;
  }
  // External op (not in built-in OP_KINDS) without ownerSpec -> unclassified = high-risk fail-closed
  if(!BUILTIN_OPS_SET.has(op_kind))return 'GRANT_FORBIDDEN_OP';
  return null;
}
/** the budget state of a registered grant at time t (and optional v2 amount/unit) -> null (usable) | code */
export function grantBudgetProblem(g,t,reqBudget=null){
  if(!g)return 'GRANT_UNKNOWN';
  if(g.revoked)return 'GRANT_REVOKED';
  if(!(t<g.expires_ms))return 'GRANT_EXPIRED';
  if(t+GRANT_LIMITS.skew_ms<g.issued_ms)return 'GRANT_NOT_YET_VALID';
  if(g.uses>=g.max_uses)return 'GRANT_BUDGET_EXHAUSTED';
  const effT=Math.max(t,g.last_t??0);
  if(g.per_window){const from=effT-g.per_window.window_s*1000;if(g.times.filter((x)=>x>from).length>=g.per_window.max)return 'GRANT_RATE_LIMITED';}
  if(g.v===2&&g.budget&&reqBudget){
    const {amount,unit}=reqBudget;
    if(typeof amount!=='number'||!Number.isSafeInteger(amount)||amount<1)return 'GRANT_BUDGET_METRIC_BAD';
    if(typeof unit!=='string'||unit.toUpperCase()!==g.budget.unit.toUpperCase())return 'GRANT_BUDGET_METRIC_BAD';
    if(amount>g.budget.max_per_op)return 'GRANT_BOUND_EXCEEDED';
    const committed=g.committed_total??0;
    const reserved=g.reserved_total??0;
    if(committed>Number.MAX_SAFE_INTEGER-reserved||committed+reserved>Number.MAX_SAFE_INTEGER-amount)return 'GRANT_BUDGET_METRIC_BAD';
    if(committed+reserved+amount>g.budget.max_total)return 'GRANT_BUDGET_EXHAUSTED';
    if(g.budget.per_window){
      const from=effT-g.budget.per_window.window_s*1000;
      const entries=Array.isArray(g.window_entries)?g.window_entries:[];
      let wSum=0;
      for(const e of entries){
        if(e.t>from){
          if(wSum>Number.MAX_SAFE_INTEGER-e.amount)return 'GRANT_BUDGET_METRIC_BAD';
          wSum+=e.amount;
        }
      }
      if(wSum>Number.MAX_SAFE_INTEGER-amount)return 'GRANT_BUDGET_METRIC_BAD';
      if(wSum+amount>g.budget.per_window.max_amount)return 'GRANT_RATE_LIMITED';
    }
  }
  return null;
}
const windowWithin=(c,p,k)=>!p||(!!c&&c.window_s>=p.window_s&&c[k]<=p[k]);
/** why child is not a narrowing of parent, or null */
export function grantWidens(child,parent,tenantOf=()=>undefined){
  const W='GRANT_CHAIN_WIDENS',cb=child.budget,pb=parent.budget;
  if((child.v??1)!==(parent.v??1)||child.op_kind!==parent.op_kind||child.target_kind!==parent.target_kind)return W;
  if(tenantOf(child.agent)!==tenantOf(parent.agent))return W;
  if(!patternWithin(child.target_pattern,parent.target_pattern))return W;
  if(!(child.issued_ms>=parent.issued_ms&&child.expires_ms<=parent.expires_ms))return W;
  if(child.max_uses>parent.max_uses||!windowWithin(child.per_window,parent.per_window,'max'))return W;
  if(parent.max_bytes!=null&&!(child.max_bytes!=null&&child.max_bytes<=parent.max_bytes))return W;
  if(child.allow_high_risk===true&&parent.allow_high_risk!==true)return W;
  if(pb&&(!cb||cb.metric!==pb.metric||cb.unit!==pb.unit||cb.max_total>pb.max_total||cb.max_per_op>pb.max_per_op||!windowWithin(cb.per_window,pb.per_window,'max_amount')))return W;
  return null;
}
/** the grants from the root down to g, each checked against its parent -> {chain} | {code} */
export function grantChain(g,lookup,tenantOf){
  const chain=[g];
  for(let x=g;x.parent_grant_id!==undefined;){
    if(chain.length>=CHAIN_MAX_DEPTH)return {code:'GRANT_CHAIN_TOO_DEEP'};
    const p=lookup(x.parent_grant_id);
    if(!p||p.grant_id!==x.parent_grant_id)return {code:'GRANT_PARENT_MISSING'};
    if(chain.some((c)=>c.grant_id===p.grant_id))return {code:'GRANT_CHAIN_BAD'};
    chain.unshift(p);x=p;
  }
  for(let i=1;i<chain.length;i++){const w=grantWidens(chain[i],chain[i-1],tenantOf);if(w)return {code:w};}
  return {chain};
}
/** a short, non-secret summary of a grant for the owner (list) and for metrics */
export function grantSummary(g,t){
  const base={v:g.v??1,grant_id:g.grant_id,agent:g.agent,op_kind:g.op_kind,target_kind:g.target_kind,target_pattern:g.target_pattern,max_uses:g.max_uses,uses:g.uses,
    remaining:Math.max(0,g.max_uses-g.uses),...(g.per_window?{per_window:g.per_window}:{}),...(g.max_bytes!==undefined?{max_bytes:g.max_bytes}:{}),
    ...(g.v===2&&g.budget?{budget:g.budget,...(g.allow_high_risk===true?{allow_high_risk:true}:{}),committed_total:g.committed_total??0,reserved_total:g.reserved_total??0,remaining_budget:Math.max(0,g.budget.max_total-(g.committed_total??0)-(g.reserved_total??0))}:{}),
    ...(g.parent_grant_id!==undefined?{parent_grant_id:g.parent_grant_id}:{}),issued_at:g.issued_at,expires_at:g.expires_at,state:g.revoked?'revoked':!(t<g.expires_ms)?'expired':(g.uses>=g.max_uses||(g.v===2&&g.budget&&(g.committed_total??0)+(g.reserved_total??0)>=g.budget.max_total))?'exhausted':'active'};
  return base;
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
function scratchOk(d){
  try{const st=lstatSync(d);const me=typeof process.getuid==='function'?process.getuid():null;
    return !st.isSymbolicLink()&&st.isDirectory()&&!(st.mode&0o022)&&(me===null||st.uid===me);}catch{return false;}
}
export function krlWellFormed(b){if(!Buffer.isBuffer(b))return false;if(b.length>=8&&b.subarray(0,8).equals(Buffer.from('SSHKRL\n\0','latin1')))return b.length>=44;
  if(b.includes(0))return false;
  return b.toString('utf8').split('\n').every((l)=>{const t=l.trim();return !t||t.startsWith('#')||/^(ssh-[a-z0-9-]+|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]+) [A-Za-z0-9+/]+={0,2}( .*)?$/.test(t);});}
const ALLOWED_GRANT_NS=new Set([GRANT_NS,GRANT_V2_NS]);
export function createGrantVerifier({ownerSigners,krl,principal,sigDir}={}){
  for(const f of [ownerSigners,krl]){if(typeof f!=='string'||!isAbsolute(f)||normalize(f)!==f)throw err('GRANT_CONFIG_BAD');try{lstatSync(f);}catch{throw err('GRANT_CONFIG_MISSING');}}
  if(typeof principal!=='string'||!PRINCIPAL_RE.test(principal))throw err('GRANT_CONFIG_BAD');
  if(sigDir!==undefined&&(typeof sigDir!=='string'||!isAbsolute(sigDir)||normalize(sigDir)!==sigDir))throw err('GRANT_CONFIG_BAD');
  const signersBytes=readOwnerFile(ownerSigners),krlBytes=readOwnerFile(krl);
  if(!krlWellFormed(krlBytes))throw err('GRANT_KRL_BAD');
  let lines;try{lines=parseSigners(signersBytes.toString('utf8'));}catch{throw err('GRANT_SIGNERS_BAD');}
  if(!lines.length)throw err('GRANT_SIGNERS_BAD');
  for(const l of lines){const ps=Array.isArray(l.principals)?l.principals:String(l.principals??'').split(',');
    if(!ps.every((p)=>p===principal))throw err('GRANT_SIGNERS_BAD');
    const nsList=l.options&&typeof l.options.namespaces==='string'?l.options.namespaces.split(',').filter(Boolean):[];
    if(!nsList.length||!nsList.every((n)=>ALLOWED_GRANT_NS.has(n))||Object.keys(l.options).some((k)=>!['namespaces','valid-before','valid-after'].includes(k)))throw err('GRANT_SIGNERS_BAD');}
  let scratch=sigDir;
  if(scratch===undefined){const t=process.env.TMPDIR;
    if(typeof t!=='string'||!isAbsolute(t)||normalize(t.replace(/\/+$/,'')||'/')!==(t.replace(/\/+$/,'')||'/'))throw err('GRANT_SIG_DIR_REQUIRED');
    scratch=t.replace(/\/+$/,'')||'/';
    let st;try{st=lstatSync(scratch);}catch{throw err('GRANT_SIG_DIR_REQUIRED');}
    if(st.isSymbolicLink()||!st.isDirectory()||(st.mode&0o077)||(typeof process.getuid==='function'&&st.uid!==process.getuid()))throw err('GRANT_SIG_DIR_REQUIRED');}
  else{let st=null;try{st=lstatSync(scratch);}catch{}
    if(st&&!scratchOk(scratch))throw err('GRANT_SIG_DIR_BAD');}
  const pinnedSigners=Buffer.from(signersBytes),pinnedKrl=Buffer.from(krlBytes);
  const verify=async function verifyGrant(bytes,signature,opts){
    if(typeof signature!=='string'||signature.length>4096||!SIG_RE.test(signature))return false;
    if(!scratchOk(scratch))return false;
    const buf=Buffer.from(bytes);
    const ns=(opts&&typeof opts.namespace==='string')?opts.namespace:(buf.toString('utf8',0,GRANT_V2_MAGIC.length)===GRANT_V2_MAGIC?GRANT_V2_NS:GRANT_NS);
    let d=null;
    try{d=mkdtempSync(join(scratch,'grant-verify-'));chmodSync(d,0o700);
      const sig=join(d,'sig'),sf=join(d,'signers'),kf=join(d,'krl');
      writeFileSync(sf,pinnedSigners,{mode:0o600,flag:'wx'});writeFileSync(kf,pinnedKrl,{mode:0o600,flag:'wx'});writeFileSync(sig,signature,{mode:0o600,flag:'wx'});
      return (await run(['-Y','verify','-f',sf,'-I',principal,'-n',ns,'-r',kf,'-s',sig],buf))===0;}
    catch{return false;}
    finally{if(d)rmSync(d,{recursive:true,force:true});}
  };
  Object.defineProperty(verify,'fingerprints',{value:Object.freeze(new Set(lines.map((l)=>l.fingerprint))),enumerable:true});
  return Object.freeze(verify);
}
