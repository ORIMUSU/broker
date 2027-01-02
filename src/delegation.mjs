// common actuator: delegation v1 (rc10.3 strict keys) and v2 (min_evidence_tier, require_remote_cas, allow_e1_sig).
// Pure: no I/O, no clock of its own (now is passed in).
import {canon,sha256} from './canon.mjs';
import {OP_KINDS,EVIDENCE_TIERS,EVIDENCE_RANK} from './actuator-types.mjs';

const KEYS=['v','delegator','agent','op_kind','target','conditions','expires_at','approval'];
const OPT_V2=['min_evidence_tier','require_remote_cas','allow_e1_sig','parent'];
const SHA_RE=/^[0-9a-f]{64}$/;
export const CHAIN_MAX_DEPTH=4;
const TIER_SET=new Set(EVIDENCE_TIERS);
const ID_RE=/^[A-Za-z0-9._:@+-]{1,128}$/;
const KIND_RE=/^[a-z][a-z0-9_.-]{0,31}$/;
const FACT_RE=/^[a-z][a-z0-9_]{0,39}$/;
const CMPS=new Set(['eq','ne','le','ge','prefix','in']);
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;
const prim=(x)=>typeof x==='string'?x.length<=256:typeof x==='number'&&Number.isFinite(x);
const deny=(reason)=>({ok:false,verdict:'DENIED',reason});

/** Structural check. Returns null when well-formed, else a short code (never echoes values). */
export function malformed(d,allowedKinds=OP_KINDS){
  if(!d||typeof d!=='object'||Array.isArray(d))return 'NOT_OBJECT';
  const ks=Object.keys(d);
  if(d.v===1){
    if(!KEYS.every((k)=>ks.includes(k))||!ks.every((k)=>KEYS.includes(k)||k==='parent'))return 'KEYS';
  }else if(d.v===2){
    if(!KEYS.every((k)=>ks.includes(k))||!ks.every((k)=>KEYS.includes(k)||OPT_V2.includes(k)))return 'KEYS';
    if(d.min_evidence_tier===undefined&&d.require_remote_cas===undefined)return 'KEYS';
    if(d.min_evidence_tier!==undefined&&(typeof d.min_evidence_tier!=='string'||!TIER_SET.has(d.min_evidence_tier)))return 'MIN_EVIDENCE_TIER';
    if(d.require_remote_cas!==undefined&&typeof d.require_remote_cas!=='boolean')return 'REQUIRE_REMOTE_CAS';
    if(d.allow_e1_sig!==undefined&&(typeof d.allow_e1_sig!=='string'||!d.allow_e1_sig||d.allow_e1_sig.length>4096))return 'ALLOW_E1_SIG';
  }else{
    return 'VERSION';
  }
  if(typeof d.delegator!=='string'||!ID_RE.test(d.delegator))return 'DELEGATOR';
  if(typeof d.agent!=='string'||!ID_RE.test(d.agent))return 'AGENT';
  if(!(allowedKinds instanceof Set?allowedKinds.has(d.op_kind):Array.isArray(allowedKinds)&&allowedKinds.includes(d.op_kind)))return 'OP_KIND';
  const t=d.target;
  if(!t||typeof t!=='object'||Array.isArray(t)||typeof t.kind!=='string'||!KIND_RE.test(t.kind))return 'TARGET';
  const tk=Object.keys(t).filter((k)=>k!=='kind');
  if(tk.length!==1||!['id','id_pattern'].includes(tk[0])||typeof t[tk[0]]!=='string'||!t[tk[0]]||t[tk[0]].length>256)return 'TARGET';
  if(!Array.isArray(d.conditions)||d.conditions.length>16)return 'CONDITIONS';
  for(const c of d.conditions){
    if(!c||typeof c!=='object'||Array.isArray(c))return 'CONDITION';
    const ck=Object.keys(c);if(ck.length!==3||!['fact','cmp','value'].every((k)=>ck.includes(k)))return 'CONDITION';
    if(typeof c.fact!=='string'||!FACT_RE.test(c.fact)||!CMPS.has(c.cmp))return 'CONDITION';
    if(c.cmp==='in'?!(Array.isArray(c.value)&&c.value.length>=1&&c.value.length<=64&&c.value.every(prim)):!prim(c.value))return 'CONDITION';
  }
  if(typeof d.expires_at!=='string'||!ISO_RE.test(d.expires_at)||Number.isNaN(Date.parse(d.expires_at)))return 'EXPIRES_AT';
  if(d.approval!=='card'&&d.approval!=='pre')return 'APPROVAL';
  if(ks.includes('parent')&&(typeof d.parent!=='string'||!SHA_RE.test(d.parent)))return 'PARENT';
  return null;
}
export const delegationSha=(d)=>sha256(canon(d));
export const E1_OPTIN_MAGIC='IMMUNE-DELEGATION-E1-v2\n';
export const E1_OPTIN_NS='immune-guard-delegation-e1-v2';
export function buildE1OptInStatement(d){
  const {allow_e1_sig,...rest}=d;
  return Buffer.from(E1_OPTIN_MAGIC+canon(rest)+'\n','utf8');
}

export function checkDelegation(d,ctx,allowedKinds=OP_KINDS){
  if(d===null||d===undefined)return deny('DELEGATION_MISSING');
  if(malformed(d,allowedKinds))return deny('DELEGATION_MALFORMED');
  if(!ctx||typeof ctx.agent!=='string'||d.agent!==ctx.agent)return deny('DELEGATION_AGENT_MISMATCH');
  if(d.op_kind!==ctx.op_kind)return deny('DELEGATION_OP_MISMATCH');
  if(!Number.isFinite(ctx.now)||!(ctx.now<Date.parse(d.expires_at)))return deny('DELEGATION_EXPIRED');
  if(d.parent!==undefined){const c=checkChain(d,ctx,allowedKinds);if(c)return deny(c);}
  return {ok:true};
}

/** true when every id matching the glob pattern child also matches the glob pattern parent */
export function patternWithin(child,parent){
  if(typeof child!=='string'||typeof parent!=='string')return false;
  // parent's '*' may take any part of child; a parent's literal takes only that same literal
  let row=new Array(child.length+1).fill(false);row[0]=true;
  for(let i=0;i<parent.length;i++){const nx=new Array(child.length+1).fill(false);
    if(parent[i]==='*'){nx[0]=row[0];for(let j=1;j<=child.length;j++)nx[j]=row[j]||nx[j-1];}
    else for(let j=1;j<=child.length;j++)nx[j]=row[j-1]&&child[j-1]===parent[i]&&child[j-1]!=='*';
    row=nx;}
  return row[child.length];
}
const num=(x)=>typeof x==='number';
/** does the child condition c hold only where the parent condition p holds? */
function conditionWithin(c,p){
  if(c.fact!==p.fact)return false;
  const cv=c.cmp==='in'?c.value:[c.value];
  switch(p.cmp){
    case 'eq':case 'in':{const pv=p.cmp==='in'?p.value:[p.value];return (c.cmp==='eq'||c.cmp==='in')&&cv.every((v)=>pv.includes(v));}
    case 'ne':return c.cmp==='ne'?c.value===p.value:(c.cmp==='eq'||c.cmp==='in')&&cv.every((v)=>typeof v===typeof p.value&&v!==p.value);
    case 'le':case 'ge':return num(p.value)&&(c.cmp===p.cmp||c.cmp==='eq'||c.cmp==='in')&&cv.every((v)=>num(v)&&(p.cmp==='le'?v<=p.value:v>=p.value));
    case 'prefix':return typeof p.value==='string'&&(c.cmp==='prefix'||c.cmp==='eq'||c.cmp==='in')&&cv.every((v)=>typeof v==='string'&&v.startsWith(p.value));
    default:return false;
  }
}
const tierOf=(d)=>d.v===2&&d.min_evidence_tier!==undefined?EVIDENCE_RANK[d.min_evidence_tier]:EVIDENCE_RANK.E2;
/** why child is not a narrowing of parent, or null */
export function delegationWidens(child,parent,tenantOf=()=>undefined){
  if(child.delegator!==parent.agent)return 'DELEGATION_CHAIN_BAD';
  if(child.op_kind!==parent.op_kind||child.target.kind!==parent.target.kind)return 'DELEGATION_CHAIN_WIDENS';
  if(tenantOf(child.agent)!==tenantOf(parent.agent))return 'DELEGATION_CHAIN_WIDENS';
  const ct=child.target.id??child.target.id_pattern,pt=parent.target;
  if(pt.id!==undefined?child.target.id!==pt.id:child.target.id!==undefined?!globRe(pt.id_pattern).test(ct):!patternWithin(ct,pt.id_pattern))return 'DELEGATION_CHAIN_WIDENS';
  if(!(Date.parse(child.expires_at)<=Date.parse(parent.expires_at)))return 'DELEGATION_CHAIN_WIDENS';
  if(parent.approval==='card'&&child.approval!=='card')return 'DELEGATION_CHAIN_WIDENS';
  if(parent.require_remote_cas===true&&child.require_remote_cas!==true)return 'DELEGATION_CHAIN_WIDENS';
  if(tierOf(child)<tierOf(parent))return 'DELEGATION_CHAIN_WIDENS';
  if(!parent.conditions.every((p)=>child.conditions.some((c)=>conditionWithin(c,p))))return 'DELEGATION_CHAIN_WIDENS';
  return null;
}
/** follows parent links up to the root, then checks each link from the root down */
function checkChain(d,ctx,allowedKinds){
  const chain=[d];
  for(let x=d;x.parent!==undefined;){
    if(chain.length>=CHAIN_MAX_DEPTH)return 'DELEGATION_CHAIN_TOO_DEEP';
    let p=null;try{p=typeof ctx.lookup==='function'?ctx.lookup(x.parent):null;}catch{p=null;}
    if(p===null||p===undefined)return 'DELEGATION_PARENT_MISSING';
    if(malformed(p,allowedKinds)||delegationSha(p)!==x.parent)return 'DELEGATION_CHAIN_BAD';
    chain.push(p);x=p;
  }
  for(let i=chain.length-1;i>0;i--){
    const w=delegationWidens(chain[i-1],chain[i],ctx.tenantOf??(()=>undefined));if(w)return w;
  }
  return null;
}
const globRe=(p)=>new RegExp('^'+p.split('*').map((s)=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('.*')+'$');
export function checkTargetScope(d,t0){
  const t=d&&d.target;
  if(!t||!t0||t0.target_kind!==t.kind||typeof t0.target_id!=='string')return deny('DELEGATION_TARGET_OUT_OF_SCOPE');
  if(t.id!==undefined?t0.target_id!==t.id:!globRe(t.id_pattern).test(t0.target_id))return deny('DELEGATION_TARGET_OUT_OF_SCOPE');
  return {ok:true};
}
export function checkTarget(d,plan){
  const sc=checkTargetScope(d,plan);if(!sc.ok)return sc;
  const facts=plan.facts&&typeof plan.facts==='object'?plan.facts:{};
  for(const c of d.conditions){
    const r=evalCondition(c,facts);
    if(r===null)return deny('DELEGATION_CONDITION_UNEVALUABLE');
    if(r===false)return deny('DELEGATION_CONDITION_VIOLATED');
  }
  return {ok:true};
}
export function evalCondition(c,facts){
  if(!Object.prototype.hasOwnProperty.call(facts,c.fact))return null;
  const f=facts[c.fact];if(!prim(f))return null;
  switch(c.cmp){
    case 'eq':case 'ne':if(typeof f!==typeof c.value)return null;return c.cmp==='eq'?f===c.value:f!==c.value;
    case 'le':case 'ge':if(typeof f!=='number'||typeof c.value!=='number')return null;return c.cmp==='le'?f<=c.value:f>=c.value;
    case 'prefix':if(typeof f!=='string'||typeof c.value!=='string')return null;return f.startsWith(c.value);
    case 'in':if(!c.value.every((v)=>typeof v===typeof f))return null;return c.value.includes(f);
    default:return null;
  }
}
