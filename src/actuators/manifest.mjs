// Common Spec v2: static owner-managed config manifest loader for external operation adapters.
// Default OFF: called only when guard-broker.json sets actuator_manifest. Loaded ONCE at Broker startup
// (no directory scanning, no hot reload, no DSL). Fail closed on any path, ownership, permission, symlink,
// traversal, collision, missing v2 owner metadata, or adapter contract mismatch.
import {lstatSync,openSync,readSync,closeSync,fstatSync,realpathSync,constants as FS} from 'node:fs';
import {isAbsolute,normalize,dirname,join,relative,sep} from 'node:path';
const MAX_MANIFEST_BYTES=65536;
const MAX_MODULE_BYTES=262144;
const MAX_OPS=32;
const KIND_RE=/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/;
const ARG_RE=/^[a-z][a-z0-9_]{0,31}$/;
const TARGET_KIND_RE=/^[a-z][a-z0-9_.-]{0,31}$/;
const NS_RE=/^[a-z][a-z0-9-]{0,31}:$/;
const FIELD_RE=/^[a-z][a-z0-9_]{0,39}$/;
const UNIT_RE=/^[A-Za-z0-9_.-]{1,32}$/;
const MANIFEST_KEYS=new Set(['v','operations','base_dir']);
const EXEC_MODES=new Set(['sync','async']);
const OP_SPEC_KEYS=new Set(['module','risk_class','reversible','execution_mode','precondition_mode','precondition_required','max_evidence_tier','settle_delay_s','pending_max_s','reservation_review_after_s','reconcile','budget_source','target_charset','preview_fields']);
// workspaces made before preview_fields existed keep their manifest file; the built-in staging deploy declares its digest fields here
const LEGACY_PREVIEW_FIELDS=Object.freeze({'deploy.staging_release':Object.freeze(['env','artifact_sha','expected_current_sha'])});
const BUDGET_SRC_KEYS=new Set(['amount_field','unit_field','unit_const','exponent','unit_exponents']);
const RISK_CLASSES=new Set(['money','delete','send','state_change','other']);
const PRECOND_MODES=new Set(['remote_cas','broker_recheck','none']);
const EVIDENCE_TIERS=new Set(['E0','E1','E2','E3']);
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const isPlainObj=(x)=>!!x&&typeof x==='object'&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;

function checkAbsPath(p,badCode){
  if(typeof p!=='string'||!p||p.includes('\0')||!isAbsolute(p)||normalize(p)!==p||p.split('/').includes('..'))throw fail(badCode);
}
function checkOwnedDir(dirPath,uid,codes){
  let st;try{st=lstatSync(dirPath);}catch{throw fail(codes.missing);}
  if(st.isSymbolicLink())throw fail(codes.symlink);
  if(!st.isDirectory())throw fail(codes.notDir);
  if(uid!==null&&st.uid!==uid)throw fail(codes.owner);
  if(st.mode&0o022)throw fail(codes.perms);
  return st;
}
function checkOwnedFile(filePath,uid,maxBytes,codes){
  let st;try{st=lstatSync(filePath);}catch{throw fail(codes.missing);}
  if(st.isSymbolicLink())throw fail(codes.symlink);
  if(!st.isFile())throw fail(codes.notFile);
  if(uid!==null&&st.uid!==uid)throw fail(codes.owner);
  if(st.mode&0o022)throw fail(codes.perms);
  if(st.size>maxBytes)throw fail(codes.tooLarge);
  return st;
}
function parseBudgetSource(bs,riskClass){
  if(bs===undefined){
    if(riskClass==='money')throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_REQUIRED');
    return null;
  }
  if(!isPlainObj(bs)||Object.keys(bs).some((k)=>!BUDGET_SRC_KEYS.has(k)))throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
  if(typeof bs.amount_field!=='string'||!FIELD_RE.test(bs.amount_field))throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
  const hasUF=bs.unit_field!==undefined,hasUC=bs.unit_const!==undefined;
  if(hasUF===hasUC)throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
  if(hasUF&&(typeof bs.unit_field!=='string'||!FIELD_RE.test(bs.unit_field)))throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
  if(hasUC&&(typeof bs.unit_const!=='string'||!UNIT_RE.test(bs.unit_const)))throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
  let exponent=0;
  if(bs.exponent!==undefined){
    if(!Number.isInteger(bs.exponent)||bs.exponent<0||bs.exponent>6)throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
    exponent=bs.exponent;
  }
  let unit_exponents=null;
  if(bs.unit_exponents!==undefined){
    if(!isPlainObj(bs.unit_exponents))throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
    const ue={};
    for(const [k,v] of Object.entries(bs.unit_exponents)){
      if(!UNIT_RE.test(k)||!Number.isInteger(v)||v<0||v>6)throw fail('ACTUATOR_MANIFEST_BUDGET_SOURCE_BAD');
      ue[k.toUpperCase()]=v;
    }
    unit_exponents=Object.freeze(ue);
  }
  return Object.freeze({
    amount_field:bs.amount_field,
    ...(hasUF?{unit_field:bs.unit_field}:{unit_const:bs.unit_const}),
    exponent,
    ...(unit_exponents?{unit_exponents}:{}),
  });
}
function parsePreviewFields(pf,kind){
  if(pf===undefined)return Object.hasOwn(LEGACY_PREVIEW_FIELDS,kind)?LEGACY_PREVIEW_FIELDS[kind]:null;
  if(!Array.isArray(pf)||pf.length>8||new Set(pf).size!==pf.length||pf.some((f)=>typeof f!=='string'||!FIELD_RE.test(f)||f==='__proto__'||f==='constructor'||f==='prototype'))throw fail('ACTUATOR_MANIFEST_SPEC_BAD');
  return pf.length?Object.freeze([...pf]):null;
}
function parseOwnerSpec(spec,kind){
  if(!isPlainObj(spec)||Object.keys(spec).some((k)=>!OP_SPEC_KEYS.has(k)))throw fail('ACTUATOR_MANIFEST_SPEC_BAD');
  if(typeof spec.module!=='string')throw fail('ACTUATOR_MANIFEST_TRAVERSAL');
  if(typeof spec.risk_class!=='string'||!RISK_CLASSES.has(spec.risk_class))throw fail('ACTUATOR_MANIFEST_RISK_CLASS_BAD');
  if(typeof spec.reversible!=='boolean')throw fail('ACTUATOR_MANIFEST_RISK_CLASS_BAD');
  if(typeof spec.precondition_mode!=='string'||!PRECOND_MODES.has(spec.precondition_mode))throw fail('ACTUATOR_MANIFEST_PRECONDITION_BAD');
  if(spec.precondition_required!==undefined&&typeof spec.precondition_required!=='boolean')throw fail('ACTUATOR_MANIFEST_PRECONDITION_BAD');
  if(spec.precondition_mode==='none'){
    if(spec.risk_class==='money'||spec.risk_class==='delete')throw fail('PRECONDITION_MODE_FORBIDDEN');
    if(spec.precondition_required!==false)throw fail('PRECONDITION_MODE_FORBIDDEN');
  }
  if(typeof spec.max_evidence_tier!=='string'||!EVIDENCE_TIERS.has(spec.max_evidence_tier))throw fail('ACTUATOR_MANIFEST_EVIDENCE_TIER_BAD');
  const settle_delay_s=spec.settle_delay_s===undefined?0:spec.settle_delay_s;
  if(!Number.isInteger(settle_delay_s)||settle_delay_s<0||settle_delay_s>86400)throw fail('ACTUATOR_MANIFEST_EVIDENCE_TIER_BAD');
  const pending_max_s=spec.pending_max_s===undefined?3600:spec.pending_max_s;
  if(!Number.isInteger(pending_max_s)||pending_max_s<1||pending_max_s>86400)throw fail('ACTUATOR_MANIFEST_EVIDENCE_TIER_BAD');
  const reservation_review_after_s=spec.reservation_review_after_s===undefined?3600:spec.reservation_review_after_s;
  if(!Number.isInteger(reservation_review_after_s)||reservation_review_after_s<60||reservation_review_after_s>604800)throw fail('ACTUATOR_MANIFEST_SPEC_BAD');
  let reconcile=null;
  if(spec.reconcile!==undefined){
    if(!isPlainObj(spec.reconcile)||Object.keys(spec.reconcile).some((k)=>k!=='lookup')||(spec.reconcile.lookup!=='attempt_key'&&spec.reconcile.lookup!=='none'))throw fail('ACTUATOR_MANIFEST_SPEC_BAD');
    reconcile=Object.freeze({lookup:spec.reconcile.lookup});
  }
  const budget_source=parseBudgetSource(spec.budget_source,spec.risk_class);
  const preview_fields=parsePreviewFields(spec.preview_fields,kind);
  const execution_mode=spec.execution_mode===undefined?'sync':spec.execution_mode;
  if(typeof execution_mode!=='string'||!EXEC_MODES.has(execution_mode))throw fail('ACTUATOR_MANIFEST_EXECUTION_MODE_BAD');
  const target_charset=spec.target_charset===undefined?'ascii':spec.target_charset;
  if(target_charset!=='ascii'&&target_charset!=='utf8')throw fail('ACTUATOR_MANIFEST_SPEC_BAD');
  return Object.freeze({
    risk_class:spec.risk_class,
    reversible:spec.reversible,
    execution_mode,
    precondition_mode:spec.precondition_mode,
    precondition_required:spec.precondition_required??(spec.precondition_mode!=='none'),
    max_evidence_tier:spec.max_evidence_tier,
    settle_delay_s,
    pending_max_s,
    reservation_review_after_s,
    reconcile,
    budget_source,
    target_charset,
    ...(preview_fields?{preview_fields}:{}),
  });
}

/**
 * Read and validate a static v2 actuator manifest file and resolve every referenced adapter module path.
 * @param {string} manifestPath
 * @param {{builtinKinds: readonly string[]}} opts
 * @returns {Array<[string, string, object]>} [op_kind, canonical_module_path, ownerSpec]
 */
export function loadManifest(manifestPath,{builtinKinds=[]}={}){
  const uid=typeof process.getuid==='function'?process.getuid():null;
  checkAbsPath(manifestPath,'ACTUATOR_MANIFEST_PATH_BAD');
  const parentDir=dirname(manifestPath);
  checkOwnedDir(parentDir,uid,{missing:'ACTUATOR_MANIFEST_MISSING',symlink:'ACTUATOR_MANIFEST_SYMLINK',notDir:'ACTUATOR_MANIFEST_NOT_FILE',owner:'ACTUATOR_MANIFEST_BAD_OWNER',perms:'ACTUATOR_MANIFEST_BAD_PERMS'});
  const mst=checkOwnedFile(manifestPath,uid,MAX_MANIFEST_BYTES,{missing:'ACTUATOR_MANIFEST_MISSING',symlink:'ACTUATOR_MANIFEST_SYMLINK',notFile:'ACTUATOR_MANIFEST_NOT_FILE',owner:'ACTUATOR_MANIFEST_BAD_OWNER',perms:'ACTUATOR_MANIFEST_BAD_PERMS',tooLarge:'ACTUATOR_MANIFEST_TOO_LARGE'});
  let realManifest;try{realManifest=realpathSync(manifestPath);}catch{throw fail('ACTUATOR_MANIFEST_MISSING');}
  if(realManifest!==manifestPath)throw fail('ACTUATOR_MANIFEST_SYMLINK');
  let fd;try{fd=openSync(manifestPath,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{throw fail('ACTUATOR_MANIFEST_MISSING');}
  let raw;
  try{
    const fst=fstatSync(fd);
    if(fst.ino!==mst.ino||fst.size>MAX_MANIFEST_BYTES)throw fail('ACTUATOR_MANIFEST_BAD_JSON');
    const b=Buffer.alloc(fst.size);let n=0;while(n<fst.size){const r=readSync(fd,b,n,fst.size-n,n);if(!r)break;n+=r;}
    raw=b.subarray(0,n).toString('utf8');
  }finally{try{closeSync(fd);}catch{}}
  let doc;try{doc=JSON.parse(raw);}catch{throw fail('ACTUATOR_MANIFEST_BAD_JSON');}
  if(!isPlainObj(doc)||doc.v!==2||Object.keys(doc).some((k)=>!MANIFEST_KEYS.has(k))||!isPlainObj(doc.operations))throw fail('ACTUATOR_MANIFEST_BAD_JSON');
  let baseDir=parentDir;
  if(doc.base_dir!==undefined){
    checkAbsPath(doc.base_dir,'ACTUATOR_MANIFEST_BASE_BAD');
    checkOwnedDir(doc.base_dir,uid,{missing:'ACTUATOR_MANIFEST_BASE_BAD',symlink:'ACTUATOR_MANIFEST_SYMLINK',notDir:'ACTUATOR_MANIFEST_BASE_BAD',owner:'ACTUATOR_MANIFEST_BAD_OWNER',perms:'ACTUATOR_MANIFEST_BAD_PERMS'});
    let realBaseChk;try{realBaseChk=realpathSync(doc.base_dir);}catch{throw fail('ACTUATOR_MANIFEST_BASE_BAD');}
    if(realBaseChk!==doc.base_dir)throw fail('ACTUATOR_MANIFEST_SYMLINK');
    baseDir=doc.base_dir;
  }
  const realBase=realpathSync(baseDir);
  const entries=Object.entries(doc.operations);
  if(entries.length>MAX_OPS)throw fail('ACTUATOR_MANIFEST_BAD_JSON');
  const builtinSet=new Set(builtinKinds);
  const seen=new Set();
  const out=[];
  for(const [kind,spec] of entries){
    if(typeof kind!=='string'||!KIND_RE.test(kind))throw fail('ACTUATOR_MANIFEST_OP_BAD');
    if(builtinSet.has(kind))throw fail('ACTUATOR_MANIFEST_COLLISION');
    if(seen.has(kind))throw fail('ACTUATOR_MANIFEST_OP_BAD');
    seen.add(kind);
    const ownerSpec=parseOwnerSpec(spec,kind);
    const rel=spec.module;
    if(typeof rel!=='string'||!rel||rel.includes('\0')||rel.includes('\\')||isAbsolute(rel)||!rel.endsWith('.mjs'))throw fail('ACTUATOR_MANIFEST_TRAVERSAL');
    const parts=rel.split('/');
    if(parts.some((p)=>!p||p==='.'||p==='..'))throw fail('ACTUATOR_MANIFEST_TRAVERSAL');
    const modPath=join(baseDir,...parts);
    const relBack=relative(baseDir,modPath);
    if(!relBack||relBack.startsWith('..')||isAbsolute(relBack))throw fail('ACTUATOR_MANIFEST_TRAVERSAL');
    let cur=baseDir;
    for(let i=0;i<parts.length-1;i++){
      cur=join(cur,parts[i]);
      checkOwnedDir(cur,uid,{missing:'ACTUATOR_MODULE_MISSING',symlink:'ACTUATOR_MODULE_SYMLINK',notDir:'ACTUATOR_MODULE_NOT_FILE',owner:'ACTUATOR_MODULE_BAD_OWNER',perms:'ACTUATOR_MODULE_BAD_PERMS'});
    }
    checkOwnedFile(modPath,uid,MAX_MODULE_BYTES,{missing:'ACTUATOR_MODULE_MISSING',symlink:'ACTUATOR_MODULE_SYMLINK',notFile:'ACTUATOR_MODULE_NOT_FILE',owner:'ACTUATOR_MODULE_BAD_OWNER',perms:'ACTUATOR_MODULE_BAD_PERMS',tooLarge:'ACTUATOR_MODULE_TOO_LARGE'});
    let realMod;try{realMod=realpathSync(modPath);}catch{throw fail('ACTUATOR_MODULE_MISSING');}
    if(realMod!==modPath||!realMod.startsWith(realBase+sep))throw fail('ACTUATOR_MODULE_SYMLINK');
    out.push([kind,realMod,ownerSpec]);
  }
  return out;
}

/**
 * Validate a manifest-loaded adapter module's metadata, ownerSpec consistency, and namespace uniqueness.
 * @param {string} kind
 * @param {object} m
 * @param {Set<string>} usedNamespaces
 * @param {object} ownerSpec
 */
export function validateManifestModule(kind,m,usedNamespaces,ownerSpec){
  const meta=m&&m.meta;
  if(!meta||meta.op_kind!==kind)throw fail('ACTUATOR_REGISTRY_BAD');
  if(!Array.isArray(meta.args)||meta.args.length===0||meta.args.length>32||!meta.args.every((a)=>typeof a==='string'&&ARG_RE.test(a))||new Set(meta.args).size!==meta.args.length)throw fail('ACTUATOR_META_ARGS_BAD');
  if(typeof meta.target_kind!=='string'||!TARGET_KIND_RE.test(meta.target_kind))throw fail('ACTUATOR_META_BAD');
  if(!Array.isArray(meta.target_ns)||meta.target_ns.length===0||meta.target_ns.length>8||!meta.target_ns.every((p)=>typeof p==='string'&&NS_RE.test(p)))throw fail('ACTUATOR_META_BAD');
  if(typeof meta.reversible!=='boolean'||typeof meta.widens_authority!=='boolean')throw fail('ACTUATOR_META_BAD');
  if(meta.reconcile!==undefined){
    if(!meta.reconcile||typeof meta.reconcile!=='object'||Array.isArray(meta.reconcile)||(meta.reconcile.lookup!=='attempt_key'&&meta.reconcile.lookup!=='none'))throw fail('ACTUATOR_META_BAD');
  }
  if(ownerSpec){
    // H-2: adapter meta.reversible / risk_class must match owner-pinned manifest
    if(meta.reversible!==ownerSpec.reversible)throw fail('RISK_CLASS_MISMATCH');
    if(meta.risk_class!==undefined&&meta.risk_class!==ownerSpec.risk_class)throw fail('RISK_CLASS_MISMATCH');
    // M-3: adapter meta.precondition_mode (if declared) must match owner-pinned manifest
    if(meta.precondition_mode!==undefined&&meta.precondition_mode!==ownerSpec.precondition_mode)throw fail('PRECONDITION_MODE_MISMATCH');
    if(meta.execution_mode!==undefined&&meta.execution_mode!==ownerSpec.execution_mode)throw fail('EXECUTION_MODE_MISMATCH');
    if(ownerSpec.reconcile&&(!meta.reconcile||meta.reconcile.lookup!==ownerSpec.reconcile.lookup))throw fail('RECONCILE_MODE_MISMATCH');
  }
  for(const ns of meta.target_ns){
    if(usedNamespaces.has(ns))throw fail('ACTUATOR_NAMESPACE_COLLISION');
  }
  for(const ns of meta.target_ns)usedNamespaces.add(ns);
}

// ============================================================================
// IMMUNE Wave 1 (W1-2): Machine-Readable 3-Axis Actuator Assurance Manifest
// ============================================================================
import { canon as canonJson, sha256 as sha256Hex } from '../canon.mjs';

export const ASSURANCE_AXES = Object.freeze({
  atomicity: Object.freeze(['atomic', 'best_effort', 'non_atomic']),
  independent_verification: Object.freeze(['cryptographic', 'api_readback', 'none']),
  reversibility: Object.freeze(['reversible', 'compensatable', 'irreversible']),
});

const ATOMICITY_RANK = Object.freeze({ atomic: 0, best_effort: 1, non_atomic: 2 });
const VERIF_RANK = Object.freeze({ cryptographic: 0, api_readback: 1, none: 2 });
const REV_RANK = Object.freeze({ reversible: 0, compensatable: 1, irreversible: 2 });

export const ASSURANCE_FLOORS = Object.freeze([
  'allow',
  'logged',
  'human_approval',
  'critical_approval',
  'hard_deny',
]);

export const ASSURANCE_FLOOR_RANK = Object.freeze({
  allow: 0,
  logged: 1,
  human_approval: 2,
  critical_approval: 3,
  hard_deny: 4,
});

const LEVEL_TO_FLOOR = Object.freeze({
  allow: 'allow',
  ALLOW: 'allow',
  logged: 'logged',
  LOGGED: 'logged',
  approve: 'human_approval',
  APPROVE: 'human_approval',
  human_approval: 'human_approval',
  HUMAN_APPROVAL: 'human_approval',
  critical_approval: 'critical_approval',
  CRITICAL_APPROVAL: 'critical_approval',
  // earlier name of critical_approval, still accepted as input
  multi_party: 'critical_approval',
  MULTI_PARTY: 'critical_approval',
  deny: 'hard_deny',
  DENY: 'hard_deny',
  hard_deny: 'hard_deny',
  HARD_DENY: 'hard_deny',
});

export function normalizeAssuranceLevel(level) {
  if (typeof level !== 'string' || !Object.hasOwn(LEVEL_TO_FLOOR, level)) {
    throw fail('ASSURANCE_LEVEL_INVALID');
  }
  return LEVEL_TO_FLOOR[level];
}

function deepFreeze(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  Object.freeze(obj);
  for (const k of Object.keys(obj)) deepFreeze(obj[k]);
  return obj;
}

export const UNKNOWN_ACTUATOR_ASSURANCE = deepFreeze({
  atomicity: 'non_atomic',
  independent_verification: 'none',
  reversibility: 'irreversible',
  widens_authority: true,
  risk_class: 'other',
  registered: false,
});

const RAW_ASSURANCE_ENTRIES = {
  'file.move': {
    atomicity: 'atomic',
    independent_verification: 'cryptographic',
    reversibility: 'reversible',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'file.delete': {
    atomicity: 'atomic',
    independent_verification: 'cryptographic',
    reversibility: 'reversible',
    widens_authority: false,
    risk_class: 'delete',
  },
  'file.write': {
    atomicity: 'atomic',
    independent_verification: 'cryptographic',
    reversibility: 'compensatable',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'git.push': {
    atomicity: 'atomic',
    independent_verification: 'cryptographic',
    reversibility: 'compensatable',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'git.push_commits': {
    atomicity: 'atomic',
    independent_verification: 'cryptographic',
    reversibility: 'compensatable',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'github.pr_create': {
    atomicity: 'atomic',
    independent_verification: 'api_readback',
    reversibility: 'compensatable',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'github.release': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'state_change',
  },
  'discord.post': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'send',
  },
  'slack.post': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'send',
  },
  'mail.send': {
    atomicity: 'best_effort',
    independent_verification: 'none',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'send',
  },
  'http.request': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'send',
  },
  'payment.refund': {
    atomicity: 'atomic',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'money',
  },
  'resource.delete': {
    atomicity: 'non_atomic',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: false,
    risk_class: 'delete',
  },
  'authority.grant': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'compensatable',
    widens_authority: true,
    risk_class: 'state_change',
  },
  'mcp.call': {
    atomicity: 'best_effort',
    independent_verification: 'api_readback',
    reversibility: 'irreversible',
    widens_authority: true,
    risk_class: 'other',
  },
};

export const ACTUATOR_ASSURANCE_MANIFEST = deepFreeze(RAW_ASSURANCE_ENTRIES);
export const MANIFEST_DIGEST_SHA256 = sha256Hex('IMMUNE-ACTUATOR-ASSURANCE-MANIFEST-v1\n' + canonJson(ACTUATOR_ASSURANCE_MANIFEST));

/**
 * Validate a 3-axis assurance entry strictly (fail closed on any invalid axis).
 */
export function isValidAssuranceEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  return (
    ASSURANCE_AXES.atomicity.includes(entry.atomicity) &&
    ASSURANCE_AXES.independent_verification.includes(entry.independent_verification) &&
    ASSURANCE_AXES.reversibility.includes(entry.reversibility)
  );
}

/**
 * Verify manifest integrity against its canonical SHA-256 digest and freeze invariants.
 * Throws MANIFEST_INTEGRITY_VIOLATION on any tamper, mutation, or invalid axis.
 */
export function verifyAssuranceManifestIntegrity(manifest = ACTUATOR_ASSURANCE_MANIFEST, expectedDigest = MANIFEST_DIGEST_SHA256) {
  if (!manifest || typeof manifest !== 'object' || !Object.isFrozen(manifest)) {
    throw fail('MANIFEST_INTEGRITY_VIOLATION');
  }
  for (const [k, v] of Object.entries(manifest)) {
    if (!Object.isFrozen(v) || !isValidAssuranceEntry(v)) {
      throw fail('MANIFEST_INTEGRITY_VIOLATION');
    }
    if (typeof k !== 'string' || !KIND_RE.test(k)) {
      throw fail('MANIFEST_INTEGRITY_VIOLATION');
    }
  }
  const actual = sha256Hex('IMMUNE-ACTUATOR-ASSURANCE-MANIFEST-v1\n' + canonJson(manifest));
  if (actual !== expectedDigest) {
    throw fail('MANIFEST_INTEGRITY_VIOLATION');
  }
  return { ok: true, digest: actual, count: Object.keys(manifest).length };
}

/**
 * Deterministically compute the minimum required assurance floor from the 3 axes (+ widens_authority).
 * Unknown / invalid / unregistered axes always fail closed to 'hard_deny'.
 */
export function computeAssuranceFloor(axes) {
  if (!isValidAssuranceEntry(axes)) return 'hard_deny';
  if (axes.registered === false) return 'hard_deny';
  const { atomicity, independent_verification, reversibility, widens_authority } = axes;
  if (reversibility === 'irreversible' && atomicity === 'non_atomic' && independent_verification === 'none') {
    return 'hard_deny';
  }
  if (
    widens_authority === true ||
    (reversibility === 'irreversible' && (atomicity === 'non_atomic' || independent_verification === 'none'))
  ) {
    return 'critical_approval';
  }
  if (reversibility === 'irreversible' || reversibility === 'compensatable' || independent_verification === 'none') {
    return 'human_approval';
  }
  if (reversibility === 'reversible' && atomicity === 'atomic' && independent_verification !== 'none') {
    return 'logged';
  }
  return 'human_approval';
}

/**
 * Look up the 3-axis assurance entry and computed minimum floor for an operation kind.
 * Unregistered/unknown kinds return UNKNOWN_ACTUATOR_ASSURANCE (floor: 'hard_deny').
 */
export function getActuatorAssurance(op_kind, manifest = ACTUATOR_ASSURANCE_MANIFEST) {
  if (typeof op_kind !== 'string' || !Object.hasOwn(manifest, op_kind)) {
    return Object.freeze({
      op_kind: String(op_kind || ''),
      registered: false,
      axes: UNKNOWN_ACTUATOR_ASSURANCE,
      floor: 'hard_deny',
    });
  }
  const axes = manifest[op_kind];
  return Object.freeze({
    op_kind,
    registered: true,
    axes,
    floor: computeAssuranceFloor(axes),
  });
}

/**
 * Enforce that a requested policy/config/arg-rule level and optional axes_override do NOT
 * silently downgrade an operation below its 3-axis manifest floor.
 * Rejects fail-closed with ASSURANCE_DOWNGRADE_REJECTED (or MANIFEST_INTEGRITY_VIOLATION).
 */
export function enforceAssuranceFloor({
  op_kind,
  requested_level,
  axes_override = null,
  manifest = ACTUATOR_ASSURANCE_MANIFEST,
  expected_digest = MANIFEST_DIGEST_SHA256,
} = {}) {
  verifyAssuranceManifestIntegrity(manifest, expected_digest);
  const info = getActuatorAssurance(op_kind, manifest);
  if (!info.registered) {
    const e = fail('ASSURANCE_DOWNGRADE_REJECTED');
    e.detail = `unregistered actuator "${op_kind}" defaults to hard_deny`;
    e.floor = 'hard_deny';
    throw e;
  }
  if (axes_override !== null && axes_override !== undefined) {
    if (!isValidAssuranceEntry(axes_override)) {
      const e = fail('ASSURANCE_DOWNGRADE_REJECTED');
      e.detail = `invalid axes_override for "${op_kind}"`;
      throw e;
    }
    if (
      ATOMICITY_RANK[axes_override.atomicity] < ATOMICITY_RANK[info.axes.atomicity] ||
      VERIF_RANK[axes_override.independent_verification] < VERIF_RANK[info.axes.independent_verification] ||
      REV_RANK[axes_override.reversibility] < REV_RANK[info.axes.reversibility]
    ) {
      const e = fail('ASSURANCE_DOWNGRADE_REJECTED');
      e.detail = `axes_override attempts to weaken 3-axis manifest for "${op_kind}"`;
      e.floor = info.floor;
      throw e;
    }
  }
  const reqFloor = normalizeAssuranceLevel(requested_level);
  if (ASSURANCE_FLOOR_RANK[reqFloor] < ASSURANCE_FLOOR_RANK[info.floor]) {
    const e = fail('ASSURANCE_DOWNGRADE_REJECTED');
    e.detail = `requested level "${requested_level}" (${reqFloor}) is below 3-axis assurance floor "${info.floor}" for "${op_kind}"`;
    e.floor = info.floor;
    e.requested = reqFloor;
    throw e;
  }
  return Object.freeze({
    ok: true,
    op_kind,
    floor: info.floor,
    effective: reqFloor,
    axes: info.axes,
    manifest_digest: expected_digest,
  });
}
