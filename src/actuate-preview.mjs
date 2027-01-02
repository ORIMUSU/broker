// Common Spec v2 Pillar 4 (D4=C, H-4, M-4): Hybrid human preview bound to execution payload.
// Core renders critical fields directly from signed bind/args and owner-pinned manifest settings.
// Adapter supplies only a bounded supplementary note (no truncation, no control/ANSI/zero-width/BiDi chars,
// no forged core field labels). preview_sha256 = sha256(canon({v:2, core_fields, adapter_note})).
import {canon,sha256} from './canon.mjs';

export const MAX_ADAPTER_NOTE=256;
// Forbidden: C0 controls (except \n=0x0a), DEL/C1 (0x7f-0x9f), ESC/ANSI (0x1b),
// zero-width (U+200B..U+200D, U+2060, U+FEFF), BiDi marks/overrides/isolates (U+061C, U+200E..U+200F, U+202A..U+202E, U+2066..U+2069).
const FORBIDDEN_RE=/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;
const ASCII_TARGET_RE=/^[\x20-\x7e]{1,512}$/;
const RESERVED_LABEL_RE=/^\s*(op_kind|target_id|target_kind|risk_class|reversible|amount|unit|exponent|precondition|body_sha256|body_length|bound_fields)\s*:/im;

export function hasForbiddenPreviewChars(s){
  return typeof s!=='string'||FORBIDDEN_RE.test(s);
}

/**
 * Derive budget amount & unit directly from bind/args using owner-pinned budget_source (H-1).
 * Never trusts plan.facts; if plan.facts contradicts the derived amount, rejects fail-closed.
 * @returns {{ok:true,budget:{amount:number,unit:string,exponent:number}}|{ok:false,code:string}|null}
 */
export function deriveCoreBudget({ownerSpec,bind,args,facts}){
  const bs=ownerSpec&&ownerSpec.budget_source;
  if(!bs)return null;
  const b=bind&&typeof bind==='object'&&!Array.isArray(bind)?bind:{};
  const a=args&&typeof args==='object'&&!Array.isArray(args)?args:{};
  const f=facts&&typeof facts==='object'&&!Array.isArray(facts)?facts:{};
  const af=bs.amount_field;
  const hasBindAmt=Object.hasOwn(b,af);
  const hasArgsAmt=Object.hasOwn(a,af);
  if(!hasBindAmt&&!hasArgsAmt)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  if(hasBindAmt&&hasArgsAmt&&b[af]!==a[af])return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  const amount=hasBindAmt?b[af]:a[af];
  // Strictly safe positive integer (no 0, negative, float, numeric string, NaN, Infinity)
  if(typeof amount!=='number'||!Number.isSafeInteger(amount)||amount<1)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  // H-1 defense: if adapter facts declare the same field or amount_minor and it disagrees (e.g. under-reporting), fail closed
  if(Object.hasOwn(f,af)&&f[af]!==amount)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  if(af!=='amount_minor'&&Object.hasOwn(f,'amount_minor')&&f.amount_minor!==amount)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};

  let unit=null;
  if(typeof bs.unit_const==='string'){
    unit=bs.unit_const;
  }else if(typeof bs.unit_field==='string'){
    const uf=bs.unit_field;
    const hasBindU=Object.hasOwn(b,uf);
    const hasArgsU=Object.hasOwn(a,uf);
    if(!hasBindU&&!hasArgsU)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
    const bu=hasBindU?b[uf]:undefined;
    const au=hasArgsU?a[uf]:undefined;
    if(hasBindU&&typeof bu!=='string')return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
    if(hasArgsU&&typeof au!=='string')return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
    if(hasBindU&&hasArgsU&&bu.toUpperCase()!==au.toUpperCase())return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
    unit=(hasBindU?bu:au).toUpperCase();
  }
  if(typeof unit!=='string'||!unit||unit.length>32||!/^[A-Za-z0-9_.-]{1,32}$/.test(unit))return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  if(ownerSpec.risk_class==='money'&&!/^[A-Z]{3}$/.test(unit))return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};

  let exponent=0;
  if(bs.unit_exponents&&typeof bs.unit_exponents==='object'){
    if(!Object.hasOwn(bs.unit_exponents,unit))return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
    exponent=bs.unit_exponents[unit];
  }else if(Number.isInteger(bs.exponent)){
    exponent=bs.exponent;
  }
  if(!Number.isInteger(exponent)||exponent<0||exponent>6)return {ok:false,code:'GRANT_BUDGET_METRIC_BAD'};
  return {ok:true,budget:Object.freeze({amount,unit,exponent})};
}

/**
 * Build deterministic hybrid preview (D4=C) for an external v2 operation.
 * @returns {{ok:true,preview_obj:object,preview_sha256:string,rendered:string}|{ok:false,code:string}}
 */
/** the owner-pinned bind fields, each equal in bind and args and an identifier, digest or integer */
function boundFields(names,bind,args,facts){
  const obj=(x)=>x&&typeof x==='object'&&!Array.isArray(x)?x:{};
  const b=obj(bind),a=obj(args),f=obj(facts),out={};
  for(const k of names){
    const v=Object.hasOwn(b,k)?b[k]:undefined;
    if(!(Number.isSafeInteger(v)||(typeof v==='string'&&/^[A-Za-z0-9._:-]{1,128}$/.test(v))))return null;
    if(Object.hasOwn(a,k)&&a[k]!==v)return null;
    if(Object.hasOwn(f,k)&&f[k]!==v)return null;
    out[k]=v;
  }
  return Object.freeze(out);
}
export function buildCorePreview({op_kind,target_kind,target_id,ownerSpec,budget,precondition,body_content,body_sha256,adapter_note,bind,args,facts}){
  const charset=(ownerSpec&&ownerSpec.target_charset)||'ascii';
  if(typeof target_id!=='string'||!target_id||hasForbiddenPreviewChars(target_id))return {ok:false,code:'PREVIEW_FORBIDDEN_CHARS'};
  if(charset==='ascii'&&!ASCII_TARGET_RE.test(target_id))return {ok:false,code:'PREVIEW_TARGET_CHARSET_BAD'};
  let note=null;
  if(adapter_note!==undefined&&adapter_note!==null){
    if(typeof adapter_note!=='string')return {ok:false,code:'PREVIEW_NOTE_BAD'};
    if(adapter_note.length>MAX_ADAPTER_NOTE)return {ok:false,code:'PREVIEW_NOTE_TOO_LONG'};
    if(hasForbiddenPreviewChars(adapter_note))return {ok:false,code:'PREVIEW_FORBIDDEN_CHARS'};
    if(RESERVED_LABEL_RE.test(adapter_note))return {ok:false,code:'PREVIEW_NOTE_FORGED_LABEL'};
    note=adapter_note;
  }
  const names=ownerSpec&&Array.isArray(ownerSpec.preview_fields)?ownerSpec.preview_fields:null;
  const bound_fields=names?boundFields(names,bind,args,facts):null;
  if(names&&!bound_fields)return {ok:false,code:'PREVIEW_FIELD_BAD'};
  const bodyStr=typeof body_content==='string'?body_content:'';
  const core_fields={
    op_kind,
    target_kind,
    target_id,
    risk_class:ownerSpec.risk_class,
    reversible:ownerSpec.reversible,
    ...(budget?{amount:budget.amount,unit:budget.unit,exponent:budget.exponent}:{}),
    ...(precondition?{precondition:{enforced_by:precondition.enforced_by,kind:precondition.kind,expected:precondition.expected}}:{}),
    ...(bound_fields?{bound_fields}:{}),
    body_sha256,
    body_length:bodyStr.length,
  };
  const preview_obj=Object.freeze({v:2,core_fields:Object.freeze(core_fields),adapter_note:note});
  const preview_sha256=sha256(canon(preview_obj));
  const lines=[
    `op_kind: ${core_fields.op_kind}`,
    `target_kind: ${core_fields.target_kind}`,
    `target_id: ${core_fields.target_id}`,
    `risk_class: ${core_fields.risk_class}`,
    `reversible: ${core_fields.reversible}`,
  ];
  if(budget)lines.push(`amount: ${budget.amount} ${budget.unit} (10^-${budget.exponent})`);
  if(precondition)lines.push(`precondition: ${precondition.enforced_by} ${precondition.kind}=${String(precondition.expected)}`);
  if(bound_fields)for(const [k,v] of Object.entries(bound_fields))lines.push(`bound_fields.${k}: ${v}`);
  lines.push(`body_sha256: ${core_fields.body_sha256} (${core_fields.body_length} chars)`);
  if(note!==null)lines.push(`note: ${note}`);
  return {ok:true,preview_obj,preview_sha256,rendered:lines.join('\n')};
}

export function verifyPreviewSha(preview_obj,expected_sha256){
  if(!preview_obj||typeof preview_obj!=='object'||typeof expected_sha256!=='string')return false;
  try{return sha256(canon(preview_obj))===expected_sha256;}catch{return false;}
}
