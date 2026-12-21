// IMMUNE Guard MCP shell: M4 strict argument validation (fail-closed).
// Supported schema subset (what the fixed table uses): type:"object" with properties / required / additionalProperties:false;
// string properties with minLength / maxLength / pattern; integer properties with minimum / maximum (a JS safe integer only: no float,
// no string, no NaN / Infinity, no -0); boolean properties (type only: true or false, nothing else). The canonical-size bound is
// MAX_CANON_BYTES unless the entry declares its own maxArgBytes (a tool that carries a binary payload, such as a git bundle). Any other schema keyword in the table is a startup bug, refused here.
// Refusals (code is returned to the client as detail; the status is ARGS_INVALID):
//   ARGS_NOT_OBJECT, ARGS_NOT_PLAIN (prototype other than null / Object.prototype), ARGS_HIDDEN_KEYS (symbols, non-enumerable),
//   ARGS_FORBIDDEN_KEY (__proto__, constructor, prototype), ARGS_UNKNOWN_FIELD, ARGS_MISSING_FIELD, ARGS_ACCESSOR, ARGS_TYPE,
//   ARGS_BAD_UNICODE (lone surrogate), ARGS_NOT_NFC (we refuse instead of normalising: the owner signs what the agent sent),
//   ARGS_NUL, ARGS_TOO_SHORT, ARGS_TOO_LONG, ARGS_PATTERN, ARGS_TOO_SMALL / ARGS_TOO_BIG (integers), ARGS_TOO_LARGE (canonical form > maxCanonBytes),
//   SCHEMA_UNSUPPORTED.
// On success returns a NEW frozen plain object holding only the schema's properties, in schema order. That object is the one that
// is hashed (args_sha256) AND the one handed to the Guard: the shell never re-reads the client's original object.
import {canon} from './canon.mjs';
const FORBIDDEN=new Set(['__proto__','constructor','prototype']);
const STRING_KEYS=new Set(['type','minLength','maxLength','pattern']);
const INTEGER_KEYS=new Set(['type','minimum','maximum']);
const UNION_KEYS=new Set(['type','minLength','maxLength','pattern','minimum','maximum']);
const UNION_TYPES=new Set(['string','integer','boolean']);
const OBJECT_KEYS=new Set(['type','properties','required','additionalProperties']);
export const MAX_CANON_BYTES=64*1024;
const bad=(code)=>({ok:false,code});
export function validateArgs(entry,args,{maxCanonBytes=entry&&Number.isSafeInteger(entry.maxArgBytes)&&entry.maxArgBytes>0?entry.maxArgBytes:MAX_CANON_BYTES}={}){
  const schema=entry&&entry.inputSchema;
  if(!schema||schema.type!=='object'||schema.additionalProperties!==false||!schema.properties||!Array.isArray(schema.required))return bad('SCHEMA_UNSUPPORTED');
  for(const k of Object.keys(schema))if(!OBJECT_KEYS.has(k))return bad('SCHEMA_UNSUPPORTED');
  if(args===null||typeof args!=='object'||Array.isArray(args))return bad('ARGS_NOT_OBJECT');
  const proto=Object.getPrototypeOf(args);
  if(proto!==null&&proto!==Object.prototype)return bad('ARGS_NOT_PLAIN');
  const keys=Object.keys(args);
  if(Reflect.ownKeys(args).length!==keys.length)return bad('ARGS_HIDDEN_KEYS');
  for(const k of keys){
    if(FORBIDDEN.has(k))return bad('ARGS_FORBIDDEN_KEY');
    if(!Object.hasOwn(schema.properties,k))return bad('ARGS_UNKNOWN_FIELD');
  }
  for(const r of schema.required)if(!Object.hasOwn(args,r))return bad('ARGS_MISSING_FIELD');
  const clean={};
  for(const [k,ps] of Object.entries(schema.properties)){
    if(Array.isArray(ps.type)){
      if(ps.type.length===0||new Set(ps.type).size!==ps.type.length||ps.type.some((t)=>!UNION_TYPES.has(t)))return bad('SCHEMA_UNSUPPORTED');
      for(const kk of Object.keys(ps))if(!UNION_KEYS.has(kk))return bad('SCHEMA_UNSUPPORTED');
      if(ps.type.includes('integer')&&(!Number.isSafeInteger(ps.minimum)||!Number.isSafeInteger(ps.maximum)||ps.minimum>ps.maximum))return bad('SCHEMA_UNSUPPORTED');
      if(!Object.hasOwn(args,k))continue;
      const d=Object.getOwnPropertyDescriptor(args,k);
      if(!d||!Object.hasOwn(d,'value'))return bad('ARGS_ACCESSOR');
      const v=d.value;
      if(typeof v==='boolean'&&ps.type.includes('boolean')){clean[k]=v;continue;}
      if(typeof v==='number'&&ps.type.includes('integer')){
        if(!Number.isSafeInteger(v)||Object.is(v,-0))return bad('ARGS_TYPE');
        if(v<ps.minimum)return bad('ARGS_TOO_SMALL');
        if(v>ps.maximum)return bad('ARGS_TOO_BIG');
        clean[k]=v;continue;
      }
      if(typeof v==='string'&&ps.type.includes('string')){
        if(!v.isWellFormed())return bad('ARGS_BAD_UNICODE');
        if(v.includes('\u0000'))return bad('ARGS_NUL');
        if(v!==v.normalize('NFC'))return bad('ARGS_NOT_NFC');
        if(Number.isInteger(ps.minLength)&&v.length<ps.minLength)return bad('ARGS_TOO_SHORT');
        if(Number.isInteger(ps.maxLength)&&v.length>ps.maxLength)return bad('ARGS_TOO_LONG');
        if(typeof ps.pattern==='string'){const re=entry.patterns&&entry.patterns.get(k);if(!(re instanceof RegExp))return bad('SCHEMA_UNSUPPORTED');re.lastIndex=0;if(!re.test(v))return bad('ARGS_PATTERN');}
        clean[k]=v;continue;
      }
      return bad('ARGS_TYPE');
    }
    if(ps.type==='integer'){
      for(const kk of Object.keys(ps))if(!INTEGER_KEYS.has(kk))return bad('SCHEMA_UNSUPPORTED');
      if(!Number.isSafeInteger(ps.minimum)||!Number.isSafeInteger(ps.maximum)||ps.minimum>ps.maximum)return bad('SCHEMA_UNSUPPORTED');
      if(!Object.hasOwn(args,k))continue;
      const d=Object.getOwnPropertyDescriptor(args,k);
      if(!d||!Object.hasOwn(d,'value'))return bad('ARGS_ACCESSOR');
      const v=d.value;
      if(typeof v!=='number'||!Number.isSafeInteger(v)||Object.is(v,-0))return bad('ARGS_TYPE');
      if(v<ps.minimum)return bad('ARGS_TOO_SMALL');
      if(v>ps.maximum)return bad('ARGS_TOO_BIG');
      clean[k]=v;
      continue;
    }
    for(const kk of Object.keys(ps))if(!STRING_KEYS.has(kk))return bad('SCHEMA_UNSUPPORTED');
    if(ps.type==='boolean'){
      if(Object.keys(ps).length!==1)return bad('SCHEMA_UNSUPPORTED');
      if(!Object.hasOwn(args,k))continue;
      const d=Object.getOwnPropertyDescriptor(args,k);
      if(!d||!Object.hasOwn(d,'value'))return bad('ARGS_ACCESSOR');
      if(typeof d.value!=='boolean')return bad('ARGS_TYPE');
      clean[k]=d.value;
      continue;
    }
    if(ps.type!=='string')return bad('SCHEMA_UNSUPPORTED');
    if(!Object.hasOwn(args,k))continue;
    const d=Object.getOwnPropertyDescriptor(args,k);
    if(!d||!Object.hasOwn(d,'value'))return bad('ARGS_ACCESSOR');
    const v=d.value;
    if(typeof v!=='string')return bad('ARGS_TYPE');
    if(!v.isWellFormed())return bad('ARGS_BAD_UNICODE');
    if(v.includes('\u0000'))return bad('ARGS_NUL');
    if(v!==v.normalize('NFC'))return bad('ARGS_NOT_NFC');
    // lengths are UTF-16 code units (JSON Schema counts code points; for the patterns used here, which are ASCII-only except
    // content/text, the difference only makes the bound stricter for astral characters). Note: acceptable for v1.
    if(Number.isInteger(ps.minLength)&&v.length<ps.minLength)return bad('ARGS_TOO_SHORT');
    if(Number.isInteger(ps.maxLength)&&v.length>ps.maxLength)return bad('ARGS_TOO_LONG');
    if(typeof ps.pattern==='string'){
      const re=entry.patterns&&entry.patterns.get(k);
      if(!(re instanceof RegExp))return bad('SCHEMA_UNSUPPORTED');
      re.lastIndex=0;
      if(!re.test(v))return bad('ARGS_PATTERN');
    }
    clean[k]=v;
  }
  let c;
  try{c=canon(clean);}catch{return bad('ARGS_TYPE');}
  if(Buffer.byteLength(c,'utf8')>maxCanonBytes)return bad('ARGS_TOO_LARGE');
  return {ok:true,args:Object.freeze(clean),canonical:c};
}
