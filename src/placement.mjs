// Placement policy: longest-prefix match on NFC relative paths. Unknown -> LABEL_DEFAULT.
import {label,LABEL_DEFAULT} from './labels.mjs';
// strict relative paths. After NFC: no leading '/', no empty segment anywhere (so no '//' and no trailing
// '/'), no '.' or '..', no backslash, no control / format / bidi / zero-width chars, no look-alike separators
// (U+FF0F, U+2215, U+2044, U+29F8, U+FE68, U+FF3C), no leading/trailing space or trailing dot in a
// segment, at most 32 segments and 1024 chars. Anything else is BAD_PATH (fail closed).
const LOOKALIKE=/[\uFF0F\u2215\u2044\u29F8\uFE68\uFF3C\u2216\u29F5]/u;
export function normRel(p){
  const bad=()=>Object.assign(Error('BAD_PATH'),{code:'BAD_PATH'});
  if(typeof p!=='string'||!p||p.length>1024)throw bad();
  const s=p.normalize('NFC');
  if(s.startsWith('/')||s.includes('\\')||LOOKALIKE.test(s)||/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(s))throw bad();
  const parts=s.split('/');if(parts.length>32)throw bad();
  for(const x of parts){if(x===''||x==='.'||x==='..'||/^\s|\s$/u.test(x)||x.endsWith('.'))throw bad();}
  return s;
}
export function createPlacement(rules){
  const rs=rules.map(r=>({prefix:r.prefix.normalize('NFC'),label:label(r.label.c,r.label.i),dynamic:!!r.dynamic})).sort((a,b)=>b.prefix.length-a.prefix.length);
  return {
    /** returns {label, rule} ; dynamic rules (work dir) mean "label recorded at write time" */
    of(rel){const p=normRel(rel);const r=rs.find(r=>p.startsWith(r.prefix));return r?{label:r.label,prefix:r.prefix,dynamic:r.dynamic}:{label:LABEL_DEFAULT,prefix:null,dynamic:false};},
    rules:rs
  };
}
