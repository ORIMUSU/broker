// Read-back and outcome details shared by the shell, the approval receiver and the approval views.
export const READBACKS=Object.freeze(['MATCH','MISMATCH','NOT_FOUND','UNREACHABLE','PENDING','FAILED','NOT_CHECKED']);
const CODE_RE=/^[A-Z][A-Z0-9_]{0,63}$/,REF_RE=/^[0-9a-f]{8,64}$/;
/** a read-back result in the fixed set; anything else is NOT_CHECKED */
export const readbackOf=(v)=>READBACKS.includes(v)?v:'NOT_CHECKED';
/** only the well-formed outcome fields of o */
export function outcomeFields(o){
  const out={};
  if(!o||typeof o!=='object')return out;
  if(typeof o.code==='string'&&CODE_RE.test(o.code))out.code=o.code;
  if(typeof o.attempt_ref==='string'&&REF_RE.test(o.attempt_ref))out.attempt_ref=o.attempt_ref;
  if(o.verification!==undefined&&o.verification!==null)out.verification=readbackOf(o.verification);
  return out;
}
/** one line a person reads about an outcome */
export function describeOutcome(status,o){
  const f=outcomeFields(o);
  const ref=f.attempt_ref?' (attempt '+f.attempt_ref+')':'';
  if(status==='unknown')return 'OUTCOME UNKNOWN'+(f.code?' ['+f.code+']':'')+ref+': the operation may have run. Do not retry before checking.'+(f.verification?' Read-back: '+f.verification+'.':'');
  if(status==='refused')return 'Refused, not run'+(f.code?' ['+f.code+']':'')+ref+'.';
  if(status==='started')return 'Started'+ref+': read-back pending.';
  if(f.verification==='MATCH')return 'Executed'+ref+': read-back MATCH.';
  return 'Executed'+ref+': READ-BACK '+(f.verification??'NOT_CHECKED')+' (not confirmed). Check the result.';
}
export const outcomeNeedsAttention=(status,o)=>status==='unknown'||(status==='executed'&&outcomeFields(o).verification!=='MATCH');
