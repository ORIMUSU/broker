// the target an actuator declares from the request args ALONE (no I/O, no network, no credential). An actuator opts in with
// meta.target_from = {arg, prefix}: target_id = prefix + args[arg]. The Broker uses it before resolveTarget to refuse a request whose
// signed target differs (TARGET_CHANGED) or that is outside the delegation (DELEGATION_TARGET_OUT_OF_SCOPE), and re-checks that the
// resolved plan names the same target. Without target_from (or with an unusable arg) the answer is null: the old order applies.
const ARG_RE=/^[a-z][a-z0-9_]{0,31}$/;
const VAL_RE=/^[A-Za-z0-9._:@\/+-]{1,200}$/;
/** @returns {{target_kind:string,target_id:string}|null} */
export function targetOf(meta,args){
  const f=meta&&meta.target_from;
  if(!f||typeof f!=='object'||typeof f.arg!=='string'||!ARG_RE.test(f.arg)||typeof f.prefix!=='string'||f.prefix.length>32||typeof meta.target_kind!=='string')return null;
  const a=args&&typeof args==='object'&&!Array.isArray(args)?args:null;
  const v=a&&Object.prototype.hasOwnProperty.call(a,f.arg)?a[f.arg]:undefined;
  if(typeof v!=='string'||!VAL_RE.test(v))return null;
  return {target_kind:meta.target_kind,target_id:f.prefix+v};
}
/** the body the actuator declares from the args alone (meta.target_from.content_arg), or undefined when it declares none.
 *  null = declared but unusable (missing / not a string): the caller refuses. */
export function contentOf(meta,args){
  const f=meta&&meta.target_from;const c=f&&typeof f==='object'?f.content_arg:undefined;
  if(c===undefined)return undefined;
  if(typeof c!=='string'||!ARG_RE.test(c))return null;
  const a=args&&typeof args==='object'&&!Array.isArray(args)?args:null;
  const v=a&&Object.prototype.hasOwnProperty.call(a,c)?a[c]:undefined;
  return typeof v==='string'?v:null;
}
/** the line the signed preview must contain for an actuator whose body is built by the Broker but names one argument verbatim
 *  (meta.target_from.bound_arg, e.g. a commit id): "<arg>: <value>". undefined when it declares none; null = declared but unusable.
 *  Checked before a network resolve, so a statement for another value is refused without being consumed. */
export function boundLineOf(meta,args){
  const f=meta&&meta.target_from;const b=f&&typeof f==='object'?f.bound_arg:undefined;
  if(b===undefined)return undefined;
  if(typeof b!=='string'||!ARG_RE.test(b))return null;
  const a=args&&typeof args==='object'&&!Array.isArray(args)?args:null;
  const v=a&&Object.prototype.hasOwnProperty.call(a,b)?a[b]:undefined;
  return typeof v==='string'&&VAL_RE.test(v)?b+': '+v:null;
}
/** true when the actuator says its resolveTarget may use a credential or the network (then the statement is consumed first) */
export const resolvesOverNetwork=(meta)=>!!(meta&&meta.resolve_network===true);
