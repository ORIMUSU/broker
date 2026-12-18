// A short, secret-free summary of an upstream service's error answer, kept in the actuator's failure record and journal (0.3.0-rc7, extended in rc8).
// Why: a refused or failed request used to keep only its HTTP status, so a 422 could not be told apart afterwards. The raw answer is
// never kept (it can echo input, names or a token). What is kept:
//   message_class  the answer's "message" mapped through a fixed list of known GitHub wordings; a message not on the list is "other"
//                  (the text itself is dropped)
//   errors         from the answer's errors[]: resource, field and code of each entry, each cut to 40 characters and kept only when it
//                  is a plain identifier (letters, digits, "_", ".", "-"); and message_class, the same fixed-list class of that entry's
//                  own "message" (null when the entry has none; "other" when it is not on the list; rc8). At most 5 entries; an entry's
//                  message text, value and other keys are dropped. An entry whose field is head or base and whose code is "invalid"
//                  is classed invalid_head_base even without a message.
// Anything that contains a token form (github_pat_, gh[pousr]_, xox?-, a 40-digit hex string, an AWS key id AKIA/ASIA + 16) is
// dropped, and so is anything that contains the actuator's own token when the actuator passes it ({secrets}): the comparison runs in
// the process and the value is never recorded. A summary longer than SUMMARY_MAX bytes is replaced by {message_class: "other"}.
// cleanSummary re-checks a summary built elsewhere, so the common layer never stores more.
// The wordings are the ones GitHub is known to use for these refusals; a wording that is not on the list is "other" (never kept as text).
export const SUMMARY_MAX=512,ERRORS_MAX=5,FIELD_MAX=40,SECRET_MIN=4;
const TOKEN_PARTS=Object.freeze([/github_pat_|gh[pousr]_|xox[A-Za-z]-/i,/(?<![0-9A-Za-z])[0-9a-f]{40}(?![0-9A-Za-z])/i,/(?<![0-9A-Za-z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])/]);
/** token forms (GitHub fine-grained and classic, Slack, a 40-digit hex token, an AWS key id): a value that contains one is dropped entirely */
export const TOKEN_FORM=Object.freeze({test:(s)=>typeof s==='string'&&TOKEN_PARTS.some((re)=>re.test(s))});
/** true when the text contains one of the actuator's own secrets (only values of SECRET_MIN characters or more count) */
const hasSecret=(s,secrets)=>typeof s==='string'&&secrets.some((x)=>typeof x==='string'&&x.length>=SECRET_MIN&&s.includes(x));
/** the known message wordings -> a class name; matched whole (case-insensitive) or by the prefix noted; anything else is "other" */
const KNOWN=[
  [/^validation failed$/i,'validation_failed'],[/^not found$/i,'not_found'],[/^bad credentials$/i,'bad_credentials'],[/^requires authentication$/i,'requires_authentication'],
  [/^resource not accessible by (integration|personal access token)$/i,'resource_not_accessible'],[/^forbidden$/i,'forbidden'],[/^bad request$/i,'bad_request'],
  [/^conflict$/i,'conflict'],[/^server error$/i,'server_error'],[/^service unavailable$/i,'service_unavailable'],[/^problems parsing json$/i,'bad_json'],
  [/^unprocessable entity$/i,'unprocessable_entity'],[/^moved permanently$/i,'moved_permanently'],[/^repository (not found|was archived.*)$/i,'repository_unavailable'],
  [/^api rate limit exceeded( for .{1,80})?\.?$/i,'rate_limited'],[/^you have exceeded a secondary rate limit.*$/i,'rate_limited'],
  [/^must have admin rights to repository\.?$/i,'admin_rights_required'],[/^no commits between .{1,200}$/i,'no_commits_between'],
  // rc8 (finding M-6 of the rc7 verification): the wordings of a refused pull request
  [/^not all refs are readable\.?$/i,'not_all_refs_readable'],
  [/^(a pull request already exists for .{1,200}|.{1,100} already exists\.?)$/i,'already_exists'],
  [/^(head|base)( ref| branch| sha| repository)?( is)? (invalid|not valid|does not exist|must be a branch)\.?$/i,'invalid_head_base'],
  [/^(invalid|bad) (head|base)( (ref|branch|sha|repository))?\.?$/i,'invalid_head_base'],
  [/^the (head|base) (ref|branch|sha|repository) .{0,80}(is invalid|is not valid|does not exist|must be a branch)\.?$/i,'invalid_head_base'],
];
export const MESSAGE_CLASSES=Object.freeze([...new Set(KNOWN.map((k)=>k[1])),'other']);
const IDENT=/^[A-Za-z0-9_.-]{1,40}$/;
const ident=(v,secrets)=>typeof v==='string'&&IDENT.test(v)&&!TOKEN_FORM.test(v)&&!hasSecret(v,secrets)?v:null;
const classOf=(m,secrets=[])=>{if(typeof m!=='string'||m.length>300||TOKEN_FORM.test(m)||hasSecret(m,secrets))return 'other';const t=m.trim();for(const [re,c] of KNOWN)if(re.test(t))return c;return 'other';};
const entryOf=(e,secrets)=>{if(!e||typeof e!=='object'||Array.isArray(e))return {resource:null,field:null,code:null,message_class:null};
  const resource=ident(e.resource,secrets),field=ident(e.field,secrets),code=ident(e.code,secrets);
  let mc=typeof e.message==='string'?classOf(e.message,secrets):null;
  if((mc===null||mc==='other')&&(field==='head'||field==='base')&&code==='invalid')mc='invalid_head_base';
  return {resource,field,code,message_class:mc};};
const finish=(o,secrets)=>{try{const s=JSON.stringify(o);if(s.length>SUMMARY_MAX||TOKEN_FORM.test(s)||secrets.some((x)=>hasSecret(s,[x])))return {message_class:'other'};}catch{return {message_class:'other'};}return o;};
const secretsOf=(o)=>Array.isArray(o?.secrets)?o.secrets.filter((x)=>typeof x==='string'&&x.length>=SECRET_MIN):[];
/** the summary of a parsed JSON answer (null for a body that was not JSON or not an object); opts.secrets: the actuator's own token(s),
 *  compared here and never recorded */
export function summarizeError(j,opts){
  if(!j||typeof j!=='object'||Array.isArray(j))return null;
  const secrets=secretsOf(opts);const errors=[];
  if(Array.isArray(j.errors))for(const e of j.errors.slice(0,ERRORS_MAX))errors.push(entryOf(e,secrets));
  return finish({message_class:classOf(j.message,secrets),...(errors.length?{errors}:{})},secrets);
}
/** re-check a summary (from an actuator): only the known shape survives; anything else becomes null */
export function cleanSummary(x,opts){
  if(!x||typeof x!=='object'||Array.isArray(x))return null;
  const secrets=secretsOf(opts);
  const mc=MESSAGE_CLASSES.includes(x.message_class)?x.message_class:'other';
  const errors=Array.isArray(x.errors)?x.errors.slice(0,ERRORS_MAX).map((e)=>e&&typeof e==='object'&&!Array.isArray(e)
    ?{resource:ident(e.resource,secrets),field:ident(e.field,secrets),code:ident(e.code,secrets),message_class:MESSAGE_CLASSES.includes(e.message_class)?e.message_class:null}
    :{resource:null,field:null,code:null,message_class:null}):[];
  return finish({message_class:mc,...(errors.length?{errors}:{})},secrets);
}
