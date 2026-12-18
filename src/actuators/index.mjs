// common actuator: the registry. ONE LINE per operation kind; a new kind = one file in this directory + one line here.
// Nothing else (the common layer, test/conformance/) changes when a kind is added.
export const REGISTRY=Object.freeze(([
  ['discord.post',()=>import('./discord-post.mjs')],
  ['file.write',()=>import('./file.mjs').then((m)=>m.write)],['file.move',()=>import('./file.mjs').then((m)=>m.move)],['file.delete',()=>import('./file.mjs').then((m)=>m.remove)],
  ['git.push',()=>import('./git-push.mjs')],
  ['git.push_commits',()=>import('./git-push-commits.mjs')],
  ['github.release',()=>import('./github-release.mjs')],
  ['mail.send',()=>import('./mail-send.mjs')],
  ['http.request',()=>import('./http-request.mjs')],
  ['payment.refund',()=>import('./payment-refund.mjs')],
  ['slack.post',()=>import('./slack-post.mjs')],
  ['resource.delete',()=>import('./resource-delete.mjs')],
  ['authority.grant',()=>import('./authority-grant.mjs')],
  ['mcp.call',()=>import('./mcp-call.mjs')],
  ['github.pr_create',()=>import('./github-pr-create.mjs')],
]).map((e)=>Object.freeze(e)));   // each [kind, loader] pair frozen too (an importer cannot swap a loader)

// Decision axes, declared statically per operation kind (no module load needed) and repeated on each actuator's meta; a unit test
// checks that the two agree for every registered kind.
//   reversible        true only when the owner can fully undo the effect before anyone else can observe or use it
//                     (file.move, and file.delete, which moves the file to the Broker root's .trash). A message, mail, push,
//                     release, refund, external deletion or credential grant is not reversible.
//   widens_authority  true when the operation gives some principal more authority than it had (keys, scopes, roles).
// Rule (src/flow.mjs actionFloor): reversible === false OR widens_authority === true -> never below APPROVE (owner signature),
// whatever max_c or a delegation says. A kind missing here is treated as both (fail closed).
export const AXES=Object.freeze(Object.fromEntries(Object.entries({
  'discord.post':[false,false],'file.write':[false,false],'file.move':[true,false],'file.delete':[true,false],'git.push':[false,false],'git.push_commits':[false,false],
  'github.release':[false,false],'mail.send':[false,false],'http.request':[false,false],'payment.refund':[false,false],
  'slack.post':[false,false],'resource.delete':[false,false],'authority.grant':[false,true],'mcp.call':[false,true],'github.pr_create':[false,false],
}).map(([k,[reversible,widens_authority]])=>[k,Object.freeze({reversible,widens_authority})])));

// Target namespace per operation kind: the resolved target id (and the recipient id on the owner-signed statement) must start with
// one of these prefixes, so a card signed for one kind names a target that every other kind refuses (cross-operation replay).
export const TARGET_NS=Object.freeze(Object.fromEntries(Object.entries({
  'discord.post':['discord:'],'file.write':['broker-dir:'],'file.move':['broker-dir:'],'file.delete':['broker-dir:'],'git.push':['git:'],'git.push_commits':['git-commits:'],
  'github.release':['github:'],'mail.send':['mail:'],'http.request':['http:'],'payment.refund':['stripe:'],
  'slack.post':['slack:'],'resource.delete':['db:','bucket:','branch:'],'authority.grant':['iam:','oauth:','apikey:'],'mcp.call':['mcp:'],'github.pr_create':['github-pr:'],
}).map(([k,v])=>[k,Object.freeze(v)])));
/** true when target_id lies in the namespace of op_kind (unknown kind -> false) */
export const inTargetNs=(op_kind,target_id)=>typeof target_id==='string'&&Object.hasOwn(TARGET_NS,op_kind)&&TARGET_NS[op_kind].some((p)=>target_id.startsWith(p)&&target_id.length>p.length);
/** the axes of op_kind; an unknown kind gets the strictest values */
export const axesOf=(op_kind)=>Object.hasOwn(AXES,op_kind)?AXES[op_kind]:Object.freeze({reversible:false,widens_authority:true});
