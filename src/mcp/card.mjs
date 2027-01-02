// IMMUNE Guard MCP shell: interpret what the Guard returned for a gated (Broker-routed) tool call.
// Guard contract (src/guard.mjs):
//   R(decision, op, reasons, extra) = {decision, op, reasons, ...extra}; decisions in the code: APPROVE, AUTO, DENY, SESSION_CLOSED.
//   For an external-send tool from actuator meta with a branded actuatorSink, the handler calls actuate_prepare and then
//   makePending(...) -> R('APPROVE', op, [...reasons,'BROKER_OPERATION'], {pending:{nonce, statement}}). The card is "never AUTO".
//   The statement is MAGIC 'IMMUNE-APPROVAL-v1\n' + JSON {v:1, kind:'approve', nonce, recipient:{id}, preview:{text}, expires_at,
//   bind_sha256, ...} (src/approval.mjs buildStatement / parseStatement).
// Rules here (fail-closed):
//   DENY / SESSION_CLOSED            -> refused with the first well-formed reason code (else REFUSED)
//   AUTO for git_push / git_push_commits with reasons exactly ['GIT_PUSH_LOGGED'] (+ 'UNKNOWN_DELIVERY') and logged:{outcome, attempt_ref}, no card
//                                    -> executed / unknown: the Broker ran it on its logged path (its own git.push logged_refs policy,
//                                       decided inside the Broker; the shell cannot ask for it and cannot widen it)
//   AUTO in any other shape, for any other tool, or any other decision -> LATCH (no execution without a card for a Broker operation)
//   APPROVE but the card is not what the Broker path makes (no BROKER_OPERATION reason, unparsable statement, nonce mismatch,
//   missing / bad bind_sha256, bad expiry, target or body not the one declared from the args)  -> refused + the card is WITHDRAWN
import {readbackOf} from './outcome-view.mjs';
import {parseStrict} from './strict-json.mjs';
import {safeCode,CODE_RE} from './result.mjs';
import {HEX64,canon,sha256} from './canon.mjs';
export const GUARD_MAGIC='IMMUNE-APPROVAL-v1\n';
const NONCE_RE=/^[A-Za-z0-9_-]{16,256}$/;
const MAX_STATEMENT=256*1024;
const REFUSE_DECISIONS=new Set(['DENY','SESSION_CLOSED']);
function firstCode(reasons){
  if(!Array.isArray(reasons))return 'REFUSED';
  for(const r of reasons)if(typeof r==='string'&&CODE_RE.test(r))return r;
  return 'REFUSED';
}
/**
 * @returns {{kind:'refused',code:string}|{kind:'latch',code:string}|{kind:'bad_card',code:string,nonce:string|null}
 *          |{kind:'card',nonce:string,expiresAtMs:number,expires_at:string,targetId:string,brokerBindSha256:string}
 *          |{kind:'executed',attemptRef:string}|{kind:'unknown',code:string,attemptRef:string}}
 */
/** the Guard's answer for a logged git.push (no card): exactly one of the two shapes the Guard builds, else LATCH */
const rb=(x)=>x.verification!==undefined?{verification:readbackOf(x.verification)}:{};
function loggedRun(res){
  const lg=res.logged;
  const ref=lg&&typeof lg==='object'&&!Array.isArray(lg)&&typeof lg.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(lg.attempt_ref)?lg.attempt_ref:null;
  if(!ref||res.pending!==undefined)return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
  if(lg.outcome==='DELIVERED'&&res.reasons.length===1)return {kind:'executed',attemptRef:ref,...rb(lg)};
  if(lg.outcome==='UNKNOWN'&&res.reasons.length===2&&res.reasons[1]==='UNKNOWN_DELIVERY')return {kind:'unknown',code:'UNKNOWN_DELIVERY',attemptRef:ref,...rb(lg)};
  return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
}
/** the Guard's answer for a grant run (no card): exactly the two shapes the Guard builds, for the grant id this call named, else LATCH */
function grantRun(res,grantId){
  const g=res.grant;
  const ref=g&&typeof g==='object'&&!Array.isArray(g)&&typeof g.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(g.attempt_ref)?g.attempt_ref:null;
  if(!ref||res.pending!==undefined||g.grant_id!==grantId)return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
  if(g.outcome==='DELIVERED'&&res.reasons.length===1)return {kind:'executed',attemptRef:ref,grantId,...rb(g)};
  if(g.outcome==='UNKNOWN'&&res.reasons.length===2&&res.reasons[1]==='UNKNOWN_DELIVERY')return {kind:'unknown',code:'UNKNOWN_DELIVERY',attemptRef:ref,grantId,...rb(g)};
  return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
}
export function interpretGuardResult(res,{entry,args,now,grantId}){
  if(!res||typeof res!=='object'||Array.isArray(res))return {kind:'latch',code:'GUARD_RESULT_BAD'};
  const d=res.decision;
  if(REFUSE_DECISIONS.has(d))return {kind:'refused',code:safeCode(firstCode(res.reasons))};
  // a grant run answers only a call that named a grant (and that grant); a call with a grant never takes a card
  if(d==='AUTO'&&Array.isArray(res.reasons)&&res.reasons[0]==='GRANT_USED')return typeof grantId==='string'&&entry&&entry.grantable===true?grantRun(res,grantId):{kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
  if(grantId!==undefined){if(d==='APPROVE'&&res.pending&&typeof res.pending.nonce==='string'&&NONCE_RE.test(res.pending.nonce))return {kind:'bad_card',code:'GRANT_CARD_UNEXPECTED',nonce:res.pending.nonce};return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};}
  if(d==='AUTO'&&entry&&((entry.name==='git_push'&&entry.guardTool==='git_push')||(entry.name==='git_push_commits'&&entry.guardTool==='git_push_commits'))&&Array.isArray(res.reasons)&&res.reasons[0]==='GIT_PUSH_LOGGED')return loggedRun(res);
  if(d!=='APPROVE')return {kind:'latch',code:'UNEXPECTED_GUARD_DECISION'};
  const p=res.pending;
  const nonce=p&&typeof p==='object'&&typeof p.nonce==='string'&&NONCE_RE.test(p.nonce)?p.nonce:null;
  const badCard=(code)=>({kind:'bad_card',code,nonce});
  if(!nonce)return badCard('CARD_UNVERIFIABLE');
  if(!Array.isArray(res.reasons)||!res.reasons.includes('BROKER_OPERATION'))return badCard('CARD_NOT_BROKER_ROUTED');
  const stText=p.statement;
  if(typeof stText!=='string'||stText.length>MAX_STATEMENT||!stText.startsWith(GUARD_MAGIC))return badCard('CARD_UNVERIFIABLE');
  let st;try{st=parseStrict(stText.slice(GUARD_MAGIC.length).replace(/\n$/,''));}catch{return badCard('CARD_UNVERIFIABLE');}
  if(!st||typeof st!=='object'||Array.isArray(st)||st.v!==1||st.kind!=='approve'||st.nonce!==nonce)return badCard('CARD_UNVERIFIABLE');
  // bindOptional (discord_post only): the Broker's discord.post has no pre-state bind; such a card is accepted ONLY when it carries no bind
  // field at all AND the target and the body checks below (targetFrom with contentArg) pass. The binding's pre-state then uses a stand-in
  // computed here from what the owner signs (target id + sha256 of the previewed body), marked no_broker_bind.
  const noBind=st.bind_sha256===undefined&&entry.bindOptional===true&&!!(entry.targetFrom&&entry.targetFrom.contentArg);
  if(!noBind&&(typeof st.bind_sha256!=='string'||!HEX64.test(st.bind_sha256)))return badCard('CARD_NO_BIND');
  const targetId=st.recipient&&typeof st.recipient==='object'&&typeof st.recipient.id==='string'?st.recipient.id:null;
  if(!targetId||targetId.length>256)return badCard('CARD_NO_TARGET');
  const expMs=typeof st.expires_at==='string'?Date.parse(st.expires_at):NaN;
  if(!Number.isFinite(expMs)||expMs<=now())return badCard('CARD_EXPIRY_BAD');
  const tf=entry.targetFrom;
  if(tf){
    if(targetId!==tf.prefix+args[tf.arg])return badCard('CARD_TARGET_MISMATCH');
    if(tf.contentArg){const pv=st.preview;if(!pv||typeof pv!=='object'||pv.text!==args[tf.contentArg])return badCard('CARD_BODY_MISMATCH');}
  }
  if(st.preview_sha256!==undefined&&(typeof st.preview_sha256!=='string'||!HEX64.test(st.preview_sha256)))return badCard('CARD_UNVERIFIABLE');
  if(st.preview_obj!==undefined){const c=st.preview_obj&&st.preview_obj.core_fields;
    let good=false;try{good=!!c&&sha256(canon(st.preview_obj))===st.preview_sha256&&c.op_kind===st.op_kind&&c.target_id===targetId;}catch{}
    if(!good)return badCard('CARD_UNVERIFIABLE');}
  const bindSha=noBind?sha256(canon({no_broker_bind:true,target_id:targetId,preview_sha256:sha256(String(st.preview.text))})):st.bind_sha256;
  return {kind:'card',nonce,expiresAtMs:expMs,expires_at:new Date(expMs).toISOString(),targetId,brokerBindSha256:bindSha,...(typeof st.preview_sha256==='string'?{preview_sha256:st.preview_sha256}:{})};
}
