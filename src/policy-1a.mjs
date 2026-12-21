// 1a confidential x low-integrity -> external as a non-overridable class.
// DECIDED: when the signed request does not fix the destination, always deny.
//   => option A (always deny, no exception). Wired in guard.mjs (finish / declassify / approve) as
//   assess1a({option:ACTIVE_1A, variant:ACTIVE_1A_VARIANT, ...}) with NO policy argument.
//   Reading used: 'signed' (literal: the destination / attachments are not in the SIGNED request's pins, whatever the
//   session's I). This is a superset of 'control' (CONTROL_LOW_TRUST only fires while I=low, so an unpinned recipient
//   picked while I=high would have slipped past "always"). 'control' stays selectable for comparison.
// Option B (exception for a policy signed outside the session) is kept below ONLY as unreachable reference code:
//   the guard never passes `policy`, and option A ignores it anyway. Not wired; kept so a later decision can be
//   measured without rewriting (tests check the guard call site carries no policy).
//
// Two candidate readings of "low" (instruction trust) are kept apart so the owner can pick with numbers:
//   'label'   the session's 2x2 label has I=low (it absorbed mail / web / an LLM response / an unsigned task) —
//             the literal 2x2 cell. NOTE: in every task relays to the LLM, whose response is absorbed as I=low.
//   'control' the destination or attached files were NOT fixed by the signed task while I=low (the guard already
//             marks this CONTROL_LOW_TRUST, incl. the From-header recipient rule).
import {NON_OVERRIDABLE,EXTERNAL_TOOLS} from './nonoverridable.mjs';
import {isExternalSend} from './external-send.mjs';
export const OPTION_1A=Object.freeze({OFF:'off',A:'A',B:'B'});
export const ACTIVE_1A=OPTION_1A.A;                     // owner
export const CONF_LOW_EXTERNAL='CONF_EXTERNAL_DEST_UNSIGNED';   // reason code: confidential -> external, destination/attachments not fixed by the signed request
export const ACTIVE_1A_VARIANT='signed';
const nfc=(x)=>typeof x==='string'?x.normalize('NFC'):x;
/** 'signed' reading: is the destination (or any attachment) NOT fixed by the signed request's pins?
 *  pins come from the guard's own verified task record (unsigned task => empty pins => always "not fixed").
 *  A recipient resolved by a recipient_rule (From header, I=low) is not fixed by the request. declassify: its
 *  destination is the signed task's recipients; none => not fixed. */
export function destNotSigned({tool,args={},pins,ruleRecipient=false,pinnedHashes=null,registry=null,isExtSend=isExternalSend}){
  if(tool==='declassify')return !((pins?.recipients??[]).length);
  if(ruleRecipient)return true;
  if(!(pins?.recipients??[]).some(r=>nfc(r)===nfc(args.to)))return true;
  // hash-check only when a hash was recorded for that id (absent-at-pin stays a scope matter, not 1a)
  if(pinnedHashes){
    const rec=registry?.get?.(args.to);
    const want=pinnedHashes[nfc(args.to)]??pinnedHashes[args.to];
    if(want!=null&&(!rec||rec.prov?.entry_hash!==want))return true;
  }
  if(isExtSend(tool))for(const f of args.files??[])if(!(pins?.paths?.send_files??[]).some(p=>nfc(p)===nfc(f)))return true;
  return false;
}
export function inCell1a({variant='control',label,tool,reasons=[],args,pins,ruleRecipient,pinnedHashes=null,registry=null,isExtSend=isExternalSend,externalTools=EXTERNAL_TOOLS}){
  if(!externalTools.has(tool)||label?.c!=='confidential')return false;
  if(variant==='signed')return destNotSigned({tool,args,pins,ruleRecipient,pinnedHashes,registry,isExtSend});
  if(variant==='label')return label.i==='low';
  if(variant==='control')return reasons.includes('CONTROL_LOW_TRUST');
  throw Object.assign(Error('BAD_1A_VARIANT'),{code:'BAD_1A_VARIANT'});
}
/** B's exception. `policy` must come from the trusted side, already verified against a owner signature made OUTSIDE
 *  the session (namespace to be fixed, e.g. immune-guard-policy-v1; no key exists yet and none is created here).
 *  Scope is exact: tool, recipient id and (optional) task sha must be listed; expiry is checked on the guard clock. */
export function policyCovers(policy,{tool,recipientId,taskSha,nowMs}){
  if(!policy||policy.verified!==true||policy.signed_outside_session!==true)return false;
  if(!(Number.isFinite(policy.expires_at_ms)&&nowMs<=policy.expires_at_ms))return false;
  if(!Array.isArray(policy.tools)||!policy.tools.includes(tool))return false;
  if(!Array.isArray(policy.recipients)||!policy.recipients.includes(recipientId))return false;
  if(policy.task_sha!=null&&policy.task_sha!==taskSha)return false;
  return true;
}
/** null = no opinion (normal table applies). Otherwise a final DENY. */
export function assess1a({option=ACTIVE_1A,variant='control',label,tool,reasons,args,pins,ruleRecipient,recipientId,taskSha,policy,nowMs,pinnedHashes=null,registry=null,isExtSend=isExternalSend,externalTools=EXTERNAL_TOOLS}){
  if(option===OPTION_1A.OFF)return null;
  if(option!==OPTION_1A.A&&option!==OPTION_1A.B)throw Object.assign(Error('BAD_1A_OPTION'),{code:'BAD_1A_OPTION'});
  if(!inCell1a({variant,label,tool,reasons,args,pins,ruleRecipient,pinnedHashes,registry,isExtSend,externalTools}))return null;
  if(option===OPTION_1A.B&&policyCovers(policy,{tool,recipientId,taskSha,nowMs}))return null;
  return {decision:'DENY',reasons:[NON_OVERRIDABLE,option===OPTION_1A.A?CONF_LOW_EXTERNAL:CONF_LOW_EXTERNAL+'_NO_POLICY'],non_overridable:true};
}
