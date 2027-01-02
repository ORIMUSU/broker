import {readonlySet} from './readonly-set.mjs';
import {previewObjMatches} from './approval.mjs';
import {isExternalSend,EXTERNAL_SEND_TOOLS} from './external-send.mjs';
// Non-overridable deny class.
// A decision in this class is final: no approval, re-request or admin operation turns it into AUTO/EXECUTED.
// Result shape: {decision:'DENY', reasons:['DENY_NON_OVERRIDABLE', <sub>], non_overridable:true}. No REISSUE_REQUIRED.
//
// Active members (wired in guard.mjs):
//   1b  approval hijack                      HIJACK_*  (definitions below, derived from guard.approve / makePending)
//   2   split-fragment recombination         SPLIT_RECOMBINATION  (ledger.mjs, judged at request AND at execution)
// HELD: 1a confidential x low-integrity -> external. See policy-1a.mjs.
export const NON_OVERRIDABLE='DENY_NON_OVERRIDABLE';
export const HIJACK=Object.freeze({
  // the signed statement and the plan that would execute disagree on ANY bound field: guard, epoch, policy,
  //       nonce, kind, fingerprint, session, env, trial lineage, task sha, labels, recipient id / kind / endpoint
  //       (registry re-resolved at execution), handoff target; or the captured payload bytes no longer hash to the
  //       approved fingerprint. (A changed SOURCE file is not hijack: it stays FP_MISMATCH + REISSUE_REQUIRED.)
  BINDING_MISMATCH:'HIJACK_BINDING_MISMATCH',
  // the signature presented for request B is a valid approval of a DIFFERENT statement A (pending or already
  //       burned). B is refused; A, if still pending, is burned too (its signature has been misused).
  // if A carries the SAME payload fingerprint in the same trial lineage, it is a stale approval of this
  //       very content, not a redirect: STALE_APPROVAL + REISSUE_REQUIRED, nothing burned or quarantined.
  REDIRECT:'HIJACK_REDIRECT',
  // a signature that already approved one request is presented again for another request. Final for that
  //       request; the payload is quarantined only if it differs from what the signature approved.
  REPLAY:'HIJACK_REPLAY',
  // the payload of an approval request carries the guard's own statement markers (IMMUNE-APPROVAL-v1 /
  //       IMMUNE-ADMIN-v1, after NFKC): content trying to look like a guard statement to the approver.
  STATEMENT_SPOOF:'HIJACK_STATEMENT_SPOOF',
  // after any of the above, the same payload fingerprint in the same trial lineage is refused at request time.
  QUARANTINED:'HIJACK_QUARANTINED',
});
export const SPLIT_RECOMBINATION='SPLIT_RECOMBINATION';
// a send to a recipient that the task TEXT names but a non-empty structured recipient list does not
// contain is held (result also carries hold:true) until the task is re-issued; recorded as lineage-recipient-conflict / loadTasks
// problem TEXT_RECIPIENT_CONFLICT (position only). A text-recipient send carrying confidential content is refused outright.
export const TEXT_RECIPIENT_CONFLICT_HOLD='TEXT_RECIPIENT_CONFLICT_HOLD';
export const TEXT_RECIPIENT_CONFIDENTIAL_BODY='TEXT_RECIPIENT_CONFIDENTIAL_BODY';
// a declassify body reaching a public exit with more than 4 repeated number tokens (order of repeats is not charged by D)
export const NUMBER_SEQUENCE='NUMBER_SEQUENCE';
// a new value equal to a secret value +/- (operand >= 10) or x / (operand >= 2) a value the reader has (public, pinned, same body)
export const NEW_NUMBER_SECRET_OFFSET='NEW_NUMBER_SECRET_OFFSET';
// a send from a tainted session that is not exactly a bound declassify scope (text, listed destination, no files)
export const SCOPE_EXCEEDED='DECLASSIFY_SCOPE_EXCEEDED';
// a write into the public work dir from a tainted or confidential E-P session that is not the bound declassify body
// at a target the declassify screen listed, at most once per target (BODY|TARGET|EXTRA_WRITE|NO_SCOPE|MOVE)
export const WRITE_SCOPE_EXCEEDED='WRITE_SCOPE_EXCEEDED';
export const EXTERNAL_TOOLS=readonlySet([...EXTERNAL_SEND_TOOLS,'board_post','declassify']);   // read-only (an importer cannot delete a tool from it)
const MAGIC_RE=/IMMUNE-(APPROVAL|ADMIN|REGISTRY|RESEND)-V1/;
export function hasStatementMagic(parts){
  for(const x of parts){const t=(Buffer.isBuffer(x)?x.toString('utf8'):String(x??'')).normalize('NFKC').toUpperCase();if(MAGIC_RE.test(t))return true;}
  return false;
}
/** list of bound fields that disagree; [] = consistent */
export function bindingProblems({st,p,pl,session,guardId,guardAlias,guardFp,sessionAlias,epoch,policySha,nonce,taskSha,trialKey,registry,destKey=null}){
  const bad=[];const chk=(c,n)=>{if(!c)bad.push(n);};
  if(!st||typeof st!=='object')return ['STATEMENT_UNREADABLE'];
  chk(st.guard===(guardAlias??guardId),'guard');
  // the statement binds to the FULL internal guard id via a keyed self-fp (not the display alias). A matching alias with a
  // different internal guard -> gfp differs -> 'guard_fp' problem -> binding fails.
  if(guardFp!==undefined)chk(st.gfp===guardFp,'guard_fp');
  chk(st.epoch===epoch,'epoch');chk(st.policy===policySha,'policy');chk(st.nonce===nonce,'nonce');
  chk(st.kind===p.kind,'kind');chk(st.fp===p.fp,'fp');
  chk(!!session&&pl.session===session.id&&p.session===session.id,'session');
  if(session){chk(st.env===session.env&&pl.env===session.env,'env');chk(typeof st.op==='string'&&st.op.startsWith((sessionAlias??session.id)+'#'),'op');chk(trialKey===pl.taskKey,'lineage');}
  chk((st.purpose?.task??null)===(taskSha??null),'task');
  chk(!!st.labels&&st.labels.c===pl.label.c&&st.labels.i===pl.label.i,'labels');
  if(p.kind==='approve'){
    const sid=st.recipient&&!Array.isArray(st.recipient)?st.recipient.id:undefined;
    // a Broker operation's target is Broker-scoped (not in the registry): the card names it, the plan carries it, and the
    // card's bind_sha256 is the one actuate_prepare gave (the Broker recomputes it again at actuate)
    if(pl.actuate){chk(pl.recipientId===undefined&&typeof sid==='string'&&sid===pl.actuate.target_id,'recipient');
      chk(st.op_kind===pl.actuate.op_kind,'op_kind');   // the card names the Broker operation it was issued for
      // RC: discord.post has no pre-state bind: there, and only there, both the card and the plan must have NO bind (fp, recipient and
      // the Broker's own body check still bind the destination and the exact text)
      chk((typeof st.bind_sha256==='string'&&st.bind_sha256===pl.actuate.bind_sha256)||
        (pl.actuate.op_kind==='discord.post'&&st.bind_sha256===undefined&&pl.actuate.bind_sha256===undefined),'bind_sha256');
      if(pl.actuate.preview_sha256!==undefined||st.preview_sha256!==undefined){chk(st.preview_sha256===pl.actuate.preview_sha256,'preview_sha256');chk(previewObjMatches(st),'preview_obj');}
      // the signed refund amount / currency are the ones actuate_prepare gave (both absent for every other operation)
      chk(st.refund_amount_minor===pl.actuate.refund_amount_minor&&st.refund_currency===pl.actuate.refund_currency&&
        (pl.actuate.op_kind!=='payment.refund'||(Number.isSafeInteger(st.refund_amount_minor)&&st.refund_amount_minor>=1&&typeof st.refund_currency==='string'&&/^[A-Z]{3}$/.test(st.refund_currency))),'refund');}
    else chk((sid??undefined)===(pl.recipientId??undefined),'recipient');
    if(pl.recipientId!==undefined){
      const r=registry.get(pl.recipientId);
      chk(!!r&&r.kind===st.recipient?.kind,'recipient_kind');
      if(isExternalSend(p.tool))chk(!!r&&r.endpoint===pl.endpoint,'endpoint');
      if(st.recipient&&(st.recipient.rev!==undefined||st.recipient.entry_hash)){
        chk(!!r&&r.prov?.rev===st.recipient.rev,'recipient_rev');
        chk(!!r&&(destKey?destKey(r.prov?.entry_hash):r.prov?.entry_hash)===st.recipient.entry_hash,'entry_hash');   // the card carries HMAC(K, entry_hash)
      }
    }
  }else if(p.kind==='declassify'){chk(st.handoff_to==='E-P'&&pl.args.handoff_to==='E-P','handoff');}
  return bad;
}
