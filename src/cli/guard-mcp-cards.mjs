import {buildGateSummary,declaredOperation,formatThreeSecondSummaryBlock} from '../security/approval-ux.mjs';
import {evaluateArgPolicy} from '../mcp/arg-policy.mjs';
// IMMUNE Guard: shared pieces of the generic MCP gate's owner commands (show, approve, deny, pin): the card display with an ISO
// timestamp (milliseconds) on every line that reports a result, the acting OS user and command name, and the gate's policy journal
// (DIR/mcp-gate/policy-journal.jsonl, sha256-chained; src/mcp/gate-core.mjs chainAppend). The journal names the OS user and the command,
// not a person: who sat at the terminal is outside what this program can know.
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {userInfo} from 'node:os';
import {reviewText,chainAppend,sha256,classify} from '../mcp/gate-core.mjs';
import {readDenial} from '../mcp/generic-gate.mjs';
import {remoteCardApproved} from '../mcp/remote-card.mjs';
// screen and record times: ISO 8601 with milliseconds and this machine's own UTC offset (for example 2026-12-15T10:00:00.123+09:00)
export function isoLocal(d=new Date()){const p=(n,w=2)=>String(Math.abs(n)).padStart(w,'0');const off=-d.getTimezoneOffset();
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+'T'+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds())+'.'+p(d.getMilliseconds(),3)+
    (off>=0?'+':'-')+p(Math.trunc(off/60))+':'+p(off%60);}
export const ts=()=>isoLocal();
/** the OS user and command that act (never a person's name) */
export function actor(cli){let user=null;try{user=userInfo().username;}catch{}return {uid:process.getuid(),user,cli};}
/** append one record to the gate's policy journal; a failure is reported, never hidden */
export function journal(P,rec,E){try{return chainAppend(P.policyJournal,rec);}catch(e){E(e.code??'MCP_POLICY_JOURNAL_BAD','cannot append to '+P.policyJournal+'; nothing further was done');}}
export function cardState(P,c,cfg=null){let dn;try{dn=readDenial(P,c.card_id);}catch{return 'unreadable';}return dn?'denied':existsSync(join(P.spent,c.card_id))?'used':(existsSync(join(P.cards,c.card_id+'.sig'))||(cfg&&remoteCardApproved(P,cfg,c)))?'signed':Date.parse(c.expires_at)>Date.now()?'waiting':'expired';}
/** print one card completely: header, the definition change of a review card (every changed field before and after), the arguments */
/** recomputed from the owner's policy and the arguments the card binds */
function cardSummary(c,cfg){
  const tp=cfg?.arg_rules?.[c.server+'/'+c.tool]??null;
  let args=null;
  if(typeof c.preview==='string'&&sha256(c.preview)===c.args_sha256){try{args=JSON.parse(c.preview);}catch{args=null;}}
  let policyRisk=null;
  if(tp&&args&&typeof args==='object'){try{const ev=evaluateArgPolicy(tp,args,classify(cfg.classes,c.server,c.tool).tier);policyRisk=ev.risk??'normal';}catch{policyRisk='HIGH';}}
  else if(tp)policyRisk='HIGH';
  const stored=c.risk??c.policy?.risk;
  if(stored==='HIGH'||stored==='high')policyRisk='HIGH';
  return buildGateSummary({declared:declaredOperation(tp),policyRisk,server:c.server,tool:c.tool,args,review:Boolean(c.review)});
}
export function showCard(P,c,say,cfg=null){
  say(ts()+'  card '+c.card_id+'  '+reviewText(c.server)+' / '+reviewText(c.tool)+'  state '+cardState(P,c,cfg)+'  (issued '+reviewText(String(c.issued_at??c.created_at??'unknown'))+', expires '+c.expires_at+')');
  const sum3=cardSummary(c,cfg);
  for(const line of formatThreeSecondSummaryBlock(sum3).split('\n'))say(reviewText(line));
  const r=c.review;
  if(r&&typeof r==='object'){
    say('  REVIEW: this tool definition is not one the owner has decided; the earlier level is not carried over to it');
    say('  definition before '+(r.before_sha256??'none (never pinned)')+'  after '+r.after_sha256+(r.earlier_decision?'  (earlier level: '+r.earlier_decision+')':''));
    say('  changed fields: '+(Array.isArray(r.changed_fields)&&r.changed_fields.length?r.changed_fields.join(', '):'none'));
    if(r.before_shown===false)say('  the earlier definition cannot be shown: its kept copy is missing or does not match its digest');
    for(const [f,x] of Object.entries(r.fields??{})){say('  --- '+f+' before:');say(reviewText(x.before??'(none)'));say('  +++ '+f+' after:');say(reviewText(x.after??'(none)'));}
    say('  (end of definition change)');
  }
  if(c.policy&&typeof c.policy==='object'){
    say('  policy rule: '+reviewText(String(c.policy.rule_id??'unknown'))+'  risk: '+reviewText(String(c.policy.risk??c.risk??'normal'))+(c.policy.reason?'  ('+reviewText(String(c.policy.reason))+')':''));
    if(c.policy.grant_fallback)say('  grant fallback: '+reviewText(String(c.policy.grant_fallback)));
  }
  say('  '+sum3.arguments.label+' ('+(typeof c.preview==='string'?c.preview.length:0)+' characters, complete; sha256 '+c.args_sha256+'; hidden and direction-changing characters are shown as \\uXXXX):');
  say(reviewText(typeof c.preview==='string'?c.preview:''));say('  (end of arguments)');
}
