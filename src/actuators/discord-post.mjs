// actuator: discord.post — the existing Discord Webhook connector (src/webhook-broker.mjs) in the three-part shape.
// Runs inside the Broker. ctx.webhook = the Broker's webhook service (the URL never leaves it). Nothing here journals: the
// common layer (src/actuate.mjs) writes begin / end / verify around these calls.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'discord.post',reversible:false,widens_authority:false,target_ns:Object.freeze(['discord:']),tool:'http_send',target_kind:'discord_dest',exit:'EXIT-SEND-PARTNER',control:['to'],destructive:false});
// what "the same text" means for a human denial on this operation (NFKC, case, spacing, punctuation): a reworded copy is still refused
const denyNorm=(t)=>t.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'');
/** part 1: the target is the one configured destination id; the plan carries the text the Broker will post */
export function resolveTarget(req,ctx){
  const ws=ctx&&ctx.webhook;if(!ws||!ws.ready())return {ok:false,code:'WEBHOOK_NOT_READY'};
  const a=req.args&&typeof req.args==='object'?req.args:{};
  if(typeof a.dest_id!=='string'||a.dest_id!==ws.destId)return {ok:false,code:'WEBHOOK_UNKNOWN_DEST'};
  const content=typeof a.content==='string'?a.content:'';
  const refuse=ws.precheck(content,a.files)??(ws.heldBody(content)?'UNKNOWN_PRIOR_SAME_BODY':null);
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:ws.destId,facts:{chars:[...content].length,bytes:Buffer.byteLength(content)},
    body:{content},body_digest:sha(content),deny_key:sha(denyNorm(content)),refuse}};
}
/** part 2: post once (the webhook service's bounded retries only where nothing can have left the box) */
export async function execute(plan,key,ctx){
  const ws=ctx.webhook;const r=await ws.deliverCore(plan.body.content,key.slice(0,12),ws.mode(),ctx.retryCheck??null);
  const outcome=r.outcome==='UNKNOWN_DELIVERY'?'UNKNOWN':r.outcome;
  const out={outcome,record_ref:r.message_id??null,claims:r.outcome==='DELIVERED'?{message_id:r.message_id??null,content_sha256:plan.body_digest}:{},
    code:r.code??null,duplicate:false,detail:{http_status:r.http_status??null,tries:r.tries??0,wait_ms:r.wait_ms??0,mode:r.outcome==='OBSERVED'?'observe':'enforce'}};
  return outcome==='NOT_SENT'&&r.http_status==null&&r.dispatched!==true?unsent(out):out;
}
/** part 3: read the message back from Discord and report what it holds */
builtin(meta.op_kind,execute);
export async function verify(receipt,ctx){
  if(!receipt||typeof receipt.record_ref!=='string')return {reachable:true,found:false,observed:{}};
  const r=await ctx.webhook.readMessage(receipt.record_ref);
  return {reachable:r.reachable,found:r.found,observed:r.found?{message_id:r.message_id,content_sha256:r.content_sha256}:{}};
}
