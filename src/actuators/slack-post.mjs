// actuator: slack.post — one Slack Bot API chat.postMessage call to a channel the owner configured. Runs inside the Broker.
// Config: ctx.config or <Broker state dir>/actuator-config/slack.post.json:
//   {api_base, token_path:"/abs/0600 file (bot token)", channels:{"<id>":"<channel id>"}, real_endpoint?:true, test_only?, test_ca_file?}
//   api_base (src/actuators/api-endpoint.mjs): "https://slack.com" with real_endpoint:true for the real Slack Web API (the token must be a
//   bot token, xoxb-...); "http://127.0.0.1:<port>" or "https://127.0.0.1:<port>" for a local Slack-compatible endpoint. Any other host is
//   refused (SLACK_NOT_READY) before a request is made.
// The agent names a configured channel id, never a URL, a channel it found itself or a token. POST <api_base>/api/chat.postMessage
// {channel,text} with Authorization: Bearer (the token stays in the Broker); the message is read back with GET /api/conversations.history
// (the bot needs channels:history, or groups:history for a private channel). Target "slack:<id>".
// Slack answers HTTP 200 with ok:false for most refusals; those are NOT_SENT with a code (SLACK_NOT_IN_CHANNEL, SLACK_CHANNEL_NOT_FOUND,
// SLACK_AUTH_FAILED, SLACK_RATE_LIMITED with retry_after_s, else SLACK_API_ERROR with Slack's short error name). HTTP 429 is SLACK_RATE_LIMITED.
// Binding: channel id, api base, text sha256 / bytes. Not reversible: once posted, people can read the message.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
import {endpointOf,readToken,callJson,retryAfterS} from './api-endpoint.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const REAL_ORIGIN='https://slack.com';
export const meta=Object.freeze({op_kind:'slack.post',reversible:false,widens_authority:false,target_ns:Object.freeze(['slack:']),tool:'slack_post',target_kind:'slack_channel',exit:'EXIT-SEND-PARTNER',control:['channel'],destructive:false,
  target_from:Object.freeze({arg:'channel',prefix:'slack:',content_arg:'text'})});
const ID=/^[a-z0-9._-]{1,64}$/, CH=/^[A-Z0-9]{1,32}$/, TS=/^\d{1,12}\.\d{1,8}$/, ERR=/^[a-z_]{1,64}$/;
const BOT_TOKEN=/^xoxb-[A-Za-z0-9-]{8,250}$/;
function conf(ctx){let c=ctx&&ctx.config&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('slack.post',null);if(!c)return null;}
  const ep=endpointOf(c,REAL_ORIGIN);if(!ep)return null;
  if(typeof c.token_path!=='string'||!isAbsolute(c.token_path)||!c.channels||typeof c.channels!=='object'||Array.isArray(c.channels))return null;
  let st;try{st=lstatSync(c.token_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  if(ep.mode==='real'){const t=readToken(c.token_path);if(!t||!BOT_TOKEN.test(t))return null;}
  const chs=new Map();for(const [id,ch] of Object.entries(c.channels))if(ID.test(id)&&typeof ch==='string'&&CH.test(ch))chs.set(id,ch);
  return {base:ep.origin,ep,token_path:c.token_path,chs};}
// logged path (no owner card, still journaled): logged_channels, a list of configured channel ids, default [] (every post needs the
// owner card). An entry that is not a configured channel id refuses the Broker start (SLACK_LOGGED_CHANNELS_BAD).
function rawConf(ctx){let c=ctx&&ctx.config&&typeof ctx.config==='object'&&typeof ctx.config.api_base==='string'?ctx.config:null;
  if(!c){c=actuatorConfig('slack.post',null);if(!c)return null;}
  return c&&typeof c==='object'&&!Array.isArray(c)?c:null;}
function loggedChannels(c){const L=c.logged_channels;if(L===undefined)return {ok:true,set:new Set()};
  if(!Array.isArray(L)||L.length>64)return {ok:false,code:'SLACK_LOGGED_CHANNELS_BAD'};
  const chs=c.channels&&typeof c.channels==='object'&&!Array.isArray(c.channels)?c.channels:{};
  for(const x of L)if(typeof x!=='string'||!ID.test(x)||!Object.hasOwn(chs,x))return {ok:false,code:'SLACK_LOGGED_CHANNELS_BAD'};
  return {ok:true,set:new Set(L)};}
function checkConfig(ctx){const c=rawConf(ctx);if(!c)return {ok:true};const l=loggedChannels(c);return l.ok?{ok:true}:{ok:false,code:l.code};}
function loggedRef(id,ctx){const c=rawConf(ctx);if(!c)return {ok:false,code:'SLACK_NOT_READY'};const l=loggedChannels(c);if(!l.ok)return {ok:false,code:l.code};
  return typeof id==='string'&&l.set.has(id)?{ok:true,pattern:id}:{ok:false,code:'SLACK_NOT_LOGGED'};}
function loggedPush(plan,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'SLACK_NOT_READY'};const raw=rawConf(ctx);const l=raw?loggedChannels(raw):{ok:false,code:'SLACK_NOT_READY'};if(!l.ok)return {ok:false,code:l.code};
  const b=plan&&plan.bind&&typeof plan.bind==='object'?plan.bind:null;
  if(!b||typeof b.channel_id!=='string'||plan.target_id!=='slack:'+b.channel_id||c.chs.get(b.channel_id)!==b.channel||b.api_base!==c.base)return {ok:false,code:'SLACK_PLAN_BAD'};
  if(!l.set.has(b.channel_id))return {ok:false,code:'SLACK_NOT_LOGGED'};
  return {ok:true,ref:plan.target_id,pattern:b.channel_id,content_sha256:b.text_sha256};}
// policy helpers in one object, so the module keeps exactly the three operation functions (resolveTarget, execute, verify)
export const policy=Object.freeze({checkConfig,loggedPush,loggedRef});
async function call(c,method,path,body,key){const token=readToken(c.token_path);if(!token)throw Object.assign(Error('SLACK_NOT_READY'),{notReady:true});
  return callJson(c.ep,{method,path,token,body,timeoutMs:c.ep.mode==='real'?10000:4000,
    headers:{'content-type':'application/json; charset=utf-8',...(key?{'idempotency-key':key}:{})}});}
/** Slack's ok:false error name -> our code */
function slackErrorCode(e){switch(e){case 'not_in_channel':return 'SLACK_NOT_IN_CHANNEL';case 'channel_not_found':return 'SLACK_CHANNEL_NOT_FOUND';
  case 'invalid_auth':case 'not_authed':case 'token_revoked':case 'token_expired':case 'account_inactive':case 'missing_scope':return 'SLACK_AUTH_FAILED';
  case 'ratelimited':case 'rate_limited':return 'SLACK_RATE_LIMITED';default:return 'SLACK_API_ERROR';}}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'SLACK_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  const ch=typeof a.channel==='string'&&ID.test(a.channel)?c.chs.get(a.channel):undefined;if(!ch)return {ok:false,code:'SLACK_UNKNOWN_CHANNEL'};
  const text=typeof a.text==='string'?a.text:'';if(!text)return {ok:false,code:'SLACK_TEXT_EMPTY'};const bytes=Buffer.byteLength(text);if(bytes>40000)return {ok:false,code:'SLACK_TEXT_TOO_LARGE'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'slack:'+a.channel,facts:{chars:[...text].length,bytes},body:{content:text,channel:ch},
    body_digest:sha(JSON.stringify(['slack.post',a.channel,ch,sha(text)])),deny_key:sha(JSON.stringify([a.channel,text.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{channel_id:a.channel,channel:ch,api_base:c.base,text_sha256:sha(text),bytes}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_NOT_READY'});
  let r;try{r=await call(c,'POST','/api/chat.postMessage',{channel:plan.body.channel,text:plan.body.content},key);}
  catch(e){if(e&&e.notReady)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_NOT_READY'});return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'SLACK_NO_ANSWER'};}
  if(r.status===200&&r.j&&r.j.ok===true&&typeof r.j.ts==='string'&&TS.test(r.j.ts))return {outcome:'DELIVERED',record_ref:plan.body.channel+'-'+r.j.ts,claims:{text_sha256:sha(plan.body.content)},detail:{http_status:200}};
  if(r.status>=500||r.status<200)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'SLACK_5XX',detail:{http_status:r.status}};
  if(r.status===429){const ra=retryAfterS(r.headers&&r.headers['retry-after']);return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_RATE_LIMITED',detail:{http_status:429,...(ra!==null?{retry_after_s:ra}:{})}};}
  if(r.status===200&&r.j&&r.j.ok===false){const e=typeof r.j.error==='string'&&ERR.test(r.j.error)?r.j.error:'unknown';const code=slackErrorCode(e);
    const ra=code==='SLACK_RATE_LIMITED'?retryAfterS(r.headers&&r.headers['retry-after']):null;
    return {outcome:'NOT_SENT',record_ref:null,claims:{},code,detail:{http_status:200,slack_error:e,...(ra!==null?{retry_after_s:ra}:{})}};}
  return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'SLACK_REFUSED',detail:{http_status:r.status}};}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};
  const m=rc&&typeof rc.record_ref==='string'?/^([A-Z0-9]{1,32})-(\d{1,12}\.\d{1,8})$/.exec(rc.record_ref):null;if(!m)return {reachable:true,found:false,observed:{}};
  let r;try{r=await call(c,'GET',`/api/conversations.history?channel=${m[1]}&latest=${m[2]}&inclusive=true&limit=1`);}catch{return {reachable:false,found:false,observed:{}};}
  const msg=r.status===200&&r.j&&r.j.ok===true&&Array.isArray(r.j.messages)?r.j.messages.find((x)=>x&&x.ts===m[2]):null;
  if(!msg||typeof msg.text!=='string')return {reachable:true,found:false,observed:{}};
  return {reachable:true,found:true,observed:{text_sha256:sha(msg.text)}};}
