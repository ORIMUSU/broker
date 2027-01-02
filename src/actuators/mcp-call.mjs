// actuator: mcp.call — one tools/call on an upstream MCP server (stdio) that the owner configured, run inside the Broker so the
// upstream's credentials stay on the Broker side. Config: ctx.config or <Broker state dir>/actuator-config/mcp.call.json:
//   {upstreams:{"<id>":{command, args?, cwd?, env_allowlist?, env_files?:{"VAR":"/abs/0600 file"}}},
//    classes:{"<id>/<tool>"|"<id>/<prefix>*": "ALLOW"|"LOGGED"|"APPROVE"|"DENY", ..., "*":"DENY"},   ("*":"DENY" is required)
//    pins:{"<id>":{"<tool>":"<tool definition sha256>"}},                                            (guard pin mcp prints them)
//    receipts?:{"<id>/<tool>":{tool:"<read-back tool>"}}, call_timeout_ms?}
// The agent names an upstream id, a tool and its arguments, never a command. Target "mcp:<id>/<tool>". A tool the class table does
// not name, or names DENY, is refused before anything starts (MCP_TOOL_UNKNOWN / MCP_TOOL_DENIED); an unpinned tool too
// (MCP_TOOL_NOT_PINNED). Before the call the upstream's live tool definition is compared with the pin: a changed description or schema
// (rug pull, tool poisoning) is NOT_SENT MCP_TOOL_DRIFT_DETECTED and no tools/call is sent.
// The operation is not reversible and may widen authority (the Broker cannot know what an arbitrary tool does), so the Broker always
// needs the owner's signed card for it; the ALLOW / LOGGED levels are used by the generic gate (guard mcp serve), not here.
// Binding: upstream id, tool, sha256 of the canonical arguments, the pinned tool definition sha256 and the upstream start digest.
// Secrets: env_files values go only into the upstream child's environment (never a card, the journal, an answer or a log). Note that a
// process of the same OS user can read a child's environment; that is the light-profile boundary.
import {unsent,builtin} from './unsent.mjs';
import {readFileSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join} from 'node:path';
import {canon,sha256,callContent,checkUpstream,checkClasses,classify,upstreamEnv,upstreamSha256,toolDefSha256,SERVER_ID,TOOL_NAME,IDEMPOTENCY_META as IDEM} from '../mcp/gate-core.mjs';
import {connectUpstream,listTools,callTool} from '../mcp/upstream-client.mjs';
export const meta=Object.freeze({op_kind:'mcp.call',reversible:false,widens_authority:true,target_ns:Object.freeze(['mcp:']),tool:'mcp_call',target_kind:'mcp_tool',exit:'EXIT-SEND-PARTNER',control:['server'],destructive:false});
const RID=/^[A-Za-z0-9._-]{1,64}$/;
function conf(ctx){let c=ctx&&ctx.config&&ctx.config.upstreams?ctx.config:null;
  if(!c){c=actuatorConfig('mcp.call',null);if(!c)return null;}
  try{const ups=new Map();for(const [id,s] of Object.entries(c.upstreams??{}))ups.set(id,checkUpstream(id,s));checkClasses(c.classes);
    const pins=c.pins&&typeof c.pins==='object'&&!Array.isArray(c.pins)?c.pins:{};
    const t=Number(c.call_timeout_ms??10000);return {ups,classes:c.classes,pins,receipts:c.receipts&&typeof c.receipts==='object'?c.receipts:{},timeout:Number.isInteger(t)&&t>=100&&t<=120000?t:10000};}
  catch{return null;}}
// the text the owner's card shows for the call (and the content a Guard statement must name): the canonical arguments
const contentOf=callContent;
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'MCP_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  if(typeof a.server!=='string'||!SERVER_ID.test(a.server)||!c.ups.has(a.server))return {ok:false,code:'MCP_UPSTREAM_UNKNOWN'};
  if(typeof a.tool!=='string'||!TOOL_NAME.test(a.tool))return {ok:false,code:'MCP_TOOL_UNKNOWN'};
  const args=a.arguments===undefined?{}:a.arguments;if(!args||typeof args!=='object'||Array.isArray(args))return {ok:false,code:'MCP_ARGUMENTS_BAD'};
  const cl=classify(c.classes,a.server,a.tool);if(cl.tier==='DENY')return {ok:false,code:cl.code};
  const pin=c.pins[a.server]&&typeof c.pins[a.server][a.tool]==='string'&&/^[0-9a-f]{64}$/.test(c.pins[a.server][a.tool])?c.pins[a.server][a.tool]:null;
  if(!pin)return {ok:false,code:'MCP_TOOL_NOT_PINNED'};
  const content=contentOf(args);const bytes=Buffer.byteLength(content);if(bytes>256*1024)return {ok:false,code:'MCP_ARGUMENTS_TOO_LARGE'};
  const args_sha256=sha256(content),up=upstreamSha256(c.ups.get(a.server));
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'mcp:'+a.server+'/'+a.tool,facts:{chars:[...content].length,bytes,tier:cl.tier},
    body:{content,server:a.server,tool:a.tool,arguments:args},
    body_digest:sha256(JSON.stringify(['mcp.call',a.server,a.tool,args_sha256,pin])),
    deny_key:sha256(JSON.stringify([a.server,a.tool,content.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{server:a.server,tool:a.tool,args_sha256,tool_def_sha256:pin,upstream_sha256:up}}};}
async function open(c,server){const spec=c.ups.get(server);const {env}=upstreamEnv(spec);return connectUpstream(spec,{env,timeoutMs:c.timeout});}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c||!c.ups.has(plan.body.server))return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'MCP_NOT_READY'});
  const {server,tool,arguments:args}=plan.body;const pin=c.pins[server]?.[tool];
  if(!pin||pin!==plan.bind?.tool_def_sha256)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'MCP_TOOL_NOT_PINNED'});
  let u;try{u=await open(c,server);}catch(e){return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:e.code==='MCP_SECRET_FILE_BAD'?'MCP_SECRET_FILE_BAD':'MCP_UPSTREAM_UNAVAILABLE'});}
  try{let live;try{live=(await listTools(u)).find((t)=>t&&t.name===tool);}catch{return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'MCP_UPSTREAM_UNAVAILABLE'});}
    let liveSha=null;try{liveSha=live?toolDefSha256(live):null;}catch{}
    if(liveSha!==pin)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'MCP_TOOL_DRIFT_DETECTED'});
    let m;try{m=await callTool(u,tool,args,{[IDEM]:key},c.timeout);}catch(e){return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'MCP_NO_ANSWER'};}
    if(m.error||!m.result)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'MCP_UPSTREAM_ERROR'};   // it may have acted: never NOT_SENT
    if(m.result.isError===true)return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'MCP_TOOL_ERROR'};
    const rid=m.result.structuredContent&&typeof m.result.structuredContent.receipt_id==='string'&&RID.test(m.result.structuredContent.receipt_id)?m.result.structuredContent.receipt_id:'r-'+sha256(canon(m.result)).slice(0,32);
    return {outcome:'DELIVERED',record_ref:server+':'+tool+':'+rid,claims:{args_sha256:sha256(contentOf(args))},detail:{result_sha256:sha256(canon(m.result))}};}
  finally{u.close().catch(()=>{});}}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};
  const m=rc&&typeof rc.record_ref==='string'?/^([a-z0-9][a-z0-9_-]{0,31}):([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}):([A-Za-z0-9._-]{1,64})$/.exec(rc.record_ref):null;
  if(!m||!c.ups.has(m[1]))return {reachable:true,found:false,observed:{}};
  const rb=c.receipts[m[1]+'/'+m[2]];if(!rb||typeof rb.tool!=='string'||!TOOL_NAME.test(rb.tool))return {reachable:true,found:false,observed:{}};   // no read-back tool configured
  let u;try{u=await open(c,m[1]);}catch{return {reachable:false,found:false,observed:{}};}
  try{let r;try{r=await callTool(u,rb.tool,{receipt_id:m[3]},undefined,c.timeout);}catch{return {reachable:false,found:false,observed:{}};}
    const s=r.result&&!r.result.isError?r.result.structuredContent:null;
    if(!s||s.receipt_id!==m[3]||typeof s.args_sha256!=='string')return {reachable:true,found:false,observed:{}};
    return {reachable:true,found:true,observed:{args_sha256:s.args_sha256}};}
  finally{u.close().catch(()=>{});}}
