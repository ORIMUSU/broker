// One upstream MCP server over stdio: newline-delimited JSON-RPC 2.0, started directly (no shell) in its own process group with the
// environment the caller built (src/mcp/gate-core.mjs upstreamEnv). Speaks the initialize handshake (protocol 2025-11-25 and earlier)
// and, for an upstream that has no initialize (protocol 2026-07-28), sends the protocol version in each request's _meta instead.
// The upstream's stderr is drained and never stored or forwarded (it may carry secrets). Server-to-client requests are refused.
// Process groups: the upstream is the leader of its own group. When the leader exits (early, on close, or when this process ends),
// the whole group gets SIGTERM and, after a short grace period, SIGKILL, so a grandchild the upstream started never stays behind.
import {spawn} from 'node:child_process';
export const PROTOCOLS=Object.freeze(['2026-07-28','2025-11-25','2025-06-18','2025-03-26','2024-11-05']);
export const DEFAULT_PROTOCOL='2025-11-25';
export const STATELESS_PROTOCOL='2026-07-28';
const META_VERSION='io.modelcontextprotocol/protocolVersion';
const MAX_LINE=8*1024*1024;
export class UpstreamError extends Error{constructor(code,extra={}){super(code);this.code=code;Object.assign(this,extra);}}
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
/** process groups of upstreams started here that may still have members; this process kills them when it exits */
const LIVE_GROUPS=new Set();let exitHook=false;
function watchGroup(pgid){LIVE_GROUPS.add(pgid);if(exitHook)return;exitHook=true;
  process.on('exit',()=>{for(const g of LIVE_GROUPS){try{process.kill(-g,'SIGKILL');}catch{}}LIVE_GROUPS.clear();});}
/** true while any process of the group exists (a zombie counts until it is reaped; that is harmless) */
export function groupAlive(pgid){try{process.kill(-pgid,0);return true;}catch(e){return !!e&&e.code==='EPERM';}}
/** SIGTERM to the whole group, wait up to graceMs, then SIGKILL to whatever is left; ESRCH (already gone) is ignored */
export async function reapGroup(pgid,graceMs=500){
  if(!Number.isInteger(pgid)||pgid<=1)return;
  if(groupAlive(pgid)){try{process.kill(-pgid,'SIGTERM');}catch{}
    const t0=Date.now();while(groupAlive(pgid)&&Date.now()-t0<graceMs)await sleep(20);
    if(groupAlive(pgid)){try{process.kill(-pgid,'SIGKILL');}catch{}const t1=Date.now();while(groupAlive(pgid)&&Date.now()-t1<graceMs)await sleep(20);}}
  if(!groupAlive(pgid))LIVE_GROUPS.delete(pgid);
}

export function startUpstream({command,args=[],cwd,env,timeoutMs=10000,onNotification=null,umask=0o077}){
  // the child inherits the umask at spawn: a caller with a file-only umask (no directory search bit) would hand the upstream
  // directories it cannot enter, so the upstream gets a private but usable 077
  let child;const old=process.umask(umask);try{child=spawn(command,args,{cwd,env,stdio:['pipe','pipe','pipe'],detached:true,shell:false});}
  catch{throw new UpstreamError('MCP_UPSTREAM_SPAWN_FAILED');}
  finally{process.umask(old);}
  const pgid=Number.isInteger(child.pid)?child.pid:null;if(pgid)watchGroup(pgid);
  const pending=new Map();let nextId=1,buf='',closed=false,badLines=0,reaping=null;
  const failAll=(code)=>{for(const [,p] of pending){clearTimeout(p.t);p.reject(new UpstreamError(code));}pending.clear();};
  const reap=(graceMs)=>{if(!pgid)return Promise.resolve();if(!reaping)reaping=reapGroup(pgid,graceMs).finally(()=>{reaping=null;});return reaping;};
  // 'exit' (not 'close'): a grandchild that inherited stdout would keep the pipes open and delay 'close' for ever
  const exited=new Promise((res)=>{child.on('error',()=>{closed=true;failAll('MCP_UPSTREAM_SPAWN_FAILED');res({code:null,signal:null,error:true});});
    child.on('exit',(code,signal)=>{closed=true;failAll('MCP_UPSTREAM_EXITED');reap(500).catch(()=>{});res({code,signal});});});
  child.stdin.on('error',()=>{});child.stderr.on('data',()=>{});child.stdout.setEncoding('utf8');
  const send=(m)=>{if(closed)return false;try{child.stdin.write(JSON.stringify(m)+'\n');return true;}catch{return false;}};
  child.stdout.on('data',(d)=>{buf+=d;if(buf.length>MAX_LINE&&buf.indexOf('\n')<0){badLines++;buf='';kill();return;}
    let i;while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i).replace(/\r$/,'');buf=buf.slice(i+1);if(!line.trim())continue;
      let m;try{m=JSON.parse(line);}catch{badLines++;continue;}
      if(!m||typeof m!=='object'||m.jsonrpc!=='2.0'){badLines++;continue;}
      if(m.id!==undefined&&m.method===undefined){const p=pending.get(m.id);if(!p){badLines++;continue;}pending.delete(m.id);clearTimeout(p.t);p.resolve(m);continue;}
      if(typeof m.method==='string'&&m.id!==undefined){send({jsonrpc:'2.0',id:m.id,error:{code:-32601,message:'Method not supported by this client'}});continue;}
      if(typeof m.method==='string'){try{onNotification&&onNotification(m);}catch{}continue;}
      badLines++;}});
  const kill=(sig='SIGKILL')=>{try{process.kill(-child.pid,sig);}catch{try{child.kill(sig);}catch{}}};
  const c={pid:child.pid,stateless:false,protocol:null,exited,get closed(){return closed;},get badLines(){return badLines;},
    request(method,params,tmo=timeoutMs){
      if(closed)return Promise.reject(new UpstreamError('MCP_UPSTREAM_EXITED'));
      const id=nextId++;let p=params??{};if(c.stateless)p={...p,_meta:{...(p._meta??{}),[META_VERSION]:STATELESS_PROTOCOL}};
      return new Promise((resolve,reject)=>{const t=setTimeout(()=>{pending.delete(id);reject(new UpstreamError('MCP_UPSTREAM_TIMEOUT'));},tmo);
        pending.set(id,{resolve,reject,t});if(!send({jsonrpc:'2.0',id,method,params:p})){pending.delete(id);clearTimeout(t);reject(new UpstreamError('MCP_UPSTREAM_EXITED'));}});},
    notify(method,params){return send({jsonrpc:'2.0',method,...(params?{params}:{})});},
    /** end stdin and give the leader graceMs to exit, then SIGTERM and SIGKILL to the whole process group (grandchildren included) */
    async close(graceMs=1000){if(!closed){try{child.stdin.end();}catch{}
        await Promise.race([exited,sleep(graceMs)]);}
      await reap(graceMs);
      for(const s of [child.stdin,child.stdout,child.stderr])try{s.destroy();}catch{}
      await Promise.race([exited,sleep(graceMs)]);return exited;},
    kill};
  return c;
}
/** start + handshake. Throws UpstreamError (MCP_UPSTREAM_UNAVAILABLE / MCP_PROTOCOL_UNSUPPORTED) and leaves no process behind. */
export async function connectUpstream(spec,{env,timeoutMs=10000,protocol=DEFAULT_PROTOCOL,clientInfo={name:'immune-guard-mcp-gate',version:'1'},onNotification}={}){
  const c=startUpstream({command:spec.command,args:spec.args,cwd:spec.cwd,env,timeoutMs,onNotification});
  try{const m=await c.request('initialize',{protocolVersion:protocol,capabilities:{},clientInfo});
    if(m.error){if(m.error.code===-32601){c.stateless=true;c.protocol=STATELESS_PROTOCOL;return c;}throw new UpstreamError('MCP_UPSTREAM_UNAVAILABLE');}
    const v=m.result&&m.result.protocolVersion;if(!PROTOCOLS.includes(v))throw new UpstreamError('MCP_PROTOCOL_UNSUPPORTED');
    c.protocol=v;c.notify('notifications/initialized');return c;}
  catch(e){await c.close(200).catch(()=>{});throw e instanceof UpstreamError?(e.code==='MCP_PROTOCOL_UNSUPPORTED'?e:new UpstreamError('MCP_UPSTREAM_UNAVAILABLE')):new UpstreamError('MCP_UPSTREAM_UNAVAILABLE');}
}
/** every tool the upstream lists (follows nextCursor, at most 100 pages) */
export async function listTools(c){
  const tools=[];let cursor;for(let i=0;i<100;i++){const m=await c.request('tools/list',cursor?{cursor}:{});if(m.error)throw new UpstreamError('MCP_UPSTREAM_LIST_FAILED');
    const r=m.result;if(!r||!Array.isArray(r.tools))throw new UpstreamError('MCP_UPSTREAM_LIST_FAILED');tools.push(...r.tools);
    if(typeof r.nextCursor==='string'&&r.nextCursor)cursor=r.nextCursor;else return tools;}
  throw new UpstreamError('MCP_UPSTREAM_LIST_FAILED');
}
/** one tools/call; returns the whole JSON-RPC answer ({result} or {error}) */
export function callTool(c,name,args,meta,tmo){return c.request('tools/call',{name,arguments:args,...(meta?{_meta:meta}:{})},tmo);}
