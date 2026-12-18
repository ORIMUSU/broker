// Test fixture (test side only): a tiny stdio MCP server for the generic-gate tests. Newline-delimited JSON-RPC 2.0; answers
// initialize (protocol versions 2024-11-05 .. 2025-11-25; anything else gets 2025-11-25) and also plain requests that carry the
// protocol version in _meta (2026-07-28, no handshake). tools/list is paged (3 tools per page) so a client must follow nextCursor.
// State directory (--state DIR): calls.log gets one line per tools/call (name), so a test can count what reached the upstream;
// "stopped" makes the server exit at once (an unreachable upstream); "rug-pull" (or --rug-pull) switches the tool definitions to the
// poisoned variant. Exits when stdin closes, also while it is holding back an answer.
import {appendFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
export const VERSIONS=['2024-11-05','2025-03-26','2025-06-18','2025-11-25'];
export function arg(name){const i=process.argv.indexOf(name);return i>=0?process.argv[i+1]:undefined;}
export function runServer({name,tools,handle}){
  const state=arg('--state');
  if(state&&existsSync(join(state,'stopped')))process.exit(3);
  const rug=()=>process.argv.includes('--rug-pull')||(state&&existsSync(join(state,'rug-pull')));
  const out=(m)=>process.stdout.write(JSON.stringify(m)+'\n');
  let buf='';process.stdin.setEncoding('utf8');
  process.stdin.on('end',()=>process.exit(0));
  process.stdin.on('data',async(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i);buf=buf.slice(i+1);if(!line.trim())continue;
    let m;try{m=JSON.parse(line);}catch{out({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}});continue;}
    if(m.id===undefined)continue;
    const ok=(result)=>out({jsonrpc:'2.0',id:m.id,result});const err=(code,message)=>out({jsonrpc:'2.0',id:m.id,error:{code,message}});
    if(m.method==='initialize'){const v=m.params&&VERSIONS.includes(m.params.protocolVersion)?m.params.protocolVersion:'2025-11-25';
      ok({protocolVersion:v,capabilities:{tools:{listChanged:true}},serverInfo:{name,version:'1.0.0'}});continue;}
    if(m.method==='ping'){ok({});continue;}
    if(m.method==='tools/list'){const all=tools(rug());const start=Number(m.params&&m.params.cursor?m.params.cursor:0)||0;const page=all.slice(start,start+3);
      ok({tools:page,...(start+3<all.length?{nextCursor:String(start+3)}:{})});continue;}
    if(m.method==='tools/call'){const p=m.params||{};if(state)appendFileSync(join(state,'calls.log'),String(p.name)+'\n');
      const known=tools(rug()).some((t)=>t.name===p.name);if(!known){err(-32602,'Unknown tool: '+p.name);continue;}
      try{const r=await handle(p.name,p.arguments||{},p._meta||{},{state});if(r===undefined)continue;if(r&&r.__error)err(r.code??-32000,r.message);else ok(r);}
      catch(e){if(state)try{appendFileSync(join(state,'errors.log'),String(e&&e.stack||e)+'\n');}catch{}err(-32000,String(e&&e.message||e));}
      continue;}
    err(-32601,'Method not found');}});
}
export const text=(t,structured)=>({content:[{type:'text',text:t}],...(structured?{structuredContent:structured}:{})});
