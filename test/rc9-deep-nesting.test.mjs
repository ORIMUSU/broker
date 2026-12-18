// 0.3.0-rc9 (L-19): a deeply nested argument (5000 levels and more) made the generic MCP gate stop answering: the recursive canonical
// JSON overflowed the call stack, and the rejection was swallowed by the request chain's catch. Now canon is iterative, a memory write
// past the scan limits is always answered MCP_MEMORY_SCAN_INCOMPLETE (also with secret_scan "off"), and a failure while handling a
// request is answered with a JSON-RPC error. Requests are written as text, because JSON.stringify itself overflows at about 5000 levels.
// Everything under $TMPDIR; no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {canon as canonA} from '../src/canon.mjs';
import {canon as canonB} from '../src/mcp/canon.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');const MEM=join(ROOT,'test','fixtures','mcp-upstream-memory.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'l19-'));const sessions=[];
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
const D=join(base,'ws');const WM=join(base,'wm-state'),PM=join(base,'pm-state');for(const x of [WM,PM])mkdirSync(x);
const clientFile=join(base,'mcp.json');
writeFileSync(clientFile,JSON.stringify({mcpServers:{'work-memory':{command:process.execPath,args:[MEM,'--state',WM]},'personal-memory':{command:process.execPath,args:[MEM,'--state',PM]}}}));
const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:base});
const G=join(D,'mcp-gate');const gateFile=join(G,'gate.json');const LEDGER=join(G,'memory-ledger.jsonl');
const lines=(f)=>existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean):[];
const W3=['add_observations','create_entities','create_relations'],R3=['open_nodes','read_graph','search_nodes'],D3=['delete_entities','delete_observations','delete_relations'];
const cls=(srv,w)=>Object.fromEntries([...W3.map((t)=>[srv+'/'+t,w]),...R3.map((t)=>[srv+'/'+t,'ALLOW']),...D3.map((t)=>[srv+'/'+t,'DENY'])]);
const CLASSES={...cls('work-memory','ALLOW'),...cls('personal-memory','APPROVE'),'*':'DENY'};
const MEMORY={'work-memory':{write_tools:W3,read_tools:R3},'personal-memory':{write_tools:W3,read_tools:R3,banner:false,secret_scan:'off'}};
assert.equal(guard('mcp','wrap-config','--config',clientFile,'--dir',D,'--owner-key',KEY).status,0);
{const g=JSON.parse(readFileSync(gateFile,'utf8'));g.classes=CLASSES;g.memory=MEMORY;writeFileSync(gateFile,JSON.stringify(g,null,2),{mode:0o600});}
assert.equal(guard('pin','mcp','--dir',D,'--json').status,0);

function session(server){const child=spawn(process.execPath,[GUARD,'mcp','serve','--dir',D,'--server',server],{env:ENV,stdio:['pipe','pipe','pipe']});
  const s={child,waits:new Map(),id:0};sessions.push(s);child.stdout.setEncoding('utf8');child.stderr.resume();
  let buf='';child.stdout.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);const w=s.waits.get(m.id);if(w){s.waits.delete(m.id);w(m);}}});
  s.exited=new Promise((r)=>child.on('exit',(c)=>r(c)));
  // line: a request text with "ID" as the id placeholder; resolves {timeout:true} when no answer arrives in time
  s.raw=(line,timeout=10000)=>new Promise((res)=>{const id=++s.id;const tm=setTimeout(()=>{s.waits.delete(id);res({timeout:true});},timeout);s.waits.set(id,(m)=>{clearTimeout(tm);res(m);});child.stdin.write(line.replace('"ID"',String(id))+'\n');});
  s.init=async()=>{await s.raw('{"jsonrpc":"2.0","id":"ID","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}');child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');};
  s.close=async()=>{child.stdin.end();return s.exited;};return s;}
const codeOf=(m)=>m.result?.isError?m.result._meta?.['io.immune-guard/gate']?.code:m.error?String(m.error.message).split(':')[0]:null;
const nestText=(n,arr=false)=>arr?'['.repeat(n)+'1'+']'.repeat(n):'{"d":'.repeat(n)+'1'+'}'.repeat(n);
// args(1) > entities[](2) > entity{}(3) > extra: the nested value; total levels = 3 + n
const call=(tool,n,arr=false)=>'{"jsonrpc":"2.0","id":"ID","method":"tools/call","params":{"name":"'+tool+'","arguments":{"entities":[{"name":"deep","entityType":"note","observations":["deep note"],"extra":'+nestText(n,arr)+'}]}}}';
const ping='{"jsonrpc":"2.0","id":"ID","method":"ping"}';

test('canon (both copies) is iterative: 100000 levels are serialised, and the text equals the nested brackets',()=>{
  for(const c of [canonA,canonB]){
    const deep=JSON.parse(nestText(100000));assert.equal(c(deep),'{"d":'.repeat(100000)+'1'+'}'.repeat(100000));
    const arr=JSON.parse(nestText(100000,true));assert.equal(c(arr),'['.repeat(100000)+'1'+']'.repeat(100000));}
});

test('L-19: memory writes nested 5000 and 100000 levels (objects and arrays) are answered MCP_MEMORY_SCAN_INCOMPLETE without a timeout; the gate keeps answering; nothing reaches the upstream or the ledger text',async()=>{
  const s=session('work-memory');await s.init();const up0=lines(join(WM,'args.log')).length;
  for(const [n,arr] of [[5000,false],[100000,false],[5000,true],[100000,true]]){
    const t0=Date.now();const r=await s.raw(call('create_entities',n,arr),10000);
    assert.equal(r.timeout,undefined,'depth '+n+' answered');assert.equal(codeOf(r),'MCP_MEMORY_SCAN_INCOMPLETE','depth '+n);assert.ok(Date.now()-t0<8000);
    const p=await s.raw(ping,5000);assert.deepEqual(p.result,{},'ping after depth '+n);}
  assert.equal(lines(join(WM,'args.log')).length,up0,'nothing reached the upstream');
  const L=lines(LEDGER).map((l)=>JSON.parse(l));const ref=L.filter((x)=>x.code==='MCP_MEMORY_SCAN_INCOMPLETE');assert.equal(ref.length,4);
  assert.ok(ref.every((x)=>x.decision==='refused'&&x.args===undefined&&x.args_omitted==='scan_incomplete'&&x.flags.scan_incomplete==='depth'));
  assert.equal(guard('mcp','memory-ledger','--dir',D).status,0,'ledger chain still checks');
  await s.close();
});

test('L-19: the same holds for a memory server with secret_scan "off" (refused, not flagged and relayed), and the limit is still exact: 64 levels pass the scan, 65 do not',async()=>{
  const s=session('personal-memory');await s.init();const up0=lines(join(PM,'args.log')).length;
  for(const n of [5000,100000]){const r=await s.raw(call('create_entities',n),10000);assert.equal(r.timeout,undefined);assert.equal(codeOf(r),'MCP_MEMORY_SCAN_INCOMPLETE','off, depth '+n);}
  const r65=await s.raw(call('create_entities',62),10000);assert.equal(codeOf(r65),'MCP_MEMORY_SCAN_INCOMPLETE','65 levels');
  const r64=await s.raw(call('create_entities',61),10000);assert.equal(codeOf(r64),'MCP_APPROVAL_REQUIRED','64 levels: scanned completely, then the APPROVE card');
  assert.equal(lines(join(PM,'args.log')).length,up0);
  await s.close();
});

test('L-19: a deeply nested argument on a tool that is not a memory write (a read tool) is answered too, not left unanswered',async()=>{
  const s=session('work-memory');await s.init();
  for(const n of [5000,100000]){const line='{"jsonrpc":"2.0","id":"ID","method":"tools/call","params":{"name":"search_nodes","arguments":{"query":"x","extra":'+nestText(n)+'}}}';
    const r=await s.raw(line,10000);assert.equal(r.timeout,undefined,'depth '+n+' answered');assert.ok(r.result||r.error);
    const p=await s.raw(ping,5000);assert.deepEqual(p.result,{});}
  await s.close();
});

test.after(async()=>{for(const s of sessions){try{s.child.kill('SIGKILL');}catch{}}rmSync(base,{recursive:true,force:true});});
