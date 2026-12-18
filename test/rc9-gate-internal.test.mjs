// 0.3.0-rc9: the request loop answers a failure while handling a request with JSON-RPC -32603 (MCP_GATE_INTERNAL) instead of dropping it.
// The failure is caused from outside the product, with no test hook in the product code: the cards directory is made unwritable (mode 0500)
// so that writing a new approval card throws. Uses a tool that needs a card and is not a memory write. Everything under $TMPDIR; no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync,chmodSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');const MEM=join(ROOT,'test','fixtures','mcp-upstream-memory.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gi-'));const sessions=[];
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
const D=join(base,'ws');const PM=join(base,'pm-state');mkdirSync(PM);
const clientFile=join(base,'mcp.json');
writeFileSync(clientFile,JSON.stringify({mcpServers:{'personal-memory':{command:process.execPath,args:[MEM,'--state',PM]}}}));
const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:base});
const G=join(D,'mcp-gate');const gateFile=join(G,'gate.json');const CARDS=join(G,'cards');const LEDGER=join(G,'memory-ledger.jsonl');
const lines=(f)=>existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean):[];
const W3=['add_observations','create_entities','create_relations'],R3=['open_nodes','read_graph','search_nodes'],D3=['delete_entities','delete_observations','delete_relations'];
// write tools APPROVE; no "memory" entry, so no ledger row is involved in the card path
const CLASSES={...Object.fromEntries([...W3.map((t)=>['personal-memory/'+t,'APPROVE']),...R3.map((t)=>['personal-memory/'+t,'ALLOW']),...D3.map((t)=>['personal-memory/'+t,'DENY'])]),'*':'DENY'};
assert.equal(guard('mcp','wrap-config','--config',clientFile,'--dir',D,'--owner-key',KEY).status,0);
{const g=JSON.parse(readFileSync(gateFile,'utf8'));g.classes=CLASSES;writeFileSync(gateFile,JSON.stringify(g,null,2),{mode:0o600});}
assert.equal(guard('pin','mcp','--dir',D,'--json').status,0);

function session(server){const child=spawn(process.execPath,[GUARD,'mcp','serve','--dir',D,'--server',server],{env:ENV,stdio:['pipe','pipe','pipe']});
  const s={child,waits:new Map(),id:0};sessions.push(s);child.stdout.setEncoding('utf8');child.stderr.resume();
  let buf='';child.stdout.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);const w=s.waits.get(m.id);if(w){s.waits.delete(m.id);w(m);}}});
  s.exited=new Promise((r)=>child.on('exit',(c)=>r(c)));
  s.req=(method,params={},timeout=10000)=>new Promise((res)=>{const id=++s.id;const tm=setTimeout(()=>{s.waits.delete(id);res({timeout:true});},timeout);s.waits.set(id,(m)=>{clearTimeout(tm);res(m);});child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');});
  s.init=async()=>{await s.req('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');};
  s.close=async()=>{child.stdin.end();return s.exited;};return s;}
const MARK='internal-failure-marker-7f3a';
const args={entities:[{name:MARK,entityType:'note',observations:['x']}]};

test('MCP_GATE_INTERNAL: a failure while handling a call is answered with JSON-RPC -32603; the next ping is answered; nothing reaches the upstream; no argument text is left in the ledger or the cards',async()=>{
  if(process.getuid&&process.getuid()===0){console.log('skipped: running as root, a 0500 directory stays writable');return;}
  const s=session('personal-memory');await s.init();
  const up0=lines(join(PM,'args.log')).length;const cards0=existsSync(CARDS)?readdirSync(CARDS).length:0;
  const mode0=0o700;chmodSync(CARDS,0o500);
  let r;try{r=await s.req('tools/call',{name:'create_entities',arguments:args});}finally{chmodSync(CARDS,mode0);}
  assert.equal(r.timeout,undefined,'answered');assert.ok(r.error,'a JSON-RPC error: '+JSON.stringify(r).slice(0,300));
  assert.equal(r.error.code,-32603);assert.match(r.error.message,/^MCP_GATE_INTERNAL/);assert.equal(r.result,undefined);
  const p=await s.req('ping');assert.deepEqual(p.result,{},'ping after the failure');
  assert.equal(lines(join(PM,'args.log')).length,up0,'nothing reached the upstream');
  assert.equal(existsSync(CARDS)?readdirSync(CARDS).length:0,cards0,'no card written');
  if(existsSync(LEDGER))assert.ok(!readFileSync(LEDGER,'utf8').includes(MARK),'no argument text in the ledger');
  for(const f of readdirSync(CARDS))assert.ok(!readFileSync(join(CARDS,f),'utf8').includes(MARK));
  // the gate still works afterwards: with the directory writable again the same call gets its card
  const again=await s.req('tools/call',{name:'create_entities',arguments:args});
  assert.equal(again.result?.isError,true);assert.equal(again.result._meta['io.immune-guard/gate'].code,'MCP_APPROVAL_REQUIRED');
  assert.equal(lines(join(PM,'args.log')).length,up0);
  await s.close();
});

test.after(async()=>{try{chmodSync(CARDS,0o700);}catch{}for(const s of sessions){try{s.child.kill('SIGKILL');}catch{}}rmSync(base,{recursive:true,force:true});});
