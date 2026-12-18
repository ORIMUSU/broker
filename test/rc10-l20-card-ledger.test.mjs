// L-20 / L-26 (0.3.0-rc10.2): with a memory server configured, an approval card is written under a temporary name first, then renamed
// to its final name, and only then is the ledger's "card" row appended (with the card_id). So:
//  - the card cannot be written      -> no ledger row at all (no argument text), no card, no temporary file; -32603 MCP_GATE_INTERNAL
//  - the rename fails                -> no ledger row at all (no argument text), the temporary card is removed; -32603 MCP_GATE_INTERNAL
//  - the ledger cannot be appended   -> the card (final name) is removed; MCP_MEMORY_LEDGER_FAILED (as before), no card
//  - normal path                     -> the "card" row keeps the complete arguments (as every write row does) and the card exists
//  - a memory-write card without its ledger "card" row (the gate stopped between the rename and the append) is not shown, signed,
//    denied, reused or consumed
// rc10.1 (d0b096e) appended the "card" row before the rename, so a failed rename left that row with the complete arguments, followed by
// a "card_failed" row: the rename test fails there. rc9 and rc10 wrote the "card" row before the card.
// Failures are caused from outside (mode 0500 on the cards directory, 0400 on the ledger; for the rename, a test-only preload given to
// the gate process with node --require makes fs.renameSync fail in the cards directory), with no test hook in the product.
// Everything under $TMPDIR; no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync,chmodSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {readLedger} from '../src/mcp/memory-ops.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');const MEM=join(ROOT,'test','fixtures','mcp-upstream-memory.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'l20-'));const sessions=[];
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
const PRELOAD=join(base,'rename-fail.cjs');
writeFileSync(PRELOAD,[
  "// test only: fs.renameSync fails for files in the directory RC102_RENAME_FAIL_DIR",
  "const fs=require('node:fs');const {syncBuiltinESMExports}=require('node:module');const {dirname,resolve}=require('node:path');",
  "const target=process.env.RC102_RENAME_FAIL_DIR?resolve(process.env.RC102_RENAME_FAIL_DIR):null;const orig=fs.renameSync;",
  "fs.renameSync=function(a,b){if(target&&dirname(resolve(String(b)))===target){const e=new Error('EACCES: permission denied, rename');e.code='EACCES';throw e;}return orig.apply(this,arguments);};",
  "syncBuiltinESMExports();",""].join('\n'));
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
const D=join(base,'ws');const PM=join(base,'pm-state');mkdirSync(PM);
const clientFile=join(base,'mcp.json');
writeFileSync(clientFile,JSON.stringify({mcpServers:{'personal-memory':{command:process.execPath,args:[MEM,'--state',PM]}}}));
const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:base});
const G=join(D,'mcp-gate');const gateFile=join(G,'gate.json');const CARDS=join(G,'cards');const LEDGER=join(G,'memory-ledger.jsonl');
const lines=(f)=>existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean):[];
const W3=['add_observations','create_entities','create_relations'],R3=['open_nodes','read_graph','search_nodes'],D3=['delete_entities','delete_observations','delete_relations'];
const CLASSES={...Object.fromEntries([...W3.map((t)=>['personal-memory/'+t,'APPROVE']),...R3.map((t)=>['personal-memory/'+t,'ALLOW']),...D3.map((t)=>['personal-memory/'+t,'DENY'])]),'*':'DENY'};
const MEMORY={'personal-memory':{write_tools:W3,read_tools:R3}};
assert.equal(guard('mcp','wrap-config','--config',clientFile,'--dir',D,'--owner-key',KEY).status,0);
{const g=JSON.parse(readFileSync(gateFile,'utf8'));g.classes=CLASSES;g.memory=MEMORY;writeFileSync(gateFile,JSON.stringify(g,null,2),{mode:0o600});}
assert.equal(guard('pin','mcp','--dir',D,'--json').status,0);

function session(server,extraEnv={}){const child=spawn(process.execPath,[GUARD,'mcp','serve','--dir',D,'--server',server],{env:{...ENV,...extraEnv},stdio:['pipe','pipe','pipe']});
  const s={child,waits:new Map(),id:0};sessions.push(s);child.stdout.setEncoding('utf8');child.stderr.resume();
  let buf='';child.stdout.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);const w=s.waits.get(m.id);if(w){s.waits.delete(m.id);w(m);}}});
  s.exited=new Promise((r)=>child.on('exit',(c)=>r(c)));
  s.req=(method,params={},timeout=10000)=>new Promise((res)=>{const id=++s.id;const tm=setTimeout(()=>{s.waits.delete(id);res({timeout:true});},timeout);s.waits.set(id,(m)=>{clearTimeout(tm);res(m);});child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');});
  s.init=async()=>{await s.req('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');};
  s.close=async()=>{child.stdin.end();return s.exited;};return s;}
const argsOf=(mark)=>({entities:[{name:mark,entityType:'note',observations:['x']}]});
const rows=()=>{const r=readLedger(existsSync(LEDGER)?readFileSync(LEDGER,'utf8'):'');assert.equal(r.ok,true,'ledger chain intact');return r.rows;};
const cardFiles=()=>existsSync(CARDS)?readdirSync(CARDS).filter((n)=>/^[0-9a-f]{32}\.json$/.test(n)):[];
const tempFiles=()=>existsSync(CARDS)?readdirSync(CARDS).filter((n)=>!/^[0-9a-f]{32}\.(json|sig)$/.test(n)):[];
const asRoot=process.getuid&&process.getuid()===0;
let s;
test.before(async()=>{s=session('personal-memory');await s.init();});

test('L-20 normal path: the card row carries the complete arguments and the call\'s args_sha256, and the card exists under its final name with no temporary file left',async()=>{
  const A=argsOf('l20-normal-7d2a');const n0=rows().length;const c0=cardFiles().length;
  const r=await s.req('tools/call',{name:'create_entities',arguments:A});
  assert.equal(r.result?.isError,true);const m=r.result._meta['io.immune-guard/gate'];assert.equal(m.code,'MCP_APPROVAL_REQUIRED');
  const add=rows().slice(n0);assert.deepEqual(add.map((x)=>x.decision),['card']);
  const [c]=add;assert.deepEqual(c.args,A,'the card row keeps the complete arguments');assert.equal(c.args_omitted,undefined);
  assert.equal(c.args_sha256,m.args_sha256);assert.equal(c.tool,'create_entities');assert.equal(c.server,'personal-memory');
  assert.equal(c.card_id,m.card_id,'the card row names the card (since 0.3.0-rc10.2)');
  assert.ok(existsSync(join(CARDS,m.card_id+'.json')),'the card exists under its final name');
  assert.equal(cardFiles().length,c0+1);assert.deepEqual(tempFiles(),[],'no temporary file left');
});

test('L-20 card cannot be written: the ledger gains no row, so no argument text; no card and no temporary file; answered -32603 MCP_GATE_INTERNAL; nothing reaches the upstream',async()=>{
  if(asRoot){console.log('skipped: running as root, a 0500 directory stays writable');return;}
  const MARK='l20-cardfail-5c1e';const A=argsOf(MARK);
  const up0=lines(join(PM,'args.log')).length;const n0=rows().length;const c0=cardFiles().length;
  chmodSync(CARDS,0o500);
  let r;try{r=await s.req('tools/call',{name:'create_entities',arguments:A});}finally{chmodSync(CARDS,0o700);}
  assert.equal(r.timeout,undefined,'answered');assert.ok(r.error,'a JSON-RPC error: '+JSON.stringify(r).slice(0,300));
  assert.equal(r.error.code,-32603);assert.match(r.error.message,/^MCP_GATE_INTERNAL/);
  const add=rows().slice(n0);
  assert.deepEqual(add.map((x)=>x.decision),[],'no ledger row for a card that was not written, got: '+JSON.stringify(add.map((x)=>x.decision)));
  assert.ok(!readFileSync(LEDGER,'utf8').includes(MARK),'no argument text of this call in the ledger');
  assert.equal(cardFiles().length,c0,'no card written');assert.deepEqual(tempFiles(),[],'no temporary file left');
  assert.equal(lines(join(PM,'args.log')).length,up0,'nothing reached the upstream');
});

test('L-20 ledger cannot be appended: refused MCP_MEMORY_LEDGER_FAILED, the temporary card is removed, no card exists, nothing reaches the upstream',async()=>{
  if(asRoot){console.log('skipped: running as root, a 0400 file stays writable');return;}
  const A=argsOf('l20-ledgerfail-9b41');
  const up0=lines(join(PM,'args.log')).length;const n0=rows().length;const c0=cardFiles().length;
  chmodSync(LEDGER,0o400);
  let r;try{r=await s.req('tools/call',{name:'create_entities',arguments:A});}finally{chmodSync(LEDGER,0o600);}
  assert.equal(r.result?.isError,true,'a refusal: '+JSON.stringify(r).slice(0,300));assert.equal(r.result._meta['io.immune-guard/gate'].code,'MCP_MEMORY_LEDGER_FAILED');
  assert.equal(rows().length,n0,'no ledger row');
  assert.equal(cardFiles().length,c0,'no card');assert.deepEqual(tempFiles(),[],'no temporary file left');
  assert.equal(lines(join(PM,'args.log')).length,up0,'nothing reached the upstream');
});

test('L-26 rename fails: the ledger gains no row, so no argument text (no card row, no card_failed row); no card and no temporary file; answered -32603 MCP_GATE_INTERNAL; nothing reaches the upstream',async()=>{
  const MARK='l26-renamefail-3e8b';const A=argsOf(MARK);
  const s2=session('personal-memory',{NODE_OPTIONS:'--require '+PRELOAD,RC102_RENAME_FAIL_DIR:CARDS});await s2.init();
  try{
    const up0=lines(join(PM,'args.log')).length;const n0=rows().length;const c0=cardFiles().length;
    const r=await s2.req('tools/call',{name:'create_entities',arguments:A});
    assert.equal(r.timeout,undefined,'answered');assert.ok(r.error,'a JSON-RPC error: '+JSON.stringify(r).slice(0,300));
    assert.equal(r.error.code,-32603);assert.match(r.error.message,/^MCP_GATE_INTERNAL/);
    const add=rows().slice(n0);
    assert.deepEqual(add.map((x)=>x.decision),[],'no ledger row for a card whose rename failed, got: '+JSON.stringify(add.map((x)=>x.decision)));
    assert.ok(!readFileSync(LEDGER,'utf8').includes(MARK),'no argument text of this call in the ledger');
    assert.equal(cardFiles().length,c0,'no card');assert.deepEqual(tempFiles(),[],'no temporary file left');
    assert.equal(lines(join(PM,'args.log')).length,up0,'nothing reached the upstream');
  }finally{await s2.close();}
});

test('L-26 card without its ledger card row: guard mcp show, approve and deny refuse it (MCP_CARD_NOT_RECORDED), guard mcp cards lists it as unrecorded without its arguments, and the gate neither reuses nor consumes it',async()=>{
  const MARK='l26-unrecorded-6f0d';const A=argsOf(MARK);
  const r=await s.req('tools/call',{name:'create_entities',arguments:A});
  const m=r.result._meta['io.immune-guard/gate'];assert.equal(m.code,'MCP_APPROVAL_REQUIRED');const id=m.card_id;
  assert.equal(guard('mcp','show','--dir',D,'--card',id).status,0,'recorded: shown');
  const ledgerText=readFileSync(LEDGER,'utf8');
  // the state left when the gate stops between the rename and the append: the card exists under its final name, its ledger row does not
  writeFileSync(LEDGER,ledgerText.split('\n').filter((l)=>!(l.includes('"decision":"card"')&&l.includes(id))).join('\n'),{mode:0o600});
  try{
    const sh=guard('mcp','show','--dir',D,'--card',id);assert.notEqual(sh.status,0);assert.match(sh.stderr+sh.stdout,/MCP_CARD_NOT_RECORDED/);assert.ok(!(sh.stdout+sh.stderr).includes(MARK),'show does not print the arguments');
    const ap=guard('mcp','approve','--dir',D,'--card',id,'--key',KEY,'--yes');assert.notEqual(ap.status,0);assert.match(ap.stderr+ap.stdout,/MCP_CARD_NOT_RECORDED/);
    assert.ok(!existsSync(join(CARDS,id+'.sig')),'not signed');
    const dn=guard('mcp','deny','--dir',D,'--card',id,'--yes');assert.notEqual(dn.status,0);assert.match(dn.stderr+dn.stdout,/MCP_CARD_NOT_RECORDED/);
    const ls=guard('mcp','cards','--dir',D);assert.equal(ls.status,0);const line=ls.stdout.split('\n').find((l)=>l.startsWith(id));
    assert.ok(line&&line.includes('unrecorded'),'listed as unrecorded: '+ls.stdout.slice(0,400));assert.ok(!line.includes(MARK),'listed without its arguments');
    // the same call again: the unrecorded card is not reused as the pending card; a new card is issued
    const up0=lines(join(PM,'args.log')).length;
    const r2=await s.req('tools/call',{name:'create_entities',arguments:A});const m2=r2.result._meta['io.immune-guard/gate'];
    assert.equal(m2.code,'MCP_APPROVAL_REQUIRED');assert.notEqual(m2.card_id,id,'a new card, not the unrecorded one');
    assert.equal(lines(join(PM,'args.log')).length,up0,'nothing reached the upstream');
  }finally{writeFileSync(LEDGER,ledgerText,{mode:0o600});}
  // recorded again, the card can be signed; with its row removed once more, the signed card is not consumed
  assert.equal(guard('mcp','approve','--dir',D,'--card',id,'--key',KEY,'--yes').status,0,'recorded again: signed');
  const lt2=readFileSync(LEDGER,'utf8');writeFileSync(LEDGER,ledgerText.split('\n').filter((l)=>!(l.includes('"decision":"card"')&&l.includes(id))).join('\n'),{mode:0o600});
  try{
    const up0=lines(join(PM,'args.log')).length;
    const r3=await s.req('tools/call',{name:'create_entities',arguments:A});const m3=r3.result?._meta?.['io.immune-guard/gate'];
    assert.notEqual(m3?.code,undefined);assert.equal(r3.result?.isError,true,'not relayed: '+JSON.stringify(r3).slice(0,300));
    assert.equal(lines(join(PM,'args.log')).length,up0,'the signed but unrecorded card is not consumed; nothing reached the upstream');
    assert.ok(!existsSync(join(G,'spent',id)),'not spent');
  }finally{writeFileSync(LEDGER,lt2,{mode:0o600});}
  // recorded again, the signed card is consumed once (normal path unchanged)
  const up1=lines(join(PM,'args.log')).length;
  const r4=await s.req('tools/call',{name:'create_entities',arguments:A});
  assert.notEqual(r4.result?.isError,true,'relayed after approval: '+JSON.stringify(r4).slice(0,300));
  assert.equal(lines(join(PM,'args.log')).length,up1+1,'reached the upstream once');
});

test.after(async()=>{try{chmodSync(CARDS,0o700);}catch{}try{chmodSync(LEDGER,0o600);}catch{}for(const x of sessions){try{x.child.stdin.end();}catch{}try{x.child.kill('SIGKILL');}catch{}}rmSync(base,{recursive:true,force:true});});
