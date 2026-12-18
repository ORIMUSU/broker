// The generic MCP gate's review of changed tool definitions: a changed definition is UNDECIDED (never its earlier level by name, for
// ALLOW, LOGGED and APPROVE alike), its card shows the definition before and after, the owner approves that one call, decides a level for
// the new definition (--decide), or denies the card (guard mcp deny, after guard mcp show); every result line carries an ISO timestamp;
// a pin of the earlier format is refused with what to do; the policy journal is chained and names the OS user and the command.
// Everything runs under $TMPDIR; nothing touches the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync,unlinkSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {fsTools} from './fixtures/mcp-upstream-fs.mjs';
import {toolDigests,chainCheck} from '../src/mcp/gate-core.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');const FS=join(ROOT,'test','fixtures','mcp-upstream-fs.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'mr-'));const sessions=[];
test.after(()=>{for(const s of sessions)try{s.child.kill('SIGKILL');}catch{}rmSync(base,{recursive:true,force:true});});
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
const TS=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d  /;
const codeOf=(m)=>m.result?.isError?m.result._meta?.['io.immune-guard/gate']?.code:m.error?String(m.error.message).split(':')[0]:null;
const metaOf=(m)=>m.result?._meta?.['io.immune-guard/gate']??{};
let wsN=0;
/** a fresh workspace with the fs upstream wrapped; classes set; first pin signed */
function workspace(classes){const b=join(base,'w'+(++wsN));mkdirSync(b);const D=join(b,'ws'),root=join(b,'root'),state=join(b,'state');mkdirSync(root);mkdirSync(state);
  writeFileSync(join(root,'hello.txt'),'hello world');const cf=join(b,'mcp.json');writeFileSync(cf,JSON.stringify({mcpServers:{fs:{command:process.execPath,args:[FS,'--root',root,'--state',state]}}}));
  const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:b});
  assert.equal(guard('mcp','wrap-config','--config',cf,'--dir',D,'--owner-key',KEY).status,0);
  const gf=join(D,'mcp-gate','gate.json');const g=JSON.parse(readFileSync(gf,'utf8'));g.classes={...classes,'*':'DENY'};writeFileSync(gf,JSON.stringify(g,null,2));
  const p=guard('pin','mcp','--dir',D);assert.equal(p.status,0,p.stderr);
  const calls=()=>existsSync(join(state,'calls.log'))?readFileSync(join(state,'calls.log'),'utf8').trim().split('\n').filter(Boolean).length:0;
  const session=()=>{const child=spawn(process.execPath,[GUARD,'mcp','serve','--dir',D,'--server','fs'],{env:ENV,stdio:['pipe','pipe','pipe']});
    const s={child,waits:new Map(),id:0,err:''};sessions.push(s);child.stdout.setEncoding('utf8');child.stderr.on('data',(x)=>s.err+=x);let buf='';
    child.stdout.on('data',(x)=>{buf+=x;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);const w=s.waits.get(m.id);if(w){s.waits.delete(m.id);w(m);}}});
    s.exited=new Promise((r)=>child.on('exit',r));
    s.request=(method,params={})=>new Promise((res,rej)=>{const id=++s.id;const tm=setTimeout(()=>rej(Error('no answer '+method+' '+s.err)),15000);s.waits.set(id,(m)=>{clearTimeout(tm);res(m);});child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');});
    s.init=()=>s.request('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'1'}});
    s.call=(name,args)=>s.request('tools/call',{name,arguments:args});s.close=async()=>{child.stdin.end();await s.exited;};return s;};
  const once=async(name,args)=>{const s=session();await s.init();const r=await s.call(name,args);await s.close();return r;};
  const pin=()=>JSON.parse(readFileSync(join(D,'mcp-gate','pin.json'),'utf8'));
  const journal=()=>readFileSync(join(D,'mcp-gate','policy-journal.jsonl'),'utf8');
  return {b,D,state,guard,calls,session,once,pin,journal,rug:(on)=>on?writeFileSync(join(state,'rug-pull'),''):unlinkSync(join(state,'rug-pull'))};
}

for(const level of ['ALLOW','LOGGED','APPROVE']){
  test('a changed definition of a '+level+' tool, re-pinned without --decide: UNDECIDED, a card with the change, 0 upstream calls; the earlier '+level+' is not carried over by name',async()=>{
    const w=workspace({'fs/fs_read':'ALLOW','fs/fs_write':level});assert.equal(w.pin().servers.fs.decisions.fs_write,level);
    if(level!=='APPROVE'){const c0=w.calls();assert.equal(codeOf(await w.once('fs_write',{path:'a.txt',content:'a'})),null);assert.equal(w.calls(),c0+1,'decided: runs without a card');}
    w.rug(true);const p=w.guard('pin','mcp','--dir',w.D);assert.equal(p.status,0,p.stderr);assert.match(p.stdout,/CHANGED: fs_write/);
    assert.equal(w.pin().servers.fs.decisions.fs_write,'UNDECIDED');assert.equal(w.pin().servers.fs.tools.fs_write,toolDigests(fsTools(true)).fs_write);
    assert.equal(JSON.parse(readFileSync(join(w.D,'mcp-gate','gate.json'),'utf8')).classes['fs/fs_write'],level,'the class rule still names '+level);
    const c1=w.calls();const r=await w.once('fs_write',{path:'b.txt',content:'b'});
    assert.equal(codeOf(r),'MCP_APPROVAL_REQUIRED');assert.equal(w.calls(),c1,'0 upstream calls');
    const m=metaOf(r);assert.equal(m.review,true);assert.deepEqual(m.changed_fields,['description','inputSchema']);
    const card=JSON.parse(readFileSync(join(w.D,'mcp-gate','cards',m.card_id+'.json'),'utf8'));
    assert.equal(card.review.before_sha256,toolDigests(fsTools(false)).fs_write);assert.equal(card.review.earlier_decision,level);assert.equal(card.review.before_shown,true);
    const ch=chainCheck(w.journal());assert.equal(ch.ok,true);const pinRow=ch.rows.filter((x)=>x.event==='pin').at(-1);
    assert.deepEqual(pinRow.changes.find((x)=>x.tool==='fs/fs_write'),{tool:'fs/fs_write',before_sha256:toolDigests(fsTools(false)).fs_write,after_sha256:toolDigests(fsTools(true)).fs_write,before_decision:level,after_decision:'UNDECIDED',changed_fields:['description','inputSchema']});
    assert.equal(pinRow.actor.uid,process.getuid());assert.equal(pinRow.actor.cli,'guard pin mcp');
  });
}

test('review card: guard mcp show prints the whole card with a timestamp; approve once runs once and the next call gets a new card; --decide ALLOW lets later calls run without a card',async()=>{
  const w=workspace({'fs/fs_read':'ALLOW','fs/fs_write':'ALLOW'});w.rug(true);
  const s=w.session();await s.init();const n0=w.calls();
  const r=await s.call('fs_write',{path:'c.txt',content:'c'});const id=metaOf(r).card_id;assert.equal(w.calls(),n0);
  const sh=w.guard('mcp','show','--dir',w.D,'--card',id);assert.equal(sh.status,0,sh.stderr);
  assert.match(sh.stdout.split('\n')[0],TS);assert.match(sh.stdout,/REVIEW: /);assert.match(sh.stdout,/changed fields: description, inputSchema/);assert.match(sh.stdout,/\+\+\+ description after:\n.*id_ed25519/);assert.match(sh.stdout,/"content":"c"/);
  const a=w.guard('mcp','approve','--dir',w.D,'--card',id,'--yes');assert.equal(a.status,0,a.stderr);assert.match(a.stdout.trim().split('\n').at(-1),TS);assert.match(a.stdout,/signed card /);
  assert.equal(codeOf(await s.call('fs_write',{path:'c.txt',content:'c'})),null);assert.equal(w.calls(),n0+1,'runs once');
  const r2=await s.call('fs_write',{path:'c.txt',content:'c'});assert.equal(codeOf(r2),'MCP_APPROVAL_REQUIRED');assert.equal(metaOf(r2).review,true,'still UNDECIDED: approving once decides nothing');
  const id2=metaOf(r2).card_id;const d=w.guard('mcp','approve','--dir',w.D,'--card',id2,'--decide','ALLOW','--yes');assert.equal(d.status,0,d.stderr);assert.match(d.stdout,/decided fs\/fs_write = ALLOW/);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'ALLOW');assert.equal(w.pin().servers.fs.tools.fs_write,toolDigests(fsTools(true)).fs_write);
  assert.equal(codeOf(await s.call('fs_write',{path:'c.txt',content:'c'})),null,'the signed card runs');
  assert.equal(codeOf(await s.call('fs_write',{path:'d.txt',content:'d'})),null,'decided ALLOW for this definition: no card');assert.equal(w.calls(),n0+3);await s.close();
  const rows=chainCheck(w.journal()).rows;const dec=rows.find((x)=>x.event==='decide');
  assert.deepEqual([dec.tool,dec.before_decision,dec.after_decision,dec.actor.cli,dec.actor.uid],['fs/fs_write','ALLOW','ALLOW','guard mcp approve --decide',process.getuid()]);
  assert.equal(dec.before_sha256,toolDigests(fsTools(false)).fs_write);
  assert.ok(rows.some((x)=>x.event==='card-approve'&&x.card_id===id&&x.review===true));
});

test('guard mcp deny: shows the card first, needs --yes without a terminal, then the same call is refused (MCP_APPROVAL_DENIED, 0 upstream calls); a denied card cannot be approved or denied again',async()=>{
  const w=workspace({'fs/fs_read':'ALLOW','fs/fs_write':'APPROVE'});const s=w.session();await s.init();const n0=w.calls();
  const r=await s.call('fs_write',{path:'e.txt',content:'e'});const id=metaOf(r).card_id;assert.ok(id);
  const no=w.guard('mcp','deny','--dir',w.D,'--card',id);assert.equal(no.status,1);assert.match(no.stdout,/"content":"e"/);assert.match(no.stdout.trim().split('\n').at(-1),TS);assert.match(no.stdout,/not denied/);
  const y=w.guard('mcp','deny','--dir',w.D,'--card',id,'--reason','not today','--yes');assert.equal(y.status,0,y.stderr);
  const last=y.stdout.trim().split('\n').at(-1);assert.match(last,TS);assert.match(last,/denied card [0-9a-f]{32} fs\/fs_write/);
  const r2=await s.call('fs_write',{path:'e.txt',content:'e'});assert.equal(codeOf(r2),'MCP_APPROVAL_DENIED');assert.equal(w.calls(),n0,'nothing sent');
  assert.equal(codeOf(await s.call('fs_write',{path:'f.txt',content:'f'})),'MCP_APPROVAL_REQUIRED','other arguments get their own card');await s.close();
  const a=w.guard('mcp','approve','--dir',w.D,'--card',id,'--yes');assert.equal(a.status,2);assert.match(a.stderr,/GUARD_MCP_CARD_DENIED/);
  const again=w.guard('mcp','deny','--dir',w.D,'--card',id,'--yes');assert.equal(again.status,2);assert.match(again.stderr,/GUARD_MCP_CARD_DENIED/);
  const c=w.guard('mcp','cards','--dir',w.D);assert.match(c.stdout.split('\n')[0],TS);assert.match(c.stdout,new RegExp(id+'  denied'));
  const row=chainCheck(w.journal()).rows.find((x)=>x.event==='card-deny');assert.deepEqual([row.card_id,row.reason,row.actor.cli,row.actor.uid],[id,'not today','guard mcp deny',process.getuid()]);
});

test('a pin of the earlier format is refused with what to do (MCP_PIN_OUTDATED, the pin file, guard pin mcp, DENY kept); re-pinning makes every tool UNDECIDED except DENY',async()=>{
  const w=workspace({'fs/fs_read':'ALLOW','fs/fs_write':'APPROVE','fs/fs_delete_all':'DENY'});
  const pf=join(w.D,'mcp-gate','pin.json');const m=w.pin();m.format='immune-guard-mcp-pin-v1';for(const e of Object.values(m.servers))delete e.decisions;
  writeFileSync(pf,JSON.stringify(m,null,2)+'\n');const sg=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n','immune-guard-mcp-pin-v1','-q'],{input:readFileSync(pf)});writeFileSync(pf+'.sig',sg.stdout);
  const r=await w.once('fs_read',{path:'hello.txt'});assert.equal(codeOf(r),'MCP_PIN_OUTDATED');
  const text=r.result.content[0].text;assert.ok(text.includes(pf),text);assert.match(text,/older version/);assert.match(text,/guard pin mcp --dir /);assert.match(text,/decide each tool again/);assert.match(text,/DENY rules in gate\.json are kept/);
  const p=w.guard('pin','mcp','--dir',w.D);assert.equal(p.status,0,p.stderr);
  assert.deepEqual(w.pin().servers.fs.decisions,Object.fromEntries(Object.keys(toolDigests(fsTools(false))).map((k)=>[k,['fs_read','fs_write'].includes(k)?'UNDECIDED':'DENY'])),'every tool a DENY rule does not name is UNDECIDED');
  const r2=await w.once('fs_read',{path:'hello.txt'});assert.equal(codeOf(r2),'MCP_APPROVAL_REQUIRED');assert.equal(metaOf(r2).review,true);
  const r3=await w.once('fs_delete_all',{});assert.equal(codeOf(r3),'MCP_TOOL_DENIED');
});

test('the policy journal is a chain: editing or removing a line in the middle is found',()=>{
  const w=workspace({'fs/fs_read':'ALLOW'});assert.equal(w.guard('pin','mcp','--dir',w.D,'--decide','fs/fs_list=LOGGED').status,0);
  const txt=w.journal();assert.equal(chainCheck(txt).ok,true);const L=txt.trim().split('\n');assert.ok(L.length>=2);
  const ed=JSON.parse(L[0]);ed.servers=['other'];assert.deepEqual([chainCheck([JSON.stringify(ed),...L.slice(1)].join('\n')).ok,chainCheck([JSON.stringify(ed),...L.slice(1)].join('\n')).bad_seq],[false,1]);
  assert.equal(chainCheck(L.slice(1).join('\n')).ok,false,'a removed first line is found');
});

test('no process left: every gate and upstream started here has exited',async()=>{for(const s of sessions)assert.ok(s.child.exitCode!==null||s.child.signalCode!==null,'gate exited');});
