// The guard command (bin/guard.mjs): help / version, init (no hand-edited file) -> doctor -> try -> anchor verify, the light-profile
// boundary notice in init / doctor / up, up / down leaving no process, doctor catching an edited charter, and the strict profile's
// printed (never executed) root steps; the client snippet started as written; guard try run twice; a failed init leaves nothing behind. Every workspace lives under TMPDIR (= .tmp-run); no network, no sudo.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,existsSync,statSync,chmodSync,mkdirSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync,spawn} from 'node:child_process';
import {ROOT} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gcli-'));chmodSync(base,0o700);
const started=[];
test.after(()=>{for(const p of started){try{const a=readFileSync('/proc/'+p+'/cmdline','utf8');if(a.includes(base))process.kill(p,'SIGKILL');}catch{}}rmSync(base,{recursive:true,force:true});});
const guardEnv=(env,...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env});return {rc:r.status,out:r.stdout,err:r.stderr};};
const guard=(...a)=>guardEnv({...process.env,TMPDIR:base},...a);
const BOUNDARY='does NOT isolate credentials';
const alive=(pid)=>{try{const s=readFileSync('/proc/'+pid+'/stat','utf8');return s.slice(s.lastIndexOf(')')+2,s.lastIndexOf(')')+3)!=='Z';}catch{return false;}};

test('guard --help / --version / no command / unknown command',()=>{
  const h=guard('--help');assert.equal(h.rc,0);for(const s of ['guard init','guard doctor','guard try','guard up','guard down','guard anchor verify'])assert.ok(h.out.includes(s),s);
  const pkg=JSON.parse(readFileSync(join(ROOT,'package.json'),'utf8'));assert.equal(guard('--version').out.trim(),'guard '+pkg.version);
  assert.equal(guard().rc,2);const u=guard('frobnicate');assert.equal(u.rc,2);assert.match(u.err,/GUARD_USAGE/);assert.match(u.err,/Next step:/);
  assert.equal(pkg.bin.guard,'bin/guard.mjs');assert.ok(statSync(join(ROOT,'bin','guard.mjs')).mode&0o100,'executable');
});
test('first run: guard init (nothing to edit) -> guard try (card, owner signature, push, journal) -> guard doctor -> guard anchor verify',()=>{
  const d=join(base,'ws1');const i=guard('init','--dir',d,'--client','cursor');assert.equal(i.rc,0,i.err);
  assert.ok(i.out.includes(BOUNDARY),'init states the light-profile boundary');assert.ok(i.out.includes('Docker Desktop on macOS is not an isolation boundary'));
  for(const f of ['guard.json','owner/owner_ed25519','owner/allowed_signers','broker/guard-broker.json','broker/evidence-hmac.key','charter/MANIFEST.sig','mcp/guard-mcp.json','client/cursor-mcp.json','sandbox/remote.git/HEAD'])
    assert.ok(existsSync(join(d,f)),f);
  assert.equal(statSync(d).mode&0o777,0o700);assert.equal(statSync(join(d,'broker','evidence-hmac.key')).mode&0o777,0o600);
  const cj=JSON.parse(readFileSync(join(d,'client','cursor-mcp.json'),'utf8'));assert.deepEqual(cj.mcpServers['orimusu-broker'].args,[join(ROOT,'bin','guard-mcp.mjs'),join(d,'mcp','guard-mcp.json')]);
  // no terminal and no --yes: nothing is signed or pushed
  const t0=guard('try','--dir',d);assert.equal(t0.rc,1,t0.out+t0.err);assert.ok(t0.out.includes('no terminal to ask on: nothing signed or pushed'),t0.out);assert.ok(t0.out.includes('--yes'));
  for(const s of ['owner signed the card','EXECUTED'])assert.ok(!t0.out.includes(s),s);
  const t=guard('try','--dir',d,'--yes');assert.equal(t.rc,0,t.out+t.err);
  for(const s of ['no owner signature -> card (nothing pushed)','Push 2 commits to refs/heads/main (fast-forward)','owner signed the card','EXECUTED','IFC_PROOF_REUSED','GIT_FORCE_REFUSED','journal check: OK'])assert.ok(t.out.includes(s),s);
  const doc=guard('doctor','--dir',d,'--json');assert.equal(doc.rc,0,doc.out);const o=JSON.parse(doc.out);assert.equal(o.ok,true);assert.equal(o.profile,'light');
  const by=Object.fromEntries(o.checks.map((c)=>[c.name,c]));
  for(const n of ['charter','tool table pin','install pin','journal and anchor','evidence key','Broker config'])assert.equal(by[n].st,'PASS',n+' '+by[n].msg);
  assert.equal(by.isolation.st,'WARN');assert.match(by.isolation.msg,/NOT isolated/);
  const dt=guard('doctor','--dir',d);assert.ok(dt.out.includes(BOUNDARY),'doctor states the boundary');assert.ok(!dt.out.includes(readFileSync(join(d,'owner','owner_ed25519'),'utf8').split('\n')[1]),'no key material');
  const a=guard('anchor','verify','--dir',d);assert.equal(a.rc,0,a.out+a.err);assert.match(a.out,/^OK /);
  assert.equal(guard('init','--dir',d).rc,2,'an existing workspace is never overwritten');
});
test('guard doctor fails on an edited charter and on a missing workspace',()=>{
  const d=join(base,'ws2');assert.equal(guard('init','--dir',d).rc,0);
  const f=join(d,'charter','tasks','local.json');writeFileSync(f,readFileSync(f,'utf8').replace('Local workspace charter','Something else'));
  const o=JSON.parse(guard('doctor','--dir',d,'--json').out);assert.equal(o.ok,false);assert.equal(o.checks.find((c)=>c.name==='charter').st,'FAIL');
  const m=guard('doctor','--dir',join(base,'nope'),'--json');assert.equal(m.rc,1);assert.equal(JSON.parse(m.out).checks.find((c)=>c.name==='workspace').msg,'GUARD_NOT_INITIALISED');
});
test('guard up / guard down: the Broker starts with the boundary banner, its pid stays in the workspace, guard down stops exactly it; nothing is left running',()=>{
  const d=join(base,'ws3');assert.equal(guard('init','--dir',d).rc,0);
  const u=guard('up','--dir',d);assert.equal(u.rc,0,u.err);assert.match(u.err,/GUARD_WARNING: light profile/);assert.ok(u.out.includes(BOUNDARY));
  const pid=Number(readFileSync(join(d,'run','broker.pid'),'utf8'));started.push(pid);assert.ok(alive(pid));
  assert.equal(guard('up','--dir',d).rc,2,'a second up is refused');assert.ok(alive(pid));
  const doc=JSON.parse(guard('doctor','--dir',d,'--json').out);assert.match(doc.checks.find((c)=>c.name==='Broker').msg,/running \(pid /);
  const dn=guard('down','--dir',d);assert.equal(dn.rc,0,dn.err);assert.ok(!alive(pid),'stopped');assert.ok(!existsSync(join(d,'run','broker.pid')));
  assert.match(guard('down','--dir',d).out,/not running/);
});
test('strict profile: needs --broker-user; prints the root steps without running them; doctor reports the posture',()=>{
  assert.equal(guard('init','--dir',join(base,'ws4'),'--profile','strict').rc,2);
  const d=join(base,'ws5');const i=guard('init','--dir',d,'--profile','strict','--broker-user','guardbroker','--client','claude');assert.equal(i.rc,0,i.err);
  assert.match(i.out,/printed, not executed/);assert.match(i.out,/useradd --system/);assert.ok(readFileSync(join(d,'client','claude-code.txt'),'utf8').startsWith('# Claude Code'));
  const o=JSON.parse(guard('doctor','--dir',d,'--json').out);assert.equal(o.profile,'strict');assert.equal(o.checks.find((c)=>c.name==='isolation').st,'WARN');
});

// the client snippet that guard init writes starts guard-mcp exactly as written (command, args, env) and answers initialize and
// tools/list; the light profile's boundary warning is on stderr; end of input closes it cleanly (exit 0)
function mcpSession(command,args,env,msgs,ms=20000){return new Promise((res,rej)=>{
  const ch=spawn(command,args,{env,stdio:['pipe','pipe','pipe']});let out='',err='';const got=[];
  const t=setTimeout(()=>{try{ch.kill('SIGKILL');}catch{}rej(Error('guard-mcp timed out: '+err));},ms);
  ch.stdout.setEncoding('utf8');ch.stderr.setEncoding('utf8');ch.stderr.on('data',(d)=>err+=d);
  const next=()=>{const m=msgs.shift();if(m===undefined){ch.stdin.end();return;}ch.stdin.write(JSON.stringify(m)+'\n');if(m.id===undefined)next();};
  ch.stdout.on('data',(d)=>{out+=d;let i;while((i=out.indexOf('\n'))>=0){const l=out.slice(0,i);out=out.slice(i+1);if(l.trim()){got.push(JSON.parse(l));next();}}});
  ch.on('error',(e)=>{clearTimeout(t);rej(e);});ch.on('exit',(code,signal)=>{clearTimeout(t);res({code,signal,got,err});});
  next();});}
test('the client snippet from guard init starts guard-mcp as written (light profile): initialize and tools/list answer, the boundary warning is shown, clean exit',async()=>{
  const d=join(base,'ws6');assert.equal(guard('init','--dir',d,'--client','generic').rc,0);
  const snip=JSON.parse(readFileSync(join(d,'client','mcp-client.json'),'utf8')).mcpServers['orimusu-broker'];
  assert.equal(snip.command,process.execPath);assert.deepEqual(snip.args,[join(ROOT,'bin','guard-mcp.mjs'),join(d,'mcp','guard-mcp.json')]);
  const doc=JSON.parse(guard('doctor','--dir',d,'--json').out);assert.equal(doc.checks.find((c)=>c.name==='MCP shell config').st,'PASS');
  const u=guard('up','--dir',d);assert.equal(u.rc,0,u.err);const pid=Number(readFileSync(join(d,'run','broker.pid'),'utf8'));started.push(pid);
  try{
    const env={...process.env,...(snip.env??{})};delete env.IMMUNE_MCP_HINTS;
    const s=await mcpSession(snip.command,snip.args,env,[
      {jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'snippet-test',version:'1'}}},
      {jsonrpc:'2.0',method:'notifications/initialized'},
      {jsonrpc:'2.0',id:2,method:'tools/list',params:{}}]);
    assert.equal(s.code,0,'clean exit; stderr: '+s.err);assert.equal(s.signal,null);
    const init=s.got.find((m)=>m.id===1),list=s.got.find((m)=>m.id===2);
    assert.ok(init&&init.result&&init.result.serverInfo,'initialize answered: '+JSON.stringify(s.got));
    assert.ok(list&&list.result&&Array.isArray(list.result.tools),'tools/list answered: '+JSON.stringify(s.got));
    const names=list.result.tools.map((x)=>x.name);assert.ok(names.includes('git_push_commits'),names.join(','));
    assert.match(s.err,/GUARD_WARNING: profile "light"/,'the light boundary is stated');assert.match(s.err,/GUARD_WARNING: signer mode "local"/);
    for(const l of s.err.split('\n').filter(Boolean))assert.ok(l.startsWith('GUARD_WARNING:'),'no start-up error: '+l);
  }finally{const dn=guard('down','--dir',d);assert.equal(dn.rc,0,dn.err);}
  assert.ok(!alive(pid),'Broker stopped');
});
test('without the Broker running the snippet refuses with one code and a next step (nothing half-started)',async()=>{
  const d=join(base,'ws7');assert.equal(guard('init','--dir',d).rc,0);
  const snip=JSON.parse(readFileSync(join(d,'client','mcp-client.json'),'utf8')).mcpServers['orimusu-broker'];
  const s=await mcpSession(snip.command,snip.args,{...process.env,IMMUNE_MCP_HINTS:'1'},[]);
  assert.equal(s.code,2);assert.equal(s.got.length,0);assert.match(s.err,/^STARTUP_GUARD_FAILED|^PROD_HOST_SOCKET_BAD|\nSTARTUP_GUARD_FAILED|\nPROD_HOST_SOCKET_BAD/);
  assert.match(s.err,/GUARD_HINT: the Broker may not be running.*guard up --dir/,'the next step names guard up');
  const s2=await mcpSession(snip.command,snip.args,{...process.env,IMMUNE_MCP_HINTS:'0'},[]);assert.equal(s2.code,2);assert.match(s2.err,/^(STARTUP_GUARD_FAILED|PROD_HOST_SOCKET_BAD)\nGUARD_HINT: .*guard up --dir/,'also without the human hints: the code line first, then the hint');
});
test('guard try twice in a row on one workspace: both runs push, the journal grows and stays valid; doctor and anchor verify pass',()=>{
  const d=join(base,'ws8');assert.equal(guard('init','--dir',d).rc,0);
  const jf=join(d,'try-run','actuator-journal.jsonl');const lines=()=>readFileSync(jf,'utf8').split('\n').filter(Boolean).length;
  const t1=guard('try','--dir',d,'--yes');assert.equal(t1.rc,0,t1.out+t1.err);const n1=lines();assert.ok(n1>0);
  const head1=spawnSync('/usr/bin/git',['--git-dir='+join(d,'sandbox','remote.git'),'rev-parse','refs/heads/main'],{encoding:'utf8'}).stdout.trim();
  const t2=guard('try','--dir',d,'--yes');assert.equal(t2.rc,0,t2.out+t2.err);assert.ok(t2.out.includes('EXECUTED'));assert.ok(t2.out.includes('journal check: OK'));
  const n2=lines();assert.ok(n2>n1,'the journal grew: '+n1+' -> '+n2);
  const head2=spawnSync('/usr/bin/git',['--git-dir='+join(d,'sandbox','remote.git'),'rev-parse','refs/heads/main'],{encoding:'utf8'}).stdout.trim();
  assert.notEqual(head2,head1);
  const cnt=spawnSync('/usr/bin/git',['--git-dir='+join(d,'sandbox','remote.git'),'rev-list','--count',head1+'..'+head2],{encoding:'utf8'}).stdout.trim();assert.equal(cnt,'2');
  const t3=guard('try','--dir',d,'--yes');assert.equal(t3.rc,0,t3.out+t3.err);assert.ok(lines()>n2);
  const o=JSON.parse(guard('doctor','--dir',d,'--json').out);assert.equal(o.ok,true,JSON.stringify(o.checks.filter((c)=>c.st==='FAIL')));
  assert.equal(o.checks.find((c)=>c.name==='journal and anchor').st,'PASS');
  const a=guard('anchor','verify','--dir',d,'--json');assert.equal(a.rc,0,a.out+a.err);const ao=JSON.parse(a.out);assert.equal(ao.ok,true);assert.equal(ao.lines,lines());
});
test('guard init that fails part-way (no C compiler) leaves nothing behind, says why, and the same command then works',()=>{
  const d=join(base,'ws9');const env={...process.env,TMPDIR:base,PATH:join(base,'no-such-bin')};
  const f=guardEnv(env,'init','--dir',d);assert.equal(f.rc,2);assert.match(f.err,/GUARD_CC_FAILED/);assert.match(f.err,/removed the partly created workspace/);
  assert.ok(!existsSync(d),'the directory guard init created is gone');
  const e=join(base,'ws10');mkdirSync(e,{mode:0o700});const f2=guardEnv(env,'init','--dir',e);assert.equal(f2.rc,2);
  assert.ok(existsSync(e),'a directory the user made stays');assert.deepEqual(readdirSync(e),[],'and is empty again');
  assert.equal(guard('init','--dir',d).rc,0,'the same command works after the fix');
});

test('doctor install pin WARN: the next step does not send a migrated workspace to guard init, which refuses a non-empty directory',()=>{
  const d=join(base,'ws-install-pin');assert.equal(guard('init','--dir',d).rc,0);
  const mf=join(d,'mcp','guard-mcp.json');const m=JSON.parse(readFileSync(mf,'utf8'));
  m.guard_wiring.s4_src_sha256='0'.repeat(64);writeFileSync(mf,JSON.stringify(m,null,2)+'\n');
  const doc=guard('doctor','--dir',d,'--json');const o=JSON.parse(doc.out);
  const c=o.checks.find((x)=>x.name==='install pin');assert.equal(c.st,'WARN',JSON.stringify(c));
  assert.equal(c.msg,'this install changed since guard init');
  assert.doesNotMatch(c.next,/run guard init again/);
  assert.match(c.next,/guard init refuses a non-empty directory/);
  assert.match(c.next,/README "Compatibility and protocol identifiers"/);
  assert.match(c.next,/create a new workspace with guard init --dir NEW_DIR/);
  const again=guard('init','--dir',d);assert.equal(again.rc,2);assert.match(again.err,/GUARD_DIR_NOT_EMPTY/);
  const text=guard('doctor','--dir',d);assert.ok(text.out.includes('create a new workspace'),text.out);
});
