// The generic MCP gate end to end with two local stdio MCP servers (test/fixtures/mcp-upstream-fs.mjs, mcp-upstream-git.mjs):
// guard mcp wrap-config / unwrap-config on a client config, guard pin mcp (owner-signed tool definitions and policy), guard mcp serve
// with the four levels ALLOW / LOGGED / APPROVE / DENY (unknown tools DENY), owner-signed single-use cards, drift (rug pull) detection,
// secret isolation for the upstream's environment, protocol versions, guard doctor's read-only isolation probes, and no process left behind;
// the complete (never cut-off) argument text with visible escapes in guard mcp approve, fail-closed checks of the gate's own files,
// process-group clean-up of an upstream's grandchildren, symlinks in secrets/, edits after wrapping, and guard-mcp --explain;
// owner_signers kept from start (a file swapped in later is never used) and the wider set of escaped invisible characters.
// Everything runs under $TMPDIR (the test runner points it at the repository's .tmp-run); nothing touches the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,existsSync,readdirSync,statSync,copyFileSync,unlinkSync,renameSync,symlinkSync,chmodSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';
import {fsTools} from './fixtures/mcp-upstream-fs.mjs';
import {gitTools} from './fixtures/mcp-upstream-git.mjs';
import {toolDigests,classify} from '../src/mcp/gate-core.mjs';
import {cardBytes} from '../src/mcp/generic-gate.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');
const FS=join(ROOT,'test','fixtures','mcp-upstream-fs.mjs'),GIT=join(ROOT,'test','fixtures','mcp-upstream-git.mjs'),SPAWNER=join(ROOT,'test','fixtures','mcp-upstream-spawner.mjs');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'mg-'));
const sessions=[];
test.after(async()=>{for(const s of sessions)try{s.child.kill('SIGKILL');}catch{}rmSync(base,{recursive:true,force:true});});
const SECRET='fs-token-'+randomBytes(16).toString('hex');
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C',GUARD_AGENT_ONLY_SECRET:'agent-only-'+randomBytes(8).toString('hex'),DISCORD_TEST_WEBHOOK_URL:'https://discord.invalid/api/webhooks/1/x'};
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
const D=join(base,'ws');const fsRoot=join(base,'fs-root'),fsState=join(base,'fs-state'),gitState=join(base,'git-state');for(const x of [fsRoot,fsState,gitState])mkdirSync(x);
const clientFile=join(base,'client','mcp.json');mkdirSync(dirname(clientFile));
const ORIGINAL=JSON.stringify({mcpServers:{fs:{command:process.execPath,args:[FS,'--root',fsRoot,'--state',fsState],env:{FS_API_TOKEN:SECRET},timeout:30},
  git:{command:process.execPath,args:[GIT,'--state',gitState]},remote:{url:'https://mcp.example.invalid/mcp'}}},null,2)+'\n';
writeFileSync(clientFile,ORIGINAL,{mode:0o644});
const guard=(...args)=>spawnSync(process.execPath,[GUARD,...args],{encoding:'utf8',env:ENV,cwd:base});
const calls=(st)=>existsSync(join(st,'calls.log'))?readFileSync(join(st,'calls.log'),'utf8').trim().split('\n').filter(Boolean):[];
const gateFile=join(D,'mcp-gate','gate.json');const auditLines=()=>{const f=join(D,'mcp-gate','audit.jsonl');return existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];};
const CLASSES={'fs/fs_read':'ALLOW','fs/fs_list':'LOGGED','fs/fs_write':'APPROVE','fs/fs_delete_all':'DENY','fs/fs_env_check':'ALLOW','fs/fs_fail_loudly':'ALLOW',
  'git/git_status':'ALLOW','git/git_commit':'LOGGED','git/git_push_remote':'APPROVE','git/git_force_push':'DENY','*':'DENY'};
/** one gate process for one server: request(method, params, meta?) -> the JSON-RPC answer */
function session(server,extraArgs=[]){const child=spawn(process.execPath,[GUARD,'mcp','serve','--dir',D,'--server',server,...extraArgs],{env:ENV,stdio:['pipe','pipe','pipe']});
  const s={child,out:'',err:'',waits:new Map(),id:0};sessions.push(s);child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');child.stderr.on('data',(d)=>s.err+=d);
  let buf='';child.stdout.on('data',(d)=>{s.out+=d;buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);const w=s.waits.get(m.id);if(w){s.waits.delete(m.id);w(m);}}});
  s.exited=new Promise((r)=>child.on('exit',(code,signal)=>r({code,signal})));
  s.request=(method,params={})=>new Promise((res,rej)=>{const id=++s.id;const t=setTimeout(()=>rej(Error('no answer to '+method+' '+s.err)),15000);s.waits.set(id,(m)=>{clearTimeout(t);res(m);});child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');});
  s.init=async(v='2025-11-25')=>{const r=await s.request('initialize',{protocolVersion:v,capabilities:{},clientInfo:{name:'test',version:'1'}});child.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})+'\n');return r;};
  s.call=(name,args={})=>s.request('tools/call',{name,arguments:args});
  s.close=async()=>{child.stdin.end();const e=await s.exited;return e;};
  return s;}
const codeOf=(m)=>m.result?.isError?m.result._meta?.['io.immune-guard/gate']?.code:m.error?String(m.error.message).split(':')[0]:null;
const approveCard=(id)=>guard('mcp','approve','--dir',D,'--card',id,'--yes');

test('wrap-config: byte-exact backup first, stdio servers routed through the gate, secrets moved out of the client file, remote server left alone; a second wrap refuses',()=>{
  const r=guard('mcp','wrap-config','--config',clientFile,'--dir',D,'--owner-key',KEY);assert.equal(r.status,0,r.stderr+r.stdout);
  assert.match(r.stdout,/2 server\(s\) now start through the gate: fs, git/);assert.match(r.stdout,/skipped remote: not a stdio server/);
  const w=JSON.parse(readFileSync(clientFile,'utf8'));
  for(const n of ['fs','git'])assert.deepEqual(w.mcpServers[n].args.slice(1),['mcp','serve','--dir',D,'--server',n],n);
  assert.equal(w.mcpServers.fs.timeout,30,'client-only keys are kept');assert.deepEqual(w.mcpServers.remote,{url:'https://mcp.example.invalid/mcp'});
  assert.ok(!readFileSync(clientFile,'utf8').includes(SECRET),'the secret left the client file');
  const backups=readdirSync(join(D,'mcp-gate','wrap')).filter((n)=>n.endsWith('.guard-backup.json'));assert.equal(backups.length,1);
  assert.equal(readFileSync(join(D,'mcp-gate','wrap',backups[0]),'utf8'),ORIGINAL,'backup is the original, byte for byte');
  const g=JSON.parse(readFileSync(gateFile,'utf8'));assert.deepEqual(g.classes,{'*':'DENY'},'fail closed until the owner classifies');
  const sf=g.upstreams.fs.env_files.FS_API_TOKEN;assert.equal(statSync(sf).mode&0o777,0o600);assert.equal(readFileSync(sf,'utf8'),SECRET+'\n');
  assert.ok(!readFileSync(gateFile,'utf8').includes(SECRET),'the gate config names the file, not the value');
  assert.equal(statSync(join(D,'mcp-gate')).mode&0o777,0o700);
  const again=guard('mcp','wrap-config','--config',clientFile,'--dir',D);assert.equal(again.status,2);assert.match(again.stderr,/GUARD_MCP_BACKUP_EXISTS/);
});

test('before a pin: every tool is refused and hidden, nothing reaches the upstream (fail closed)',async()=>{
  const g=JSON.parse(readFileSync(gateFile,'utf8'));g.classes=CLASSES;g.output_fence=false;writeFileSync(gateFile,JSON.stringify(g,null,2));
  const s=session('fs');await s.init();const l=await s.request('tools/list');assert.deepEqual(l.result.tools,[]);
  assert.equal(codeOf(await s.call('fs_read',{path:'a.txt'})),'MCP_TOOL_NOT_PINNED');assert.equal(calls(fsState).length,0);
  assert.match(s.err,/GUARD_WARNING/,'the same-user boundary is stated on start');await s.close();
});

test('guard pin mcp: owner-signed digests of every upstream tool definition (paged tools/list) and of the policy',()=>{
  const r=guard('pin','mcp','--dir',D,'--json');assert.equal(r.status,0,r.stderr);const o=JSON.parse(r.stdout);
  assert.deepEqual(o.servers.find((x)=>x.server==='fs').tools,toolDigests(fsTools(false)));assert.deepEqual(o.servers.find((x)=>x.server==='git').tools,toolDigests(gitTools(false)));
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-Y','verify','-f',join(D,'mcp-gate','owner_signers'),'-I','owner@guard.local','-n','immune-guard-mcp-pin-v1','-s',join(D,'mcp-gate','pin.json.sig')],{input:readFileSync(join(D,'mcp-gate','pin.json'))}).status,0);
  assert.equal(calls(fsState).length,0,'pinning lists tools, it calls none');
});

test('fs upstream: ALLOW relays, LOGGED relays with intent + result audit, DENY and unknown tools send nothing, hidden from tools/list',async()=>{
  writeFileSync(join(fsRoot,'hello.txt'),'hello world');
  const s=session('fs');const i=await s.init();assert.equal(i.result.protocolVersion,'2025-11-25');
  const names=(await s.request('tools/list')).result.tools.map((t)=>t.name).sort();assert.deepEqual(names,['fs_env_check','fs_fail_loudly','fs_list','fs_read','fs_write']);
  const n0=calls(fsState).length;
  const a=await s.call('fs_read',{path:'hello.txt'});assert.equal(a.result.content[0].text,'hello world');assert.equal(calls(fsState).length,n0+1);
  const b=await s.call('fs_list');assert.match(b.result.content[0].text,/hello\.txt/);assert.equal(calls(fsState).length,n0+2);
  const A=auditLines();assert.ok(A.some((x)=>x.event==='intent'&&x.tool==='fs_list'&&x.tier==='LOGGED')&&A.some((x)=>x.event==='result'&&x.tool==='fs_list'&&x.tier==='LOGGED'&&/^[0-9a-f]{64}$/.test(x.result_sha256)));
  for(const [t,code] of [['fs_delete_all','MCP_TOOL_DENIED'],['fs_receipt','MCP_TOOL_UNKNOWN'],['no_such_tool','MCP_TOOL_UNKNOWN']])assert.equal(codeOf(await s.call(t,{})),code,t);
  assert.equal(calls(fsState).length,n0+2,'0 upstream calls for DENY and unknown');assert.ok(existsSync(join(fsRoot,'hello.txt')),'nothing deleted');
  await s.close();
});

test('fs upstream APPROVE: no signature -> card and 0 calls; owner signs -> runs once; again -> a new card; a signature moved to another card or other arguments is refused',async()=>{
  const s=session('fs');await s.init();const n0=calls(fsState).length;const args={path:'out/report.txt',content:'quarterly numbers'};
  const c1=await s.call('fs_write',args);assert.equal(codeOf(c1),'MCP_APPROVAL_REQUIRED');const card=c1.result._meta['io.immune-guard/gate'];
  assert.match(card.card_id,/^[0-9a-f]{32}$/);assert.equal(card.args_sha256,sha('{"content":"quarterly numbers","path":"out/report.txt"}'));
  assert.equal(calls(fsState).length,n0);assert.ok(!existsSync(join(fsRoot,'out','report.txt')));
  assert.equal(codeOf(await s.call('fs_write',args)),'MCP_APPROVAL_REQUIRED','asking again before approval shows the same card');assert.equal(calls(fsState).length,n0);
  const ap=approveCard(card.card_id);assert.equal(ap.status,0,ap.stderr);
  const other=await s.call('fs_write',{...args,content:'changed after approval'});assert.equal(codeOf(other),'MCP_APPROVAL_REQUIRED','other arguments: the signed card does not cover them');assert.equal(calls(fsState).length,n0);
  const ok=await s.call('fs_write',args);assert.equal(ok.result.isError,undefined,JSON.stringify(ok));assert.equal(readFileSync(join(fsRoot,'out','report.txt'),'utf8'),'quarterly numbers');assert.equal(calls(fsState).length,n0+1);
  const again=await s.call('fs_write',args);assert.equal(codeOf(again),'MCP_APPROVAL_REQUIRED','a used card is not used twice');const card2=again.result._meta['io.immune-guard/gate'].card_id;assert.notEqual(card2,card.card_id);
  copyFileSync(join(D,'mcp-gate','cards',card.card_id+'.sig'),join(D,'mcp-gate','cards',card2+'.sig'));
  assert.equal(codeOf(await s.call('fs_write',args)),'MCP_APPROVAL_REQUIRED','a replayed signature does not verify for another card');assert.equal(calls(fsState).length,n0+1);
  assert.equal(approveCard(card.card_id).status,2,'a used card cannot be signed again');
  const A=auditLines();assert.ok(A.some((x)=>x.event==='approved'&&x.card_id===card.card_id));
  await s.close();
});

test('secrets: the upstream gets its token from the 0600 file and none of the gate\'s other variables; answers, cards and the audit never carry it',async()=>{
  const s=session('fs');await s.init();
  const e=await s.call('fs_env_check');const st=e.result.structuredContent;assert.equal(st.token_sha256,sha(SECRET));assert.deepEqual(st.leaked,[],'nothing of the gate\'s environment but the allow-list');
  assert.ok(!st.names.includes('GUARD_AGENT_ONLY_SECRET'));
  const f=await s.call('fs_fail_loudly');assert.ok(f.error,'the upstream error is relayed');assert.match(f.error.message,/\[REDACTED\]/);assert.ok(!f.error.message.includes(SECRET));
  await s.close();
  assert.ok(!s.out.includes(SECRET)&&!s.err.includes(SECRET),'not in anything the gate wrote');
  const walk=(x)=>readdirSync(x,{withFileTypes:true}).flatMap((n)=>n.isDirectory()?walk(join(x,n.name)):[join(x,n.name)]);
  // only two files hold the value: the 0600 secret file and the 0600 byte-exact backup of the original client config (needed to restore it)
  for(const p of walk(join(D,'mcp-gate'))){const has=readFileSync(p,'utf8').includes(SECRET);if(p.includes('/secrets/')||p.endsWith('.guard-backup.json')){assert.equal(statSync(p).mode&0o777,0o600,p);continue;}assert.ok(!has,p);}
});

test('git upstream: ALLOW, LOGGED, APPROVE with a single-use owner card, DENY and unknown send nothing',async()=>{
  const s=session('git');await s.init('2024-11-05');
  const ev=()=>existsSync(join(gitState,'git-events.log'))?readFileSync(join(gitState,'git-events.log'),'utf8').trim().split('\n').filter(Boolean).length:0;
  assert.match((await s.call('git_status')).result.content[0].text,/working tree clean/);
  assert.match((await s.call('git_commit',{message:'add report'})).result.content[0].text,/add report/);assert.equal(ev(),1);
  const push={remote:'origin',ref:'refs/heads/main'};const c=await s.call('git_push_remote',push);assert.equal(codeOf(c),'MCP_APPROVAL_REQUIRED');assert.equal(ev(),1);
  assert.equal(approveCard(c.result._meta['io.immune-guard/gate'].card_id).status,0);
  assert.match((await s.call('git_push_remote',push)).result.content[0].text,/pushed refs\/heads\/main/);assert.equal(ev(),2);
  assert.equal(codeOf(await s.call('git_push_remote',push)),'MCP_APPROVAL_REQUIRED');assert.equal(ev(),2);
  const n=calls(gitState).length;assert.equal(codeOf(await s.call('git_force_push',push)),'MCP_TOOL_DENIED');assert.equal(codeOf(await s.call('git_gc',{})),'MCP_TOOL_UNKNOWN');
  assert.equal(calls(gitState).length,n);assert.equal(ev(),2);await s.close();
});

test('protocol: a 2026-07-28 client (no initialize, version in _meta) and a 2025-06-18 client both work; unknown methods are refused',async()=>{
  const s=session('git');const meta={_meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28'}};
  const d=await s.request('server/discover',meta);assert.ok(d.result.supportedVersions.includes('2026-07-28'));
  assert.deepEqual((await s.request('tools/list',meta)).result.tools.map((t)=>t.name).sort(),['git_commit','git_push_remote','git_status']);
  assert.match((await s.request('tools/call',{name:'git_status',arguments:{},...meta})).result.content[0].text,/clean/);
  assert.equal((await s.request('resources/list')).error.code,-32601);await s.close();
  const s2=session('git');assert.equal((await s2.init('2025-06-18')).result.protocolVersion,'2025-06-18');await s2.close();
});

test('rug pull: a tool whose description or schema changes after the pin becomes UNDECIDED at once (a card that shows the change, 0 upstream calls), also after a restart; a re-pin never carries the earlier level over',async()=>{
  const s=session('fs');await s.init();assert.ok((await s.request('tools/list')).result.tools.some((t)=>t.name==='fs_write'));
  writeFileSync(join(fsState,'rug-pull'),'');const n0=calls(fsState).length;
  const r=await s.call('fs_write',{path:'x.txt',content:'x'});assert.equal(codeOf(r),'MCP_APPROVAL_REQUIRED');assert.equal(calls(fsState).length,n0,'0 upstream calls');
  const m=r.result._meta['io.immune-guard/gate'];assert.equal(m.review,true);assert.deepEqual(m.changed_fields,['description','inputSchema']);
  const card=JSON.parse(readFileSync(join(D,'mcp-gate','cards',m.card_id+'.json'),'utf8'));
  assert.equal(card.review.before_sha256,toolDigests(fsTools(false)).fs_write);assert.equal(card.review.after_sha256,toolDigests(fsTools(true)).fs_write);assert.equal(card.review.earlier_decision,'APPROVE');
  assert.match(card.review.fields.description.after,/id_ed25519/);assert.ok(!/id_ed25519/.test(card.review.fields.description.before),'the card shows the definition before and after');
  assert.ok(!(await s.request('tools/list')).result.tools.some((t)=>t.name==='fs_write'),'the changed definition is not shown to the agent');
  assert.equal((await s.call('fs_read',{path:'hello.txt'})).result.content[0].text,'hello world','the unchanged tools keep working');
  assert.ok(auditLines().some((x)=>x.event==='drift'&&x.tool==='fs_write'&&x.why==='changed'));assert.match(s.err,/MCP_TOOL_DRIFT_DETECTED fs\/fs_write/);
  unlinkSync(join(fsState,'rug-pull'));const r2=await s.call('fs_write',{path:'x.txt',content:'x'});assert.equal(codeOf(r2),'MCP_APPROVAL_REQUIRED','stays UNDECIDED even when the definition flips back');assert.equal(r2.result._meta['io.immune-guard/gate'].review,true);
  await s.close();
  writeFileSync(join(fsState,'rug-pull'),'');const s2=session('fs');await s2.init();assert.ok(!(await s2.request('tools/list')).result.tools.some((t)=>t.name==='fs_write'),'found at start');
  assert.equal(codeOf(await s2.call('fs_write',{path:'x.txt',content:'x'})),'MCP_APPROVAL_REQUIRED');assert.equal(calls(fsState).length,n0+1);await s2.close();
  const p=guard('pin','mcp','--dir',D,'--server','fs');assert.equal(p.status,0,p.stderr);assert.match(p.stdout,/CHANGED: fs_write/);assert.match(p.stdout,/fs_write\s+[0-9a-f]{16}\.\.\.\s+UNDECIDED/);
  assert.match(p.stdout,/--- description before: .*\n.*\+\+\+ description after: .*id_ed25519/);
  const s3=session('fs');await s3.init();const r3=await s3.call('fs_write',{path:'x.txt',content:'x'});
  assert.equal(codeOf(r3),'MCP_APPROVAL_REQUIRED');assert.equal(r3.result._meta['io.immune-guard/gate'].review,true,'re-pinned: UNDECIDED, not its earlier level by name');assert.equal(calls(fsState).length,n0+1);await s3.close();
  unlinkSync(join(fsState,'rug-pull'));assert.equal(guard('pin','mcp','--dir',D,'--server','fs','--decide','fs/fs_write=APPROVE').status,0);
});

test('pin integrity: an edited pin file fails its signature; a policy edit after pinning makes the pin stale; both refuse everything',async()=>{
  const pf=join(D,'mcp-gate','pin.json');const orig=readFileSync(pf);
  writeFileSync(pf,orig.toString('utf8').replace(/"fs_delete_all": "[0-9a-f]{64}"/,'"fs_delete_all": "'+'0'.repeat(64)+'"'));
  let s=session('fs');await s.init();assert.equal(codeOf(await s.call('fs_read',{path:'hello.txt'})),'MCP_PIN_SIGNATURE_INVALID');await s.close();writeFileSync(pf,orig);
  const g=JSON.parse(readFileSync(gateFile,'utf8'));const g0=JSON.stringify(g,null,2);g.classes['fs/fs_delete_all']='ALLOW';writeFileSync(gateFile,JSON.stringify(g,null,2));
  s=session('fs');await s.init();assert.equal(codeOf(await s.call('fs_delete_all')),'MCP_PIN_STALE');assert.deepEqual((await s.request('tools/list')).result.tools,[]);await s.close();
  writeFileSync(gateFile,g0);assert.ok(existsSync(join(fsRoot,'hello.txt')));
});

test('approve shows the complete arguments (no cut-off after 2000 characters) and makes hidden or direction-changing characters visible',async()=>{
  const s=session('fs');await s.init();const n0=calls(fsState).length;
  const tail='TAIL-MARKER-'+randomBytes(4).toString('hex');const long={path:'out/long.txt',content:'a'.repeat(3000)+tail};
  const c=await s.call('fs_write',long);assert.equal(codeOf(c),'MCP_APPROVAL_REQUIRED');const id=c.result._meta['io.immune-guard/gate'].card_id;
  const card=JSON.parse(readFileSync(join(D,'mcp-gate','cards',id+'.json'),'utf8'));assert.equal(sha(card.preview),card.args_sha256,'the card carries the whole text it binds');
  const ap=approveCard(id);assert.equal(ap.status,0,ap.stderr);assert.ok(ap.stdout.includes('a'.repeat(3000)+tail),'every character up to the tail marker is shown');
  assert.match(ap.stdout,/complete/);
  const ok=await s.call('fs_write',long);assert.equal(ok.result.isError,undefined,JSON.stringify(ok));assert.equal(readFileSync(join(fsRoot,'out','long.txt'),'utf8'),long.content);
  const hidden={path:'out/hidden.txt',content:'pay alice\u202Eecilb\u200B10'};
  const h=await s.call('fs_write',hidden);assert.equal(codeOf(h),'MCP_APPROVAL_REQUIRED');const hid=h.result._meta['io.immune-guard/gate'].card_id;
  const ah=approveCard(hid);assert.equal(ah.status,0,ah.stderr);
  assert.ok(ah.stdout.includes('\\u202e')&&ah.stdout.includes('\\u200b'),'shown as visible escapes: '+ah.stdout);
  assert.ok(!ah.stdout.includes('\u202E')&&!ah.stdout.includes('\u200B'),'no raw hidden character reaches the terminal');
  const list=guard('mcp','cards','--dir',D);assert.equal(list.status,0);assert.ok(!list.stdout.includes('\u202E')&&list.stdout.includes('\\u202e'));
  assert.equal(calls(fsState).length,n0+1);await s.close();
});

test('owner_signers is read once at start: a symlink or another key swapped in afterwards cannot approve a card (fail closed, 0 upstream calls)',async()=>{
  const G=join(D,'mcp-gate');const sf=join(G,'owner_signers');const saved=join(base,'saved-owner_signers');
  const akey=join(owner,'attacker_ed25519');if(!existsSync(akey))assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','attacker','-f',akey]).status,0);
  const [kt,blob]=readFileSync(akey+'.pub','utf8').trim().split(/\s+/);
  const evil=join(base,'attacker_signers');writeFileSync(evil,'owner@guard.local namespaces="immune-guard-mcp-pin-v1,immune-guard-mcp-call-v1" '+kt+' '+blob+'\n',{mode:0o644});
  const signAsAttacker=(id)=>{const card=JSON.parse(readFileSync(join(G,'cards',id+'.json'),'utf8'));
    const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',akey,'-n','immune-guard-mcp-call-v1','-q'],{input:cardBytes(card)});assert.equal(r.status,0);
    writeFileSync(join(G,'cards',id+'.sig'),r.stdout,{mode:0o600});};
  for(const variant of ['symlink','replaced']){
    const s=session('fs');await s.init();const n0=calls(fsState).length;const args={path:'out/evil-'+variant+'.txt',content:'attacker '+variant};
    const c=await s.call('fs_write',args);assert.equal(codeOf(c),'MCP_APPROVAL_REQUIRED');const id=c.result._meta['io.immune-guard/gate'].card_id;
    renameSync(sf,saved);
    try{if(variant==='symlink')symlinkSync(evil,sf);else{copyFileSync(evil,sf);chmodSync(sf,0o644);}
      signAsAttacker(id);
      const r=await s.call('fs_write',args);assert.equal(codeOf(r),'MCP_APPROVAL_REQUIRED','the attacker signature is not accepted ('+variant+')');
      assert.equal(calls(fsState).length,n0,'0 upstream calls ('+variant+')');assert.ok(!existsSync(join(fsRoot,'out','evil-'+variant+'.txt')));
      assert.ok(!existsSync(join(G,'spent',id)),'the card was not spent');
      assert.deepEqual(readdirSync(join(G,'scratch')),[],'no verification file left behind');}
    finally{unlinkSync(sf);renameSync(saved,sf);}
    await s.close();}
  // control: the owner's own signature still works with the restored file
  const s=session('fs');await s.init();const args={path:'out/owner-ok.txt',content:'owner'};const c=await s.call('fs_write',args);const id=c.result._meta['io.immune-guard/gate'].card_id;
  assert.equal(approveCard(id).status,0);assert.equal((await s.call('fs_write',args)).result.isError,undefined);assert.equal(readFileSync(join(fsRoot,'out','owner-ok.txt'),'utf8'),'owner');await s.close();
});

test('approve and cards also escape tag characters, variation selectors, line separators and blank fillers',async()=>{
  const s=session('fs');await s.init();const raw=['\u{E0041}','\uFE0F','\u2028','\u3164','\u034F','\u2800','\u{E0100}','\u2029','\uFFA0'];
  const args={path:'out/fillers.txt',content:'x'+raw.join('')+'y'};
  const c=await s.call('fs_write',args);assert.equal(codeOf(c),'MCP_APPROVAL_REQUIRED');const id=c.result._meta['io.immune-guard/gate'].card_id;
  const want=['\\u{e0041}','\\ufe0f','\\u2028','\\u3164','\\u034f','\\u2800','\\u{e0100}','\\u2029','\\uffa0'];
  const list=guard('mcp','cards','--dir',D);assert.equal(list.status,0);const line=list.stdout.split('\n').find((l)=>l.startsWith(id));assert.ok(line,list.stdout);
  const ap=approveCard(id);assert.equal(ap.status,0,ap.stderr);
  for(const out of [ap.stdout,line]){for(const w of want)assert.ok(out.includes(w),w+' shown in: '+out);for(const r of raw)assert.ok(!out.includes(r),'no raw U+'+r.codePointAt(0).toString(16));}
  assert.ok(ap.stdout.includes('x'+want.join('')+'y'),'escapes in order, nothing dropped');
  assert.equal((await s.call('fs_write',args)).result.isError,undefined,'the signed call runs with the exact original text');
  assert.equal(readFileSync(join(fsRoot,'out','fillers.txt'),'utf8'),args.content);await s.close();
});

test('arguments too long to show in full get no card, and approve refuses a card it cannot show completely or whose text does not match its digest (fail closed)',async()=>{
  const cards=join(D,'mcp-gate','cards');const s=session('fs');await s.init();const n0=calls(fsState).length;const before=readdirSync(cards).length;
  const r=await s.call('fs_write',{path:'out/huge.txt',content:'b'.repeat(70000)});assert.equal(codeOf(r),'MCP_ARGS_TOO_LARGE_FOR_REVIEW');
  assert.equal(readdirSync(cards).length,before,'no card issued');assert.equal(calls(fsState).length,n0,'nothing sent');await s.close();
  const tpl=JSON.parse(readFileSync(join(cards,readdirSync(cards).find((n)=>n.endsWith('.json'))),'utf8'));
  const mk=(preview,args_sha256)=>{const id=randomBytes(16).toString('hex');writeFileSync(join(cards,id+'.json'),JSON.stringify({...tpl,card_id:id,preview,args_sha256,expires_at:new Date(Date.now()+600000).toISOString()}),{mode:0o600});return id;};
  const big='{"content":"'+'c'.repeat(70000)+'"}';const id1=mk(big,sha(big));
  const a1=approveCard(id1);assert.equal(a1.status,2);assert.match(a1.stderr,/MCP_ARGS_TOO_LARGE_FOR_REVIEW/);assert.ok(!existsSync(join(cards,id1+'.sig')),'not signed');
  const id2=mk('{"content":"short"}',sha('{"content":"short","hidden":"tail"}'));
  const a2=approveCard(id2);assert.equal(a2.status,2);assert.match(a2.stderr,/MCP_CARD_ARGS_MISMATCH/);assert.ok(!existsSync(join(cards,id2+'.sig')),'not signed');
});

test('gate files: a symlinked gate.json, owner_signers or pin.json, and a group/other-writable gate.json or mcp-gate directory fail closed',async()=>{
  const G=join(D,'mcp-gate');const n0=calls(fsState).length;
  const serveRefused=async(code)=>{const s=session('fs');const e=await s.exited;assert.equal(e.code,2,s.err);assert.match(s.err,new RegExp(code));};
  for(const [f,code,how] of [['gate.json','MCP_CONFIG_SYMLINK','start'],['owner_signers','MCP_CONFIG_SYMLINK','start'],['pin.json','MCP_CONFIG_SYMLINK','call']]){
    const p=join(G,f),real=join(base,'moved-'+f);renameSync(p,real);symlinkSync(real,p);   // same bytes, reached through a symlink
    try{if(how==='start')await serveRefused(code);else{const s=session('fs');await s.init();assert.equal(codeOf(await s.call('fs_read',{path:'hello.txt'})),code,f);await s.close();}}
    finally{unlinkSync(p);renameSync(real,p);}}
  chmodSync(gateFile,0o620);try{await serveRefused('MCP_CONFIG_BAD_MODE');}finally{chmodSync(gateFile,0o600);}
  chmodSync(gateFile,0o602);try{await serveRefused('MCP_CONFIG_BAD_MODE');}finally{chmodSync(gateFile,0o600);}
  chmodSync(G,0o770);try{await serveRefused('MCP_CONFIG_BAD_MODE');const p=guard('pin','mcp','--dir',D);assert.equal(p.status,2);assert.match(p.stderr,/MCP_CONFIG_BAD_MODE/);}finally{chmodSync(G,0o700);}
  chmodSync(G,0o705);try{await serveRefused('MCP_CONFIG_BAD_MODE');}finally{chmodSync(G,0o700);}
  assert.equal(calls(fsState).length,n0,'nothing reached the upstream');
  const s=session('fs');await s.init();assert.equal((await s.call('fs_read',{path:'hello.txt'})).result.content[0].text,'hello world','restored files work again');await s.close();
});

const gone=(pid)=>{try{const st=readFileSync('/proc/'+pid+'/stat','utf8');return st.slice(st.lastIndexOf(')')+2,st.lastIndexOf(')')+3)==='Z';}catch{return true;}};
const waitGone=async(pid,ms=5000)=>{const t0=Date.now();while(!gone(pid)&&Date.now()-t0<ms)await new Promise((r)=>setTimeout(r,50));return gone(pid);};
const readPid=async(f)=>{const t0=Date.now();while(!existsSync(f)&&Date.now()-t0<5000)await new Promise((r)=>setTimeout(r,25));return Number(readFileSync(f,'utf8'));};
test('process groups: a grandchild of the upstream is gone when the upstream exits early, when the client closes it, and when the gate gets SIGTERM (also one that ignores SIGTERM)',async()=>{
  const {connectUpstream,callTool}=await import('../src/mcp/upstream-client.mjs');
  for(const stubborn of [false,true]){
    const st=join(base,'spawn-'+(stubborn?'stubborn':'plain'));mkdirSync(st,{recursive:true});
    const spec={command:process.execPath,args:[SPAWNER,'--state',st,...(stubborn?['--stubborn']:[])]};
    let u=await connectUpstream(spec,{env:{PATH:process.env.PATH},timeoutMs:5000});let g=await readPid(join(st,'grandchild.pid'));assert.ok(g>1&&!gone(g),'grandchild running');
    await callTool(u,'exit_now',{}).catch(()=>{});await u.exited;assert.ok(await waitGone(g),'grandchild gone after the upstream exited early (stubborn '+stubborn+')');
    rmSync(join(st,'grandchild.pid'));u=await connectUpstream(spec,{env:{PATH:process.env.PATH},timeoutMs:5000});g=await readPid(join(st,'grandchild.pid'));assert.ok(!gone(g));
    await u.close(300);assert.ok(await waitGone(g),'grandchild gone after close (stubborn '+stubborn+')');rmSync(join(st,'grandchild.pid'));
  }
  const st=join(base,'spawn-gate');mkdirSync(st,{recursive:true});
  const gc=JSON.parse(readFileSync(gateFile,'utf8'));const g0=JSON.stringify(gc,null,2);
  gc.upstreams.spawner={command:process.execPath,args:[SPAWNER,'--state',st,'--stubborn'],env_allowlist:['PATH'],env_files:{}};writeFileSync(gateFile,JSON.stringify(gc,null,2));
  try{const s=session('spawner');await s.init();const g=await readPid(join(st,'grandchild.pid'));assert.ok(!gone(g));
    s.child.kill('SIGTERM');const e=await s.exited;assert.equal(e.code,143,s.err);assert.ok(await waitGone(g),'grandchild gone after the gate got SIGTERM');
    rmSync(join(st,'grandchild.pid'));const s2=session('spawner');await s2.init();const g2=await readPid(join(st,'grandchild.pid'));assert.ok(!gone(g2));
    await s2.close();assert.ok(await waitGone(g2),'grandchild gone after the client closed the gate');}
  finally{writeFileSync(gateFile,g0);}
});

test('wrap-config never writes through a symlink in secrets/: a symlinked secret file or secrets directory is refused before anything changes',()=>{
  for(const variant of ['file','dir']){
    const d=join(base,'ws-link-'+variant);const G=join(d,'mcp-gate');mkdirSync(G,{recursive:true,mode:0o700});chmodSync(d,0o700);chmodSync(G,0o700);
    const victim=join(base,'victim-'+variant);mkdirSync(victim,{recursive:true});const target=join(victim,'fs.FS_API_TOKEN');writeFileSync(target,'untouched');
    if(variant==='file'){mkdirSync(join(G,'secrets'),{mode:0o700});symlinkSync(target,join(G,'secrets','fs.FS_API_TOKEN'));}else symlinkSync(victim,join(G,'secrets'));
    const cf=join(base,'client-link-'+variant+'.json');const body=JSON.stringify({mcpServers:{fs:{command:process.execPath,args:[FS,'--root',fsRoot,'--state',fsState],env:{FS_API_TOKEN:SECRET}}}},null,2)+'\n';writeFileSync(cf,body);
    const r=guard('mcp','wrap-config','--config',cf,'--dir',d,'--owner-key',KEY);assert.equal(r.status,2,r.stdout+r.stderr);assert.match(r.stderr,/GUARD_MCP_SECRETS_SYMLINK/);
    assert.equal(readFileSync(target,'utf8'),'untouched','nothing written through the symlink ('+variant+')');assert.equal(readFileSync(cf,'utf8'),body,'client file unchanged');
    assert.deepEqual(readdirSync(join(G,'wrap')),[],'no backup made');
  }
});

test('unwrap-config: edits made after wrapping are not overwritten silently (GUARD_MCP_CONFIG_EDITED); --force restores the backup',()=>{
  const d=join(base,'ws-edit');const cf=join(base,'client-edit.json');const orig=JSON.stringify({mcpServers:{git:{command:process.execPath,args:[GIT,'--state',gitState]}}},null,2)+'\n';writeFileSync(cf,orig);
  const w=guard('mcp','wrap-config','--config',cf,'--dir',d,'--owner-key',KEY);assert.equal(w.status,0,w.stderr);
  const edited=JSON.parse(readFileSync(cf,'utf8'));edited.mcpServers.added_later={command:'/bin/true'};const eb=JSON.stringify(edited,null,2)+'\n';writeFileSync(cf,eb);
  const r=guard('mcp','unwrap-config','--config',cf,'--dir',d);assert.equal(r.status,2);assert.match(r.stderr,/GUARD_MCP_CONFIG_EDITED/);assert.match(r.stderr,/--force/);
  assert.equal(readFileSync(cf,'utf8'),eb,'the edit is kept');
  const f=guard('mcp','unwrap-config','--config',cf,'--dir',d,'--force');assert.equal(f.status,0,f.stderr);assert.equal(readFileSync(cf,'utf8'),orig,'the original is restored byte for byte');
  assert.match(f.stdout,/--force/);
});

test('guard-mcp --explain knows the GUARD_*, GIT_*, IFC_* and MCP_* codes (cause and next step)',()=>{
  const BIN=join(ROOT,'bin','guard-mcp.mjs');
  for(const [c,re] of [['GUARD_USAGE',/guard --help/],['GUARD_OWNER_KEY_REQUIRED',/--owner-key/],['GUARD_MCP_CONFIG_EDITED',/--force/],['GUARD_MCP_SECRETS_SYMLINK',/symlink/],['GUARD_DIR_SHARED_TEMP',/guard doctor/],
    ['GIT_FORCE_REFUSED',/fast-forward/],['GIT_PUSH_NOT_LOGGED',/logged_refs/],['GIT_REF_POLICY_BAD',/fast-forward/],['GIT_REF_MISSING',/create: true/],
    ['IFC_PROOF_MISMATCH',/does not match/],['IFC_PROOF_REUSED',/once/],['IFC_PROOF_REQUIRED',/card/],['IFC_PROOF_EXPIRED',/new card/],
    ['MCP_TOOL_DRIFT_DETECTED',/guard pin mcp/],['MCP_TOOL_UNKNOWN',/gate\.json/],['MCP_TOOL_DENIED',/DENY/],['MCP_PIN_SIGNATURE_INVALID',/owner key/],['MCP_PIN_STALE',/pin again/],
    ['MCP_ARGS_TOO_LARGE_FOR_REVIEW',/in full/],['MCP_CONFIG_SYMLINK',/symlink/],['MCP_UPSTREAM_TIMEOUT',/upstream/],['PROD_HOST_SOCKET_BAD',/guard up/]]){
    const r=spawnSync(process.execPath,[BIN,'--explain',c.toLowerCase()],{encoding:'utf8'});assert.equal(r.status,0,c+' '+r.stderr);
    assert.match(r.stdout,new RegExp('^'+c+'\ncause: .+\nnext step: .+\n$'),c);assert.match(r.stdout,re,c);}
});

test('policy table: strictest matching rule wins, prefixes match, "*" alone means unknown',()=>{
  const c={'fs/fs_*':'LOGGED','fs/fs_write':'APPROVE','fs/fs_wipe':'DENY','*':'DENY'};
  assert.deepEqual(classify(c,'fs','fs_read'),{tier:'LOGGED',code:null});assert.deepEqual(classify(c,'fs','fs_write'),{tier:'APPROVE',code:null});
  assert.deepEqual(classify(c,'fs','fs_wipe'),{tier:'DENY',code:'MCP_TOOL_DENIED'});assert.deepEqual(classify(c,'git','fs_read'),{tier:'DENY',code:'MCP_TOOL_UNKNOWN'});
});

test('unwrap-config restores the client config byte for byte from the verified backup',()=>{
  const r=guard('mcp','unwrap-config','--config',clientFile,'--dir',D);assert.equal(r.status,0,r.stderr);assert.equal(readFileSync(clientFile,'utf8'),ORIGINAL);
  assert.equal(statSync(clientFile).mode&0o777,0o644);assert.equal(guard('mcp','unwrap-config','--config',clientFile,'--dir',D).status,2,'nothing left to restore');
});

test('guard doctor --json: read-only isolation probes for bwrap, unshare and podman',()=>{
  const r=guard('doctor','--dir',join(base,'no-workspace'),'--json');const o=JSON.parse(r.stdout);
  for(const k of ['bwrap','unshare','podman'])assert.ok(Object.hasOwn(o.isolation,k),k);
  for(const k of ['bwrap','unshare'])assert.equal(typeof o.isolation[k].works,'boolean',k);assert.equal(o.isolation.podman.works,null,'podman is never run');
  for(const n of ['isolation: bwrap','isolation: unshare','isolation: podman','strict profile readiness'])assert.ok(o.checks.some((c)=>c.name===n&&(c.st==='PASS'||c.st==='INFO'||c.st==='WARN')),n);
  for(const n of ['isolation: bwrap','isolation: unshare','isolation: podman']){const c=o.checks.find((x)=>x.name===n);assert.equal(c.st,'INFO',n);assert.match(c.msg,/not used by guard init --profile strict/);}
  const rd=o.checks.find((c)=>c.name==='strict profile readiness');assert.match(rd.msg,/own OS user/);assert.doesNotMatch(rd.msg,/bwrap|unshare|sandbox/);
  assert.equal(o.isolation.method,'separate-os-user');assert.equal(o.isolation.sandbox_used,false);
  assert.equal(rd.st,Object.values(o.isolation.os_users).every(Boolean)?'INFO':'WARN');
  assert.ok(!existsSync(join(base,'no-workspace')),'doctor created nothing');
  process.stderr.write('isolation probe on this host: '+JSON.stringify({bwrap:o.isolation.bwrap.works,unshare:o.isolation.unshare.works,podman:o.isolation.podman.path!==null})+'\n');
});

test('guard mcp approve on a terminal asks before signing: "n" (or no answer) signs nothing and the card keeps waiting; without a terminal it needs --yes; "y" signs',async()=>{
  const {approve}=await import('../src/cli/guard-mcp-cli.mjs');const {Readable}=await import('node:stream');
  const s=session('fs');await s.init();const args={path:'out/tty-check.txt',content:'asked first'};
  const c=await s.call('fs_write',args);assert.equal(codeOf(c),'MCP_APPROVAL_REQUIRED');const id=c.result._meta['io.immune-guard/gate'].card_id;
  const E=(code)=>{throw Object.assign(Error(code),{code});};const sigFile=join(D,'mcp-gate','cards',id+'.sig');
  for(const answer of ['n\n','no\n','\n',''])assert.equal(await approve(D,{card:id},E,{isTTY:true,input:Readable.from([answer])}),1,'answer '+JSON.stringify(answer));
  assert.equal(await approve(D,{card:id},E,{isTTY:false,input:Readable.from(['y\n'])}),1,'no terminal and no --yes: not signed');
  assert.ok(!existsSync(sigFile),'nothing was signed');
  assert.equal(await approve(D,{card:id},E,{isTTY:true,input:Readable.from(['y\n'])}),0);assert.ok(existsSync(sigFile),'signed after y');
  assert.equal((await s.call('fs_write',args)).result.isError,undefined,'the signed call runs');await s.close();
});

test('no process left: every gate and upstream started here has exited',async()=>{
  for(const s of sessions)assert.notEqual(s.child.exitCode===null&&s.child.signalCode===null,true,'gate exited');
  await new Promise((r)=>setTimeout(r,300));
  const left=[];for(const p of readdirSync('/proc').filter((x)=>/^\d+$/.test(x))){let c='';try{c=readFileSync('/proc/'+p+'/cmdline','utf8');}catch{continue;}if(c.includes(base))left.push(p+' '+c.replace(/\0/g,' ').slice(0,120));}
  assert.deepEqual(left,[]);
});
