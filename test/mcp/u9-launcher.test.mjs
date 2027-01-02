// the launcher and admin wiring in bin/, end to end.
// Real ssh-keygen with throwaway keys; signer files owned by the test uid standing in for root (root ownership itself is NOT proved here: rootUid = the test uid
// through the TEST-ONLY runners test/helpers/u9-*-run.mjs; the production bins are run as they are and must refuse). Fake Guard; no real Guard, Broker or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {existsSync,readFileSync,writeFileSync,appendFileSync,unlinkSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {startShellCore,runShellProcess,LAUNCH_CODES as LC,GATE_CODES as G} from '../../src/mcp/launcher-core.mjs';
import {productionLauncherEnv} from '../../src/mcp/launcher-prod.mjs';
import {openBlockStoreCore} from '../../src/mcp/block-store-core.mjs';
import {acquireInstanceLock} from '../../src/mcp/instance-lock.mjs';
import {buildClearStatement} from '../../src/mcp/clear-statement.mjs';
import {build,START,BLOCK,CLEAR,hx} from './helpers/store-fx.mjs';
import {REAL,OWNER,sign,PRIN,PRIN2,NS_CLEAR,NS_APPROVE,nonceText,nh,isoS} from './helpers/clear-fx.mjs';
import {ROOT,PUSH,withU9Fx,fakeGuardFactory,seamEnv,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const BIN=join(ROOT,'bin','guard-mcp.mjs'),ADMIN=join(ROOT,'bin','mcp-shell-admin.mjs');
const RUN=join(ROOT,'test','mcp','helpers','u9-launcher-run.mjs'),ARUN=join(ROOT,'test','mcp','helpers','u9-admin-run.mjs');
const node=(file,args,o={})=>spawnSync(process.execPath,[file,...args],{encoding:'utf8',cwd:ROOT,env:{...process.env,...(o.env??{})},input:o.input??'',timeout:o.timeout??30000,killSignal:'SIGTERM'});
const SCREEN='APPROVAL_SCREEN_RECORD_REQUIRED';
async function start(fx,o={}){
  const fg=o.fg??fakeGuardFactory(o.guard);const {env,warns}=seamEnv({createGuard:fg.factory,...(o.env??{})});
  const r=await startShellCore(o.argv??[fx.cfgPath],env);return {r,fg,warns,env};
}
const drive=(s)=>({
  init:async()=>{for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);},
  call:async(id,args=PUSH)=>sc(await s.server.handleLine(JSON.stringify(callMsg(id,args)),null)),
});
const nonceOf=(fg)=>[...fg.guard.pending.keys()].at(-1);
const noState=(fx,n)=>{assert.equal(existsSync(fx.lockPath),false,n+': no lock');assert.equal(existsSync(fx.blockPath),false,n+': no block store');assert.equal(existsSync(fx.noncePath),false,n+': no nonce store');};
/** a running session with one pending card for PUSH. */
async function withCard(fx,o={}){const st=await start(fx,o);assert.equal(st.r.ok,true,JSON.stringify(st.r));const s=st.r.session;const d=drive(s);await d.init();
  const first=await d.call(2);assert.equal(first.status,'pending_approval');return {...st,s,d,nonce:nonceOf(st.fg)};}

// ---------- production bins: fail-closed, rc 2, one code line, empty stdout ----------
test('bin/guard-mcp.mjs (production): bad command line and configs are refused (rc 2, one code line, empty stdout); nothing is created',async()=>{await withU9Fx(async(fx)=>{
  for(const args of [['a','b'],['']]){const r=node(BIN,args);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',LC.USAGE+'\n'],JSON.stringify(args));}
  {const r=node(BIN,[]);assert.equal(r.status,2);assert.equal(r.stdout,'');const l=r.stderr.split('\n');assert.equal(l[0],LC.USAGE,'no argument: the code line comes first');assert.match(l[1],/--help.*--explain LAUNCH_USAGE/);assert.equal(l.length,3);}
  const r1=node(BIN,['/nonexistent/cfg.json']);assert.equal(r1.status,2);assert.equal(r1.stdout,'');assert.match(r1.stderr,/^STARTUP_CONFIG_[A-Z_]+\n$/);
  const r2=node(BIN,[fx.cfgPath]);assert.deepEqual([r2.status,r2.stdout,r2.stderr],[2,'','STARTUP_CONFIG_NOT_OWNER\n'],'production rootUid 0: the test-uid signer files are refused');
  noState(fx,'production bin');
  assert.equal(productionLauncherEnv().createGuard,null,'the production Guard factory is not wired');assert.equal(productionLauncherEnv().rootUid,0);
});});
test('production state (no Guard factory): every start-up check runs, then HOST_WIRING_NOT_IMPLEMENTED (rc 2) BEFORE the lock or a store is touched',async()=>{await withU9Fx(async(fx)=>{
  const r=node(RUN,[fx.cfgPath],{env:{MCP_U9_GUARD:'none'}});assert.deepEqual([r.status,r.stdout,r.stderr],[2,'',LC.NO_GUARD+'\n']);noState(fx,'runner none');
  const {env}=seamEnv();const x=await startShellCore([fx.cfgPath],env);assert.deepEqual([x.ok,x.rc,x.code,x.stderr],[false,2,LC.NO_GUARD,LC.NO_GUARD+'\n']);noState(fx,'core');
  fx.writeCfg((c)=>{c.guard_host_uids=[REAL];});const y=node(RUN,[fx.cfgPath],{env:{MCP_U9_GUARD:'none'}});assert.deepEqual([y.status,y.stderr],[2,'STARTUP_SHELL_UID_IS_GUARD_HOST\n'],'earlier checks still refuse first');
});});
test('bin/mcp-shell-admin.mjs owner-clear (production): bad command line -> ADMIN_USAGE; test-uid signer files -> config refusal; rc 2, empty stdout',async()=>{await withU9Fx(async(fx)=>{
  for(const args of [['owner-clear'],['owner-clear',fx.cfgPath],['owner-clear',fx.cfgPath,'/a'],['owner-clear',fx.cfgPath,'/a','/b','/c'],['owner-clear','','/a','/b']]){
    const r=node(ADMIN,args);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','ADMIN_USAGE\n'],JSON.stringify(args));}
  const r=node(ADMIN,['owner-clear',fx.cfgPath,'/x/s','/x/g']);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','STARTUP_CONFIG_NOT_OWNER\n']);
  const u=node(ADMIN,['release-stale-lock',fx.cfgPath]);assert.equal(u.status,2);assert.equal(u.stdout,'');assert.match(u.stderr,/^[A-Z0-9_]+\n$/,'the other commands are unchanged');
  noState(fx,'admin');
});});
// ---------- start-up refusals of the core (seam env) ----------
test('start-up refusals: each failure is ONE code, rc 2, and leaves no lock behind',async()=>{
  const cases=[
    ['usage',(fx)=>{},{argv:[]},LC.USAGE],
    ['shell uid is a Guard-host uid',(fx)=>fx.writeCfg((c)=>{c.guard_host_uids=[REAL];}),{},'STARTUP_SHELL_UID_IS_GUARD_HOST'],
    ['ssh-keygen missing',(fx)=>{},{env:{sshKeygen:'/nonexistent/ssh-keygen'}},'SSH_KEYGEN_MISSING'],
    ['signer files not root-owned (verifier rootUid 0)',(fx)=>{},{env:{rootUid:0}},'NOT_ROOT_OWNED'],
    ['config principal differs from the profile',(fx)=>fx.writeCfg((c)=>{c.owner_clear.principal=PRIN2;}),{},'PROFILE_PRINCIPAL_MISMATCH'],
    ['tool table pin mismatch',(fx)=>fx.writeCfg((c)=>{c.tool_table_pin='ab'.repeat(32);}),{},'TOOL_TABLE_PIN_MISMATCH'],
    ['Guard factory throws',(fx)=>{},{guard:{throwOnCreate:true}},LC.GUARD],
    ['Guard without approve()',(fx)=>{},{guard:{noApprove:true}},LC.GUARD],
    ['corrupt block store',(fx)=>fx.writeBlocks('garbage\n'),{},'STARTUP_STORE_LINE_BAD'],
    ['corrupt nonce store',(fx)=>fx.writeNonces('garbage\n'),{},'STARTUP_NONCE_LINE_BAD'],
    ['a clear whose nonce is not recorded',(fx)=>{const b=build([START(),BLOCK(1,'OUTCOME_UNKNOWN')]);fx.writeBlocks(build([START(),BLOCK(1,'OUTCOME_UNKNOWN'),CLEAR(1,b.blockSha[1])]).text);},{},'STARTUP_CLEAR_WITHOUT_NONCE'],
  ];
  for(const [n,prep,o,code] of cases){await withU9Fx(async(fx)=>{
    prep(fx);const st=await start(fx,o);assert.deepEqual([st.r.ok,st.r.rc,st.r.code,st.r.stderr],[false,2,code,code+'\n'],n);
    assert.equal(existsSync(fx.lockPath),false,n+': lock released');});}
  await withU9Fx(async(fx)=>{const held=acquireInstanceLock(fx.lockPath,{ownerUid:REAL,now:Date.now});assert.equal(held.ok,true);const before=readFileSync(fx.lockPath);
    const st=await start(fx);assert.deepEqual([st.r.ok,st.r.code],[false,'STARTUP_LOCK_HELD']);assert.deepEqual(readFileSync(fx.lockPath),before,'the holder lock is untouched');
    assert.equal(existsSync(fx.blockPath),false,'no store opened');assert.equal(st.fg.created,0,'no Guard built');held.release();});
});
// ---------- normal run over stdio ----------
test('normal run over stdio (in-process runShellProcess): initialize, tools/list, a gated call gives a card; EOF closes with rc 0 and removes the lock',async()=>{await withU9Fx(async(fx)=>{
  const fg=fakeGuardFactory();const {env}=seamEnv({createGuard:fg.factory});const io=mkIo();
  const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true);assert.equal(existsSync(fx.lockPath),true,'the lock is held while running');
  for(const m of INIT)io.send(m);io.send({jsonrpc:'2.0',id:5,method:'tools/list'});io.send(callMsg(6));
  assert.equal((await io.reply(1)).result.serverInfo.name,'immune-guard-mcp');assert.deepEqual((await io.reply(5)).result.tools.map((t)=>t.name),['git_push','guard_status']);
  const c=sc(await io.reply(6));assert.equal(c.status,'pending_approval');assert.equal(fg.guard.calls.length,1);
  io.io.input.end();await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),0);assert.deepEqual(io.errs,[]);assert.equal(existsSync(fx.lockPath),false);
});});
test('normal run over the REAL process stdio (runner subprocess): card, then EOF -> exit 0, lock removed; a second shell is refused while one runs',async()=>{await withU9Fx(async(fx)=>{
  const p=spawn(process.execPath,[RUN,fx.cfgPath],{cwd:ROOT,env:{...process.env,MCP_U9_GUARD:'card'},stdio:['pipe','pipe','pipe']});
  let out='',err='';p.stdout.on('data',(d)=>{out+=d;});p.stderr.on('data',(d)=>{err+=d;});
  const exited=new Promise((res)=>p.on('close',(code)=>res(code)));
  let second,code;
  try{
    for(const m of [...INIT,callMsg(2)])p.stdin.write(JSON.stringify(m)+'\n');
    const t0=Date.now();while(!out.includes('"id":2')&&Date.now()-t0<15000)await new Promise((r)=>setTimeout(r,25));
    second=node(RUN,[fx.cfgPath],{env:{MCP_U9_GUARD:'card'},timeout:15000});
  }finally{
    p.stdin.end();const t=setTimeout(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill('SIGTERM');},5000);   // only this test's own child, and only if EOF did not end it
    code=await exited;clearTimeout(t);
  }
  assert.deepEqual([second.status,second.stdout,second.stderr],[2,'','STARTUP_LOCK_HELD\n'],'single instance');
  const lines=out.trim().split('\n').map((l)=>JSON.parse(l));assert.equal(sc(lines.find((m)=>m.id===2)).status,'pending_approval');
  assert.equal(code,0);assert.equal(err,'');assert.equal(existsSync(fx.lockPath),false);
});});
// ---------- block, latch, store full ----------
test('approveAndRecord: SINK_FAILED (+ SCREEN) -> unknown; the same call is REREQUEST_BLOCKED without calling the Guard, also after a restart',async()=>{await withU9Fx(async(fx)=>{
  const a=await withCard(fx);a.fg.approveRet={decision:'DENY',reasons:[SCREEN,'SINK_FAILED'],detail:'secret'};
  assert.deepEqual(await a.s.approveAndRecord(a.nonce,'SIG',{screenSha:'x'}),{ok:true,status:'unknown'});
  assert.equal(readFileSync(fx.blockPath,'utf8').includes('secret'),false,'the detail is never recorded');
  const n=a.fg.guard.calls.length;const again=await a.d.call(3);assert.deepEqual([again.status,again.code],['refused',G.BLOCKED]);assert.equal(a.fg.guard.calls.length,n,'Guard not called');
  a.s.close();assert.equal(existsSync(fx.lockPath),false);
  const b=await start(fx);assert.equal(b.r.ok,true);const d=drive(b.r.session);await d.init();const x=await d.call(2);assert.deepEqual([x.status,x.code],['refused',G.BLOCKED],'durable across restart');
  assert.equal(b.fg.guard.calls.length,0);const other=await d.call(3,{...PUSH,content:'other'});assert.equal(other.status,'pending_approval','other args are not blocked');b.r.session.close();
});});
test('approveAndRecord: EXECUTED is recorded once; a second answer for the same nonce is M8_OUTCOME_DUPLICATE without calling approve(); unknown nonce and SCREEN-only write nothing',async()=>{await withU9Fx(async(fx)=>{
  const a=await withCard(fx);const sz0=readFileSync(fx.blockPath).length;
  assert.deepEqual(await a.s.approveAndRecord('f'.repeat(64),'SIG',{}),{ok:false,code:G.UNKNOWN_NONCE});assert.equal(a.fg.approves.length,0);
  a.fg.approveRet={decision:'DENY',reasons:[SCREEN]};assert.deepEqual(await a.s.approveAndRecord(a.nonce,'SIG',{}),{ok:true,recorded:false});
  assert.equal(readFileSync(fx.blockPath).length,sz0,'nothing written for a pending card');
  a.fg.approveRet={decision:'EXECUTED'};assert.deepEqual(await a.s.approveAndRecord(a.nonce,'SIG',{}),{ok:true,status:'executed'});
  a.fg.approveRet={decision:'DENY',reasons:['SINK_FAILED']};const n=a.fg.approves.length;
  assert.deepEqual(await a.s.approveAndRecord(a.nonce,'SIG',{}),{ok:false,code:G.DUPLICATE});assert.equal(a.fg.approves.length,n,'approve() not called again');
  assert.equal(a.s.stopped(),null,'a duplicate does not stop the shell');
  const o=readFileSync(fx.blockPath,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)).filter((l)=>l.type==='outcome');
  assert.deepEqual(o.map((l)=>[l.nh,l.status]),[[sha(a.nonce),'executed']],'one outcome, never overwritten');
  const again=await a.d.call(3);assert.equal(again.status,'pending_approval','executed leaves no block');a.s.close();
});});
test('approveAndRecord: a durable write that fails stops the shell (M8_RECORD_FAILED, rc 2 over stdio); later calls are refused',async()=>{await withU9Fx(async(fx)=>{
  const fg=fakeGuardFactory();const {env}=seamEnv({createGuard:fg.factory});const io=mkIo();
  const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true);const s=r.session;
  for(const m of INIT)io.send(m);io.send(callMsg(2));assert.equal(sc(await io.reply(2)).status,'pending_approval');
  const nonce=nonceOf(fg);
  fg.approveRet=()=>{chmodSync(fx.blockPath,0o640);return {decision:'DENY',reasons:['SINK_FAILED']};};   // the live check before the write fails
  assert.deepEqual(await s.approveAndRecord(nonce,'SIG',{}),{ok:false,code:G.RECORD});
  await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),2);assert.deepEqual(io.errs,[G.RECORD+'\n']);assert.equal(s.stopped(),G.RECORD);
  assert.deepEqual(await s.approveAndRecord(nonce,'SIG',{}),{ok:false,code:G.DEAD});chmodSync(fx.blockPath,0o600);
});});
test('block gate: STORE_FULL refuses new gated calls without calling the Guard (start-up warning line emitted)',async()=>{await withU9Fx(async(fx)=>{
  fx.writeBlocks(build([START()]).text);
  const st=await start(fx,{env:{caps:{events:3,reserveEvents:1}}});assert.equal(st.r.ok,true,JSON.stringify(st.r));
  assert.equal(st.warns.length,1);assert.match(st.warns[0],/^STARTUP_STORE_EVENTS_LOW events=2 usable=2 remaining=0\n$/);
  const d=drive(st.r.session);await d.init();const x=await d.call(2);assert.deepEqual([x.status,x.code],['refused',G.FULL]);assert.equal(st.fg.guard.calls.length,0);st.r.session.close();
});});
// ---------- tamper / missing latch at run time ----------
test('tamper / missing store at run time: the next gated call is M8_STORE_INTEGRITY, the Guard is not called, the shell stops (one code line, rc 2)',async()=>{
  const cases=[['block store appended',(fx)=>appendFileSync(fx.blockPath,'x\n')],['block store removed',(fx)=>unlinkSync(fx.blockPath)],
    ['nonce store appended',(fx)=>appendFileSync(fx.noncePath,nonceText([{nonce_h:nh(1),at:new Date().toISOString()}]))],['nonce store removed',(fx)=>unlinkSync(fx.noncePath)],
    ['block store mode changed',(fx)=>chmodSync(fx.blockPath,0o644)]];
  for(const [n,tamper] of cases){await withU9Fx(async(fx)=>{
    const fg=fakeGuardFactory();const {env}=seamEnv({createGuard:fg.factory});const io=mkIo();
    const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,n);for(const m of INIT)io.send(m);await io.reply(1);
    tamper(fx);io.send(callMsg(2));const x=sc(await io.reply(2));assert.deepEqual([x.status,x.code],['refused',G.INTEGRITY],n);assert.equal(fg.guard.calls.length,0,n);
    await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),2,n);assert.deepEqual(io.errs,[G.INTEGRITY+'\n'],n);
    const y=await r.session.server.handleLine(JSON.stringify(callMsg(3)),null);assert.equal(y.error?.data?.code,'CLOSED',n+': the stopped server answers nothing more');
    try{chmodSync(fx.blockPath,0o600);}catch{}
    const b=await start(fx);if(n.includes('removed')){assert.equal(b.r.ok,true,n+': KNOWN LIMIT: a store removed while the shell is stopped is re-created at the next start (pinned, not a fix)');b.r.session.close();}
    else if(n==='block store appended')assert.deepEqual([b.r.ok,b.r.code],[false,'STARTUP_STORE_LINE_BAD'],n+': a broken store refuses the next start');
    else b.r.ok&&b.r.session.close();   // the appended nonce line is a VALID chained line (same-uid writer): caught at run time only
  });}
});
// ---------- owner clear (real ssh-keygen) and restart ----------
test('owner-clear (admin runner, real ssh-keygen): refused while the shell runs; wrong namespace refused; the owner-signed statement clears; the restarted shell sees it',async()=>{await withU9Fx(async(fx)=>{
  const a=await withCard(fx);a.fg.approveRet={decision:'DENY',reasons:['SINK_FAILED']};assert.equal((await a.s.approveAndRecord(a.nonce,'SIG',{})).status,'unknown');
  const bo=openBlockStoreCore({path:fx.blockPath,dir:fx.state,exists:true},{ownerUid:REAL,now:Date.now});const blk=bo.store.blocks()[0];bo.store.close();
  assert.equal(blk.cause,'OUTCOME_UNKNOWN');
  const t=Date.now();const s=buildClearStatement({type:'clear-rerequest-block',principal:PRIN,target:blk.key+':'+blk.block_sha256,issued_at:isoS(t),expires_at:isoS(t+300000),nonce:sha('u9-clear-1')});
  const sf=join(fx.base,'clr-stmt'),gf=join(fx.base,'clr-sig'),bad=join(fx.base,'clr-sig-bad');
  writeFileSync(sf,s,{mode:0o600});writeFileSync(gf,sign(OWNER,NS_CLEAR,s),{mode:0o600});writeFileSync(bad,sign(OWNER,NS_APPROVE,s),{mode:0o600});
  const held=node(ARUN,['owner-clear',fx.cfgPath,sf,gf]);assert.deepEqual([held.status,held.stdout,held.stderr],[2,'','STARTUP_LOCK_HELD\n'],'refused while the shell runs');
  a.s.close();
  const w=node(ARUN,['owner-clear',fx.cfgPath,sf,bad]);assert.deepEqual([w.status,w.stdout,w.stderr],[2,'','CLEAR_VERIFY_FAILED\n'],'approve namespace');
  const inp=node(ARUN,['owner-clear',fx.cfgPath,sf,'relative/sig']);assert.deepEqual([inp.status,inp.stderr],[2,'ADMIN_CLEAR_INPUT_BAD\n']);
  const b0=await start(fx);const d0=drive(b0.r.session);await d0.init();assert.equal((await d0.call(2)).code,G.BLOCKED,'still blocked before the clear');b0.r.session.close();
  const ok=node(ARUN,['owner-clear',fx.cfgPath,sf,gf]);assert.deepEqual([ok.status,ok.stdout,ok.stderr],[0,'OWNER_CLEARED\n','']);
  assert.equal(existsSync(fx.lockPath),false);
  const re=node(ARUN,['owner-clear',fx.cfgPath,sf,gf]);assert.equal(re.status,2);assert.match(re.stderr,/^CLEAR_(NONCE_REUSED|NO_SUCH_BLOCK)\n$/,'the same statement cannot be used twice');
  const b=await start(fx);assert.equal(b.r.ok,true,JSON.stringify(b.r));const d=drive(b.r.session);await d.init();
  assert.equal((await d.call(2)).status,'pending_approval','the restarted shell no longer blocks the cleared key');b.r.session.close();
});});
// ---------- stale lock release ----------
test('stale lock: a lock left by a dead process refuses the shell (STARTUP_LOCK_HELD); release-stale-lock (admin runner) releases it; the shell then starts',async()=>{await withU9Fx(async(fx)=>{
  const s0=await start(fx);assert.equal(s0.r.ok,true);s0.r.session.close();
  const dead=spawnSync(process.execPath,['-e','']).pid;assert.equal(existsSync('/proc/'+dead),false,'the recorded pid has exited');
  const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
  writeFileSync(fx.lockPath,JSON.stringify({pid:dead,started_at:new Date().toISOString(),proc_start:'1',boot_id:boot})+'\n',{mode:0o600});chmodSync(fx.lockPath,0o600);
  const st=await start(fx);assert.deepEqual([st.r.ok,st.r.code],[false,'STARTUP_LOCK_HELD']);assert.equal(existsSync(fx.lockPath),true,'never auto-reclaimed');
  const r=node(ARUN,['release-stale-lock',fx.cfgPath]);assert.deepEqual([r.status,r.stdout,r.stderr],[0,'LOCK_RELEASED DEAD\n','']);
  assert.equal(existsSync(fx.lockPath),false);
  const ok=await start(fx);assert.equal(ok.r.ok,true,JSON.stringify(ok.r));ok.r.session.close();
});});

test('approveAndRecord: a tampered store or a block on the same request stops the approval before the Guard',async()=>{await withU9Fx(async(fx)=>{
  const a=await withCard(fx);
  // a second card for the same request while the first is out of the pending list
  const first=a.fg.guard.pending.get(a.nonce);a.fg.guard.pending.delete(a.nonce);
  assert.equal((await a.d.call(3)).status,'pending_approval');
  const second=nonceOf(a.fg);assert.notEqual(second,a.nonce);a.fg.guard.pending.set(a.nonce,first);
  assert.equal(a.s.denyAndRecord(second),true);
  assert.deepEqual(await a.s.approveAndRecord(a.nonce,'SIG',{}),{ok:true,status:'refused'});
  assert.equal(a.fg.approves.length,0,'approve() not called');
  const o=readFileSync(fx.blockPath,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)).find((l)=>l.type==='outcome'&&l.nh===sha(a.nonce));
  assert.equal(o.code,G.HUMAN_REJECTED);
  assert.equal((await a.d.call(4,{...PUSH,content:'other'})).status,'pending_approval');
  chmodSync(fx.noncePath,0o640);
  assert.deepEqual(await a.s.approveAndRecord(nonceOf(a.fg),'SIG',{}),{ok:false,code:G.INTEGRITY});
  assert.equal(a.fg.approves.length,0);assert.equal(a.s.stopped(),G.INTEGRITY);
  chmodSync(fx.noncePath,0o600);a.s.close();
});});
