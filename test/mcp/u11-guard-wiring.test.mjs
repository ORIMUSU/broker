// the launcher wired to the REAL s4 Guard (the s4 tree stays a separate, read-only checkout reached
// through the config's guard_wiring and src/mcp/guard-wiring.mjs). End to end: MCP over stdio -> block gate -> the real s4 Guard (test mode) -> the
// real s4 actuatorSink -> a throwaway s4 Broker (its own state dir under .tmp-run, LOCAL bare git repo, no network) -> owner approval with a real
// ssh-keygen signature (throwaway test key) -> M8 durable outcome -> restart / owner clear. rootUid = the test uid stands in for root (root ownership is
// NOT proved here). Not covered (remaining prerequisites): a production-mode s4 Guard (prod verifier, loadTasks, Guard-host uid split, the real Broker),
// an owner approve channel into a running production shell. Skipped with a visible reason when the s4 checkout is absent.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,existsSync,mkdtempSync,mkdirSync,writeFileSync,copyFileSync,chmodSync,symlinkSync,appendFileSync,rmSync,unlinkSync,linkSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {startShellCore,runShellProcess,LAUNCH_CODES as LC,GATE_CODES as G} from '../../src/mcp/launcher-core.mjs';
import {productionLauncherEnv} from '../../src/mcp/launcher-prod.mjs';
import {loadGuardWiring,s4SrcPin,WIRING_CODES as W,checkWiringShape} from '../../src/mcp/guard-wiring.mjs';
import {openBlockStoreCore} from '../../src/mcp/block-store-core.mjs';
import {buildClearStatement} from '../../src/mcp/clear-statement.mjs';
import {computeListSha256} from '../../src/mcp/tool-table.mjs';
import {REAL,OWNER,sign,PRIN,NS_CLEAR,isoS} from './helpers/clear-fx.mjs';
import {ROOT,withU9Fx,seamEnv,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
import {S4,S4_SKIP,HOST,REF,hostMod,seamWiredEnv,startS4Broker,wiringFor} from './helpers/u11-fx.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const ARUN=join(ROOT,'test','mcp','helpers','u9-admin-run.mjs');
const node=(file,args)=>spawnSync(process.execPath,[file,...args],{encoding:'utf8',cwd:ROOT,env:process.env,timeout:30000,killSignal:'SIGTERM'});
const PIN=computeListSha256(['git_push']);
const push=(text)=>({ref:REF,path:'notes/u11-'+sha(text).slice(0,8)+'.txt',content:text});
const noState=(fx,n)=>{assert.equal(existsSync(fx.lockPath),false,n+': no lock');assert.equal(existsSync(fx.blockPath),false,n+': no block store');assert.equal(existsSync(fx.noncePath),false,n+': no nonce store');};
const opt={skip:S4_SKIP,timeout:120000};
// ONE base for the whole file under .tmp-run (s4's rig builds its C helpers once per process into the first base it sees); removed after the file
const FBASE=S4_SKIP?null:mkdtempSync(join(ROOT,'.tmp-run','u11-'));
test.after(()=>{if(FBASE)rmSync(FBASE,{recursive:true,force:true});});
/** a launcher fixture + a throwaway Broker + a config wired to the real s4 Guard; f(ctx) runs; the Broker is ALWAYS stopped */
async function withWired(o,f){await withU9Fx(async(fx)=>{
  const base=mkdtempSync(join(FBASE,'s4-'));const br=await startS4Broker(base,o.behaviours??['ok']);
  try{fx.writeCfg((c)=>{c.tool_table_pin=PIN;c.guard_wiring=wiringFor(br,o.wiring??{});});return await f({fx,br,base});}
  finally{br.stop();}
});}
const signApprove=async(s,br,guard,nonce)=>{const st=guard.pendingList().find((p)=>p.nonce===nonce).statement;
  return s.approveAndRecord(nonce,br.ap.sign(Buffer.from(st)),{screenSha:sha(Buffer.from(st))});};
const blocksOf=(fx)=>{const b=openBlockStoreCore({path:fx.blockPath,dir:fx.state,exists:true},{ownerUid:REAL,now:Date.now});const x=b.store.blocks();b.store.close();return x;};

test('wiring loader: the shape and every path rule refuse with ONE WIRING_* code, BEFORE the lock or a store is touched',opt,async()=>{await withWired({},async({fx,br,base})=>{
  const links=[];try{
  const good=wiringFor(br);
  // (the links below live in FBASE, never under fx.base, and are unlinked in finally: a cleanup walk must never reach the s4 checkout through them)
  // a symlinked s4 dir, an untrusted (group-writable) host copy, a host module without createShellGuard, a host module that throws at import,
  // and a fake s4 tree whose guard.mjs has no createGuard (pinned, so the API check is what refuses)
  const ln=join(base,'s4-link');symlinkSync(S4,ln);links.push(ln);
  const hd=join(base,'hosts');mkdirSync(hd,{mode:0o755});chmodSync(hd,0o755);
  const gw=join(hd,'gw.mjs');copyFileSync(HOST,gw);chmodSync(gw,0o664);
  const noexp=join(hd,'noexp.mjs');writeFileSync(noexp,'export const x=1;\n',{mode:0o644});chmodSync(noexp,0o644);
  const boom=join(hd,'boom.mjs');writeFileSync(boom,'throw new Error("boom /secret");\n',{mode:0o644});chmodSync(boom,0o644);
  const fake=join(base,'fake-s4');mkdirSync(join(fake,'src'),{recursive:true,mode:0o755});chmodSync(fake,0o755);chmodSync(join(fake,'src'),0o755);
  for(const [n,t] of [['guard.mjs','export const notCreateGuard=1;\n'],['external-send.mjs','export const isExternalSend=()=>true;export const EXTERNAL_SEND_TOOLS=["git_push"];\n'],['nonoverridable.mjs','export const NON_OVERRIDABLE="DENY_NON_OVERRIDABLE";\n']]){
    writeFileSync(join(fake,'src',n),t,{mode:0o644});chmodSync(join(fake,'src',n),0o644);}
  const fakeSym=join(base,'fake-s4-sym');mkdirSync(join(fakeSym,'src'),{recursive:true,mode:0o755});chmodSync(fakeSym,0o755);chmodSync(join(fakeSym,'src'),0o755);symlinkSync(join(S4,'src','guard.mjs'),join(fakeSym,'src','guard.mjs'));links.push(join(fakeSym,'src','guard.mjs'));
  const mkFake=(name,files)=>{const d=join(base,name);mkdirSync(join(d,'src'),{recursive:true,mode:0o755});chmodSync(d,0o755);chmodSync(join(d,'src'),0o755);
    for(const [n,t] of Object.entries(files)){writeFileSync(join(d,'src',n),t,{mode:0o644});chmodSync(join(d,'src',n),0o644);}return d;};
  const EXT='export const isExternalSend=()=>true;export const EXTERNAL_SEND_TOOLS=["git_push"];\n',NONOV='export const NON_OVERRIDABLE="DENY_NON_OVERRIDABLE";\n',GUARD='export function createGuard(){}\n';
  const fNoGuard=mkFake('f-noguard',{'external-send.mjs':EXT,'nonoverridable.mjs':NONOV});
  const fBadExt=mkFake('f-badext',{'guard.mjs':GUARD,'external-send.mjs':'export const x=1;\n','nonoverridable.mjs':NONOV});
  const fBadNonov=mkFake('f-badnonov',{'guard.mjs':GUARD,'external-send.mjs':EXT,'nonoverridable.mjs':'export const NON_OVERRIDABLE="not a code";\n'});
  const big={};for(let i=0;i<513;i++)big[`f${i}.mjs`]='\n';const fBig=mkFake('f-big',big);
  const fGwFile=mkFake('f-gwfile',{'guard.mjs':GUARD,'external-send.mjs':EXT,'nonoverridable.mjs':NONOV});chmodSync(join(fGwFile,'src','guard.mjs'),0o664);
  const fGwDir=mkFake('f-gwdir',{'guard.mjs':GUARD,'external-send.mjs':EXT,'nonoverridable.mjs':NONOV});mkdirSync(join(fGwDir,'src','sub'),{mode:0o775});chmodSync(join(fGwDir,'src','sub'),0o775);
  const gwd=join(base,'gwdir');mkdirSync(gwd,{mode:0o775});chmodSync(gwd,0o775);const gwdHost=join(gwd,'h.mjs');copyFileSync(HOST,gwdHost);chmodSync(gwdHost,0o644);
  const nl=join(hd,'nl.mjs');copyFileSync(HOST,nl);chmodSync(nl,0o644);linkSync(nl,join(hd,'nl2.mjs'));
  const cases=[
    ['not an object',(w)=>'x',null,'STARTUP_CONFIG_BAD_TYPE'],
    ['unknown key',(w)=>({...w,extra:1}),null,W.BAD],
    ['pin missing',(w)=>{const x={...w};delete x.s4_src_sha256;return x;},null,W.BAD],
    ['pin not hex',(w)=>({...w,s4_src_sha256:'Z'.repeat(64)}),null,W.BAD],
    ['host_options not an object',(w)=>({...w,host_options:[1]}),null,W.BAD],
    ['relative s4_dir',(w)=>({...w,s4_dir:'work/s4'}),null,W.NOT_ABS],
    ['relative host_module',(w)=>({...w,host_module:'test/helpers/u11-host.mjs'}),null,W.NOT_ABS],
    ['s4_dir not normalised',(w)=>({...w,s4_dir:S4+'/../'+S4.split('/').at(-1)}),null,W.PATH],
    ['host_module not .mjs',(w)=>({...w,host_module:HOST.replace(/\.mjs$/,'.js')}),null,W.PATH],
    ['missing s4_dir',(w)=>({...w,s4_dir:join(base,'nope')}),null,W.UNREADABLE],
    ['symlinked s4_dir',(w)=>({...w,s4_dir:ln}),null,W.SYMLINK],
    ['symlink inside the s4 src tree',(w)=>({...w,s4_dir:fakeSym,s4_src_sha256:'0'.repeat(64)}),null,W.SYMLINK],
    ['s4 not owned by rootUid',(w)=>w,REAL+1,W.UNTRUSTED],
    ['group-writable host module',(w)=>({...w,host_module:gw}),null,W.UNTRUSTED],
    ['pin mismatch',(w)=>({...w,s4_src_sha256:'0'.repeat(64)}),null,W.PIN],
    ['s4 API missing (no createGuard)',(w)=>({...w,s4_dir:fake,s4_src_sha256:s4SrcPin(fake,{rootUid:REAL})}),null,W.API],
    ['host module without createShellGuard',(w)=>({...w,host_module:noexp}),null,W.HOST_API],
    ['host module throws at import',(w)=>({...w,host_module:boom}),null,W.LOAD],
    ['host_module missing',(w)=>{const x={...w};delete x.host_module;return x;},null,W.BAD],
    ['symlink in an ancestor of s4_dir',(w)=>({...w,s4_dir:join(ln,'src')}),null,W.SYMLINK],
    ['an ancestor of host_module is a file',(w)=>({...w,host_module:join(HOST,'x.mjs')}),null,W.UNTRUSTED],
    ['s4_dir is a file',(w)=>({...w,s4_dir:join(S4,'README.md')}),null,W.UNTRUSTED],
    ['group-writable ancestor of host_module',(w)=>({...w,host_module:gwdHost}),null,W.UNTRUSTED],
    ['hard-linked host module (nlink 2)',(w)=>({...w,host_module:nl}),null,W.UNTRUSTED],
    ['s4 src tree over the file cap',(w)=>({...w,s4_dir:fBig,s4_src_sha256:'0'.repeat(64)}),null,W.UNTRUSTED],
    ['group-writable file inside the s4 src tree',(w)=>({...w,s4_dir:fGwFile,s4_src_sha256:'0'.repeat(64)}),null,W.UNTRUSTED],
    ['group-writable directory inside the s4 src tree',(w)=>({...w,s4_dir:fGwDir,s4_src_sha256:'0'.repeat(64)}),null,W.UNTRUSTED],
    ['s4 tree without src/guard.mjs',(w)=>({...w,s4_dir:fNoGuard,s4_src_sha256:s4SrcPin(fNoGuard,{rootUid:REAL})}),null,W.API],
    ['s4 external-send.mjs without isExternalSend',(w)=>({...w,s4_dir:fBadExt,s4_src_sha256:s4SrcPin(fBadExt,{rootUid:REAL})}),null,W.API],
    ['s4 NON_OVERRIDABLE not a code',(w)=>({...w,s4_dir:fBadNonov,s4_src_sha256:s4SrcPin(fBadNonov,{rootUid:REAL})}),null,W.API],
  ];
  for(const [n,edit,ruid,code] of cases){
    fx.writeCfg((c)=>{c.tool_table_pin=PIN;c.guard_wiring=edit(good);});
    const {env}=seamWiredEnv(ruid===null?{}:{wireGuard:(w)=>loadGuardWiring(w,{rootUid:ruid,requireProdGuard:false})});
    const r=await startShellCore([fx.cfgPath],env);assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,code,code+'\n'],n);noState(fx,n);
  }
  // a config with guard_wiring but an env without the wiring loader: still the host-wiring refusal (nothing wired silently)
  fx.writeCfg((c)=>{c.tool_table_pin=PIN;c.guard_wiring=good;});
  const {env}=seamEnv();const r=await startShellCore([fx.cfgPath],env);assert.deepEqual([r.ok,r.code],[false,LC.NO_GUARD]);noState(fx,'no wireGuard');
  // the production env's wiring rule (rootUid 0): this test-uid-owned s4 checkout is refused as untrusted, before anything is touched
  const p=await productionLauncherEnv().wireGuard(good);assert.deepEqual(p,{ok:false,code:W.UNTRUSTED});
  assert.equal(productionLauncherEnv().createGuard,null,'no in-process factory in production');
  assert.throws(()=>checkWiringShape({...good,host_options:{a:'x'.repeat(17000)}}),{code:W.BAD},'host_options size cap');
  assert.deepEqual(await loadGuardWiring(null,{rootUid:REAL}),{ok:false,code:W.BAD},'not an object (direct)');
  }finally{for(const l of links)try{unlinkSync(l);}catch{}}
});});

test('real s4 Guard over stdio: tools/list; git_push -> real card (Broker bind); guard_status; owner SSH-signed approve -> EXECUTED, one commit; close ends the Guard session (rc 0)',opt,async()=>{await withWired({},async({fx,br})=>{
  const {handles}=await hostMod();const n0=handles.length;
  const {env}=seamWiredEnv();const io=mkIo();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));
  const h=handles[n0];assert.ok(h&&h.guard.mode==='test','the host module built a real s4 Guard');
  for(const m of INIT)io.send(m);await io.reply(1);
  io.send({jsonrpc:'2.0',id:2,method:'tools/list',params:{}});const tl=await io.reply(2);assert.deepEqual(tl.result.tools.map((t)=>t.name),['git_push','guard_status']);
  const A=push('U11 first push.');io.send(callMsg(3,A));const c=sc(await io.reply(3));assert.equal(c.status,'pending_approval',JSON.stringify(c));
  const pl=h.guard.pendingList();assert.equal(pl.length,1);const nonce=pl[0].nonce;assert.match(pl[0].statement,/^IMMUNE-APPROVAL-v1\n/);
  assert.match(JSON.parse(pl[0].statement.slice(19)).bind_sha256,/^[0-9a-f]{64}$/,'the Broker actuate_prepare bind is on the card');
  io.send(callMsg(4,{pending_id:c.pending_id},'guard_status'));assert.equal(sc(await io.reply(4)).status,'pending_approval');
  assert.equal(br.records(),0,'nothing pushed before the owner signs');
  const bad=await r.session.approveAndRecord(nonce,'not a signature',{screenSha:sha(Buffer.from(pl[0].statement))});
  assert.equal(bad.ok,true);assert.equal(bad.status,'refused',JSON.stringify(bad));assert.equal(br.records(),0,'a bad signature runs nothing');
  // the reservation burned the nonce (s4 H1): a fresh card is needed; the refused outcome removed the block, so the same args may ask again
  io.send(callMsg(5,A));const c2=sc(await io.reply(5));assert.equal(c2.status,'pending_approval',JSON.stringify(c2));
  const n2=h.guard.pendingList().at(-1).nonce;assert.notEqual(n2,nonce);
  const ok=await signApprove(r.session,br,h.guard,n2);assert.match(ok.attempt_ref??'',/^[0-9a-f]{12}$/,JSON.stringify(ok));assert.deepEqual(ok,{ok:true,status:'executed',attempt_ref:ok.attempt_ref,verification:'MATCH'},JSON.stringify(ok));
  assert.equal(br.records(),1,'exactly one commit in the bare repo');
  io.send(callMsg(6,{pending_id:c2.pending_id},'guard_status'));assert.equal(sc(await io.reply(6)).status,'executed');
  assert.equal((await r.session.approveAndRecord(n2,'x',{})).code,G.DUPLICATE,'write-once: approve() is not called again');
  io.send(callMsg(7,A));assert.equal(sc(await io.reply(7)).status,'pending_approval','EXECUTED removed the block: the same args may ask again');
  io.io.input.end();await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),0);
  assert.equal(h.closed(),1,'the host close ran');assert.equal((await h.guard.call(h.sessionId,'git_push',A)).decision,'SESSION_CLOSED','the Guard session was closed');
  assert.equal(existsSync(fx.lockPath),false,'lock released');
});});

test('real s4 Guard: a request the Guard denies (E-C session, 1a) is refused with the Guard code; no card, no block, nothing pushed',opt,async()=>{await withWired({wiring:{env:'E-C'}},async({fx,br})=>{
  const {handles}=await hostMod();const n0=handles.length;
  const {env}=seamWiredEnv();const r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true,JSON.stringify(r));const s=r.session;const h=handles[n0];
  for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);
  const x=sc(await s.server.handleLine(JSON.stringify(callMsg(2,push('E-C push.'))),null));
  assert.equal(x.status,'refused',JSON.stringify(x));assert.match(x.code,/^[A-Z][A-Z0-9_]+$/);assert.equal(h.guard.pendingList().length,0);
  assert.equal(blocksOf(fx).length,0,'no block for a request-time refusal');assert.equal(br.records(),0);s.close();
});});

test('real s4 Guard + M8: answer lost (Broker pushed, reply lost) -> unknown, durable block; REREQUEST_BLOCKED across a restart; owner clear (admin, real ssh-keygen) -> asks again',opt,async()=>{await withWired({behaviours:['error_created','ok','ok']},async({fx,br})=>{
  const {handles}=await hostMod();
  const A=push('U11 lost answer.');
  const {env}=seamWiredEnv();let r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true,JSON.stringify(r));let s=r.session;let h=handles.at(-1);
  for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);
  const c=sc(await s.server.handleLine(JSON.stringify(callMsg(2,A)),null));assert.equal(c.status,'pending_approval',JSON.stringify(c));
  const u=await signApprove(s,br,h.guard,h.guard.pendingList()[0].nonce);assert.deepEqual([u.ok,u.status],[true,'unknown'],JSON.stringify(u));
  const pend=h.guard.pendingList().length;
  const y=sc(await s.server.handleLine(JSON.stringify(callMsg(3,A)),null));assert.deepEqual([y.status,y.code],['refused',G.BLOCKED]);
  assert.equal(h.guard.pendingList().length,pend,'the Guard was not asked');s.close();
  const blk=blocksOf(fx);assert.equal(blk.length,1);assert.equal(blk[0].cause,'OUTCOME_UNKNOWN');   // read only after the shell closed its store
  r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true);s=r.session;for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);
  assert.equal(sc(await s.server.handleLine(JSON.stringify(callMsg(2,A)),null)).code,G.BLOCKED,'the block survives a restart');s.close();
  const t=Date.now();const st=buildClearStatement({type:'clear-rerequest-block',principal:PRIN,target:blk[0].key+':'+blk[0].block_sha256,issued_at:isoS(t),expires_at:isoS(t+300000),nonce:sha('u11-clear-1')});
  const sf=join(fx.base,'clr-stmt'),gf=join(fx.base,'clr-sig');writeFileSync(sf,st,{mode:0o600});writeFileSync(gf,sign(OWNER,NS_CLEAR,st),{mode:0o600});
  const ok=node(ARUN,['owner-clear',fx.cfgPath,sf,gf]);assert.deepEqual([ok.status,ok.stdout,ok.stderr],[0,'OWNER_CLEARED\n','']);
  r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true);s=r.session;h=handles.at(-1);for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);
  assert.equal(sc(await s.server.handleLine(JSON.stringify(callMsg(2,A)),null)).status,'pending_approval','cleared: the real Guard issues a new card');s.close();
});});

test('real s4 Guard: a store tampered while running stops the shell (M8_STORE_INTEGRITY, rc 2, one code line); the Guard is not asked; its session is closed',opt,async()=>{await withWired({},async({fx})=>{
  const {handles}=await hostMod();const n0=handles.length;
  const {env}=seamWiredEnv();const io=mkIo();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));const h=handles[n0];
  for(const m of INIT)io.send(m);await io.reply(1);
  appendFileSync(fx.blockPath,'{"tampered":true}\n');
  io.send(callMsg(2,push('after tamper')));const x=sc(await io.reply(2));assert.deepEqual([x.status,x.code],['refused',G.INTEGRITY]);
  assert.equal(h.guard.pendingList().length,0,'the Guard was not asked');
  await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),2);assert.deepEqual(io.errs.filter((l)=>!l.startsWith('GUARD_WARNING')),[G.INTEGRITY+'\n']);
  assert.equal(h.closed(),1);assert.equal(existsSync(fx.lockPath),false);
});});

test('the Guard the host module returns is checked: missing closeSession / session id, a throwing host, and (production rule) a test-mode Guard -> STARTUP_GUARD_FAILED; stores closed, lock released',opt,async()=>{await withWired({},async({fx,br})=>{
  for(const [n,shape,prod] of [['not an object','not_object',false],['no closeSession','no_close',false],['empty session id','no_session',false],['host throws','throw',false],['test-mode Guard under the production rule','ok',true]]){
    fx.writeCfg((c)=>{c.tool_table_pin=PIN;c.guard_wiring=wiringFor(br,{shape});});
    const {env}=seamWiredEnv(prod?{wireGuard:(w)=>loadGuardWiring(w,{rootUid:REAL,requireProdGuard:true})}:{});
    const r=await startShellCore([fx.cfgPath],env);assert.deepEqual([r.ok,r.rc,r.code,r.stderr],[false,2,LC.GUARD,LC.GUARD+'\n'],n);
    assert.equal(existsSync(fx.lockPath),false,n+': lock released');
  }
  const {handles}=await hostMod();assert.ok(handles.slice(-3).every((x)=>x.closed()>=1),'a refused Guard is closed (host close ran)');
  // s4.load serves ONLY files of the pinned src tree: a path-like name, a query and a name outside the tree are refused with WIRING_LOAD_FAILED
  fx.writeCfg((c)=>{c.tool_table_pin=PIN;c.guard_wiring=wiringFor(br,{shape:'probe_load'});});
  const {env}=seamWiredEnv();const r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true,JSON.stringify(r));
  assert.deepEqual(handles.at(-1).probe,['WIRING_LOAD_FAILED','WIRING_LOAD_FAILED','WIRING_LOAD_FAILED','WIRING_LOAD_FAILED']);r.session.close();
});});

test('real s4 Guard: a block or a tampered store that appears while the signature is verified stops the approval',opt,async()=>{await withWired({},async({fx,br})=>{
  const {handles}=await hostMod();const n0=handles.length;
  const {env}=seamWiredEnv();const r=await startShellCore([fx.cfgPath],env);assert.equal(r.ok,true,JSON.stringify(r));
  const s=r.session,g=handles[n0].guard;
  try{
    for(const m of INIT)await s.server.handleLine(JSON.stringify(m),null);
    const call=async(id,a)=>sc(await s.server.handleLine(JSON.stringify(callMsg(id,a)),null));
    const A=push('U11 race.');
    assert.equal((await call(2,A)).status,'pending_approval');
    const first=g.pendingList()[0].nonce;
    const running=signApprove(s,br,g,first);   // the card is now being verified and is not listed
    assert.equal(g.pendingList().length,0);
    const c2=await call(3,A);assert.equal(c2.status,'pending_approval',JSON.stringify(c2));
    assert.equal(s.denyAndRecord(g.pendingList()[0].nonce),true);
    const out=await running;
    assert.equal(out.status,'refused',JSON.stringify(out));
    assert.equal(br.records(),0);
    const row=readFileSync(fx.blockPath,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)).find((l)=>l.type==='outcome'&&l.nh===sha(first));
    assert.equal(row.code,G.HUMAN_REJECTED);

    assert.equal((await call(4,push('U11 tamper.'))).status,'pending_approval');
    const p=signApprove(s,br,g,g.pendingList()[0].nonce);
    chmodSync(fx.noncePath,0o640);
    assert.deepEqual(await p,{ok:false,code:G.INTEGRITY});
    assert.equal(br.records(),0);assert.equal(s.stopped(),G.INTEGRITY);
    chmodSync(fx.noncePath,0o600);
  }finally{s.close();}
});});
