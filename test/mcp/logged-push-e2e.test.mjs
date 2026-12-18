// MCP git_push on the Broker's logged path (git.push logged_refs), end to end: MCP client over stdio -> guard-mcp launcher (block gate) ->
// the REAL s4 Guard (test mode) -> its branded actuatorSink -> a REAL throwaway Broker (own state dir under .tmp-run) -> a REAL local bare git
// repository. Nothing leaves the machine (discord.post / resource.delete use the loopback mock counterparties in a child process).
// A git_push runs WITHOUT an owner card only when ALL hold, decided inside the Broker: logged_refs is configured and matches the ref, the ref
// is not main / master / release/* / refs/tags/* / refs/heads/HEAD / protected_refs, the caller's uid is in logged_push_uids, the delegation
// is pre-approving, the push is a plain fast-forward, and the git-push-logged audit line is written first. Every other case keeps the card or
// is refused; every other gated tool keeps the card. The engine-level part drives the Broker's decision directly (proofless requests from the
// logged-push uid) for the refusals an MCP client cannot even send (force flag, "+" refspec, moved tip, failed audit write).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,chmodSync,readFileSync,writeFileSync,copyFileSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {connect as netConnect} from 'node:net';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash,createHmac,randomBytes} from 'node:crypto';
import {runShellProcess} from '../../src/mcp/launcher-core.mjs';
import {computeListSha256} from '../../src/mcp/tool-table.mjs';
import {s4SrcPin} from '../../src/mcp/guard-wiring.mjs';
import {computeMetrics,parseText} from '../../tools/guard-metrics.mjs';
import * as GP from '../../src/actuators/git-push.mjs';
import {createActuatorEngine} from '../../src/actuate.mjs';
import {delegationSha as dsha} from '../../src/delegation.mjs';
import {REAL} from './helpers/clear-fx.mjs';
import {ROOT,withU9Fx,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
import {seamWiredEnv} from './helpers/u11-fx.mjs';
import {childCounterparty} from './helpers/kinds-fx.mjs';
import {interpretGuardResult} from '../../src/mcp/card.mjs';
import {createToolTable} from '../../src/mcp/tool-table.mjs';
import {isExternalSend} from '../../src/external-send.mjs';
import {sockDir} from '../helpers/sock-dir.mjs';
const S4=ROOT;const s4u=(rel)=>pathToFileURL(join(S4,rel)).href;
const LHOST=join(ROOT,'test','mcp','helpers','logged-host.mjs');
const lhostMod=()=>import(pathToFileURL(LHOST).href);
const FBASE=mkdtempSync(join(ROOT,'.tmp-run','logged-'));
test.after(()=>{rmSync(FBASE,{recursive:true,force:true});});
const opt={timeout:180000};
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const ENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,...a)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...a],{env:ENV,encoding:'utf8'});if(r.status!==0)throw Error('git '+a[0]+' '+r.stderr);return r.stdout.trim();};
const DEMO='refs/heads/feature/demo',FX='refs/heads/feature/x',MAIN='refs/heads/main',MASTER='refs/heads/master',REL='refs/heads/release/v1',HEADREF='refs/heads/HEAD',STAGING='refs/heads/staging';
const REFS=[DEMO,FX,MAIN,MASTER,REL,HEADREF,STAGING];
const LOGGED={logged_refs:['refs/heads/feature/*'],protected_refs:[STAGING]};
/** a local bare repository: every ref of REFS on one initial commit; denyNonFastForwards */
function mkRepo(base){const d=mkdtempSync(join(base,'git-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:ENV});g(bare,'config','receive.denyNonFastForwards','true');
  const blob=spawnSync('/usr/bin/git',['--git-dir='+bare,'hash-object','-w','--stdin'],{env:ENV,input:'x\n',encoding:'utf8'}).stdout.trim();
  const tree=spawnSync('/usr/bin/git',['--git-dir='+bare,'mktree'],{env:ENV,input:'100644 blob '+blob+'\tREADME\n',encoding:'utf8'}).stdout.trim();
  const first=g(bare,'commit-tree',tree,'-m','initial');for(const r of REFS)g(bare,'update-ref',r,first);
  const tips=()=>Object.fromEntries(REFS.map((r)=>[r,g(bare,'rev-parse',r)]));
  return {d,bare,first,tips,count:(ref)=>Number(g(bare,'rev-list','--count',ref))-1,cfg:{bare,work:join(d,'broker-work.git'),refs:REFS,test_only:true}};}
/** a throwaway Broker with git.push (policy = extra git.push config keys) and, with others:true, discord.post + resource.delete */
async function startBroker(base,{policy={},loggedUids=[REAL],approval='pre',others=false}={}){
  const rig=await import(s4u('test/rig.mjs'));const SA=await import(s4u('test/ssh-approver.mjs'));const H=await import(s4u('test/conformance/harness.mjs'));
  const R=mkRepo(base);const stops=[];const exp=new Date(Date.now()+3600000).toISOString();
  const dGit={v:1,delegator:'owner:t',agent:'agent:c1',op_kind:'git.push',target:{kind:'git_ref',id_pattern:'git:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:1000}],expires_at:exp,approval};
  const dels=[dGit];const delShas={'git.push':dsha(dGit)};const acts={'git.push':{}};let d;const cp={};
  try{
    if(others){
      const dc=await childCounterparty(base,'discord.post');stops.push(dc.stop);d=dc.dir;cp.discord=dc;
      const rc=await childCounterparty(base,'resource.delete');stops.push(rc.stop);cp.rdel=rc;
      mkdirSync(join(d,'actuator-config'),{recursive:true,mode:0o700});
      copyFileSync(join(rc.dir,'actuator-config','resource.delete.json'),join(d,'actuator-config','resource.delete.json'));chmodSync(join(d,'actuator-config','resource.delete.json'),0o600);
      for(const k of ['discord.post','resource.delete']){const fx=await H.loadFixture(k);const v=H.delegationSet(k,fx,exp).valid;dels.push(v);delShas[k]=dsha(v);acts[k]={};}
    }else{d=rig.brokerDir(base,{port:9});mkdirSync(join(d,'actuator-config'),{mode:0o700});}
    writeFileSync(join(d,'actuator-config','git.push.json'),JSON.stringify({...R.cfg,...policy}),{mode:0o600});
    const ap=SA.sshApprover(base);
    const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[REAL]},actuators:acts,approval:ap.cfg,...(loggedUids?{logged_push_uids:loggedUids}:{})});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(dels),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
    const r=sockDir('r-');const sock=join(r,'b.sock');
    const b=await rig.startBroker(base,d,sock,join(r,'b.ready'));stops.unshift(()=>rig.stopChild(b.child));
    const journal=()=>{const f=join(d,'actuator-journal.jsonl');return existsSync(f)?readFileSync(f,'utf8'):'';};
    return {d,sock,ap,R,delShas,cp,journal,lines:()=>journal().split('\n').filter(Boolean).map((l)=>JSON.parse(l)),
      stop:async()=>{for(const s of stops){try{await s();}catch{}}}};
  }catch(e){for(const s of stops){try{await s();}catch{}}throw e;}
}
function wiring(br,tools){
  return {s4_dir:S4,s4_src_sha256:s4SrcPin(S4,{rootUid:REAL}),host_module:LHOST,
    host_options:{socket:br.sock,agent:'agent:c1',delegations:br.delShas,tools,allowed_signers:br.ap.cfg.allowed_signers,krl:br.ap.cfg.krl,sig_dir:br.ap.cfg.sig_dir,
      labels:join(S4,'config','labels.default.json')}};
}
/** one MCP session over a running Broker: expose = MCP tools (each maps to the Guard tool of the same name here); f({ask, h, r, seen}) */
async function session(br,expose,f){await withU9Fx(async(fx)=>{
  fx.writeCfg((c)=>{c.expose=expose;c.tool_table_pin=computeListSha256(expose);c.guard_wiring=wiring(br,expose);});
  const {handles}=await lhostMod();const n0=handles.length;
  const io=mkIo();const {env}=seamWiredEnv();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));
  const h=handles[n0];assert.ok(h&&h.guard.mode==='test');
  const seen=[];let id=1;
  for(const m of INIT)io.send(m);seen.push(JSON.stringify(await io.reply(1)));
  const ask=async(args,tool='git_push')=>{io.send(callMsg(++id,args,tool));const x=await io.reply(id,30000);seen.push(JSON.stringify(x));return x.result?sc(x):{status:'rpc_error',code:x.error?.data?.code};};
  try{await f({ask,h,r,seen,fx});}
  finally{io.io.input.end();await io.waitFor(()=>io.rc()!==null,10000).catch(()=>{});}
});}
const push=(ref,text)=>({ref,path:'notes/'+sha(text).slice(0,8)+'.txt',content:text});
const NOTCARDLESS=(s)=>s.status==='pending_approval'||s.status==='refused';
const gl=(x)=>(x.decisions?.auto_breakdown??x.auto_breakdown).git_push_logged.count;

test('scenario 1: default (no logged_refs): feature/x gets the owner card (pending_approval); nothing pushed; no git-push-logged line',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'s1-'));const br=await startBroker(base,{policy:{}});
  try{await session(br,['git_push'],async({ask,h})=>{
    const s=await ask(push(FX,'routine note one'));assert.equal(s.status,'pending_approval',JSON.stringify(s));
    assert.equal(h.guard.pendingList().length,1,'a real owner card');
    assert.equal(br.R.count(FX),0,'nothing pushed');
    assert.equal(br.lines().filter((l)=>l.type==='git-push-logged').length,0);assert.equal(br.lines().filter((l)=>l.type==='begin').length,0);
  });}finally{await br.stop();}
  // logged_refs configured, but the shell's uid is NOT in logged_push_uids: still the card
  const base2=mkdtempSync(join(FBASE,'s1b-'));const br2=await startBroker(base2,{policy:LOGGED,loggedUids:null});
  try{await session(br2,['git_push'],async({ask})=>{
    const s=await ask(push(DEMO,'routine note two'));assert.equal(s.status,'pending_approval',JSON.stringify(s));assert.equal(br2.R.count(DEMO),0);
    assert.equal(br2.lines().filter((l)=>l.type==='git-push-logged').length,0);
  });}finally{await br2.stop();}
});

test('scenarios 2, 3, 5: logged_refs feature/* + logged_push_uids + pre delegation: feature/demo runs once without a card (journal + metrics, no body); protected refs keep the card; discord_post / resource_delete keep the card',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'s2-'));const br=await startBroker(base,{policy:LOGGED,others:true});
  const marker='body-marker-'+randomBytes(8).toString('hex');let tipsBefore=null;
  try{await session(br,['git_push','discord_post','resource_delete'],async({ask,h,seen})=>{
    const tips0=br.R.tips();
    // 2: the logged push
    const s=await ask(push(DEMO,'routine docs sync '+marker));
    assert.equal(s.status,'executed',JSON.stringify(s)+'\n'+br.journal().slice(0,2000));assert.match(s.record_ref,/^[0-9a-f]{12}$/);
    assert.equal(h.guard.pendingList().length,0,'no owner card');
    assert.equal(br.R.count(DEMO),1,'exactly one commit');const tip=g(br.R.bare,'rev-parse',DEMO);assert.equal(g(br.R.bare,'rev-parse',tip+'^'),br.R.first,'fast-forward on the old tip');
    const st=await ask({pending_id:s.pending_id},'guard_status');assert.equal(st.status,'executed');
    const L=br.lines();
    assert.equal(L.filter((l)=>l.type==='card').length,0,'no Broker card line');
    const intent=L.find((l)=>l.type==='git-push-logged'&&l.phase==='intent'),result=L.find((l)=>l.type==='git-push-logged'&&l.phase==='result'),begin=L.find((l)=>l.type==='begin');
    assert.ok(intent&&result&&begin);assert.ok(intent.seq<begin.seq,'audit line first');assert.equal(intent.ref,DEMO);assert.equal(intent.pattern,'refs/heads/feature/*');
    assert.equal(result.outcome,'DELIVERED');assert.equal(result.commit,tip);assert.equal(begin.proof_k,undefined,'no owner-signed statement was used');
    for(const l of L)assert.match(l.mac,/^[0-9a-f]{64}$/,'HMAC chain');
    // metrics: Broker journal + Guard evidence together count the push ONCE under AUTO / git-push-logged
    const jf=join(br.d,'actuator-journal.jsonl');const ef=join(base,'guard-evidence.jsonl');
    writeFileSync(ef,h.evidence.rows().map((x)=>JSON.stringify(x)).join('\n')+'\n',{mode:0o600});
    const m=computeMetrics([...parseText(readFileSync(jf,'utf8'),jf),...parseText(readFileSync(ef,'utf8'),ef)]);assert.equal(gl(m),1,JSON.stringify(m));
    assert.equal(gl(computeMetrics(parseText(readFileSync(jf,'utf8'),jf))),1,'journal alone');assert.equal(gl(computeMetrics(parseText(readFileSync(ef,'utf8'),ef))),1,'evidence alone');
    const cli=spawnSync(process.execPath,[join(ROOT,'tools','guard-metrics.mjs'),'--json',jf,ef],{encoding:'utf8',cwd:ROOT,timeout:30000});
    assert.equal(cli.status,0,cli.stderr);assert.equal(gl(JSON.parse(cli.stdout)),1);
    // 0 body / content leak: not in the journal, the Guard evidence, the metrics output or any MCP answer
    for(const [n,hay] of [['journal',br.journal()],['evidence',readFileSync(ef,'utf8')],['metrics',cli.stdout],['mcp',seen.join('\n')]])assert.ok(!hay.includes(marker),n+' leaks the body');
    // 5: the other gated tools in the same session keep the owner card
    const pend0=h.guard.pendingList().length;
    const da=await br.cp.discord.args('logged session discord '+randomBytes(3).toString('hex'));const ds=await ask(da,'discord_post');assert.equal(ds.status,'pending_approval',JSON.stringify(ds));
    const ra=await br.cp.rdel.args('logged session rdel '+randomBytes(3).toString('hex'));const rs=await ask(ra,'resource_delete');assert.equal(rs.status,'pending_approval',JSON.stringify(rs));
    assert.equal(h.guard.pendingList().length,pend0+2,'two more owner cards');
    assert.equal(await br.cp.discord.records(),0,'nothing posted');assert.equal(await br.cp.rdel.records(),0,'nothing deleted');
    tipsBefore=tips0;
  });
  // 3: same Broker and config, a new MCP session (the five cards below fill the per-session pending cap): protected refs get the card or a
  // refusal, never a cardless push
  await session(br,['git_push'],async({ask,h})=>{
    for(const ref of [MAIN,MASTER,REL,HEADREF,STAGING]){const x=await ask(push(ref,'try '+ref));assert.ok(NOTCARDLESS(x),ref+' '+JSON.stringify(x));}
    assert.equal(h.guard.pendingList().length,5,'five owner cards');
    const tags=await ask(push('refs/tags/v1','tag try'));assert.equal(tags.status,'refused');assert.equal(tags.code,'ARGS_INVALID');
    const tips1=br.R.tips();for(const ref of [MAIN,MASTER,REL,HEADREF,STAGING,FX])assert.equal(tips1[ref],tipsBefore[ref],ref+' untouched');
    assert.equal(br.lines().filter((l)=>l.type==='git-push-logged'&&l.phase==='intent').length,1,'only the one logged push');
  });}finally{await br.stop();}
});

test('scenario 4 (end to end): force flag and "+" refspec are refused before the Guard; a card delegation (not pre) keeps the card; nothing pushed',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'s4-'));const br=await startBroker(base,{policy:LOGGED});
  try{await session(br,['git_push'],async({ask,h})=>{
    for(const a of [{...push(DEMO,'force one'),force:true},push('+'+DEMO,'plus one'),{...push(DEMO,'x'),ref:DEMO+':'+MAIN}]){
      const x=await ask(a);assert.equal(x.status,'refused',JSON.stringify(a));assert.equal(x.code,'ARGS_INVALID');}
    assert.equal(h.guard.pendingList().length,0);assert.equal(br.R.count(DEMO),0);assert.deepEqual(br.lines().filter((l)=>l.type!=='consume').map((l)=>l.type+':'+(l.what??'')).sort(),['policy-change:broker-settings','policy-change:delegations'],'the Broker ran nothing: its journal holds only the two policy-change lines written at start');
  });}finally{await br.stop();}
  const base2=mkdtempSync(join(FBASE,'s4b-'));const br2=await startBroker(base2,{policy:LOGGED,approval:'card'});
  try{await session(br2,['git_push'],async({ask})=>{
    const x=await ask(push(DEMO,'card delegation'));assert.equal(x.status,'pending_approval',JSON.stringify(x));assert.equal(br2.R.count(DEMO),0);
    assert.equal(br2.lines().filter((l)=>l.type==='git-push-logged').length,0);
  });}finally{await br2.stop();}
});

// ---- engine level: the Broker's own decision for a proofless request from the logged-push uid
const SHELL=3100,AGENT=3200;
function engine(cfg,{approval='pre',failLog=false,act=GP,loggedPushUids=[SHELL]}={}){
  const dir=mkdtempSync(join(FBASE,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:'git.push',target:{kind:'git_ref',id_pattern:'git:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:1000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval};
  const hmac=(raw,dm)=>{if(failLog&&raw.includes('"type":"git-push-logged"'))throw Object.assign(Error('ACTUATOR_JOURNAL_WRITE_FAILED'),{code:'ACTUATOR_JOURNAL_WRITE_FAILED'});
    return createHmac('sha256',key).update(dm+'\0'+raw).digest('hex');};
  const e=createActuatorEngine({actuators:new Map([['git.push',act]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac,
    delegations:{get:(s)=>s===dsha(d)?d:null},agents:new Map([['agent:a1',new Set([SHELL,AGENT])]]),approvalMode:'test',loggedPushUids,selfUid:4242,verifier:async()=>false});
  const ask=(args,uid=SHELL,extra={})=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push',delegation_sha:dsha(d),args,...extra},{uid});
  const prep=(args,uid=SHELL)=>e.prepare({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push',delegation_sha:dsha(d),args},{uid});
  const lines=()=>{try{return readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));}catch{return [];}};
  return {e,ask,prep,lines};
}
test('engine: proofless logged-push caller: feature/demo fast-forward runs (git-push-logged); prepare hints logged only then; agent uid / protected / unlisted refs refused with no card',async()=>{
  const R=mkRepo(FBASE);const cfg={...R.cfg,...LOGGED};const E=engine(cfg);
  assert.equal((await E.prep(push(DEMO,'p'))).logged,true,'prepare hint for the logged-push uid');
  assert.equal((await E.prep(push(DEMO,'p'),AGENT)).logged,undefined,'no hint for any other uid');
  assert.equal((await E.prep(push(MAIN,'p'))).logged,undefined,'no hint for a protected ref');
  const ok=await E.ask(push(DEMO,'logged run'));assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],JSON.stringify(ok));assert.equal(R.count(DEMO),1);
  for(const ref of [MAIN,MASTER,REL,HEADREF,STAGING,'refs/heads/feature/unlisted']){const r=await E.ask(push(ref,'x '+ref));
    assert.deepEqual([r.verdict,r.reasons[0],r.reasons[1]],['DENIED','IFC_PROOF_REQUIRED','GIT_PUSH_NOT_LOGGED'],ref+' '+JSON.stringify(r));}
  const ag=await E.ask(push(DEMO,'agent direct'),AGENT);assert.deepEqual([ag.verdict,ag.reason],['DENIED','IFC_PROOF_REQUIRED'],'an agent uid outside logged_push_uids is refused');
  const bad=await E.ask(push(DEMO,'bad proof'),SHELL,{proof:{statement:'x',sig:'y'}});assert.equal(bad.verdict,'DENIED','a presented statement is checked as usual (no logged path)');
  assert.equal(E.lines().filter((l)=>l.type==='card').length,0,'the logged-push caller never gets a Broker card');
  for(const ref of [MAIN,MASTER,REL,HEADREF,STAGING])assert.equal(R.count(ref),0,ref);
  assert.equal(E.lines().filter((l)=>l.type==='git-push-logged'&&l.phase==='intent').length,1);
});
test('engine: scenario 4 fail-closed: force flag, "+" refspec, moved tip (non fast-forward), card / missing delegation, empty logged_push_uids, no policy, failed audit write -> 0 pushes',async()=>{
  const R=mkRepo(FBASE);const cfg={...R.cfg,...LOGGED};
  {const E=engine(cfg);for(const f of [true,1,'yes']){const r=await E.ask({...push(DEMO,'force'),force:f});assert.notEqual(r.verdict,'ADMITTED',String(f));assert.equal(r.code,'GIT_FORCE_REFUSED',JSON.stringify(r));}
   const p=await E.ask(push('+'+DEMO,'plus'));assert.equal(p.verdict,'DENIED',JSON.stringify(p));
   assert.equal(E.lines().filter((l)=>l.type==='begin').length,0);assert.equal(R.count(DEMO),0);}
  {// the tip moves between the decision and the push: NOT_SENT TARGET_CHANGED, never a non-fast-forward push
   const act={...GP,async execute(plan,k,ctx){const other=(await GP.resolveTarget({args:push(DEMO,'someone else')},{config:cfg})).plan;await GP.execute(other,'c'.repeat(32),{config:cfg});return GP.execute(plan,k,ctx);}};
   const E=engine(cfg,{act});const r=await E.ask(push(DEMO,'moved tip'));
   assert.deepEqual([r.verdict,r.outcome,r.code],['ADMITTED','NOT_SENT','TARGET_CHANGED'],JSON.stringify(r));assert.equal(R.count(DEMO),1,'only the other writer\'s commit');
   const res=E.lines().find((l)=>l.type==='git-push-logged'&&l.phase==='result');assert.equal(res.outcome,'NOT_SENT');}
  const before=R.count(DEMO);
  {const E=engine(cfg,{approval:'card'});const r=await E.ask(push(DEMO,'card'));assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_REQUIRED']);}
  {const E=engine(cfg);const r=await E.e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push',delegation_sha:'0'.repeat(64),args:push(DEMO,'nodel')},{uid:SHELL});
   assert.equal(r.verdict,'DENIED');assert.equal(r.reason,'DELEGATION_MISSING');}
  {const E=engine(cfg,{loggedPushUids:[]});const r=await E.ask(push(DEMO,'empty list'));assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_REQUIRED'],'default []: nobody');}
  {const E=engine({...R.cfg});const r=await E.ask(push(DEMO,'no policy'));assert.deepEqual([r.verdict,r.reasons[1]],['DENIED','GIT_PUSH_NOT_LOGGED'],'no logged_refs: nothing logged');}
  {const E=engine(cfg,{failLog:true});const r=await E.ask(push(DEMO,'log fails'));
   assert.deepEqual([r.verdict,r.outcome],['DENIED','NOT_EXECUTED']);assert.ok(r.reasons.includes('GIT_PUSH_LOG_FAILED'));
   assert.equal(E.lines().filter((l)=>l.type==='begin').length,0);}
  assert.equal(R.count(DEMO),before,'none of these pushed');
  {const E=engine(cfg,{loggedPushUids:'x'});assert.equal(E.e.ok(),false);assert.equal(E.e.code(),'LOGGED_PUSH_UIDS_BAD');}
  assert.deepEqual(GP.policy.loggedRef(DEMO,{config:cfg}),{ok:true,pattern:'refs/heads/feature/*'});
  assert.equal(GP.policy.loggedRef(MAIN,{config:cfg}).ok,false);assert.equal(GP.policy.loggedRef('refs/heads/feature/unlisted',{config:cfg}).code,'GIT_UNKNOWN_REF');
});

test('shell: only the two exact logged shapes for git_push are accepted without a card; any other AUTO latches; other tools always latch on AUTO',()=>{
  const all=['git_push','discord_post','resource_delete'];const t=createToolTable({expose:all,isExternalSend,pinnedListSha256:computeListSha256(all)});
  const gp=t.get('git_push');const now=Date.now;const a=push(DEMO,'x');
  const R=(o)=>interpretGuardResult({decision:'AUTO',op:'git.push',...o},{entry:gp,args:a,now});
  assert.deepEqual(R({reasons:['GIT_PUSH_LOGGED'],logged:{outcome:'DELIVERED',attempt_ref:'0123456789ab'}}),{kind:'executed',attemptRef:'0123456789ab'});
  assert.deepEqual(R({reasons:['GIT_PUSH_LOGGED','UNKNOWN_DELIVERY'],logged:{outcome:'UNKNOWN',attempt_ref:'0123456789ab'}}),{kind:'unknown',code:'UNKNOWN_DELIVERY',attemptRef:'0123456789ab'});
  for(const bad of [{reasons:['GIT_PUSH_LOGGED']},{reasons:['GIT_PUSH_LOGGED'],logged:{outcome:'DELIVERED',attempt_ref:'zz'}},{reasons:['GIT_PUSH_LOGGED','X'],logged:{outcome:'DELIVERED',attempt_ref:'0123456789ab'}},
    {reasons:['GIT_PUSH_LOGGED'],logged:{outcome:'NOT_SENT',attempt_ref:'0123456789ab'}},{reasons:['GIT_PUSH_LOGGED'],logged:{outcome:'DELIVERED',attempt_ref:'0123456789ab'},pending:{nonce:'n'.repeat(20)}},
    {reasons:[]},{reasons:['OTHER']}])assert.equal(R(bad).kind,'latch',JSON.stringify(bad));
  for(const n of ['discord_post','resource_delete'])assert.equal(interpretGuardResult({decision:'AUTO',reasons:['GIT_PUSH_LOGGED'],logged:{outcome:'DELIVERED',attempt_ref:'0123456789ab'}},{entry:t.get(n),args:{},now}).kind,'latch',n);
  assert.deepEqual(interpretGuardResult({decision:'DENY',reasons:['GIT_PUSH_LOG_FAILED','ACTUATOR_JOURNAL_WRITE_FAILED']},{entry:gp,args:a,now}),{kind:'refused',code:'GIT_PUSH_LOG_FAILED'});
});


// unknown arguments: the exact shape of the reported case (approval pre, logged_refs feature/*, force_with_lease:true) on BOTH paths.
// Before rc5 the Broker ignored force_with_lease and ran a fast-forward without a card; now it is refused and nothing runs.
function brokerRpc(sock,msg){return new Promise((res,rej)=>{const c=netConnect(sock);let b='';c.on('error',rej);c.on('connect',()=>c.write(JSON.stringify({id:1,...msg})+'\n'));
  c.on('data',(d)=>{b+=d;const i=b.indexOf('\n');if(i>=0){c.destroy();try{res(JSON.parse(b.slice(0,i)));}catch(e){rej(e);}}});});}
test('unknown arguments (reported case): force_with_lease on git.push with a pre delegation and logged_refs feature/*: refused at the Broker (argument and top-level field) and at the MCP shell; nothing pushed; a plain request still runs',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'unk-'));const br=await startBroker(base,{policy:LOGGED});
  try{
    const direct=(args,extra={})=>brokerRpc(br.sock,{op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:c1',op_kind:'git.push',delegation_sha:br.delShas['git.push'],args,...extra});
    for(const extra of [{force_with_lease:true},{force_if_includes:true},{refspec:'+'+DEMO},{contents:'typo'},JSON.parse('{"__proto__":{"force":true}}'),{constructor:'x'}]){
      const r=await direct({...push(DEMO,'gv case'),...extra});assert.deepEqual([r.verdict,r.reason],['DENIED','ARGS_UNKNOWN_FIELD'],JSON.stringify(extra)+' '+JSON.stringify(r));}
    {const r=await direct(JSON.parse(JSON.stringify({...push(DEMO,'proto'),}).slice(0,-1)+',"__proto__":{"x":1}}'));assert.deepEqual([r.verdict,r.reason],['DENIED','ARGS_UNKNOWN_FIELD'],JSON.stringify(r));}
    for(const extra of [{force_with_lease:true},{force:true},{options:{force:true}}]){
      const r=await direct(push(DEMO,'top level'),extra);assert.deepEqual([r.verdict,r.reason],['DENIED','REQUEST_FIELD_UNKNOWN'],JSON.stringify(extra)+' '+JSON.stringify(r));}
    assert.equal(br.R.count(DEMO),0,'nothing pushed');
    assert.equal(br.lines().filter((l)=>l.type==='git-push-logged'||l.type==='begin').length,0,'the Broker began nothing');
    await session(br,['git_push'],async({ask,h})=>{
      for(const extra of [{force_with_lease:true},{force_if_includes:true},{contents:'typo'}]){const x=await ask({...push(DEMO,'mcp case'),...extra});
        assert.equal(x.status,'refused',JSON.stringify(x));assert.equal(x.code,'ARGS_INVALID');}
      assert.equal(h.guard.pendingList().length,0);assert.equal(br.R.count(DEMO),0,'nothing pushed through the MCP shell either');
    });
    const ok=await direct(push(DEMO,'plain logged request'));assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED'],'the same request without the unknown argument runs: '+JSON.stringify(ok));
    assert.equal(br.R.count(DEMO),1);
  }finally{await br.stop();}
});
