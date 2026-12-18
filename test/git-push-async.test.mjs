// S4-F: git.push runs git with an async spawn. Real Broker process, real bare repository, real git. A pre-receive hook in the bare
// repository makes a push slow (or moves the ref) on demand. Shown here: the Broker keeps answering other requests while a push runs;
// a timeout kills git AND its hook and fails closed; the ref moved between approval and push is never overwritten; a real SIGKILL
// mid-push leaves the attempt pending (UNKNOWN) and nothing re-runs it.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,existsSync,mkdirSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {sshApprover} from './ssh-approver.mjs';
import {startBroker} from './rig.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import * as ACT from '../src/actuators/git-push.mjs';
import * as F from './actuator-fixtures/git.push.mjs';
import {UID,RID,delegationSet,guardStatement} from './conformance/harness.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gp-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const EXP=new Date(Date.now()+3600000).toISOString();const KIND='git.push';
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const git=(bare,args)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+bare,...args],{env:GENV,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]+': '+r.stderr);return r.stdout.trim();};
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const until=async(f,ms=8000)=>{for(const t=Date.now();Date.now()-t<ms;){if(f())return true;await sleep(15);}return f();};
/** a Broker with git.push configured over a fresh bare repo; slow(sec) arms the hook, race() arms the "ref moves during the push" hook */
async function rig({stepMs,totalMs}={}){
  const bc=await F.brokerCounterparty(base,['ok','ok','ok','ok','ok','ok']);kids.push(bc.stop);const d=bc.dir,bare=bc.canary;
  const cf=join(d,'actuator-config','git.push.json');const gc=JSON.parse(readFileSync(cf,'utf8'));
  if(stepMs)gc.test_git_timeout_ms=stepMs;if(totalMs)gc.test_total_ms=totalMs;writeFileSync(cf,JSON.stringify(gc),{mode:0o600});
  const ap=sshApprover(base);const fx=F;const dels=delegationSet(KIND,fx,EXP);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const gate=join(d,'slow'),started=join(d,'hook-started'),raceFile=join(d,'race-commit');
  mkdirSync(join(bare,'hooks'),{recursive:true});
  writeFileSync(join(bare,'hooks','pre-receive'),`#!/bin/sh
[ -e '${started}.arm' ] && touch '${started}'
if [ -e '${gate}' ]; then sleep "$(cat '${gate}')"; fi
if [ -e '${raceFile}' ]; then env -u GIT_QUARANTINE_PATH -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES git update-ref refs/heads/trial "$(cat '${raceFile}')"; fi
exit 0
`,{mode:0o755});chmodSync(join(bare,'hooks','pre-receive'),0o755);
  const boot=async()=>{const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
    const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(JSON.parse(buf.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
    return {b,call};};
  const bindFor=async(text)=>{const rt=await ACT.resolveTarget({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:fx.args(text)},{config:JSON.parse(readFileSync(cf,'utf8'))});return declaredBind(rt&&rt.ok?rt.plan:null);};
  const sign=async(text)=>{const b=await bindFor(text);const st=guardStatement(fx.target.id,text,undefined,undefined,b?{bind_sha256:bindSha256(b)}:{});return {statement:st,sig:ap.sign(Buffer.from(st))};};
  const ask=async(B,text,rid=RID())=>B.call({op:'actuate',request_id:rid,agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(dels.valid),args:fx.args(text),proof:await sign(text)});
  return {bc,bare,d,boot,ask,gate,started,raceFile,cf,sign,setGate:(sec)=>writeFileSync(gate,String(sec)),clearGate:()=>rmSync(gate,{force:true}),arm:()=>writeFileSync(started+'.arm',''),hookStarted:()=>existsSync(started)};
}
const timed=async(p)=>{const t=Date.now();const r=await p;return {r,ms:Date.now()-t};};

test('S4-F git.push: while a slow push runs the Broker answers pending / verify / health / a duplicate request, each well inside the push time',async()=>{
  const R=await rig();const B=await R.boot();
  const first=await R.ask(B,'first, fast');assert.deepEqual([first.verdict,first.outcome,first.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(first));
  R.setGate(2);R.arm();const rid=RID();const t0=Date.now();const slow=R.ask(B,'second, slow push',rid);let settled=false;slow.then(()=>{settled=true;});
  assert.ok(await until(()=>R.hookStarted()),'the hook is running: git is mid-push');
  const answers=[];
  answers.push(['actuate_pending',await timed(B.call({op:'actuate_pending'}))]);
  answers.push(['actuate_verify (another attempt)',await timed(B.call({op:'actuate_verify',attempt_id:first.request_id}))]);
  answers.push(['health',await timed(B.call({op:'health'}))]);
  const dup=await timed(R.ask(B,'second, slow push',rid));answers.push(['duplicate request_id',dup]);
  assert.equal(settled,false,'the slow push has not finished while these were answered');
  for(const [name,{r,ms}] of answers){assert.equal(r.ok===false&&r.error?true:false,false,name+' '+JSON.stringify(r).slice(0,200));assert.ok(ms<1000,`${name} answered in ${ms} ms (push takes >= 2000 ms)`);}
  assert.equal(answers[1][1].r.result,'MATCH');assert.deepEqual([dup.r.outcome,dup.r.duplicate],['UNKNOWN',true],'a repeat of the in-flight request_id runs nothing and says UNKNOWN');
  const done=await slow;assert.deepEqual([done.verdict,done.outcome,done.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(done));assert.ok(Date.now()-t0>=1900,'the push really was slow');
  assert.equal(R.bc.records(),2,'exactly two records: the duplicate pushed nothing');
  B.b.child.kill('SIGTERM');await B.b.exited;
});
test('S4-F git.push: a push that exceeds its time is killed with its hook (process group) and fails closed: NOT_SENT GIT_TIMEOUT, the ref untouched',async()=>{
  const R=await rig({stepMs:400});const B=await R.boot();
  R.setGate('7.123');R.arm();const t0=Date.now();const trid=RID();const r=await R.ask(B,'times out',trid);
  assert.deepEqual([r.verdict,r.outcome,r.code],['ADMITTED','NOT_SENT','GIT_TIMEOUT'],JSON.stringify(r));assert.ok(Date.now()-t0<4000,'did not wait for the hook');
  assert.equal(R.bc.records(),0,'nothing reached the ref');
  await sleep(300);const left=spawnSync('pgrep',['-f','sleep 7.123'],{encoding:'utf8'});assert.equal(left.stdout.trim(),'','the hook\'s sleep was killed with git');
  R.clearGate();const again=await R.ask(B,'times out',trid);assert.equal(again.duplicate,true,'same request_id is not re-run');assert.equal(R.bc.records(),0);
  const ok=await R.ask(B,'after the timeout');assert.deepEqual([ok.outcome,ok.verify],['DELIVERED','MATCH'],'the Broker is fine afterwards: '+JSON.stringify(ok));
  B.b.child.kill('SIGTERM');await B.b.exited;
});
test('S4-F git.push: the ref moved after the owner approved (TOCTOU) is never overwritten; a move during the push itself is refused by git (no force)',async()=>{
  // (1) moved between resolveTarget and execute: TARGET_CHANGED, the other commit stays the tip
  const bc=await F.brokerCounterparty(base,['ok']);kids.push(bc.stop);const cfg=JSON.parse(readFileSync(join(bc.dir,'actuator-config','git.push.json'),'utf8'));
  const ctx={config:cfg};const plan=(await ACT.resolveTarget({request_id:RID(),op_kind:KIND,agent:'a',args:F.args('approved text')},ctx)).plan;
  const tip0=git(cfg.bare,['rev-parse','refs/heads/trial']);const tree=git(cfg.bare,['rev-parse',tip0+'^{tree}']);
  const other=git(cfg.bare,['commit-tree',tree,'-p',tip0,'-m','someone else']);git(cfg.bare,['update-ref','refs/heads/trial',other]);
  const x=await ACT.execute(plan,'a'.repeat(32),ctx);assert.deepEqual([x.outcome,x.code],['NOT_SENT','TARGET_CHANGED']);assert.equal(git(cfg.bare,['rev-parse','refs/heads/trial']),other);
  // (2) moved while git is pushing: git refuses the update (it was told the old value), our commit is not on the ref, and the answer is never DELIVERED
  const R=await rig();const B=await R.boot();
  const tipA=git(R.bare,['rev-parse','refs/heads/trial']);const treeA=git(R.bare,['rev-parse',tipA+'^{tree}']);const mover=git(R.bare,['commit-tree',treeA,'-p',tipA,'-m','mover']);
  writeFileSync(R.raceFile,mover);
  const r=await R.ask(B,'loses the race');assert.equal(r.verdict,'ADMITTED');assert.notEqual(r.outcome,'DELIVERED',JSON.stringify(r));
  assert.equal(git(R.bare,['rev-parse','refs/heads/trial']),mover,'the other writer\'s tip stands; nothing was forced');
  assert.equal(git(R.bare,['rev-list','--count','refs/heads/trial']),'2','initial + the mover only');
  B.b.child.kill('SIGTERM');await B.b.exited;
});
test('S4-F git.push: a real SIGKILL of the Broker mid-push leaves the attempt pending (UNKNOWN); a restart never re-runs it',async()=>{
  const R=await rig();let B=await R.boot();
  R.setGate(2);R.arm();const rid=RID();R.ask(B,'killed mid push',rid).catch(()=>null);
  assert.ok(await until(()=>R.hookStarted()),'git is mid-push');
  B.b.child.kill('SIGKILL');assert.equal((await B.b.exited).signal,'SIGKILL');
  R.clearGate();B=await R.boot();
  const p=await B.call({op:'actuate_pending'});assert.deepEqual(p.attempts.filter((a)=>a.attempt_id===rid).map((a)=>[a.state,a.why]),[['UNKNOWN','BROKER_RESTART_MID_SEND']]);
  const again=await R.ask(B,'killed mid push',rid);assert.deepEqual([again.outcome,again.duplicate],['UNKNOWN',true],'same request_id: nothing re-run');
  const held=await R.ask(B,'killed mid push');assert.deepEqual([held.outcome,held.code],['NOT_SENT','UNKNOWN_PRIOR_SAME_BODY'],'same body, new request_id: held');
  await sleep(2600);   // the orphaned git (own process group) may finish the one push it had started; nothing else ever pushes
  assert.ok(R.bc.records()<=1,'at most the single in-flight push landed, never a second: '+R.bc.records());
  B.b.child.kill('SIGTERM');await B.b.exited;
});
