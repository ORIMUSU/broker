// git.push_commits runs every git child asynchronously: a real Broker process keeps answering other requests (health, the pending
// list) promptly while one push_commits request is slow, both while it pushes (a pre-receive hook in the local bare repository holds
// the push) and while it resolves the target (actuate_prepare against a loopback HTTPS remote that accepts connections and never
// answers). Local loopback only; throwaway keys; nothing leaves this machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,existsSync,mkdirSync} from 'node:fs';
import {createConnection,createServer} from 'node:net';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {sshApprover} from './ssh-approver.mjs';
import {startBroker} from './rig.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import * as ACT from '../src/actuators/git-push-commits.mjs';
import * as F from './actuator-fixtures/git.push_commits.mjs';
import {brokerWith} from './actuator-fixtures/github.release.mjs';
import {UID,RID,delegationSet,guardStatement,proofFieldsA} from './conformance/harness.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];   // https mode refuses an inherited git environment
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gpcc-'));chmodSync(base,0o700);const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const KIND='git.push_commits';const EXP=new Date(Date.now()+3600000).toISOString();const REF='refs/heads/trial';
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const until=async(f,ms=8000)=>{for(const t=Date.now();Date.now()-t<ms;){if(f())return true;await sleep(15);}return f();};
const timed=async(p)=>{const t=Date.now();const r=await p;return {r,ms:Date.now()-t};};
const PROMPT_MS=300;
/** the Broker config for one push_commits delegation and the test owner key; boot() starts a Broker over dir */
function brokerSetup(d){
  const ap=sshApprover(base);const dels=delegationSet(KIND,F,EXP);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const boot=async()=>{const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
    const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(JSON.parse(buf.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
    return {b,call};};
  return {ap,dels,boot};
}
/** health and the pending list, each timed, while something slow runs */
async function others(B){return [['health',await timed(B.call({op:'health'}))],['actuate_pending',await timed(B.call({op:'actuate_pending'}))],['health again',await timed(B.call({op:'health'}))]];}

test('git.push_commits: while a slow push runs, the Broker answers health and the pending list promptly; the push then completes',async()=>{
  const bc=await F.brokerCounterparty(base,['ok','ok','ok']);kids.push(bc.stop);const d=bc.dir,bare=bc.canary;const cf=join(d,'actuator-config',KIND+'.json');
  const S=brokerSetup(d);
  const gate=join(d,'slow'),started=join(d,'hook-started');mkdirSync(join(bare,'hooks'),{recursive:true});
  writeFileSync(join(bare,'hooks','pre-receive'),'#!/bin/sh\n[ -e \''+started+'.arm\' ] && touch \''+started+'\'\nif [ -e \''+gate+'\' ]; then sleep "$(cat \''+gate+'\')"; fi\nexit 0\n',{mode:0o755});chmodSync(join(bare,'hooks','pre-receive'),0o755);
  const sign=async(text)=>{const rt=await ACT.resolveTarget({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:F.args(text)},{config:JSON.parse(readFileSync(cf,'utf8'))});
    const b=declaredBind(rt&&rt.ok?rt.plan:null);const st=guardStatement(F.target.id,text,undefined,undefined,await proofFieldsA(b,{kind:KIND,fx:F,text}));return {statement:st,sig:S.ap.sign(Buffer.from(st))};};
  const ask=async(B,text,rid=RID())=>{const proof=await sign(text);return B.call({op:'actuate',request_id:rid,agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(S.dels.valid),args:F.args(text),proof});};
  const B=await S.boot();
  const first=await ask(B,'first, fast');assert.deepEqual([first.verdict,first.outcome,first.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(first));
  const proof=await sign('second, slow');   // signed before the measured window
  writeFileSync(gate,'2');writeFileSync(started+'.arm','');const t0=Date.now();
  const slow=B.call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(S.dels.valid),args:F.args('second, slow'),proof});
  let settled=false;slow.then(()=>{settled=true;},()=>{settled=true;});
  assert.ok(await until(()=>existsSync(started)),'the hook is running: git is mid-push');
  const answers=await others(B);
  assert.equal(settled,false,'the slow push has not finished while these were answered');
  for(const [name,{r,ms}] of answers){assert.ok(r&&r.ok!==false,name+' '+JSON.stringify(r).slice(0,200));assert.ok(ms<PROMPT_MS,name+' answered in '+ms+' ms (the push takes >= 2000 ms)');}
  const done=await slow;assert.deepEqual([done.verdict,done.outcome,done.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(done));assert.ok(Date.now()-t0>=1900,'the push really was slow');
  assert.equal(bc.records(),2);
  B.b.child.kill('SIGTERM');await B.b.exited;
});

test('git.push_commits: while actuate_prepare waits on a remote that never answers, the Broker answers promptly; prepare ends GIT_TIMEOUT',async()=>{
  // a loopback port that accepts and never answers (the TLS handshake never completes)
  const socks=new Set();const srv=createServer((s)=>{socks.add(s);s.on('error',()=>{});s.on('close',()=>socks.delete(s));});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));kids.push(()=>{for(const s of socks)s.destroy();srv.close();});const host='127.0.0.1:'+srv.address().port;
  const d0=mkdtempSync(join(base,'s-'));chmodSync(d0,0o700);const tok=join(d0,'token');writeFileSync(tok,'ghp_'+'b'.repeat(30)+'\n',{mode:0o600});chmodSync(tok,0o600);
  const cfg={remote:'https://'+host+'/own/repo.git',allow_host:host,allow_repo:'own/repo.git',token_path:tok,work:join(d0,'work.git'),refs:[REF],test_only:true,test_git_timeout_ms:2000,test_total_ms:3000};
  const d=brokerWith(base,KIND,cfg);const S=brokerSetup(d);
  // a real bundle (so the request reaches the network step): one commit on a local repository
  const L=await F.counterparty(base,['ok']);const args=F.args('prepare me');
  const B=await S.boot();const t0=Date.now();
  const prep=B.call({op:'actuate_prepare',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(S.dels.valid),args});
  let settled=false;prep.then(()=>{settled=true;},()=>{settled=true;});
  await sleep(300);   // the Broker has started git ls-remote against the silent remote
  const answers=await others(B);
  assert.equal(settled,false,'prepare is still waiting on the remote');
  for(const [name,{r,ms}] of answers){assert.ok(r&&r.ok!==false,name+' '+JSON.stringify(r).slice(0,200));assert.ok(ms<PROMPT_MS,name+' answered in '+ms+' ms (prepare waits 2000 ms)');}
  const p=await prep;assert.deepEqual([p.verdict,p.code],['UNRESOLVED','GIT_TIMEOUT'],JSON.stringify(p));
  const took=Date.now()-t0;assert.ok(took>=1800&&took<4000,'one step limit: '+took+' ms');
  void L;B.b.child.kill('SIGTERM');await B.b.exited;
});
