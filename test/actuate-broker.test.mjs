// the common actuator layer inside the real Broker (tools/guard-broker.mjs), discord.post against the loopback mock.
// Delegations come from a Broker-owned file; the agent names one by sha. Owner ops need the Broker's own uid (on this box
// the test runs as that uid, so the same process plays agent and owner: the uid split itself is not measured here).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync,mkdirSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {startMock,brokerDir,startBroker} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {guardStatement} from './conformance/harness.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {legacyWebhookSendAllowed} from '../src/webhook-broker.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ab-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const UID=process.getuid();const EXP=new Date(Date.now()+3600000).toISOString();
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},conditions:[{fact:'chars',cmp:'le',value:500}],
  expires_at:EXP,approval:'pre',...o});
function rpcClient(sock){
  const c=createConnection(sock);let buf='',n=0;const waits=new Map();c.setEncoding('utf8');
  c.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const j=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);waits.get(j.id)?.(j);waits.delete(j.id);}});
  const ready=new Promise((r,e)=>{c.once('connect',r);c.once('error',e);});
  return {call:async(o)=>{await ready;const id=++n;return new Promise((r)=>{waits.set(id,r);c.write(JSON.stringify({id,...o})+'\n');});},close:()=>c.destroy()};
}
const approver=()=>sshApprover(base);
// guard-uid cannot be used on this single-uid box (the Broker refuses guard_host_uids overlapping its uid or the agents table), so every
// actuate here carries an owner-signed Guard statement (throwaway SSH approver) as the Guard's own requests do.
async function broker(script,dels,{dir,approval,ap,noApproval=false,guardHostUids,guardUids,guardUidEnabled=false}={}){
  if(!ap&&!noApproval&&!dir)ap=approver();approval=approval??ap?.cfg;
  const m=await startMock(base,script);kids.push(m.stop);
  const d=dir??brokerDir(base,{port:m.port});
  if(!dir){const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[UID]},actuators:{'discord.post':{}},guard_uid_enabled:guardUidEnabled,...(guardHostUids!==undefined?{guard_host_uids:guardHostUids}:{}),...(guardUids!==undefined?{guard_uids:guardUids}:{}),...(approval?{approval}:{})});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});}
  writeFileSync(join(d,'delegations.json'),JSON.stringify(dels),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');
  const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  return {m,d,sock,b,ap,cl:Object.assign(rpcClient(sock),{ap})};
}
const RID=()=>randomBytes(16).toString('hex');
const act=(cl,o={})=>{const q={op:'actuate',request_id:RID(),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(D()),args:{dest_id:'discord:trial',content:'Hello via actuate.'},...o};
  if(cl.ap&&!('proof' in o)){const st=guardStatement(q.args.dest_id,q.args.content);q.proof={statement:st,sig:cl.ap.sign(Buffer.from(st))};}
  return cl.call(q);};

test('no delegation / unknown sha / unbound agent: DENIED and nothing reaches the counterparty',async()=>{
  const {m,cl,b}=await broker(['ok'],[D()]);
  for(const o of [{delegation_sha:undefined},{delegation_sha:'0'.repeat(64)},{agent:'agent:zz'}]){const r=await act(cl,o);assert.equal(r.ok,true);assert.equal(r.verdict,'DENIED',JSON.stringify(r));assert.equal(r.outcome,'NOT_EXECUTED');}
  assert.equal(m.lines().length,0);cl.close();b.child.kill('SIGTERM');await b.exited;
});
test('pre-approved delegation: ADMITTED + DELIVERED, read back from the counterparty (verify MATCH), one message; repeat runs nothing',async()=>{
  const {m,cl,b}=await broker(['ok'],[D()]);
  const rid=RID();const r=await act(cl,{request_id:rid});assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));assert.match(r.record_ref,/^\d+$/);
  const again=await act(cl,{request_id:rid});assert.deepEqual([again.outcome,again.duplicate],['DELIVERED',true]);
  assert.equal(m.lines().length,1);assert.equal(m.lines()[0].content,'Hello via actuate.');assert.equal(m.lines()[0].attempt_ref,rid.slice(0,12));
  cl.close();b.child.kill('SIGTERM');await b.exited;
});
test('owner card over the Broker: UNRESOLVED -> owner approves WITH A REAL SSH SIGNATURE -> ADMITTED; owner rejects -> refused again after a Broker restart',async()=>{
  const ap=approver();const DC=D({approval:'card'});const {m,cl,b,d}=await broker(['ok'],[DC],{ap});
  const q=(rid,content)=>act(cl,{request_id:rid,delegation_sha:delegationSha(DC),args:{dest_id:'discord:trial',content}});
  const r1=RID();assert.equal((await q(r1,'Please approve me.')).reason,'CARD_PENDING');
  const p=await cl.call({op:'actuate_pending'});assert.equal(p.cards.length,1);assert.equal(p.cards[0].preview,'Please approve me.');
  assert.match(p.cards[0].statement,/^IMMUNE-ACTUATE-APPROVAL-v1\n/);
  const none=await cl.call({op:'actuate_approve',request_id:RID()});assert.equal(none.ok,false);
  const ar=await cl.call({op:'actuate_approve',request_id:r1,sig:ap.sign(Buffer.from(p.cards[0].statement))});assert.equal(ar.approved,true,JSON.stringify(ar));
  assert.equal((await q(r1,'Please approve me.')).outcome,'DELIVERED');
  const r2=RID();await q(r2,'Quote 4829, 40 units.');assert.equal((await cl.call({op:'actuate_reject',request_id:r2})).rejected,true);
  cl.close();b.child.kill('SIGKILL');await b.exited;
  const b2=await broker(['ok'],[DC],{dir:d,ap});
  const again=await act(b2.cl,{delegation_sha:delegationSha(DC),args:{dest_id:'discord:trial',content:'quote 4829 40 UNITS'}});
  assert.deepEqual([again.verdict,again.reasons],['DENIED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']]);
  assert.equal(m.lines().length,1);assert.equal(b2.m.lines().length,0);b2.cl.close();b2.b.child.kill('SIGTERM');await b2.b.exited;
});
test('webhook 500 after the message was made: ADMITTED+UNKNOWN; listed after a restart; same body held; never re-sent',async()=>{
  const {m,cl,b,d,ap}=await broker([{status:500,created:true}],[D()]);
  const rid=RID();const u=await act(cl,{request_id:rid,args:{dest_id:'discord:trial',content:'Maybe delivered.'}});
  assert.deepEqual([u.verdict,u.outcome,u.code],['ADMITTED','UNKNOWN','WEBHOOK_5XX'],JSON.stringify(u));
  cl.close();b.child.kill('SIGKILL');await b.exited;
  const b2=await broker(['ok'],[D()],{dir:d,ap});
  const p=await b2.cl.call({op:'actuate_pending'});assert.deepEqual(p.attempts.map((a)=>[a.attempt_id,a.state]),[[rid,'UNKNOWN']]);
  const held=await act(b2.cl,{args:{dest_id:'discord:trial',content:'Maybe delivered.'}});assert.deepEqual([held.outcome,held.code],['NOT_SENT','UNKNOWN_PRIOR_SAME_BODY']);
  const v=await b2.cl.call({op:'actuate_verify',attempt_id:rid});assert.equal(v.result,'NOT_FOUND','Discord gave no message id with the 500: nothing to read back, stays UNKNOWN');
  assert.equal((await b2.cl.call({op:'actuate_resolve',attempt_id:rid,resolution:'delivered'})).resolved,'delivered');
  assert.equal(m.lines().length,1);assert.equal(b2.m.lines().length,0);b2.cl.close();b2.b.child.kill('SIGTERM');await b2.b.exited;
});
test('legacy webhook_send without a delegation is allowed only for a loopback test target',()=>{
  assert.equal(legacyWebhookSendAllowed({testLoopbackOnly:true}),true);
  assert.equal(legacyWebhookSendAllowed({testLoopbackOnly:false}),false);
  assert.equal(legacyWebhookSendAllowed(null),false);
});
test('a Broker without the actuator settings answers actuate with ACTUATORS_NOT_CONFIGURED (old configs unchanged)',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));const cl=rpcClient(join(r,'b.sock'));
  const x=await act(cl);assert.deepEqual([x.ok,x.error],[false,'ACTUATORS_NOT_CONFIGURED']);cl.close();b.child.kill('SIGTERM');await b.exited;
});

test('over the Broker: no signature, a signature from the wrong namespace, a signature over another card, or a Broker with no approval config cannot approve; nothing is sent',async()=>{
  const ap=approver();const DC=D({approval:'card'});const {m,cl,b}=await broker(['ok'],[DC],{ap});
  const q=(rid,content)=>act(cl,{request_id:rid,delegation_sha:delegationSha(DC),args:{dest_id:'discord:trial',content}});
  const stmts={};for(const n of ['a','b','c','d']){const rid=RID();await q(rid,'Body '+n);stmts[n]={rid};}
  const p=await cl.call({op:'actuate_pending'});for(const c of p.cards){const n=c.preview.slice(-1);stmts[n].st=c.statement;}
  const bad=async(n,sig)=>{const r=await cl.call({op:'actuate_approve',request_id:stmts[n].rid,sig});assert.equal(r.approved,false,JSON.stringify(r));assert.deepEqual(r.reasons,['BAD_SIGNATURE','REISSUE_REQUIRED']);
    const a=await q(stmts[n].rid,'Body '+n);assert.deepEqual([a.verdict,a.outcome],['DENIED','NOT_EXECUTED']);};
  await bad('a',undefined);
  await bad('b',ap.sign(Buffer.from(stmts.c.st)));                          // a genuine signature, but over card c
  await bad('c',ap.sign(Buffer.from(stmts.c.st),'immune-guard-approve-v1'));   // wrong namespace
  await bad('d',ap.sign(Buffer.from(stmts.d.st.replace(stmts.d.st.match(/"body_sha256":"([0-9a-f]{64})"/)[1],'0'.repeat(64)))));   // signed over altered bytes
  assert.equal(m.lines().length,0);cl.close();b.child.kill('SIGTERM');await b.exited;
  const n=await broker(['ok'],[DC],{noApproval:true});const rid=RID();await act(n.cl,{request_id:rid,delegation_sha:delegationSha(DC),args:{dest_id:'discord:trial',content:'No verifier.'}});
  const r=await n.cl.call({op:'actuate_approve',request_id:rid,sig:'-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n'});assert.equal(r.ok,false);assert.match(r.error??r.code??'',/APPROVAL_VERIFIER_MISSING/);
  assert.equal(n.m.lines().length,0);n.cl.close();n.b.child.kill('SIGTERM');await n.b.exited;
});
test('quit is an owner-only op (same gate as the other owner ops): the Broker uid gets bye and the Broker stops',async()=>{
  const {cl,b}=await broker(['ok'],[D()]);
  const r=await cl.call({op:'quit'});assert.deepEqual([r.ok,r.bye],[true,true]);cl.close();
  const e=await b.exited;assert.equal(e.code,0);
});
test('quit stops the Broker within 2 s even while another connection stays open, and removes its socket file',async()=>{
  const {cl,b,sock}=await broker(['ok'],[D()]);
  const idle=createConnection(sock);idle.on('error',()=>{});await new Promise((ok)=>idle.once('connect',ok));
  const t0=Date.now();const r=await cl.call({op:'quit'});assert.deepEqual([r.ok,r.bye],[true,true]);
  const e=await Promise.race([b.exited,new Promise((ok)=>setTimeout(()=>ok('timeout'),2000))]);
  assert.notEqual(e,'timeout','the Broker still ran 2 s after quit');assert.equal(e.code,0);assert.ok(Date.now()-t0<2000);
  assert.equal(existsSync(sock),false,'socket file removed');idle.destroy();cl.close();
});
test('S3 guard_host_uids: Broker uid overlap, agents-table overlap, legacy guard_uids, and both keys refuse to start when enabled; disabled still starts',async()=>{
  const m=await startMock(base);kids.push(m.stop);
  async function boot(extra){
    const d=brokerDir(base,{port:m.port});const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[UID]},actuators:{'discord.post':{}},guard_uid_enabled:true,...extra});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),'[]',{mode:0o600});
    const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
    return {d,cfg,sock:join(r,'b.sock'),ready:join(r,'b.ready')};
  }
  {const {d,sock,ready}=await boot({guard_host_uids:[UID]});await assert.rejects(()=>startBroker(base,d,sock,ready),/GUARD_HOST_UID_IS_BROKER/);}
  {const {d,sock,ready}=await boot({guard_host_uids:[UID]});/* UID is also the agent in agents */ await assert.rejects(()=>startBroker(base,d,sock,ready),/GUARD_HOST_UID_IS_BROKER|GUARD_HOST_UID_OVERLAPS_AGENT/);}
  {const {d,sock,ready}=await boot({guard_uids:[UID+1]});await assert.rejects(()=>startBroker(base,d,sock,ready),/GUARD_HOST_UIDS_LEGACY/);}
  {const {d,sock,ready}=await boot({guard_host_uids:[UID+1],guard_uids:[UID+1]});await assert.rejects(()=>startBroker(base,d,sock,ready),/GUARD_HOST_UIDS_CONFLICT/);}
  {const {d,sock,ready}=await boot({guard_host_uids:[]});await assert.rejects(()=>startBroker(base,d,sock,ready),(e)=>/GUARD_HOST_UIDS_EMPTY/.test(e.message)&&e.code===2);}
  // overlap with the agent uid, distinct from the Broker uid, is only distinguishable in-process (this box has one uid).
  // disabled: leftover host list does not block start
  const {d,cfg,sock,ready}=await boot({guard_host_uids:[UID]});
  cfg.guard_uid_enabled=false;writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});
  const b=await startBroker(base,d,sock,ready);kids.push(()=>b.child.kill('SIGKILL'));const cl=rpcClient(sock);
  const x=await act(cl,{delegation_sha:delegationSha(D())});assert.equal(x.reason,'DELEGATION_MISSING','same config with guard-uid off starts; nothing passes without a stored delegation');
  cl.close();b.child.kill('SIGTERM');await b.exited;
});
