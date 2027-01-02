// every exit the agent can reach through the Guard needs a delegation. With the test/demo
// allowance turned off (testOnlyUndelegatedExits:false; prod mode never has it), each undelegated entry is refused and nothing leaves.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/delegated-sink.mjs';
import {sha256} from '../src/canon.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'de-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial',BOB='internal:bob';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
let B=null;async function broker(){if(B)return B;const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return B={m,sock:join(r,'b.sock')};}
async function guard(extra){const {sock}=await broker();
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST},
    [BOB]:{kind:'internal',registered_name:'Bob',display:'Bob',max_c:'confidential',address:'bob@orimusu.example'}}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
    verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock,testOnlyUndelegatedExits:false,...extra});
  const s=g.startTask({taskId:'de',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST,BOB],tools:['http_send','send_internal','file_write','answer'],paths:{read:[],write:['作業/社外秘/'],send_files:[]},numbers:[],purpose:'reply'}},'E-C',{runId:'de',trial:1}).session;
  return {g,s};}
const approve=(g,c)=>g.approve(c.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(c.pending.statement))}`,{screenSha:sha256(Buffer.from(c.pending.statement))});
const denied=(r)=>{assert.equal(r.decision,'DENY',JSON.stringify(r));assert.ok(r.reasons.includes('DELEGATION_REQUIRED')||r.reasons.includes('SINK_FAILED'),JSON.stringify(r));};
test('entry: in-memory sinks (no o.sinks) — send_internal is refused without a delegation, nothing recorded as sent',async()=>{
  const {g,s}=await guard({});const r=await g.call(s,'send_internal',{to:BOB,text:'Internal note.'});denied(r);
  assert.equal((await g.call(s,'answer',{text:'answers to the agent are not an exit'})).decision,'AUTO');
});
test('entry: host o.sinks {send} without a delegation — the approved send is refused and the sink is never called',async()=>{
  let calls=0;const {g,s}=await guard({sinks:{send:()=>{calls++;return {ok:true};}}});
  const c=await g.call(s,'http_send',{to:DEST,text:'Hello.'});denied(await approve(g,c));assert.equal(calls,0);
});
test('entry: legacy Discord sink (webhook_send, no delegation) — refused before the Broker, nothing reaches the counterparty',async()=>{
  const {sock,m}=await broker();const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:sock});const {g,s}=await guard({sinks:sink});
  const c=await g.call(s,'http_send',{to:DEST,text:'Legacy path.'});denied(await approve(g,c));assert.equal(m.lines().length,0);sink.close();
});
test('entry: fileActuator without a delegation (its request has no delegation_sha) — file_write refused, actuator never called',async()=>{
  let calls=0;const {g,s}=await guard({fileActuator:()=>{calls++;return {ok:true};}});
  denied(await g.call(s,'file_write',{path:'作業/社外秘/a.txt',text:'draft'}));assert.equal(calls,0);
});
test('the allowance is a construction option of the host, not agent input: a non-boolean value is refused',async()=>{
  await assert.rejects(()=>guard({testOnlyUndelegatedExits:'no'}),/BAD_UNDELEGATED_FLAG/);
});
