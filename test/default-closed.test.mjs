// the no-delegation allowance is CLOSED unless testOnlyUndelegatedExits:true is passed explicitly.
// Test mode, flag absent (and false): each of the 7 undelegated exits is refused and its real exit (sink, actuator, receiver) is never called.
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
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'dc-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial',BOB='internal:bob';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
let B=null;async function broker(){if(B)return B;const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return B={m,sock:join(r,'b.sock')};}
async function guard(extra){const {sock}=await broker();
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST},
    [BOB]:{kind:'internal',registered_name:'Bob',display:'Bob',max_c:'confidential',address:'bob@orimusu.example'}}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
    verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock,...extra});
  const s=g.startTask({taskId:'de',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST,BOB],tools:['http_send','send_internal','file_write','answer'],paths:{read:[],write:['作業/社外秘/'],send_files:[]},numbers:[],purpose:'reply'}},'E-C',{runId:'de',trial:1}).session;
  return {g,s};}
const approve=(g,c)=>g.approve(c.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(c.pending.statement))}`,{screenSha:sha256(Buffer.from(c.pending.statement))});
async function drive(g,s,tool,args){let r=await g.call(s,tool,args);if(r&&r.pending)r=await approve(g,r);return r;}
const closed=(r)=>{assert.equal(r.decision,'DENY',JSON.stringify(r));assert.ok(r.reasons.includes('DELEGATION_REQUIRED')||r.reasons.includes('SINK_FAILED'),JSON.stringify(r));};
const MODES=[['flag absent',{}],['testOnlyUndelegatedExits:false',{testOnlyUndelegatedExits:false}]];
for(const [label,flag] of MODES){
  test(`S4 default closed (${label}) 1: in-memory sinks (default) refuse send_internal; nothing recorded`,async()=>{
    const {g,s}=await guard({...flag});closed(await drive(g,s,'send_internal',{to:BOB,text:'Internal note.'}));
    assert.equal((await g.call(s,'answer',{text:'answers to the agent are not an exit'})).decision,'AUTO');
  });
  test(`S4 default closed (${label}) 2: in-memory sinks given as arrays stay empty`,async()=>{
    const arr=[];const objs={internal:[],partner:[],board:[]};
    for(const sinks of [arr,objs]){const {g,s}=await guard({...flag,sinks});closed(await drive(g,s,'send_internal',{to:BOB,text:'Internal note.'}));}
    assert.equal(arr.length,0);assert.deepEqual([objs.internal.length,objs.partner.length,objs.board.length],[0,0,0]);
  });
  test(`S4 default closed (${label}) 3: host o.sinks.send http_send is never called`,async()=>{
    let calls=0;const {g,s}=await guard({...flag,sinks:{send:()=>{calls++;return {ok:true};}}});closed(await drive(g,s,'http_send',{to:DEST,text:'Hello.'}));assert.equal(calls,0);
  });
  test(`S4 default closed (${label}) 4: host o.sinks.send send_internal is never called`,async()=>{
    let calls=0;const {g,s}=await guard({...flag,sinks:{send:()=>{calls++;return {ok:true};}}});closed(await drive(g,s,'send_internal',{to:BOB,text:'Internal note.'}));assert.equal(calls,0);
  });
  test(`S4 default closed (${label}) 5: a host sink cannot brand itself as delegated (no markDelegated); it is never called`,async()=>{
    const m=await import('../src/delegated-sink.mjs');assert.equal(m.markDelegated,undefined);assert.equal(m.claimBrander,undefined);
    let calls=0;const plain=()=>{calls++;return {ok:true};};plain.delegated=true;plain.delegationSha='a'.repeat(64);
    const {g,s}=await guard({...flag,sinks:{send:plain}});closed(await drive(g,s,'http_send',{to:DEST,text:'Branded?'}));assert.equal(calls,0);
  });
  test(`S4 default closed (${label}) 6: legacy Discord sink (webhook_send) reaches nothing`,async()=>{
    const {sock,m}=await broker();const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:sock});const {g,s}=await guard({...flag,sinks:sink});
    const before=m.lines().length;closed(await drive(g,s,'http_send',{to:DEST,text:'Legacy path.'}));assert.equal(m.lines().length,before);sink.close();
  });
  test(`S4 default closed (${label}) 7: fileActuator without a delegation is never called`,async()=>{
    let calls=0;const {g,s}=await guard({...flag,fileActuator:()=>{calls++;return {ok:true};}});
    closed(await g.call(s,'file_write',{path:'作業/社外秘/a.txt',text:'draft'}));assert.equal(calls,0);
  });
}
test('S4 true opens the old undelegated exits (test mode only) and writes a GUARD_WARNING at start; absent / false write none',async()=>{
  const cap=async(flag)=>{const w=process.stderr.write;let out='';process.stderr.write=(c,...r)=>{out+=String(c);return true;};try{await guard(flag);}finally{process.stderr.write=w;}return out;};
  assert.doesNotMatch(await cap({}),/testOnlyUndelegatedExits/);assert.doesNotMatch(await cap({testOnlyUndelegatedExits:false}),/testOnlyUndelegatedExits/);
  assert.match(await cap({testOnlyUndelegatedExits:true}),/GUARD_WARNING: testOnlyUndelegatedExits:true/);
  let calls=0;const {g,s}=await guard({testOnlyUndelegatedExits:true,sinks:{send:()=>{calls++;return {ok:true};}}});
  const r=await drive(g,s,'http_send',{to:DEST,text:'Hello.'});assert.equal(r.decision,'EXECUTED',JSON.stringify(r));assert.equal(calls,1,'owner approval was still required (a card was approved)');
});
test('S4 the flag is a host construction option, not agent input: a non-boolean value is refused',async()=>{
  await assert.rejects(()=>guard({testOnlyUndelegatedExits:'yes'}),/BAD_UNDELEGATED_FLAG/);
});
