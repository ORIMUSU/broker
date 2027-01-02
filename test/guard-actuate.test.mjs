// S1: the Guard's Discord sink sending through the Broker's 'actuate' op (delegation applied by the Broker).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/delegated-sink.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {sha256} from '../src/canon.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {createConnection} from 'node:net';
import {randomBytes} from 'node:crypto';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ga-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial',EXP=new Date(Date.now()+3600000).toISOString();
const DEL={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:DEST},conditions:[{fact:'chars',cmp:'le',value:2000}],expires_at:EXP,approval:'pre'};
const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
// S2: the agent's uid is NOT a Guard-host uid here (guard_uid_enabled stays off), so every actuate needs the owner-signed Guard statement. Guard and
// Broker both verify the same real ssh-keygen signature (throwaway test key).
let AP=null;const ap=()=>AP??=sshApprover(base);
async function setup({guardUids=[]}={}){
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[process.getuid()]},guard_uid_enabled:guardUids.length>0,guard_uids:guardUids,approval:ap().cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([DEL]),{mode:0o600});
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  return {m,sock,b};
}
function guardWith(sock,sinkOpts,gopts={}){
  const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:sock,...sinkOpts});
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier:createSshVerifier({mode:'test',allowedSigners:ap().cfg.allowed_signers,krl:ap().cfg.krl,sigDir:ap().A}),mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:sock,...gopts});
  const s=g.startTask({taskId:'ga',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}},'E-C',{runId:'ga',trial:1}).session;
  return {g,s,sink};
}
const approve=(g,c)=>g.approve(c.pending.nonce,ap().sign(c.pending.statement),{screenSha:sha256(Buffer.from(c.pending.statement))});
test('Guard card approved (owner SSH signature) -> sink -> actuate with the signed Guard statement as IFC proof -> EXECUTED, one message',async()=>{
  const {m,sock,b}=await setup();const {g,s,sink}=guardWith(sock,{delegationSha:delegationSha(DEL),agent:'agent:a1'});
  const c=await g.call(s,'http_send',{to:DEST,text:'Through actuate.'});assert.equal(c.decision,'APPROVE');
  const r=await approve(g,c);assert.equal(r.decision,'EXECUTED',JSON.stringify(r));
  assert.equal(m.lines().length,1);assert.equal(m.lines()[0].content,'Through actuate.');sink.close();b.child.kill('SIGTERM');await b.exited;
});
test('Guard approved but the Broker has no such delegation -> DENY SINK_FAILED, nothing sent',async()=>{
  const {m,sock,b}=await setup();const {g,s,sink}=guardWith(sock,{delegationSha:'0'.repeat(64),agent:'agent:a1'});
  const c=await g.call(s,'http_send',{to:DEST,text:'Not delegated.'});const r=await approve(g,c);
  assert.deepEqual([r.decision,r.reasons],['DENY',['SINK_FAILED']]);assert.equal(m.lines().length,0);sink.close();b.child.kill('SIGTERM');await b.exited;
});
test('sink refuses a malformed delegation option at construction',async()=>{
  assert.throws(()=>createDiscordWebhookSink({destId:DEST,brokerSocket:'/nonexistent.sock',delegationSha:'abc',agent:'agent:a1'}),/WEBHOOK_DELEGATION_BAD/);
});
function rpc(sock,o){return new Promise((res,rej)=>{const c=createConnection(sock);let b='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(d)=>{b+=d;const i=b.indexOf('\n');if(i>=0){c.destroy();res(JSON.parse(b.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});}
test('IFC bypass closed: the agent calling Broker actuate directly is DENIED; a signed statement works once, for exactly its body and target',async()=>{
  const {m,sock,b}=await setup();const {g,s,sink}=guardWith(sock,{delegationSha:delegationSha(DEL),agent:'agent:a1'});
  const direct=(o={})=>rpc(sock,{op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(DEL),args:{dest_id:DEST,content:'Leaked by the agent.'},...o});
  let r=await direct();assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_REQUIRED']);
  // the Guard refuses a send by IFC (unregistered recipient): there is no statement, so nothing the agent can present
  assert.equal((await g.call(s,'http_send',{to:'partner:nobody',text:'x'})).decision,'DENY');
  // a real card: the agent captures the statement and the owner's signature, and tries to reuse / alter them
  const c=await g.call(s,'http_send',{to:DEST,text:'Approved text.'});const sg=ap().sign(c.pending.statement);
  r=await direct({proof:{statement:c.pending.statement,sig:sg}});assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_MISMATCH'],'altered body');
  r=await direct({proof:{statement:c.pending.statement,sig:ap().sign(c.pending.statement+' ')}});assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_BAD_SIGNATURE']);
  const ok=await g.approve(c.pending.nonce,sg,{screenSha:sha256(Buffer.from(c.pending.statement))});assert.equal(ok.decision,'EXECUTED',JSON.stringify(ok));
  r=await direct({args:{dest_id:DEST,content:'Approved text.'},proof:{statement:c.pending.statement,sig:sg}});assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_REUSED'],'replay');
  assert.equal(m.lines().length,1);assert.equal(m.lines()[0].content,'Approved text.');sink.close();b.child.kill('SIGTERM');await b.exited;
});
test('a delegated (actuate) sink passes the S3 delegation gate even with the test allowance off (testOnlyUndelegatedExits:false)',async()=>{
  const {m,sock,b}=await setup();const {g,s,sink}=guardWith(sock,{delegationSha:delegationSha(DEL),agent:'agent:a1'},{testOnlyUndelegatedExits:false});
  const c=await g.call(s,'http_send',{to:DEST,text:'Delegated path.'});const r=await approve(g,c);assert.equal(r.decision,'EXECUTED',JSON.stringify(r));
  assert.equal(m.lines().length,1);sink.close();b.child.kill('SIGTERM');await b.exited;
});
