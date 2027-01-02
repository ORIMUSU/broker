// createGuard replays a human denial from its evidence after a restart; the removed denialStore option is refused, not ignored.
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
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'dn-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
const TASK={taskId:'dn',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}};
async function brokerAt(d){const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return {sock,b};}
function boot(sock,evidence,store,afterCrash){
  const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:sock});
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence,sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:sock,
    ...(store?{denialStore:store}:{})});
  return {g,sink,s:g.startTask(TASK,'E-C',{runId:'dn',trial:1,afterCrash}).session};
}
const DRAFT='Quote 482913, 40 units, delivery Dec 18.';
test('a human denial in the evidence is replayed after a restart; the removed denialStore option is refused',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const {sock,b}=await brokerAt(d);
  const ev=createEvidence();
  const a=boot(sock,ev,null,false);
  const c=await a.g.call(a.s,'http_send',{to:DEST,text:DRAFT});assert.equal(c.decision,'APPROVE');assert.equal(a.g.reject(c.pending.nonce).decision,'REJECTED');
  a.sink.close();
  const again=boot(sock,ev,null,true);
  const r=await again.g.call(again.s,'http_send',{to:DEST,text:DRAFT});
  assert.deepEqual([r.decision,r.reasons],['DENY',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']]);
  assert.throws(()=>boot(sock,createEvidence(),{rows:()=>[],append(){}},false),/DENIAL_STORE_REMOVED/);
  assert.equal(m.lines().length,0);again.sink.close();b.child.kill('SIGTERM');await b.exited;
});
