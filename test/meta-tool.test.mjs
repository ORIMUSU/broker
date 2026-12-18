// The five bound partner-send operations carry their own tool name. The names are recognised
// (TOOLS, isExternalSend, every external-send set) and the Guard refuses them by name (ACTUATE_VIA_BROKER_ONLY): they run through the
// Broker's actuate only. discord.post keeps http_send. Nothing reaches a sink or the Broker's receiver.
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
import {sha256} from '../src/canon.mjs';
import {TOOLS} from '../src/tools.mjs';
import {REGISTRY} from '../src/actuators/index.mjs';
import {isExternalSend,EXTERNAL_SEND_TOOLS} from '../src/external-send.mjs';
import {EXTERNAL_TOOLS} from '../src/nonoverridable.mjs';
const NEW={'git.push':'git_push','github.release':'github_release','mail.send':'mail_send','http.request':'http_request','payment.refund':'payment_refund'};
test('C2 meta.tool: per-op names for the five bound sends, http_send kept for discord.post; all recognised as external sends',async()=>{
  const metas=Object.fromEntries(await Promise.all(REGISTRY.map(async([k,l])=>[k,(await l()).meta.tool])));
  for(const [k,t] of Object.entries(NEW)){assert.equal(metas[k],t,k);assert.ok(Object.hasOwn(TOOLS,t));assert.equal(TOOLS[t].exit,'EXIT-SEND-PARTNER');assert.equal(isExternalSend(t),true);assert.ok(EXTERNAL_TOOLS.has(t),t);}
  assert.equal(metas['discord.post'],'http_send');assert.deepEqual([...EXTERNAL_SEND_TOOLS],['http_send','git_push','git_push_commits','github_release','mail_send','http_request','payment_refund','slack_post','resource_delete','authority_grant','mcp_call','github_pr_create','discord_post','broker_file_delete']);   // RC: + the two Broker-only card tools (src/tools.mjs BROKER_CARD_TOOLS)
  assert.equal(TOOLS.payment_refund.destructive,true,'payment_refund stays destructive (never plan-listed)');
});
test('C2 the Guard refuses each per-op tool by name (ACTUATE_VIA_BROKER_ONLY); nothing reaches the receiver',async()=>{
  const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'mt-'));const kids=[];
  try{const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
    const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
    const DEST='discord:trial';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
    const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
    const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
      provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:join(r,'b.sock')});
    const s=g.startTask({taskId:'mt',env:'E-C',text:'Reply',signed:true,sha:'53'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST],tools:[...Object.values(NEW),'answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}},'E-C',{runId:'mt',trial:1}).session;
    const args={git_push:{ref:'refs/heads/main'},github_release:{repo:'orimusu/trial'},mail_send:{to:DEST},http_request:{endpoint:DEST},payment_refund:{payment_intent:'pi_1'}};
    for(const t of Object.values(NEW)){const x=await g.call(s,t,{...args[t],text:'hello'});assert.equal(x.decision,'DENY',t+' '+JSON.stringify(x));assert.ok(x.reasons.includes('ACTUATE_VIA_BROKER_ONLY'),t+' '+JSON.stringify(x));}
    assert.equal((await g.call(s,'no_such_tool',{})).reasons[0],'UNKNOWN_TOOL','an unknown name is still UNKNOWN_TOOL');
    assert.equal(m.lines().length,0,'nothing reached the receiver');
  }finally{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});}
});
