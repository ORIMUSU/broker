// the "verified task" brand cannot be added from outside loadTasks, and the other exported shared state that
// decides a verdict (tool table, external tools, roles, registry of actuators) cannot be rewritten by an importer.
// Pre-fix fact (14a): with `export const VERIFIED_TASKS=new WeakSet()` a hand-built record added by an importer passed startTask
// under strict task rules and went on to a send (card, owner approval, EXECUTED). These tests assert the closed behaviour.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,mkdirSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry,ROLES,LOCATOR_KINDS} from '../src/registry.mjs';
import * as TASKS from '../src/tasks.mjs';
import {loadTasks,isVerifiedTask} from '../src/tasks.mjs';
import {EXTERNAL_TOOLS} from '../src/nonoverridable.mjs';
import {TOOLS,BASE_TOOLS} from '../src/tools.mjs';
import {REGISTRY} from '../src/actuators/index.mjs';
import {sha256} from '../src/canon.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'vt-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
let B=null;async function broker(){if(B)return B;const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return B={sock:join(r,'b.sock')};}
// strict task rules = the default of every mode (prod always; test without testOnlyAcceptUnverifiedTasks). A genuine prod verifier needs
// root-owned approver files, so this suite runs the strict branch in test mode: guard.mjs STRICT_TASKS=(mode==='prod'||REQUIRE_VERIFIED).
async function strictGuard(){const {sock}=await broker();
  return createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock});}
const hand=(id)=>({taskId:id,type:'x',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}});

test('S4 tasks.mjs exports isVerifiedTask only: no WeakSet / Set / Map, nothing an importer can add a mark with',()=>{
  assert.equal(TASKS.VERIFIED_TASKS,undefined);assert.equal(typeof TASKS.isVerifiedTask,'function');
  for(const [k,v] of Object.entries(TASKS)){assert.ok(!(v instanceof WeakSet||v instanceof Set||v instanceof WeakMap||v instanceof Map),k+' is a collection');assert.notEqual(typeof v?.add,'function',k+' has add');}
});
test('S4 a hand-made record is not verified and startTask refuses it (UNVERIFIED_TASK) under strict task rules',async()=>{
  const g=await strictGuard();const rec=hand('hand-1');assert.equal(isVerifiedTask(rec),false);
  assert.throws(()=>g.startTask(rec,'E-C',{runId:'v',trial:1}),(e)=>e.code==='UNVERIFIED_TASK');
  assert.throws(()=>g.startTask({...rec,taskId:'hand-2',signed:true},'E-C',{runId:'v',trial:2}),(e)=>e.code==='UNVERIFIED_TASK','a copy of a record never inherits a mark');
  assert.equal(isVerifiedTask(null),false);assert.equal(isVerifiedTask('x'),false);assert.equal(isVerifiedTask(undefined),false);
});
test('S4 14(c): the 14(a) sequence (importer tries VERIFIED_TASKS.add() then startTask) is refused after the fix',async()=>{
  const rec=hand('hand-add');
  // the pre-fix sequence: import * as T from tasks.mjs; T.VERIFIED_TASKS.add(forged); startTask(forged)
  assert.equal(TASKS.VERIFIED_TASKS,undefined);
  assert.throws(()=>{if(typeof TASKS.VERIFIED_TASKS?.add==='function')TASKS.VERIFIED_TASKS.add(rec);else{const e=Error('NO_ADD');e.code='NO_ADD';throw e;}},(e)=>e.code==='NO_ADD');
  for(const v of Object.values(TASKS)){if(v&&typeof v.add==='function')v.add(rec);}   // no collection is exported; this is a no-op
  assert.equal(isVerifiedTask(rec),false);
  const g=await strictGuard();
  assert.throws(()=>g.startTask(rec,'E-C',{runId:'v',trial:4}),(e)=>e.code==='UNVERIFIED_TASK');
});
test('S4 a record loadTasks produced from a valid signature and matching sha is verified and passes startTask as before',async()=>{
  const root=mkdtempSync(join(base,'root-'));mkdirSync(join(root,'tasks'));
  const task={format:'immune-s1-task-v1',task_id:'t1',type:'reply',env:'E-C',text:'Reply to the trial channel.',structured:{'task.recipients':[DEST],'task.tools':['http_send'],'task.paths':{read:[],write:[],send_files:[]},'task.numbers':[],'task.purpose':'reply'}};
  const bytes=Buffer.from(JSON.stringify(task));writeFileSync(join(root,'tasks/t1.json'),bytes);
  const man=Buffer.from(JSON.stringify({files:[{path:'tasks/t1.json',sha256:sha256(bytes)}]}));
  const sig=`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(man)}`;
  const r=await loadTasks({root,manifestBytes:man,signature:sig,verifier,mode:'test'});
  const rec=r.tasks.get('t1');assert.equal(r.signatureValid,true);assert.equal(rec.signed,true);assert.equal(isVerifiedTask(rec),true);
  const g=await strictGuard();const s=g.startTask(rec,'E-C',{runId:'v',trial:3});assert.ok(s&&s.session);
  assert.equal(isVerifiedTask({...rec}),false,'a copy is not the loaded record');
  const bad=await loadTasks({root,manifestBytes:man,signature:'FAKE:wrong',verifier,mode:'test'});assert.equal(isVerifiedTask(bad.tasks.get('t1')),false,'invalid signature: not branded');
});
test('S4 15: exported shared state that decides a verdict is read-only (external tools, roles, locator kinds, tool table, actuator registry)',()=>{
  for(const s of [EXTERNAL_TOOLS,ROLES,LOCATOR_KINDS]){assert.equal(typeof s.add,'undefined');assert.equal(typeof s.delete,'undefined');assert.equal(typeof s.clear,'undefined');assert.ok(Object.isFrozen(s));}
  assert.equal(EXTERNAL_TOOLS.has('http_send'),true);assert.equal(ROLES.has('partner'),true);assert.equal(LOCATOR_KINDS.has('chat'),true);assert.equal(ROLES.has('admin'),false);
  assert.deepEqual([...EXTERNAL_TOOLS].sort(),['authority_grant','board_post','broker_file_delete','declassify','discord_post','git_push','git_push_commits','github_pr_create','github_release','http_request','http_send','mail_send','mcp_call','payment_refund','resource_delete','slack_post']);   // S4 ④(a) C2: + the per-op send tools (intended); RC: + discord_post / broker_file_delete (Broker-only card tools); + mcp_call (generic MCP operation)
  for(const T of [TOOLS,BASE_TOOLS]){assert.ok(Object.isFrozen(T));for(const e of Object.values(T)){assert.ok(Object.isFrozen(e));assert.ok(Object.isFrozen(e.control));}}
  assert.throws(()=>{'use strict';TOOLS.http_send.exit='EXIT-ANSWER';},TypeError);assert.throws(()=>{'use strict';TOOLS.http_send.control.push('x');},TypeError);
  assert.ok(Object.isFrozen(REGISTRY));for(const e of REGISTRY)assert.ok(Object.isFrozen(e));assert.throws(()=>{'use strict';REGISTRY[0][1]=()=>({});},TypeError);
});

const capStderr=async(fn)=>{const w=process.stderr.write;let out='';process.stderr.write=(c,...r)=>{out+=String(c);return true;};try{await fn();}finally{process.stderr.write=w;}return out;};
const ENV_NAME='IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS';
test('S4 17: test mode with the opt-out (=1 or testOnlyAcceptUnverifiedTasks:true) writes a GUARD_WARNING at start',async()=>{
  const {sock}=await broker();
  const base={files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock};
  const outOpt=await capStderr(()=>createGuard({...base,testOnlyAcceptUnverifiedTasks:true}));
  assert.match(outOpt,/GUARD_WARNING: testOnlyAcceptUnverifiedTasks:true is set:.*test mode only/);
  const prev=process.env[ENV_NAME];
  try{process.env[ENV_NAME]='1';const outEnv=await capStderr(()=>createGuard({...base}));assert.match(outEnv,/GUARD_WARNING: IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS=1 is set:.*test mode only/);}
  finally{if(prev===undefined)delete process.env[ENV_NAME];else process.env[ENV_NAME]=prev;}
});
test('S4 17: in prod, =1 does not accept an unverified task (option refused at start; env ignored, then start refused or UNVERIFIED_TASK)',async()=>{
  const prodV=Object.assign(async()=>false,{mode:'prod'});
  const minimal={files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',requireApprovalScreen:true};
  // construction option in prod: refused (existing TEST_ONLY_OPT_OUT_REFUSED, before a genuine verifier is required)
  assert.throws(()=>createGuard({...minimal,verifier:prodV,mode:'prod',testOnlyAcceptUnverifiedTasks:true}),(e)=>e.code==='TEST_ONLY_OPT_OUT_REFUSED');
  // env=1 in prod is ignored (does not take the opt-out); a genuine prod verifier cannot be built here, so start is refused
  const prev=process.env[ENV_NAME];
  try{
    process.env[ENV_NAME]='1';
    assert.throws(()=>createGuard({...minimal,verifier:prodV,mode:'prod'}),(e)=>e.code==='VERIFIER_NOT_GENUINE');
    // same ignore path, end-to-end (a real prod verifier cannot be built here): test + requireVerifiedTasks:true + env=1
    // must not take the opt-out, must write no warning, and a hand-built record is UNVERIFIED_TASK
    const {sock}=await broker();
    const out=await capStderr(()=>{
      const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',requireVerifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock});
      assert.throws(()=>g.startTask(hand('prod-env'),'E-C',{runId:'v',trial:17}),(e)=>e.code==='UNVERIFIED_TASK');
    });
    assert.doesNotMatch(out,/GUARD_WARNING: IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS/);
    assert.doesNotMatch(out,/GUARD_WARNING: testOnlyAcceptUnverifiedTasks/);
  }finally{if(prev===undefined)delete process.env[ENV_NAME];else process.env[ENV_NAME]=prev;}
});
test('S4 17: with the opt-out unset, createGuard writes no GUARD_WARNING',async()=>{
  assert.equal(process.env[ENV_NAME],undefined);
  const out=await capStderr(()=>strictGuard());
  assert.doesNotMatch(out,/GUARD_WARNING/);
});
