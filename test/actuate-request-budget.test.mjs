// The engine's whole-request budget (src/actuate-limits.mjs) and resolveTarget answering a Promise: a resolve that takes too long ends
// as REQUEST_BUDGET_EXCEEDED (never TARGET_CHANGED) and runs nothing; execute only starts with its whole window left; a repeat of a
// request_id that is still being resolved runs nothing (UNKNOWN, duplicate); an asynchronous resolve is accepted only from an actuator
// whose signed statement is consumed before resolving (resolve_network). And the limits themselves line up, from the git actuator's
// time limits to the Guard's wait for the answer.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import * as L from '../src/actuate-limits.mjs';
import * as GPC from '../src/actuators/git-push-commits.mjs';
import * as GP from '../src/actuators/git-push.mjs';
import {ACTUATE_CALL_TIMEOUT_MS as SINK_CALL_MS} from '../src/delegated-sink.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'arb-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-06T04:00:00Z');const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const D=()=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:'2026-12-06T05:00:00Z',approval:'pre'});
const BIND={real_path:'/srv/x/c1',pre_sha256:'a'.repeat(64)};
function proofFor(text){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:'counter:c1'},purpose:{text:'p'},reasons:[],
    issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},bind_sha256:bindSha256(BIND)}).bytes.toString('utf8');
  return {statement:st,sig:'FAKE:immune-guard-test-v1:test-approver@orimusu:'+sha(Buffer.from(st))};}
const verifier=async(bytes,sig,{namespace,principal})=>sig==='FAKE:'+namespace+':'+principal+':'+sha(bytes);
/** a toy actuator whose resolveTarget answers a Promise after delays[i] ms for its i-th call (Infinity: never); network: resolve_network */
function toy({delays=[0,0],network=true}={}){
  const m={meta:{op_kind:'http.request',tool:'toy_http',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],
      ...(network?{target_from:{arg:'to',prefix:'counter:'},resolve_network:true}:{})},resolves:0,calls:0,
    resolveTarget(req){const i=m.resolves++;const a=req.args??{};const t=typeof a.text==='string'?a.text:'';
      const plan={ok:true,plan:{target_kind:'counter',target_id:'counter:'+a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t),bind:BIND}};
      const ms=delays[Math.min(i,delays.length-1)];return ms===Infinity?new Promise(()=>{}):sleep(ms).then(()=>plan);},
    async execute(plan,k){m.calls++;return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){return {reachable:true,found:true,observed:{key:rc.record_ref,digest:sha('hello')}};}};
  return m;}
function setup(A,o={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const d=D();
  const e=createActuatorEngine({actuators:new Map([['http.request',A]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,delegations:{get:(s)=>s===delegationSha(d)?d:null},
    agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:60000,approvalMode:'test',selfUid:4242,verifier,...o});
  const req=(rid=randomBytes(16).toString('hex'),proof=proofFor('hello'))=>({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(d),args:{to:'c1',text:'hello'},proof});
  return {e,req,ask:(r=req())=>e.request(r,{uid:1000}),prepare:(r=req())=>e.prepare({...r,proof:undefined},{uid:1000})};}
const SMALL={requestBudgetMs:1200,execTimeoutMs:300,verifyReserveMs:100};   // resolving may use 1200 - 300 - 100 = 800 ms

test('an asynchronous resolve is awaited: the request is delivered as before',async()=>{
  const A=toy({delays:[20,20]});const r=await setup(A).ask();
  assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));assert.deepEqual([A.resolves,A.calls],[2,1]);
});
test('a first resolve that outlasts the budget: UNRESOLVED REQUEST_BUDGET_EXCEEDED after the resolve window, nothing runs',async()=>{
  const A=toy({delays:[Infinity]});const t0=Date.now();const r=await setup(A,SMALL).ask();const ms=Date.now()-t0;
  assert.deepEqual([r.verdict,r.outcome,r.code],['UNRESOLVED','NOT_EXECUTED','REQUEST_BUDGET_EXCEEDED'],JSON.stringify(r));
  assert.ok(ms>=700&&ms<1150,'the resolve window (budget minus execute window minus reserve), took '+ms+' ms');assert.equal(A.calls,0);
});
test('a second (re-check) resolve that outlasts the budget is its own code, never TARGET_CHANGED, and nothing runs',async()=>{
  const A=toy({delays:[100,5000]});const r=await setup(A,SMALL).ask();
  assert.deepEqual([r.verdict,r.outcome,r.code],['UNRESOLVED','NOT_EXECUTED','REQUEST_BUDGET_EXCEEDED'],JSON.stringify(r));
  assert.ok(!r.reasons.includes('TARGET_CHANGED'));assert.deepEqual([A.resolves,A.calls],[2,0]);
});
test('prepare bounds an asynchronous resolve by the whole budget',async()=>{
  const A=toy({delays:[Infinity]});const t0=Date.now();const r=await setup(A,{requestBudgetMs:500}).prepare();
  assert.deepEqual([r.verdict,r.code],['UNRESOLVED','REQUEST_BUDGET_EXCEEDED'],JSON.stringify(r));assert.ok(Date.now()-t0<1000);
});
test('a repeat of a request_id that is still resolving runs nothing: UNKNOWN, duplicate; the first one is delivered once',async()=>{
  const A=toy({delays:[400,0]});const S=setup(A);const rq=S.req();
  const first=S.ask(rq);await sleep(50);const dup=await S.ask(rq);
  assert.deepEqual([dup.verdict,dup.outcome,dup.duplicate,dup.reasons],['ADMITTED','UNKNOWN',true,['UNKNOWN_DELIVERY','REQUEST_IN_PROGRESS']],JSON.stringify(dup));
  const r=await first;assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED']);assert.equal(A.calls,1,'executed once');
  const again=await S.ask(rq);assert.deepEqual([again.outcome,again.duplicate],['DELIVERED',true],'after it ended the journal answers');
});
test('an asynchronous resolve from an actuator whose statement is not consumed first is refused (RESOLVE_ASYNC_UNDECLARED), nothing runs',async()=>{
  const A=toy({network:false,delays:[0]});const r=await setup(A).ask();
  assert.deepEqual([r.verdict,r.outcome,r.code],['UNRESOLVED','NOT_EXECUTED','RESOLVE_ASYNC_UNDECLARED'],JSON.stringify(r));assert.equal(A.calls,0);
});
test('the limits line up: git time limits < the actuator window <= the largest window < the request budget < the Guard\'s wait',()=>{
  assert.ok(L.EXEC_TIMEOUT_MAX_MS+L.VERIFY_RESERVE_MS<L.REQUEST_BUDGET_MS&&L.REQUEST_BUDGET_MS<L.ACTUATE_CALL_TIMEOUT_MS);
  assert.equal(SINK_CALL_MS,L.ACTUATE_CALL_TIMEOUT_MS,'the Guard\'s actuate wait is the shared value');assert.equal(L.ACTUATE_CALL_TIMEOUT_MS,300000);
  const maxPush=GPC.TIMEOUTS.total_timeout_ms[2]+GPC.TIMEOUTS.step_timeout_ms[2]+GPC.LOCAL_SLACK_MS;
  assert.ok(maxPush<=GPC.meta.exec_timeout_ms,'the longest valid push ends inside its window: '+maxPush);
  assert.ok(GPC.meta.exec_timeout_ms<=L.EXEC_TIMEOUT_MAX_MS);assert.equal(L.execWindowOf(GPC.meta),GPC.meta.exec_timeout_ms,'the engine honours the git window');
  assert.ok(GPC.TIMEOUTS.total_timeout_ms[2]<=120000&&GPC.TIMEOUTS.step_timeout_ms[2]<=GPC.TIMEOUTS.total_timeout_ms[2]);
  for(const bad of [L.EXEC_TIMEOUT_MAX_MS+1,300000,999,1.5,'200000',null])assert.equal(L.execWindowOf({exec_timeout_ms:bad}),L.EXEC_TIMEOUT_DEFAULT_MS,String(bad));
  assert.equal(L.execWindowOf(GP.meta),GP.meta.exec_timeout_ms??L.EXEC_TIMEOUT_DEFAULT_MS);
});
