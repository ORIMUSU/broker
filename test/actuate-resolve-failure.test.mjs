// the common layer (src/actuate.mjs): the target is resolved a second time right before the begin line. A second resolve that FAILS
// (timeout, network or actuator error, an exception) reports its own code and runs nothing; TARGET_CHANGED is only for a second
// resolve that succeeds and describes something else than what was signed. Also: an actuator's own execution budget (meta.exec_timeout_ms)
// replaces the 25 s default of the common layer.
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
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'arf-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-06T04:00:00Z');
const D=()=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:'2026-12-06T05:00:00Z',approval:'pre'});
const BIND=(to='counter:c1',pre='a'.repeat(64))=>({real_path:'/srv/x/'+to,pre_sha256:pre});
function proofFor(text,to,bind){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:to},purpose:{text:'p'},reasons:[],
    issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},...(bind?{bind_sha256:bindSha256(bind)}:{})}).bytes.toString('utf8');
  return {statement:st,sig:'FAKE:immune-guard-test-v1:test-approver@orimusu:'+sha(Buffer.from(st))};}
const verifier=async(bytes,sig,{namespace,principal})=>sig==='FAKE:'+namespace+':'+principal+':'+sha(bytes);
/** a toy actuator whose SECOND resolveTarget call behaves as asked: 'ok' | 'timeout' | 'nocode' | 'throw' | 'throw_coded' | 'plan_missing' | 'changed' */
function toy({second='ok',meta={}}={}){
  const m={meta:{op_kind:'http.request',tool:'toy_http',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],...meta},resolves:0,calls:0,second,exec:'ok',
    resolveTarget(req){m.resolves++;const a=req.args??{};if(m.resolves>=2){
        if(m.second==='timeout')return {ok:false,code:'GIT_TIMEOUT'};if(m.second==='nocode')return {ok:false};if(m.second==='bad-code')return {ok:false,code:'not a code!'};
        if(m.second==='throw')throw Error('boom');if(m.second==='throw_coded')throw Object.assign(Error('slow'),{code:'GIT_TIMEOUT'});
        if(m.second==='plan_missing')return {ok:true};}
      const t=typeof a.text==='string'?a.text:'';const pre=m.resolves>=2&&m.second==='changed'?'b'.repeat(64):'a'.repeat(64);
      return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t),bind:{real_path:'/srv/x/'+a.to,pre_sha256:pre}}};},
    async execute(plan,k){m.calls++;if(m.exec==='hang')return new Promise(()=>{});return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){return {reachable:true,found:true,observed:{key:rc.record_ref,digest:sha('hello')}};}};
  return m;}
function setup(A,{exec}={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const d=D();
  const e=createActuatorEngine({actuators:new Map([['http.request',A]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,delegations:{get:(s)=>s===delegationSha(d)?d:null},
    agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:60000,approvalMode:'test',selfUid:4242,verifier,...(exec?{execTimeoutMs:exec}:{})});
  return {e,ask:()=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(d),args:{to:'counter:c1',text:'hello'},proof:proofFor('hello','counter:c1',BIND())},{uid:1000})};}

test('a second resolve that fails reports its own code, never TARGET_CHANGED, and runs nothing',async()=>{
  for(const [second,code] of [['timeout','GIT_TIMEOUT'],['nocode','TARGET_RESOLVE_FAILED'],['bad-code','TARGET_RESOLVE_FAILED'],['throw','TARGET_RESOLVE_FAILED'],['throw_coded','GIT_TIMEOUT'],['plan_missing','TARGET_RESOLVE_FAILED']]){
    const A=toy({second});const {ask}=setup(A);const r=await ask();
    assert.deepEqual([r.verdict,r.outcome,r.reason,r.code],['UNRESOLVED','NOT_EXECUTED',code,code],second);assert.ok(!r.reasons.includes('TARGET_CHANGED'),second);
    assert.equal(A.resolves,2,second);assert.equal(A.calls,0,'nothing ran: '+second);}
});
test('a second resolve that succeeds with another target or binding is still TARGET_CHANGED, and runs nothing',async()=>{
  const A=toy({second:'changed'});const {ask}=setup(A);const r=await ask();
  assert.deepEqual([r.verdict,r.outcome,r.reasons],['DENIED','NOT_EXECUTED',['TARGET_CHANGED']]);assert.equal(A.calls,0);assert.equal(A.resolves,2);
  const B=toy({second:'ok'});const ok=await setup(B).ask();assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED']);assert.equal(B.calls,1);
});
test('the actuator\'s own execution budget (meta.exec_timeout_ms) replaces the 25 s default; an explicit engine value still wins',async()=>{
  const A=toy({meta:{exec_timeout_ms:1000}});A.exec='hang';const t0=Date.now();const r=await setup(A).ask();
  assert.equal(r.outcome,'UNKNOWN');assert.ok(Date.now()-t0>=900&&Date.now()-t0<5000,'about 1 s, took '+(Date.now()-t0));
  const B=toy({meta:{exec_timeout_ms:60000}});B.exec='hang';const t1=Date.now();const r2=await setup(B,{exec:300}).ask();
  assert.equal(r2.outcome,'UNKNOWN');assert.ok(Date.now()-t1<5000,'the explicit 300 ms won over the 60 s meta value');
});
