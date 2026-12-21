// Scope 2: Production Edge Cases, Fault-Tolerance & Adversarial Boundaries for Common Spec v2 / D2=B.
// 1. Parallel burst concurrency against max_per_op / max_total / per_window (strict atomic reservation).
// 2. Exact per_window rollover boundary + mid-reservation crash/restart + orphan grant-reserve recovery.
// 3. Real SSH KRL revocation of Grant v2 + grantRevoke + owner-signed UNKNOWN resolution (D1=A) + E3 not_executed release.
// 4. Real MCP server + Broker + approval receiver for external v2 D2=B op with preview_sha256 card binding & tamper rejection.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,chmodSync,existsSync,unlinkSync,cpSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash,createHmac,randomBytes} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {connect as netConnect} from 'node:net';
import {createActuatorEngine,buildResolveStatement,ANCHOR_DOMAIN,ANCHOR_CODES} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildGrantStatement,createGrantVerifier,GRANT_V2_NS} from '../src/grant.mjs';
import {buildApprovalVerifier} from '../src/approval-config.mjs';
import {brokerAsk} from '../src/cli/guard-approve-cli.mjs';
import {interpretGuardResult} from '../src/mcp/card.mjs';
import {createMockStripeServer} from '../examples/ops/stripe-test-refund/mock-stripe-server.mjs';
import {sockDir} from './helpers/sock-dir.mjs';

const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const BROKER=join(ROOT,'tools','guard-broker.mjs');
const GUARD_MCP=join(ROOT,'bin','guard-mcp.mjs');
const APPROVE_MCP=join(ROOT,'tools','guard-approve-mcp.mjs');
const DEL_SHA_CLI=join(ROOT,'tools','delegation-sha.mjs');
const MCP_PIN_CLI=join(ROOT,'tools','mcp-pin.mjs');
const CHARTER_CLI=join(ROOT,'tools','guard-charter.mjs');
const STRIPE_ACT=join(ROOT,'examples','ops','stripe-test-refund','stripe-test-refund.mjs');
const LABELS_FILE=join(ROOT,'config','labels.default.json');

const BASE=sockDir('d2e-',24);
const spawnedPids=new Set();
test.after(()=>{
  for(const pid of spawnedPids){try{process.kill(pid,'SIGKILL');}catch{}}
  rmSync(BASE,{recursive:true,force:true});
});

const UID=process.getuid();
const T0=Date.parse('2026-12-19T10:00:00.000Z');
const RID=()=>randomBytes(16).toString('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const rcvAsk=(sock,obj)=>new Promise((res,rej)=>{
  let buf='';const s=netConnect(sock,()=>{s.write(JSON.stringify(obj)+'\n');});
  s.on('data',(c)=>{buf+=c.toString('utf8');const i=buf.indexOf('\n');if(i>=0){s.end();res(JSON.parse(buf.slice(0,i)));}});
  s.on('error',rej);
});

function makeKey(dir,name){
  const f=join(dir,name);
  const r=spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C',name,'-f',f],{encoding:'utf8'});
  assert.equal(r.status,0,r.stderr);
  const pub=readFileSync(f+'.pub','utf8').trim().split(/\s+/).slice(0,2).join(' ');
  const fpR=spawnSync('/usr/bin/ssh-keygen',['-lf',f+'.pub','-E','sha256'],{encoding:'utf8'});
  assert.equal(fpR.status,0);
  const fp=fpR.stdout.trim().split(/\s+/)[1];
  return {file:f,pubFile:f+'.pub',pub,fp};
}

function sshSign(keyFile,ns,bytes){
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',keyFile,'-n',ns,'-q'],{input:bytes});
  assert.equal(r.status,0,'ssh-keygen sign failed: '+String(r.stderr??''));
  return r.stdout.toString('utf8');
}

function makeMoneyActuator(opKind,{delayMs=10,settleDelayS=0}={}){
  const ownerSpec=Object.freeze({
    module:'toy-money.mjs',risk_class:'money',reversible:false,precondition_mode:'broker_recheck',
    max_evidence_tier:'E3',settle_delay_s:settleDelayS,pending_max_s:300,
    reconcile:Object.freeze({lookup:'attempt_key'}),
    budget_source:Object.freeze({amount_field:'amount',unit_field:'unit',unit_exponents:Object.freeze({JPY:0})}),
  });
  const st={next:'DELIVERED',execCount:0,committed:new Map(),verifyOverride:null};
  const act={
    ownerSpec,
    meta:{
      op_kind:opKind,tool:'toy_money',target_kind:'acct',target_ns:['acct:'],target_from:{arg:'target',prefix:''},
      args:['target','amount','unit'],exit:'external',control:['net'],
      reversible:false,widens_authority:false,resolve_network:true,
      reconcile:{lookup:'attempt_key'},
    },
    async resolveTarget(req){
      await sleep(delayMs);
      const a=req.args;
      const content=JSON.stringify({target:a.target,amount:a.amount,unit:a.unit});
      return {ok:true,plan:{
        target_kind:'acct',target_id:a.target,
        facts:{amount:a.amount,unit:a.unit},
        body:{content},body_digest:sha(content),
        bind:{target:a.target,amount:a.amount,unit:a.unit},
        precondition:{enforced_by:'broker_recheck',kind:'balance_check',expected:'ok'},
        expected_claims:{amount:a.amount},
      }};
    },
    async execute(plan,rid){
      st.execCount++;
      await sleep(delayMs);
      if(st.next==='DELIVERED'){
        st.committed.set(rid,{amount:plan.facts.amount});
        return {outcome:'DELIVERED',record_ref:'rec_'+rid,claims:{amount:plan.facts.amount}};
      }
      if(st.next==='NOT_SENT')return {outcome:'NOT_SENT',code:'REJECTED'};
      return {outcome:'UNKNOWN',code:'NET_DROP'};
    },
    async verify({attempt_id}){
      if(st.verifyOverride)return st.verifyOverride(attempt_id);
      if(st.committed.has(attempt_id))return {reachable:true,found:true,observed:st.committed.get(attempt_id),attempt_id_matched:true,evidence_tier:'E3'};
      return {reachable:true,found:false,lookup_complete:true,attempt_id_matched:true,evidence_tier:'E3'};
    },
  };
  return {act,st};
}

function createRealEngine(dir,opKind,act,del,{clock,ownerSigners,allowedSigners,krl,sigDir}){
  const key=createHash('sha256').update(dir).digest();
  const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
  const dSha=delegationSha(del);
  const store=new Map([[dSha,del]]);
  const verifier=buildApprovalVerifier({mode:'test',allowed_signers:allowedSigners,krl},sigDir);
  const grantVerifier=createGrantVerifier({ownerSigners,krl,principal:'owner@guard.local',sigDir});
  const e=createActuatorEngine({
    actuators:new Map([[opKind,act]]),ctxFor:()=>({}),
    journalFile:join(dir,'actuator-journal.jsonl'),hmac,
    delegations:{get:(s)=>store.get(s)??null},
    agents:new Map([['agent:a1',new Set([UID])]]),
    now:()=>clock.t,cardTtlMs:60000,execTimeoutMs:2000,
    approvalMode:'test',verifier,grantVerifier,selfUid:UID,
  });
  return {e,dSha,hmac,journalFile:join(dir,'actuator-journal.jsonl')};
}

function mkKeyEnv(d){
  const keys=join(d,'keys');mkdirSync(keys,{mode:0o700});
  const own=join(d,'owner');mkdirSync(own,{mode:0o700});
  const sigDir=join(d,'sig');mkdirSync(sigDir,{mode:0o700});
  const owner=makeKey(keys,'owner');
  const attacker=makeKey(keys,'attacker');
  const allowedSigners=join(own,'allowed_signers');
  const ownerSigners=join(own,'grant_signers');
  const krl=join(own,'krl');
  writeFileSync(allowedSigners,'test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="20200101",valid-before="20350101" '+owner.pub+'\n',{mode:0o600});
  writeFileSync(ownerSigners,'owner@guard.local namespaces="immune-guard-grant-v1,immune-guard-grant-v2" '+owner.pub+'\n',{mode:0o600});
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl]).status,0);chmodSync(krl,0o600);
  return {keys,own,sigDir,owner,attacker,allowedSigners,ownerSigners,krl};
}

// ---------------------------------------------------------------- Test 1: Parallel burst concurrency
test('Grant v2 parallel burst concurrency: never exceeds max_per_op, max_total, or per_window; zero double-execution',async()=>{
  const d=mkdtempSync(join(BASE,'burst-'));chmodSync(d,0o700);
  const K=mkKeyEnv(d);
  const clock={t:T0};
  const op='money.burst';
  const {act,st}=makeMoneyActuator(op,{delayMs:15});
  const del={v:2,delegator:'owner:s',agent:'agent:a1',op_kind:op,target:{kind:'acct',id_pattern:'acct:*'},conditions:[],expires_at:'2027-01-01T00:00:00Z',approval:'card',min_evidence_tier:'E3'};
  const {e,dSha}=createRealEngine(d,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});

  const gObj={
    v:2,grant_id:RID(),agent:'agent:a1',op_kind:op,target_kind:'acct',target_pattern:'acct:*',max_uses:20,
    allow_high_risk:true,
    budget:{metric:'amount',unit:'JPY',max_total:1000,max_per_op:600,per_window:{window_s:3600,max_amount:900}},
    issued_at:new Date(T0-1000).toISOString(),expires_at:new Date(T0+86400000).toISOString(),issuer_fingerprint:K.owner.fp,
  };
  const gStmt=buildGrantStatement(gObj).toString('utf8');
  const gSig=sshSign(K.owner.file,GRANT_V2_NS,Buffer.from(gStmt,'utf8'));
  assert.equal((await e.grantAdd({statement:gStmt,sig:gSig})).registered,true);

  // Fire 8 concurrent 300 JPY requests against per_window.max_amount=900, max_total=1000
  const reqs=Array.from({length:8},(_,i)=>e.request({
    request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,
    args:{target:'acct:burst_'+i,amount:300,unit:'JPY'},
  },{uid:UID}));
  const results=await Promise.all(reqs);

  const admitted=results.filter((r)=>r.verdict==='ADMITTED'&&r.outcome==='DELIVERED');
  const denied=results.filter((r)=>r.verdict==='DENIED');
  assert.equal(admitted.length,3,'exactly 3x300=900 admitted within per_window cap: '+JSON.stringify(results.map((r)=>[r.verdict,r.reason])));
  assert.equal(denied.length,5,'remaining 5 strictly denied');
  assert.ok(denied.every((r)=>r.reason==='GRANT_RATE_LIMITED'||r.reason==='GRANT_BUDGET_EXHAUSTED'));
  assert.equal(st.execCount,3,'execute called strictly 3 times (zero double-execution)');

  const summary=e.grantList().grants.find((g)=>g.grant_id===gObj.grant_id);
  assert.equal(summary.committed_total,900);
  assert.equal(summary.reserved_total,0);
  assert.equal(summary.remaining_budget,100);
});

// ---------------------------------------------------------------- Test 2: Exact per_window rollover & crash/restart mid-reservation
test('Grant v2 exact per_window rollover boundary and crash/restart mid-reservation + orphan reserve recovery',async()=>{
  const d=mkdtempSync(join(BASE,'win-'));chmodSync(d,0o700);
  const K=mkKeyEnv(d);
  const clock={t:T0};
  const op='money.win';
  const {act,st}=makeMoneyActuator(op,{delayMs:0});
  const del={v:2,delegator:'owner:s',agent:'agent:a1',op_kind:op,target:{kind:'acct',id_pattern:'acct:*'},conditions:[],expires_at:'2027-01-01T00:00:00Z',approval:'card',min_evidence_tier:'E3'};
  const {e,dSha,hmac,journalFile}=createRealEngine(d,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});

  const gObj={
    v:2,grant_id:RID(),agent:'agent:a1',op_kind:op,target_kind:'acct',target_pattern:'acct:*',max_uses:20,
    allow_high_risk:true,
    budget:{metric:'amount',unit:'JPY',max_total:2000,max_per_op:900,per_window:{window_s:3600,max_amount:900}},
    issued_at:new Date(T0-1000).toISOString(),expires_at:new Date(T0+86400000).toISOString(),issuer_fingerprint:K.owner.fp,
  };
  const gStmt=buildGrantStatement(gObj).toString('utf8');
  const gSig=sshSign(K.owner.file,GRANT_V2_NS,Buffer.from(gStmt,'utf8'));
  assert.equal((await e.grantAdd({statement:gStmt,sig:gSig})).registered,true);

  // Fill window at T0 (900/900)
  const r1=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:w1',amount:900,unit:'JPY'}},{uid:UID});
  assert.equal(r1.outcome,'DELIVERED');

  // 1 ms before rollover (T0 + 3599_999): MUST be rate-limited
  clock.t=T0+3599_999;
  const rBefore=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:w2',amount:100,unit:'JPY'}},{uid:UID});
  assert.equal(rBefore.verdict,'DENIED');
  assert.equal(rBefore.reason,'GRANT_RATE_LIMITED');

  // Exact rollover boundary (T0 + 3600_000): window rolled over -> MUST succeed
  clock.t=T0+3600_000;
  const rExact=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:w3',amount:100,unit:'JPY'}},{uid:UID});
  assert.equal(rExact.outcome,'DELIVERED','exact rollover allowed');

  // Simulate crash mid-send (UNKNOWN holds 600 JPY reservation across restart: committed 1000 + reserved 600 = 1600/2000)
  st.next='UNKNOWN';
  const rCrash=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:w4',amount:600,unit:'JPY'}},{uid:UID});
  assert.equal(rCrash.outcome,'UNKNOWN');
  st.next='DELIVERED';

  // Restart engine on same journal
  const {e:e2}=createRealEngine(d,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});
  const gAfter=e2.grantList().grants.find((g)=>g.grant_id===gObj.grant_id);
  assert.equal(gAfter.committed_total,1000);
  assert.equal(gAfter.reserved_total,600);
  assert.equal(gAfter.remaining_budget,400);

  // 500 JPY denied (>400 remaining), 400 JPY would exceed window (100+600+400=1100 > 900) -> denied
  const r500=await e2.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:w5',amount:500,unit:'JPY'}},{uid:UID});
  assert.equal(r500.verdict,'DENIED');
  assert.equal(r500.reason,'GRANT_BUDGET_EXHAUSTED');

  // Verify orphan grant-reserve (crash between grant-reserve and begin) is released on restart
  const dOrph=mkdtempSync(join(BASE,'orph-'));chmodSync(dOrph,0o700);
  const {e:eO,hmac:hmacO,journalFile:jfO}=createRealEngine(dOrph,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});
  assert.equal((await eO.grantAdd({statement:gStmt,sig:gSig})).registered,true);
  // Append a valid anchored grant-reserve with NO begin line (simulates crash right after grant-reserve)
  const {openJournal,journalWrite}=await import('../src/actuator-journal.mjs');
  const jRaw=openJournal(jfO,hmacO,{domain:'ajournal',badCode:'ACTUATOR_JOURNAL_BAD',writeCode:'ACTUATOR_JOURNAL_WRITE_FAILED',anchor:{domain:ANCHOR_DOMAIN,codes:ANCHOR_CODES},anchorStats:()=>({attempts:0,proofs:0,proofs_h:'0'.repeat(64)}),init:()=>({}),apply:()=>{}});
  assert.equal(jRaw.ok,true);
  journalWrite(jRaw,hmacO,{type:'grant-reserve',grant_id:gObj.grant_id,attempt_id:RID(),request_id:RID(),op_kind:op,amount:500,unit:'JPY',t:clock.t});
  const {e:eO2}=createRealEngine(dOrph,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});
  const gOrph=eO2.grantList().grants.find((g)=>g.grant_id===gObj.grant_id);
  assert.equal(eO2.ok(),true,'eO2 ok: '+eO2.code());
  assert.equal(gOrph.reserved_total,0,'orphan grant-reserve without begin released on restart');
  assert.equal(gOrph.committed_total,0);
});

// ---------------------------------------------------------------- Test 3: KRL revocation + grantRevoke + owner-signed UNKNOWN resolution + E3 not_executed
test('KRL revocation of Grant v2, grantRevoke, owner-signed UNKNOWN resolution (D1=A), and E3 not_executed release',async()=>{
  const d=mkdtempSync(join(BASE,'krl-'));chmodSync(d,0o700);
  const K=mkKeyEnv(d);
  const clock={t:T0};
  const op='money.krl';
  const {act,st}=makeMoneyActuator(op,{delayMs:0,settleDelayS:5});
  const del={v:2,delegator:'owner:s',agent:'agent:a1',op_kind:op,target:{kind:'acct',id_pattern:'acct:*'},conditions:[],expires_at:'2027-01-01T00:00:00Z',approval:'card',min_evidence_tier:'E3'};
  const {e,dSha}=createRealEngine(d,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:K.krl,sigDir:K.sigDir});

  const gObj={
    v:2,grant_id:RID(),agent:'agent:a1',op_kind:op,target_kind:'acct',target_pattern:'acct:*',max_uses:10,
    allow_high_risk:true,
    budget:{metric:'amount',unit:'JPY',max_total:1000,max_per_op:600,per_window:{window_s:3600,max_amount:1000}},
    issued_at:new Date(T0-1000).toISOString(),expires_at:new Date(T0+86400000).toISOString(),issuer_fingerprint:K.owner.fp,
  };
  const gStmt=buildGrantStatement(gObj).toString('utf8');
  const gSig=sshSign(K.owner.file,GRANT_V2_NS,Buffer.from(gStmt,'utf8'));
  assert.equal((await e.grantAdd({statement:gStmt,sig:gSig})).registered,true);

  // 3a. Trigger UNKNOWN (500 JPY held under D1=A) -> 600 JPY blocked
  st.next='UNKNOWN';
  const unk1=RID();
  const rU1=await e.request({request_id:unk1,agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k1',amount:500,unit:'JPY'}},{uid:UID});
  assert.equal(rU1.outcome,'UNKNOWN');
  st.next='DELIVERED';
  const rBlocked=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k2',amount:600,unit:'JPY'}},{uid:UID});
  assert.equal(rBlocked.reason,'GRANT_BUDGET_EXHAUSTED');

  // 3b. Tampered / forged / wrong-key / wrong-payload resolution signatures MUST be rejected
  await assert.rejects(async()=>await e.resolve({attempt_id:unk1,resolution:'not_delivered',sig:''}),/RESOLVE_BAD_SIGNATURE/);
  await assert.rejects(async()=>await e.resolve({attempt_id:unk1,resolution:'not_delivered',sig:'-----BEGIN SSH SIGNATURE-----\nZm9yZ2Vk\n-----END SSH SIGNATURE-----\n'}),/RESOLVE_BAD_SIGNATURE/);
  const attackerSig=sshSign(K.attacker.file,'immune-guard-test-v1',buildResolveStatement({attempt_id:unk1,resolution:'not_delivered'}));
  await assert.rejects(async()=>await e.resolve({attempt_id:unk1,resolution:'not_delivered',sig:attackerSig}),/RESOLVE_BAD_SIGNATURE/);
  const wrongResSig=sshSign(K.owner.file,'immune-guard-test-v1',buildResolveStatement({attempt_id:unk1,resolution:'delivered'}));
  await assert.rejects(async()=>await e.resolve({attempt_id:unk1,resolution:'not_delivered',sig:wrongResSig}),/RESOLVE_BAD_SIGNATURE/);

  // Reservation STILL held after forged attempts
  const rStillBlocked=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k2b',amount:600,unit:'JPY'}},{uid:UID});
  assert.equal(rStillBlocked.reason,'GRANT_BUDGET_EXHAUSTED');

  // 3c. Valid owner-signed not_delivered releases reservation -> 600 JPY succeeds!
  const validSig=sshSign(K.owner.file,'immune-guard-test-v1',buildResolveStatement({attempt_id:unk1,resolution:'not_delivered'}));
  const resOk=await e.resolve({attempt_id:unk1,resolution:'not_delivered',sig:validSig});
  assert.deepEqual(resOk,{resolved:'not_delivered',signed:true});

  const rAfterRel=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k3',amount:600,unit:'JPY'}},{uid:UID});
  assert.equal(rAfterRel.outcome,'DELIVERED');

  // 3d. E3 not_executed reconciliation auto-release after settle_delay_s (5s)
  st.next='UNKNOWN';
  const unk2=RID();
  const rU2=await e.request({request_id:unk2,agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k4',amount:400,unit:'JPY'}},{uid:UID});
  assert.equal(rU2.outcome,'UNKNOWN');
  st.next='DELIVERED';
  // Before settle_delay_s: NOT auto-released
  const vEarly=await e.verify({attempt_id:unk2});
  assert.equal(vEarly.resolved,null,'before settle_delay_s: stays unresolved');
  // After settle_delay_s: auto-resolves not_executed and releases 400 JPY reservation
  clock.t+=6000;
  const vLate=await e.verify({attempt_id:unk2});
  assert.equal(vLate.resolved,'not_executed','E3 NOT_FOUND after settle_delay_s resolves not_executed');
  const rAfterE3=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k5',amount:400,unit:'JPY'}},{uid:UID});
  assert.equal(rAfterE3.outcome,'DELIVERED','400 JPY budget released by E3 not_executed');

  // 3e. Explicit grantRevoke -> immediate GRANT_REVOKED
  assert.equal(e.grantRevoke({grant_id:gObj.grant_id}).revoked,true);
  const rRev=await e.request({request_id:RID(),agent:'agent:a1',op_kind:op,delegation_sha:dSha,grant_id:gObj.grant_id,args:{target:'acct:k6',amount:1,unit:'JPY'}},{uid:UID});
  assert.equal(rRev.verdict,'DENIED');
  assert.equal(rRev.reason,'GRANT_REVOKED');

  // 3f. SSH KRL revocation (ssh-keygen -k revoking owner.pub) -> Grant v2 immediately rejected fail-closed
  const krlRev=join(K.own,'krl.revoked');
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krlRev,K.owner.pubFile]).status,0);chmodSync(krlRev,0o600);
  const dKrl=mkdtempSync(join(BASE,'krl2-'));chmodSync(dKrl,0o700);
  const {e:eKrl}=createRealEngine(dKrl,op,act,del,{clock,ownerSigners:K.ownerSigners,allowedSigners:K.allowedSigners,krl:krlRev,sigDir:K.sigDir});
  await assert.rejects(async()=>await eKrl.grantAdd({statement:gStmt,sig:gSig}),/GRANT_BAD_SIGNATURE/,'KRL-revoked key rejected fail-closed');
});

// ---------------------------------------------------------------- Test 4: Real MCP server + Broker + Approval Receiver for external v2 D2=B + preview_sha256
test('Real MCP path: external v2 D2=B (stripetest.refund) with preview_sha256 card binding, tamper rejection, and D2=B grant execution',{timeout:120000},async()=>{
  const d=mkdtempSync(join(BASE,'mcp-'));chmodSync(d,0o700);
  const bdir=join(d,'b');mkdirSync(bdir,{mode:0o700});
  const mdir=join(d,'m');mkdirSync(mdir,{mode:0o700});
  const mcpDir=join(d,'mcp');mkdirSync(mcpDir,{mode:0o700});
  const storeDir=join(mcpDir,'s');mkdirSync(storeDir,{mode:0o700});
  const rcvDir=join(mcpDir,'r');mkdirSync(rcvDir,{mode:0o700});

  const K=mkKeyEnv(d);
  const clearPrincipal='owner-'+randomBytes(16).toString('hex')+'@deploy.invalid';
  const clearSigners=join(K.own,'clear_signers');
  const clearProfile=join(K.own,'clear_profile');
  writeFileSync(clearSigners,clearPrincipal+' namespaces="immune-guard-mcp-clear-v1" '+K.owner.pub+'\n',{mode:0o600});
  writeFileSync(clearProfile,'profile v1\nprincipal '+clearPrincipal+'\npin '+K.owner.fp+'\n',{mode:0o600});

  const so=join(d,'libset-nondumpable.so');
  const pc=join(d,'broker-peercred');
  assert.equal(spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src','set-nondumpable.c')],{encoding:'utf8'}).status,0);
  assert.equal(spawnSync('cc',['-O2','-o',pc,join(ROOT,'src','broker-peercred.c')],{encoding:'utf8'}).status,0);

  const apiKey='rk_test_mcp_d2b_canary_999';
  const keyFile=join(bdir,'stripe-test.key');
  writeFileSync(keyFile,apiKey+'\n',{mode:0o600});chmodSync(keyFile,0o600);
  const mock=createMockStripeServer({
    expectedApiKey:apiKey,
    paymentIntents:{pi_m1:{amount:10000,currency:'jpy'},pi_m2:{amount:10000,currency:'jpy'},pi_m3:{amount:10000,currency:'jpy'}},
  });
  const {origin}=await mock.start();
  let bChild=null,bExited=Promise.resolve(),mcp=null;
  try{

  cpSync(STRIPE_ACT,join(mdir,'actuator.mjs'));chmodSync(join(mdir,'actuator.mjs'),0o600);
  const manifestPath=join(mdir,'manifest.json');
  writeFileSync(manifestPath,JSON.stringify({v:2,operations:{
    'stripetest.refund':{
      module:'actuator.mjs',risk_class:'money',reversible:false,precondition_mode:'broker_recheck',
      max_evidence_tier:'E3',settle_delay_s:0,reconcile:{lookup:'attempt_key'},
      budget_source:{amount_field:'refund_minor',unit_field:'currency_code',unit_exponents:{JPY:0,USD:2}},
    },
  }}),{mode:0o600});

  mkdirSync(join(bdir,'actuator-config'),{mode:0o700});
  writeFileSync(join(bdir,'actuator-config','stripetest.refund.json'),JSON.stringify({
    api_base:origin,key_file:keyFile,http_timeout_ms:5000,max_list_pages:3,
  }),{mode:0o600});

  const hmacKey=join(bdir,'ev.key');writeFileSync(hmacKey,randomBytes(32),{mode:0o600});
  const exp=new Date(Date.now()+3600000).toISOString();
  const delPre={v:2,delegator:'owner:local',agent:'agent:mcpd2b',op_kind:'stripetest.refund',target:{kind:'stripe_test_pi',id_pattern:'stripe-test:pi_m*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'pre',min_evidence_tier:'E3'};
  const delPath=join(bdir,'delegations.json');
  writeFileSync(delPath,JSON.stringify([delPre]),{mode:0o600});
  const delPreSha=delegationSha(delPre);

  writeFileSync(join(bdir,'guard-broker.json'),JSON.stringify({
    evidence_key_path:hmacKey,allowed_uids:[UID],delegations_path:delPath,
    agents:{'agent:mcpd2b':[UID]},actuators:{'stripetest.refund':{}},actuator_manifest:manifestPath,
    approval:{mode:'test',allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sigDir},
    grants:{owner_signers:K.ownerSigners,krl:K.krl,principal:'owner@guard.local',sig_dir:K.sigDir},
    prepare_rate:{window_ms:60000,max:60},
  }),{mode:0o600});

  const bSock=join(BASE,'mb.sock');
  const bReady=join(bdir,'b.ready');
  bChild=spawn(process.execPath,[BROKER,'--socket',bSock,'--serve-guard','--preload',so,'--peercred-helper',pc,'--ready-file',bReady],{
    cwd:bdir,stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE},
  });
  spawnedPids.add(bChild.pid);
  bExited=new Promise((res)=>bChild.once('exit',()=>{spawnedPids.delete(bChild.pid);res();}));
  let bErr='';bChild.stderr.on('data',(c)=>{bErr+=c.toString('utf8');});
  const tDead=Date.now()+10000;
  while(!existsSync(bReady)){
    if(bChild.exitCode!==null)throw new Error('Broker exited: '+bErr);
    if(Date.now()>tDead)throw new Error('Broker timeout: '+bErr);
    await sleep(25);
  }

  const runNode=(script,args)=>{
    const r=spawnSync(process.execPath,[script,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE},timeout:30000});
    return {rc:r.status,out:r.stdout??'',err:r.stderr??''};
  };
  // async: spawnSync would block this process's event loop, and the in-process mock server runs here
  const runNodeAsync=(script,args)=>new Promise((res)=>{const ch=spawn(process.execPath,[script,...args],{stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE}});let out='',err='';ch.stdout.on('data',(d)=>{out+=d;});ch.stderr.on('data',(d)=>{err+=d;});ch.once('exit',(rc)=>res({rc,out,err}));});


    const charterDir=join(d,'charter');
    assert.equal(runNode(CHARTER_CLI,['init','--dir',charterDir,'--id','mcpd2b','--profile','light','--broker-socket',bSock,'--agent','agent:mcpd2b','--delegation','stripetest.refund='+delPreSha,'--tools','stripe_test_refund','--expires-at',exp,'--purpose','MCP D2B test']).rc,0);
    assert.equal(runNode(CHARTER_CLI,['sign','--dir',charterDir,'--key',K.owner.file,'--local']).rc,0);
    const tpR=runNode(MCP_PIN_CLI,['tool-list','--manifest',manifestPath,'stripe_test_refund']);assert.equal(tpR.rc,0,'toolPin: '+tpR.err+tpR.out);const toolPin=tpR.out.trim();
    const s4R=runNode(MCP_PIN_CLI,['s4-tree',ROOT,'--owner-uid',String(UID)]);assert.equal(s4R.rc,0,'s4Pin: '+s4R.err+s4R.out);const s4Pin=s4R.out.trim();
    const rcvSock=join(BASE,'ma.sock');
    const mcpCfg=join(mcpDir,'guard-mcp.json');
    writeFileSync(mcpCfg,JSON.stringify({
      version:1,profile:'light',expose:['stripe_test_refund'],tool_table_pin:toolPin,actuator_manifest:manifestPath,
      guard_host_uids:[],guard_uid_enabled:false,
      block_store_path:join(storeDir,'block.jsonl'),nonce_store_path:join(storeDir,'nonce.jsonl'),
      owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:clearPrincipal,allowed_signers:clearSigners,profile:clearProfile,krl:K.krl},
      lock_path:join(mcpDir,'shell.lock'),
      approval_receiver:{socket_path:rcvSock,journal_path:join(rcvDir,'rcv.jsonl')},
      guard_wiring:{
        s4_dir:ROOT,s4_src_sha256:s4Pin,host_module:join(ROOT,'src','mcp','prod-host.mjs'),
        host_options:{
          profile:'light',signer_mode:'local',broker_socket:bSock,agent:'agent:mcpd2b',
          delegations:{'stripetest.refund':delPreSha},charter_dir:charterDir,charter_id:'mcpd2b',
          signer:{allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sigDir},labels:LABELS_FILE,
        },
      },
    }),{mode:0o600});

    // Spawn real bin/guard-mcp.mjs
    const child=spawn(process.execPath,[GUARD_MCP,mcpCfg],{stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE}});
    spawnedPids.add(child.pid);
    let buf='',mErr='';const waiters=new Map();
    child.stderr.on('data',(c)=>{mErr+=c.toString('utf8');});
    child.stdout.on('data',(c)=>{
      buf+=c.toString('utf8');let i;
      while((i=buf.indexOf('\n'))>=0){
        const line=buf.slice(0,i);buf=buf.slice(i+1);if(!line.trim())continue;
        const msg=JSON.parse(line);
        if(msg.id!==undefined&&waiters.has(msg.id)){const w=waiters.get(msg.id);waiters.delete(msg.id);w(msg);}
      }
    });
    const mExited=new Promise((res)=>child.once('exit',()=>{spawnedPids.delete(child.pid);res();}));
    const send=(m)=>child.stdin.write(JSON.stringify(m)+'\n');
    const req=(id,method,params)=>new Promise((res,rej)=>{
      const t=setTimeout(()=>rej(new Error('MCP timeout id='+id+' err='+mErr)),25000);
      waiters.set(id,(m)=>{clearTimeout(t);res(m);});
      send({jsonrpc:'2.0',id,method,params});
    });
    mcp={req,stop:async()=>{try{child.stdin.end();}catch{}try{child.kill('SIGTERM');}catch{}return mExited;}};

    const initR=await req(1,'initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'d2b-test',version:'1.0'}});
    assert.ok(initR.result&&initR.result.serverInfo);
    send({jsonrpc:'2.0',method:'notifications/initialized'});

    // 4a. Card path via MCP: request stripe_test_refund without grant -> pending_approval card carrying preview_sha256
    const call1=await req(2,'tools/call',{name:'stripe_test_refund',arguments:{pi_id:'pi_m1',refund_minor:700,currency_code:'JPY',reason:'requested_by_customer'}});
    const sc1=call1.result.structuredContent;
    assert.equal(sc1.status,'pending_approval',JSON.stringify(sc1));
    assert.ok(sc1.pending_id);

    // Inspect real card via approval receiver socket list -> verify preview_sha256 is bound in the signed statement
    const listRcv=await rcvAsk(rcvSock,{v:1,op:'list'});
    assert.equal(listRcv.ok,true,'rcv list failed: '+JSON.stringify(listRcv));
    const card=(listRcv.cards??[]).find((c)=>c.pending_id===sc1.pending_id);
    assert.ok(card&&typeof card.statement==='string','card statement present: '+JSON.stringify(listRcv));
    const stObj=JSON.parse(card.statement.slice('IMMUNE-APPROVAL-v1\n'.length));
    assert.match(stObj.preview_sha256,/^[0-9a-f]{64}$/,'MCP card statement binds preview_sha256');

    // Verify interpretGuardResult rejects malformed preview_sha256 on a tampered card
    const tamperedStmt='IMMUNE-APPROVAL-v1\n'+JSON.stringify({...stObj,preview_sha256:'not-hex'})+'\n';
    const badRes=interpretGuardResult(
      {decision:'APPROVE',op:'stripe_test_refund',reasons:['BROKER_OPERATION'],pending:{nonce:stObj.nonce,statement:tamperedStmt}},
      {entry:{name:'stripe_test_refund',guardTool:'stripe_test_refund',targetFrom:{arg:'pi_id',prefix:'stripe-test:'},bindOptional:false},args:{pi_id:'pi_m1'},now:()=>Date.now()},
    );
    assert.equal(badRes.kind,'bad_card','malformed preview_sha256 rejected by card interpreter');
    assert.equal(badRes.code,'CARD_UNVERIFIABLE');

    // Tampered preview_sha256 signature rejected by approval receiver -> zero execution!
    const forgedStmt='IMMUNE-APPROVAL-v1\n'+JSON.stringify({...stObj,preview_sha256:'0'.repeat(64)})+'\n';
    const forgedSig=sshSign(K.owner.file,'immune-guard-test-v1',Buffer.from(forgedStmt,'utf8'));
    const badApprove=await rcvAsk(rcvSock,{v:1,op:'approve',pending_id:sc1.pending_id,sig:forgedSig});
    assert.equal(badApprove.ok,false,'approval receiver rejects signature over tampered preview_sha256');
    assert.equal(mock.getRefunds().length,0,'tampered preview_sha256 never executes');

    // Fresh card + valid approval via guard-approve-mcp.mjs -> executes cleanly!
    const call1b=await req(21,'tools/call',{name:'stripe_test_refund',arguments:{pi_id:'pi_m1',refund_minor:700,currency_code:'JPY',reason:'requested_by_customer'}});
    const sc1b=call1b.result.structuredContent;
    assert.equal(sc1b.status,'pending_approval',JSON.stringify(sc1b));
    const appOk=await runNodeAsync(APPROVE_MCP,['approve','--socket',rcvSock,'--pending-id',sc1b.pending_id,'--key',K.owner.file,'--confirm','stripe-test:pi_m1','--ns','immune-guard-test-v1']);
    assert.equal(appOk.rc,0,'approve failed: '+appOk.err+appOk.out);

    const st1=await req(3,'tools/call',{name:'guard_status',arguments:{pending_id:sc1b.pending_id}});
    assert.equal(st1.result.structuredContent.status,'executed',JSON.stringify(st1.result.structuredContent));
    assert.equal(mock.getRefunds().length,1);

    // 4b. D2=B Grant v2 path via MCP: issue high-risk Grant v2 (max_per_op=500, max_total=800, window=3600:800)
    const gObj={
      v:2,grant_id:RID(),agent:'agent:mcpd2b',op_kind:'stripetest.refund',target_kind:'stripe_test_pi',target_pattern:'stripe-test:pi_m*',max_uses:5,
      allow_high_risk:true,
      budget:{metric:'amount',unit:'JPY',max_total:800,max_per_op:500,per_window:{window_s:3600,max_amount:800}},
      issued_at:new Date(Date.now()-1000).toISOString(),expires_at:exp,issuer_fingerprint:K.owner.fp,
    };
    const gStmt=buildGrantStatement(gObj).toString('utf8');
    const gSig=sshSign(K.owner.file,GRANT_V2_NS,Buffer.from(gStmt,'utf8'));
    const gReg=await brokerAsk(bSock,{op:'actuate_grant_add',statement:gStmt,sig:gSig,cli:'guard grant issue'});
    assert.equal(gReg.registered,true,JSON.stringify(gReg));

    // Within cap (400 JPY) -> executed immediately without a card!
    const call2=await req(4,'tools/call',{name:'stripe_test_refund',arguments:{pi_id:'pi_m2',refund_minor:400,currency_code:'JPY',reason:'duplicate',grant_id:gObj.grant_id}});
    assert.equal(call2.result.structuredContent.status,'executed',JSON.stringify(call2.result.structuredContent));
    assert.equal(mock.getRefunds().length,2);

    // Exceeding max_per_op (600 > 500) -> strictly refused (NOT turned into a card!)
    const call3=await req(5,'tools/call',{name:'stripe_test_refund',arguments:{pi_id:'pi_m3',refund_minor:600,currency_code:'JPY',reason:'duplicate',grant_id:gObj.grant_id}});
    assert.equal(call3.result.structuredContent.status,'refused',JSON.stringify(call3.result.structuredContent));
    assert.equal(call3.result.structuredContent.code,'GRANT_BOUND_EXCEEDED');
    assert.equal(mock.getRefunds().length,2);
  }finally{
    if(mcp)await mcp.stop();
    if(bChild){try{bChild.kill('SIGTERM');}catch{}await bExited;}
    await mock.stop();
  }
});
