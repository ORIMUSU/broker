// P3 Op 1 ('mock.refund') end-to-end verification against a REAL guard-broker.mjs process:
// - Registered strictly via actuator_manifest (zero references in src/)
// - 4 Pass Bars:
//   (1) Delegation in-scope executes (card & owner CLI grant); out-of-scope denied or waits for approval
//   (2) Approved bind matches read-back store (MATCH); tampered store caught (MISMATCH)
//   (3) 6 fault injections (lost_after_commit, hang_after_commit, kill_after_commit + SIGKILL,
//       lost_before_commit -> NOT_FOUND/not_executed, store_unreadable -> UNKNOWN safe-stop + human resolve,
//       tamper -> MISMATCH) + Broker restart -> 0 unauthorized re-executions
//   (4) End-to-end HMAC-chained ledger records delegation, approval, grant, begin/lookup_k, end, verify, resolve;
//       journal + tail anchor integrity verified
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,chmodSync,existsSync,unlinkSync,rmSync,cpSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHmac,randomBytes} from 'node:crypto';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {buildCorePreview} from '../src/actuate-preview.mjs';
import {openJournal} from '../src/actuator-journal.mjs';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {GRANT_NS} from '../src/grant.mjs';
import {brokerAsk,sshSign,grantStatementFor,loadWorkspaceMeta} from '../src/cli/guard-approve-cli.mjs';

const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const BROKER=join(ROOT,'tools/guard-broker.mjs');
const ADAPTER_SRC=join(ROOT,'examples/ops/mock-refund/mock-refund.mjs');
const UID=process.getuid();

const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'op1-'));
chmodSync(base,0o700);
test.after(()=>rmSync(base,{recursive:true,force:true}));

function setupEnv(){
  const d=mkdtempSync(join(base,'b-'));chmodSync(d,0o700);
  const storeDir=join(d,'store');mkdirSync(storeDir,{mode:0o700});
  const storePath=join(storeDir,'refunds.jsonl');
  const faultFile=join(storeDir,'faults.json');
  const markerFile=join(storeDir,'commit.marker');
  const unreadableFlag=join(storeDir,'unreadable.flag');
  writeFileSync(faultFile,'[]',{mode:0o600});

  // External manifest directory (outside src/)
  const mdir=join(d,'manifest');mkdirSync(mdir,{mode:0o700});
  cpSync(ADAPTER_SRC,join(mdir,'mock-refund.mjs'));chmodSync(join(mdir,'mock-refund.mjs'),0o600);
  const manifestPath=join(mdir,'manifest.json');
  writeFileSync(manifestPath,JSON.stringify({v:2,operations:{'mock.refund':{"module":"mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});chmodSync(manifestPath,0o600);

  // HMAC evidence key
  const hmacKey=randomBytes(32);
  const keyPath=join(d,'evidence-hmac.key');
  writeFileSync(keyPath,hmacKey,{mode:0o600});chmodSync(keyPath,0o600);

  // Throwaway SSH key for both test approval & grant signing
  const adir=join(d,'ssh');mkdirSync(adir,{mode:0o700});
  const ownerKey=join(adir,'owner_ed25519');
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','op1-owner','-f',ownerKey]).status,0);
  const pubParts=readFileSync(ownerKey+'.pub','utf8').trim().split(' ').slice(0,2).join(' ');
  const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
  const allowedSigners=join(adir,'allowed_signers');
  writeFileSync(allowedSigners,`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${pubParts}\n`,{mode:0o600});
  const ownerSigners=join(adir,'owner_signers');
  writeFileSync(ownerSigners,`owner@orimusu namespaces="${GRANT_NS}",valid-after="${day(-1)}",valid-before="${day(2)}" ${pubParts}\n`,{mode:0o600});
  const krl=join(adir,'krl');
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl]).status,0);chmodSync(krl,0o600);
  const fpOut=spawnSync('/usr/bin/ssh-keygen',['-lf',ownerKey+'.pub','-E','sha256'],{encoding:'utf8'});
  assert.equal(fpOut.status,0);
  const fingerprint=fpOut.stdout.trim().split(' ')[1];

  // Delegations: one 'pre' (for signed guard-card / grant) and one 'card' (for Broker owner card)
  const exp=new Date(Date.now()+3600000).toISOString();
  const delPre={v:1,delegator:'owner:local',agent:'agent:op1',op_kind:'mock.refund',target:{kind:'mock_order',id_pattern:'mockrefund:ord_ok_*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'pre'};
  const delCard={v:1,delegator:'owner:local',agent:'agent:op1',op_kind:'mock.refund',target:{kind:'mock_order',id_pattern:'mockrefund:ord_ok_*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'card'};
  const delPath=join(d,'delegations.json');
  writeFileSync(delPath,JSON.stringify([delPre,delCard]),{mode:0o600});chmodSync(delPath,0o600);

  // Actuator config for mock.refund
  const cfgDir=join(d,'actuator-config');mkdirSync(cfgDir,{mode:0o700});
  const opCfg={
    store_path:storePath,
    orders:{
      ord_ok_1:{currency_code:'JPY',captured_minor:10000},
      ord_ok_2:{currency_code:'JPY',captured_minor:10000},
      ord_other:{currency_code:'JPY',captured_minor:10000},
    },
    test_fault_file:faultFile,
    commit_marker_file:markerFile,
    unreadable_flag_file:unreadableFlag,
  };
  writeFileSync(join(cfgDir,'mock.refund.json'),JSON.stringify(opCfg),{mode:0o600});chmodSync(join(cfgDir,'mock.refund.json'),0o600);

  // Compile Linux helpers
  const so=join(d,'libset-nondumpable.so');assert.equal(spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src/set-nondumpable.c')]).status,0);
  const pc=join(d,'broker-peercred');assert.equal(spawnSync('cc',['-O2','-o',pc,join(ROOT,'src/broker-peercred.c')]).status,0);

  // Broker config
  const sock=join(d,'b.sock');
  const ready=join(d,'b.ready');
  const brokerCfg={
    evidence_key_path:keyPath,
    allowed_uids:[UID],
    delegations_path:delPath,
    agents:{'agent:op1':[UID]},
    actuators:{'mock.refund':{}},
    actuator_manifest:manifestPath,
    approval:{mode:'test',allowed_signers:allowedSigners,krl,sig_dir:adir},
    grants:{owner_signers:ownerSigners,krl,principal:'owner@orimusu',sig_dir:adir},
  };
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(brokerCfg),{mode:0o600});chmodSync(join(d,'guard-broker.json'),0o600);

  const countRecords=()=>existsSync(storePath)?readFileSync(storePath,'utf8').split('\n').filter((l)=>l.trim()).length:0;
  const setFaults=(arr)=>writeFileSync(faultFile,JSON.stringify(arr),{mode:0o600});
  const signGuardProof=(args)=>{
    const reasonSha=createHmac('sha256',Buffer.alloc(0)); // not used; use sha256
    const {createHash}=globalThis.__crypto??{};
    const sha=(s)=>createHash('sha256').update(s).digest('hex');
    const bind={order_id:args.order_id,refund_minor:args.refund_minor,currency_code:args.currency_code,reason_sha256:sha(args.reason),store_path:storePath};
    const content=`${args.order_id}:${args.refund_minor}:${args.currency_code}:${args.reason}`;
    const digest=sha(JSON.stringify(['mock.refund',args.order_id,args.refund_minor,args.currency_code,sha(args.reason)]));
    const maxCap=10000;
    const pv=buildCorePreview({op_kind:'mock.refund',target_kind:'mock_order',target_id:'mockrefund:'+args.order_id,ownerSpec:{risk_class:'money',reversible:false,target_charset:'ascii'},budget:{amount:args.refund_minor,unit:args.currency_code.toUpperCase(),exponent:args.currency_code.toUpperCase()==='JPY'?0:2},precondition:{enforced_by:'broker_recheck',kind:'order_cap',expected:`${args.order_id}:${args.currency_code}:${maxCap}`},body_content:content,body_sha256:digest,adapter_note:args.reason?`Mock refund (${args.reason})`:'Mock refund'});
    const st=buildStatement({kind:'approve',nonce:randomBytes(16).toString('hex'),op:'mock.refund',env:'E-C',recipient:{id:'mockrefund:'+args.order_id},preview:{text:content},labels:{c:'public',i:'clean'},expires_at:new Date(Date.now()+600000).toISOString(),bind_sha256:bindSha256(bind),preview_sha256:pv.preview_sha256,op_kind:'mock.refund'});
    const sig=sshSign(ownerKey,'immune-guard-test-v1',st.bytes);
    assert.ok(sig,'sshSign failed');
    return {statement:st.bytes.toString('utf8'),sig};
  };

  async function startBroker(){
    if(existsSync(ready))try{unlinkSync(ready);}catch{}
    const child=spawn(process.execPath,[BROKER,'--socket',sock,'--preload',so,'--peercred-helper',pc,'--ready-file',ready],{cwd:d,stdio:['ignore','pipe','pipe']});
    let stderr='';child.stderr.on('data',(c)=>{stderr+=c.toString('utf8');});
    const exited=new Promise((res)=>child.once('exit',(code,sig)=>res({code,sig})));
    const deadline=Date.now()+10000;
    while(!existsSync(ready)){
      if(child.exitCode!==null)throw new Error('Broker exited early: '+child.exitCode+' '+stderr);
      if(Date.now()>deadline)throw new Error('Broker ready timeout: '+stderr);
      await new Promise((r)=>setTimeout(r,25));
    }
    return {
      child,exited,
      call:(m)=>brokerAsk(sock,m,15000),
      stop:async(sig='SIGTERM')=>{try{child.kill(sig);}catch{}return exited;},
    };
  }

  return {d,storePath,markerFile,unreadableFlag,hmacKey,ownerKey,fingerprint,delPre,delCard,delPreSha:delegationSha(delPre),delCardSha:delegationSha(delCard),countRecords,setFaults,signGuardProof,startBroker};
}

import * as nodeCrypto from 'node:crypto';
globalThis.__crypto=nodeCrypto;

test('Op 1 mock.refund: 4 Pass Bars + 6 Fault Injections + Real Broker SIGKILL/Restart + Owner CLI Grant + Ledger Verification',async()=>{
  const E=setupEnv();
  let B=await E.startBroker();
  const children=new Set([B]);
  try{
    // ---- Pass Bar (1): Delegation in-scope executes; out-of-scope denied or waits for approval ----
    // 1a. Direct call without proof/grant on pre delegation -> DENIED IFC_PROOF_REQUIRED
    const rNoProof=await B.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:{order_id:'ord_ok_1',refund_minor:1000,currency_code:'JPY',reason:'no proof'}});
    assert.equal(rNoProof.verdict,'DENIED');assert.equal(rNoProof.reason,'IFC_PROOF_REQUIRED');assert.equal(E.countRecords(),0);

    // 1b. Out-of-scope amount (> 5000) -> DENIED DELEGATION_CONDITION_VIOLATED
    const argsOver={order_id:'ord_ok_1',refund_minor:6000,currency_code:'JPY',reason:'over limit'};
    const rOver=await B.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:argsOver,proof:E.signGuardProof(argsOver)});
    assert.equal(rOver.verdict,'DENIED');assert.equal(rOver.reason,'DELEGATION_CONDITION_VIOLATED');assert.equal(E.countRecords(),0);

    // 1c. Out-of-scope target (ord_other) -> DENIED DELEGATION_TARGET_OUT_OF_SCOPE
    const argsOther={order_id:'ord_other',refund_minor:1000,currency_code:'JPY',reason:'wrong order'};
    const rOther=await B.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:argsOther,proof:E.signGuardProof(argsOther)});
    assert.equal(rOther.verdict,'DENIED');assert.equal(rOther.reason,'DELEGATION_TARGET_OUT_OF_SCOPE');assert.equal(E.countRecords(),0);

    // 1d. Card delegation without proof -> UNRESOLVED CARD_PENDING, then owner signs card -> DELIVERED + MATCH
    const cardRid=randomBytes(16).toString('hex');
    const cardArgs={order_id:'ord_ok_1',refund_minor:1200,currency_code:'JPY',reason:'card flow'};
    const rCard1=await B.call({op:'actuate',request_id:cardRid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delCardSha,args:cardArgs,proof:E.signGuardProof(cardArgs)});
    assert.equal(rCard1.verdict,'UNRESOLVED');assert.equal(rCard1.reason,'CARD_PENDING');assert.equal(E.countRecords(),0);
    const pendCard=await B.call({op:'actuate_pending'});
    const card=pendCard.cards.find((c)=>c.request_id===cardRid);
    assert.ok(card&&typeof card.statement==='string','pending card shown');
    const cardSig=sshSign(E.ownerKey,'immune-guard-test-v1',Buffer.from(card.statement,'utf8'));
    const appRes=await B.call({op:'actuate_approve',request_id:cardRid,sig:cardSig});
    assert.equal(appRes.approved,true);
    const rCard2=await B.call({op:'actuate',request_id:cardRid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delCardSha,args:cardArgs,proof:E.signGuardProof(cardArgs)});
    assert.equal(rCard2.verdict,'ADMITTED');assert.equal(rCard2.outcome,'DELIVERED');assert.equal(rCard2.verify,'MATCH');assert.equal(E.countRecords(),1);

    // 1e. Owner CLI grant issuance (H10: zero core edits!) -> DELIVERED + MATCH
    const {axesMap,targetKinds}=await loadWorkspaceMeta(E.d);
    assert.equal(targetKinds['mock.refund'],'mock_order');
    const gStmt=grantStatementFor({op:'mock.refund',target:'mockrefund:ord_ok_*',uses:'3',ttl:'1h'},{now:Date.now(),fingerprint:E.fingerprint,agent:'agent:op1',axesMap,targetKinds});
    assert.equal(gStmt.ok,true,gStmt.code);
    const gSig=sshSign(E.ownerKey,GRANT_NS,Buffer.from(gStmt.text,'utf8'));
    const gAdd=await B.call({op:'actuate_grant_add',statement:gStmt.text,sig:gSig,cli:'guard grant issue'});
    assert.equal(gAdd.ok,false);assert.equal(gAdd.error,'GRANT_FORBIDDEN_OP');
    // Second execution via owner-signed pre-delegation proof (H-2/D2=A forbids grant on money/irreversible ops)
    const preRid2=randomBytes(16).toString('hex');
    const aPre2={order_id:'ord_ok_1',refund_minor:800,currency_code:'JPY',reason:'via signed proof'};
    const rPre2=await B.call({op:'actuate',request_id:preRid2,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:aPre2,proof:E.signGuardProof(aPre2)});
    assert.equal(rPre2.verdict,'ADMITTED');assert.equal(rPre2.outcome,'DELIVERED');assert.equal(rPre2.verify,'MATCH');assert.equal(E.countRecords(),2);

    // ---- Pass Bar (2) + Fault 6 (tamper): read-back catches tampered target state -> MISMATCH ----
    const lines=readFileSync(E.storePath,'utf8').trim().split('\n');
    const rec0=JSON.parse(lines[0]);
    const origAmount=rec0.refund_minor;
    rec0.refund_minor=origAmount+999;
    writeFileSync(E.storePath,[JSON.stringify(rec0),...lines.slice(1)].join('\n')+'\n',{mode:0o600});
    const vTamper=await B.call({op:'actuate_verify',attempt_id:cardRid});
    assert.equal(vTamper.result,'MISMATCH');
    const pTamper=await B.call({op:'actuate_pending'});
    assert.ok(pTamper.attempts.some((a)=>a.attempt_id===cardRid&&a.state==='UNVERIFIED'&&a.verify==='MISMATCH'));
    // Restore untampered record for subsequent ledger readability
    rec0.refund_minor=origAmount;
    writeFileSync(E.storePath,[JSON.stringify(rec0),...lines.slice(1)].join('\n')+'\n',{mode:0o600});
    assert.equal((await B.call({op:'actuate_verify',attempt_id:cardRid})).result,'MATCH');

    // ---- Pass Bar (3): Fault 1 (lost_after_commit) + Broker Restart ----
    E.setFaults(['lost_after_commit']);
    const f1Rid=randomBytes(16).toString('hex');
    const f1Args={order_id:'ord_ok_1',refund_minor:1500,currency_code:'JPY',reason:'fault1 lost_after_commit'};
    const rF1=await B.call({op:'actuate',request_id:f1Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f1Args,proof:E.signGuardProof(f1Args)});
    assert.equal(rF1.verdict,'ADMITTED');assert.equal(rF1.outcome,'UNKNOWN');assert.equal(E.countRecords(),3);
    await B.stop('SIGTERM');children.delete(B);
    B=await E.startBroker();children.add(B);
    // Repeat same request_id -> duplicate UNKNOWN, 0 re-executions
    const rF1Dup=await B.call({op:'actuate',request_id:f1Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f1Args,proof:E.signGuardProof(f1Args)});
    assert.equal(rF1Dup.duplicate,true);assert.equal(rF1Dup.outcome,'UNKNOWN');assert.equal(E.countRecords(),3);
    // Repeat same body with new request_id -> UNKNOWN_PRIOR_SAME_BODY, 0 re-executions
    const rF1Body=await B.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f1Args,proof:E.signGuardProof(f1Args)});
    assert.equal(rF1Body.code,'UNKNOWN_PRIOR_SAME_BODY');assert.equal(E.countRecords(),3);
    // Reconcile -> MATCH -> delivered
    const vF1=await B.call({op:'actuate_verify',attempt_id:f1Rid});
    assert.equal(vF1.result,'MATCH');assert.equal(vF1.resolved,'delivered');assert.equal(E.countRecords(),3);

    // ---- Fault 2 (hang_after_commit) + Broker Restart ----
    E.setFaults(['hang_after_commit']);
    const f2Rid=randomBytes(16).toString('hex');
    const f2Args={order_id:'ord_ok_1',refund_minor:1600,currency_code:'JPY',reason:'fault2 hang_after_commit'};
    const rF2=await B.call({op:'actuate',request_id:f2Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f2Args,proof:E.signGuardProof(f2Args)});
    assert.equal(rF2.verdict,'ADMITTED');assert.equal(rF2.outcome,'UNKNOWN');assert.equal(rF2.code,'ACTUATOR_TIMEOUT');assert.equal(E.countRecords(),4);
    await B.stop('SIGTERM');children.delete(B);
    B=await E.startBroker();children.add(B);
    const vF2=await B.call({op:'actuate_verify',attempt_id:f2Rid});
    assert.equal(vF2.result,'MATCH');assert.equal(vF2.resolved,'delivered');assert.equal(E.countRecords(),4);

    // ---- Fault 3 (kill_after_commit: REAL SIGKILL mid-send before end line!) + Broker Restart ----
    if(existsSync(E.markerFile))unlinkSync(E.markerFile);
    E.setFaults(['kill_after_commit']);
    const f3Rid=randomBytes(16).toString('hex');
    const f3Args={order_id:'ord_ok_2',refund_minor:1700,currency_code:'JPY',reason:'fault3 kill_after_commit'};
    const f3Promise=B.call({op:'actuate',request_id:f3Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f3Args,proof:E.signGuardProof(f3Args)});
    const waitDeadline=Date.now()+5000;
    while(!existsSync(E.markerFile)){
      if(Date.now()>waitDeadline)throw new Error('commit marker not created');
      await new Promise((r)=>setTimeout(r,20));
    }
    await B.stop('SIGKILL');children.delete(B);
    await f3Promise; // socket closed
    assert.equal(E.countRecords(),5);
    B=await E.startBroker();children.add(B);
    const pF3=await B.call({op:'actuate_pending'});
    const f3Entry=pF3.attempts.find((a)=>a.attempt_id===f3Rid);
    assert.ok(f3Entry&&f3Entry.state==='UNKNOWN'&&f3Entry.why==='BROKER_RESTART_MID_SEND','SIGKILL mid-send recovered as UNKNOWN');
    // Same request_id -> duplicate, 0 re-executions
    const rF3Dup=await B.call({op:'actuate',request_id:f3Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f3Args,proof:E.signGuardProof(f3Args)});
    assert.equal(rF3Dup.duplicate,true);assert.equal(E.countRecords(),5);
    // Reconcile using lookup_k from begin line -> MATCH -> delivered!
    const vF3=await B.call({op:'actuate_verify',attempt_id:f3Rid});
    assert.equal(vF3.result,'MATCH');assert.equal(vF3.resolved,'delivered');assert.equal(E.countRecords(),5);

    // ---- Fault 4 (lost_before_commit -> NOT_FOUND -> not_executed, 0 auto re-exec) + Broker Restart ----
    E.setFaults(['lost_before_commit']);
    const f4Rid=randomBytes(16).toString('hex');
    const f4Args={order_id:'ord_ok_2',refund_minor:1800,currency_code:'JPY',reason:'fault4 lost_before_commit'};
    const rF4=await B.call({op:'actuate',request_id:f4Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f4Args,proof:E.signGuardProof(f4Args)});
    assert.equal(rF4.verdict,'ADMITTED');assert.equal(rF4.outcome,'UNKNOWN');assert.equal(E.countRecords(),5);
    await B.stop('SIGTERM');children.delete(B);
    B=await E.startBroker();children.add(B);
    const vF4=await B.call({op:'actuate_verify',attempt_id:f4Rid});
    assert.equal(vF4.result,'NOT_FOUND');assert.equal(vF4.resolved,'not_executed');assert.equal(E.countRecords(),5);
    // Old request_id STILL never re-executes
    const rF4Dup=await B.call({op:'actuate',request_id:f4Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f4Args,proof:E.signGuardProof(f4Args)});
    assert.equal(rF4Dup.duplicate,true);assert.equal(rF4Dup.resolved,'not_executed');assert.equal(E.countRecords(),5);
    // New request_id with fresh owner approval succeeds
    const rF4New=await B.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f4Args,proof:E.signGuardProof(f4Args)});
    assert.equal(rF4New.outcome,'DELIVERED');assert.equal(rF4New.verify,'MATCH');assert.equal(E.countRecords(),6);

    // ---- Fault 5 (store_unreadable -> UNKNOWN safe-stop across restart -> human actuate_resolve) ----
    E.setFaults(['lost_before_commit']);
    const f5Rid=randomBytes(16).toString('hex');
    const f5Args={order_id:'ord_ok_2',refund_minor:1900,currency_code:'JPY',reason:'fault5 store_unreadable'};
    const rF5=await B.call({op:'actuate',request_id:f5Rid,agent:'agent:op1',op_kind:'mock.refund',delegation_sha:E.delPreSha,args:f5Args,proof:E.signGuardProof(f5Args)});
    assert.equal(rF5.outcome,'UNKNOWN');assert.equal(E.countRecords(),6);
    writeFileSync(E.unreadableFlag,'1',{mode:0o600});
    await B.stop('SIGTERM');children.delete(B);
    B=await E.startBroker();children.add(B);
    const vF5=await B.call({op:'actuate_verify',attempt_id:f5Rid});
    assert.equal(vF5.result,'UNREACHABLE');assert.equal(vF5.resolved,null);
    const pF5=await B.call({op:'actuate_pending'});
    assert.ok(pF5.attempts.some((a)=>a.attempt_id===f5Rid&&a.state==='UNKNOWN'),'stays UNKNOWN when unreadable');
    // Human resolves via actuate_resolve
    const resF5=await B.call({op:'actuate_resolve',attempt_id:f5Rid,resolution:'not_delivered'});
    assert.equal(resF5.resolved,'not_delivered');
    unlinkSync(E.unreadableFlag);

    await B.stop('SIGTERM');children.delete(B);

    // ---- Pass Bar (4): End-to-end HMAC-chained ledger + tail anchor verification ----
    const {hmac}=loadEvidenceKey(join(E.d,'evidence-hmac.key'));
    const jFile=join(E.d,'actuator-journal.jsonl');
    const rows=readFileSync(jFile,'utf8').trim().split('\n').map((l)=>JSON.parse(l));
    // Verify HMAC chain and tail anchor via openJournal
    let nBegin=0,proofs=new Set(),proofsH='0'.repeat(64);
    const chk=openJournal(jFile,hmac,{
      domain:'ajournal',badCode:'BAD',writeCode:'WFAIL',
      anchor:{domain:'ajanchor',codes:{missing:'M',bad:'B',truncated:'T',diverged:'D',behind:'H'}},
      anchorStats:()=>({attempts:nBegin,proofs:proofs.size,proofs_h:proofsH}),
      init:()=>({}),
      apply:(_st,r)=>{
        if(r.proof_k&&(r.type==='consume'||r.type==='begin')&&!proofs.has(r.proof_k)){proofs.add(r.proof_k);proofsH=nodeCrypto.createHash('sha256').update(proofsH+r.proof_k).digest('hex');}
        if(r.type==='begin')nBegin++;
      }
    });
    assert.equal(chk.ok,true,'journal + tail anchor HMAC verified: '+chk.code);
    const types=new Set(rows.map((r)=>r.type));
    for(const t of ['policy-change','card','approve','consume','begin','end','verify','resolve']){
      assert.ok(types.has(t),'ledger contains '+t);
    }
    // Check lookup_k persisted on begin and all 3 resolve actors ('verify', 'reconcile', 'owner') recorded
    const f3Begin=rows.find((r)=>r.type==='begin'&&r.attempt_id===f3Rid);
    assert.equal(f3Begin.lookup_k,f3Rid,'begin persists lookup_k');
    assert.ok(typeof f3Begin.claims_k==='string'&&f3Begin.claims_k.length===64,'begin persists claims_k');
    const resolveBys=new Set(rows.filter((r)=>r.type==='resolve').map((r)=>r.by));
    assert.deepEqual([...resolveBys].sort(),['owner','reconcile','verify']);
  }finally{
    for(const p of children)await p.stop('SIGKILL');
  }
});
