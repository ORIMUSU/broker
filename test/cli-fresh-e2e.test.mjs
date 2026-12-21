// Scope 1: Fresh CLI First-Time Experience E2E (grant_signers v1+v2 fix + guard init -> manifest -> grant v1 & v2 D2=B -> Broker -> anchor -> restart replay).
// Zero manual edits to owner/grant_signers, zero /tmp usage, zero network, clean teardown.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,chmodSync,cpSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {delegationSha} from '../src/delegation.mjs';
import {createGrantVerifier,GRANT_NS,GRANT_V2_NS,buildGrantStatement} from '../src/grant.mjs';
import {brokerAsk} from '../src/cli/guard-approve-cli.mjs';
import {createMockStripeServer} from '../examples/ops/stripe-test-refund/mock-stripe-server.mjs';
import {sockDir} from './helpers/sock-dir.mjs';

const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const GUARD_BIN=join(ROOT,'bin','guard.mjs');
const STRIPE_ACT=join(ROOT,'examples','ops','stripe-test-refund','stripe-test-refund.mjs');

const BASE=sockDir('cf-',24);
test.after(()=>rmSync(BASE,{recursive:true,force:true}));

function runGuard(args,extraEnv={}){
  const r=spawnSync(process.execPath,[GUARD_BIN,...args],{
    encoding:'utf8',
    env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE,HOME:BASE,...extraEnv},
    timeout:30000,
  });
  return {rc:r.status,out:r.stdout??'',err:r.stderr??''};
}

function sshSign(keyFile,ns,bytes){
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',keyFile,'-n',ns,'-q'],{input:bytes});
  assert.equal(r.status,0,'ssh-keygen sign failed: '+String(r.stderr??''));
  return r.stdout.toString('utf8');
}

function sshVerify(signersFile,principal,ns,krlFile,bytes,sig){
  const d=mkdtempSync(join(BASE,'sv-'));chmodSync(d,0o700);
  try{
    const sf=join(d,'sig');writeFileSync(sf,sig,{mode:0o600});
    const r=spawnSync('/usr/bin/ssh-keygen',['-Y','verify','-f',signersFile,'-I',principal,'-n',ns,'-r',krlFile,'-s',sf],{input:bytes});
    return r.status===0;
  }finally{rmSync(d,{recursive:true,force:true});}
}

test('guard init generates grant_signers allowing v1 & v2 and rejecting unauthorized namespaces, and runs full CLI Grant v1/v2 D2=B E2E with restart replay',{timeout:90000},async()=>{
  const ws=join(BASE,'ws');
  // 1. Fresh guard init
  const initRes=runGuard(['init','--dir',ws]);
  assert.equal(initRes.rc,0,'guard init failed: '+initRes.err+initRes.out);

  const ownerKey=join(ws,'owner','owner_ed25519');
  const grantSigners=join(ws,'owner','grant_signers');
  const krl=join(ws,'owner','krl');
  const gsText=readFileSync(grantSigners,'utf8');
  assert.ok(gsText.includes('immune-guard-grant-v1'),'grant_signers has v1');
  assert.ok(gsText.includes('immune-guard-grant-v2'),'grant_signers has v2');

  // 2. Direct ssh-keygen -Y verify + createGrantVerifier namespace boundary check
  const sampleV1=Buffer.from('IMMUNE-GUARD-GRANT-v1\n{"sample":1}\n','utf8');
  const sampleV2=Buffer.from('IMMUNE-GUARD-GRANT-v2\n{"sample":2}\n','utf8');
  const sampleBad=Buffer.from('IMMUNE-GUARD-OTHER\n{"sample":3}\n','utf8');
  const sigV1=sshSign(ownerKey,GRANT_NS,sampleV1);
  const sigV2=sshSign(ownerKey,GRANT_V2_NS,sampleV2);
  const sigBadNs=sshSign(ownerKey,'immune-guard-grant-v99',sampleBad);
  const sigWrongNs=sshSign(ownerKey,'immune-guard-test-v1',sampleV2);

  assert.equal(sshVerify(grantSigners,'owner@guard.local',GRANT_NS,krl,sampleV1,sigV1),true,'v1 verifies');
  assert.equal(sshVerify(grantSigners,'owner@guard.local',GRANT_V2_NS,krl,sampleV2,sigV2),true,'v2 verifies');
  assert.equal(sshVerify(grantSigners,'owner@guard.local','immune-guard-grant-v99',krl,sampleBad,sigBadNs),false,'unlisted namespace rejected');
  assert.equal(sshVerify(grantSigners,'owner@guard.local','immune-guard-test-v1',krl,sampleV2,sigWrongNs),false,'approval namespace rejected in grant_signers');
  assert.equal(sshVerify(grantSigners,'owner@guard.local',GRANT_V2_NS,krl,sampleV1,sigV1),false,'v1 sig rejected under v2 namespace');

  const gv=createGrantVerifier({ownerSigners:grantSigners,krl,principal:'owner@guard.local',sigDir:join(ws,'broker','sig')});
  assert.equal(await gv(sampleV1,sigV1),true,'createGrantVerifier accepts v1');
  assert.equal(await gv(sampleV2,sigV2),true,'createGrantVerifier accepts v2');
  assert.equal(await gv(sampleV2,sigV1),false,'createGrantVerifier rejects v1 sig for v2 bytes');
  assert.equal(await gv(sampleBad,sigBadNs,{namespace:'immune-guard-grant-v99'}),false,'createGrantVerifier rejects unlisted namespace');

  // 3. Register external v2 manifest (stripetest.refund) with ZERO edits to owner/grant_signers
  const apiKey='rk_test_cli_fresh_e2e_canary_001';
  const keyFile=join(ws,'broker','stripe-test.key');
  writeFileSync(keyFile,apiKey+'\n',{mode:0o600});chmodSync(keyFile,0o600);
  const mock=createMockStripeServer({
    expectedApiKey:apiKey,
    paymentIntents:{
      pi_cli_1:{amount:10000,currency:'jpy'},
      pi_cli_2:{amount:10000,currency:'jpy'},
      pi_cli_3:{amount:10000,currency:'jpy'},
    },
  });
  const {origin}=await mock.start();
  try{

  const mdir=join(ws,'broker','ext-ops');mkdirSync(mdir,{mode:0o700});
  cpSync(STRIPE_ACT,join(mdir,'actuator.mjs'));chmodSync(join(mdir,'actuator.mjs'),0o600);
  const manifestPath=join(mdir,'actuators.json');
  writeFileSync(manifestPath,JSON.stringify({
    v:2,
    operations:{
      'stripetest.refund':{
        module:'actuator.mjs',
        risk_class:'money',
        reversible:false,
        precondition_mode:'broker_recheck',
        max_evidence_tier:'E3',
        settle_delay_s:0,
        reconcile:{lookup:'attempt_key'},
        budget_source:{amount_field:'refund_minor',unit_field:'currency_code',unit_exponents:{JPY:0,USD:2}},
      },
    },
  },null,2)+'\n',{mode:0o600});

  writeFileSync(join(ws,'broker','actuator-config','stripetest.refund.json'),JSON.stringify({
    api_base:origin,key_file:keyFile,http_timeout_ms:5000,max_list_pages:3,
  },null,2)+'\n',{mode:0o600});

  const brokerCfgPath=join(ws,'broker','guard-broker.json');
  const bcfg=JSON.parse(readFileSync(brokerCfgPath,'utf8'));
  bcfg.actuator_manifest=manifestPath;
  bcfg.actuators['stripetest.refund']={};
  writeFileSync(brokerCfgPath,JSON.stringify(bcfg,null,2)+'\n',{mode:0o600});

  const delPath=join(ws,'broker','delegations.json');
  const dels=JSON.parse(readFileSync(delPath,'utf8'));
  const exp=new Date(Date.now()+86400000).toISOString();
  const stripeDel={
    v:2,delegator:'owner:local',agent:'agent:local',op_kind:'stripetest.refund',
    target:{kind:'stripe_test_pi',id_pattern:'stripe-test:pi_cli_*'},
    conditions:[{fact:'refund_minor',cmp:'le',value:5000}],
    expires_at:exp,approval:'card',min_evidence_tier:'E3',
  };
  dels.push(stripeDel);
  writeFileSync(delPath,JSON.stringify(dels,null,2)+'\n',{mode:0o600});
  const stripeDelSha=delegationSha(stripeDel);

  // 4. Start real Broker via guard up
  const up1=runGuard(['up','--dir',ws]);
  assert.equal(up1.rc,0,'guard up failed: '+up1.err+up1.out);
    // 5a. CLI error UX checks before valid issuance
    const badMissingHr=runGuard(['grant','issue','--dir',ws,'--op','stripetest.refund','--target','stripe-test:pi_cli_*','--uses','5','--ttl','2h',
      '--budget-metric','amount','--budget-unit','JPY','--max-total','1000','--max-per-op','600','--budget-window','3600:900']);
    assert.notEqual(badMissingHr.rc,0,'missing --allow-high-risk must fail');
    assert.match(badMissingHr.err,/--allow-high-risk/);

    const badPerOp=runGuard(['grant','issue','--dir',ws,'--op','stripetest.refund','--target','stripe-test:pi_cli_*','--uses','5','--ttl','2h',
      '--budget-metric','amount','--budget-unit','JPY','--max-total','500','--max-per-op','600','--budget-window','3600:500','--allow-high-risk']);
    assert.notEqual(badPerOp.rc,0,'max-per-op > max-total must fail');
    assert.match(badPerOp.err,/--max-per-op must not exceed --max-total/);

    const badNoWin=runGuard(['grant','issue','--dir',ws,'--op','stripetest.refund','--target','stripe-test:pi_cli_*','--uses','5','--ttl','2h',
      '--budget-metric','amount','--budget-unit','JPY','--max-total','1000','--max-per-op','600','--allow-high-risk']);
    assert.notEqual(badNoWin.rc,0,'--allow-high-risk without --budget-window must fail');
    assert.match(badNoWin.err,/--budget-window/);

    // 5b. Issue Grant v1 (built-in git.push_commits)
    const g1Res=runGuard(['grant','issue','--dir',ws,'--op','git.push_commits','--target','git-commits:refs/heads/feature/*','--uses','3','--ttl','2h','--json']);
    assert.equal(g1Res.rc,0,'grant v1 issue failed: '+g1Res.err+g1Res.out);
    const g1=JSON.parse(g1Res.out.trim());
    assert.equal(g1.ok,true);
    assert.equal(g1.v,1);

    // 5c. Issue Grant v2 + D2=B high-risk (stripetest.refund) with ZERO manual edits to grant_signers!
    const g2Res=runGuard(['grant','issue','--dir',ws,'--op','stripetest.refund','--target','stripe-test:pi_cli_*','--uses','5','--ttl','2h',
      '--budget-metric','amount','--budget-unit','JPY','--max-total','1000','--max-per-op','600','--budget-window','3600:900','--allow-high-risk','--json']);
    assert.equal(g2Res.rc,0,'grant v2 issue failed: '+g2Res.err+g2Res.out);
    const g2=JSON.parse(g2Res.out.trim());
    assert.equal(g2.ok,true);
    assert.equal(g2.v,2);
    assert.equal(g2.allow_high_risk,true);
    assert.equal(g2.budget.max_total,1000);

    // Check guard grant list displays both v1 and v2 budget
    const listRes=runGuard(['grant','list','--dir',ws]);
    assert.equal(listRes.rc,0,listRes.err);
    assert.match(listRes.out,new RegExp(g1.grant_id));
    assert.match(listRes.out,new RegExp(g2.grant_id));
    assert.ok(listRes.out.includes('budget 0+0/1000 JPY'),'grant list shows v2 budget: '+listRes.out);

    // 6. Execute via real Broker socket: 400 JPY DELIVERED
    const sock=join(ws,'run','broker.sock');
    const r1=await brokerAsk(sock,{
      op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:local',
      op_kind:'stripetest.refund',delegation_sha:stripeDelSha,grant_id:g2.grant_id,
      args:{pi_id:'pi_cli_1',refund_minor:400,currency_code:'JPY',reason:'requested_by_customer'},
    });
    assert.equal(r1.verdict,'ADMITTED',JSON.stringify(r1));
    assert.equal(r1.outcome,'DELIVERED',JSON.stringify(r1));

    // 7. Trigger UNKNOWN (lost_after_commit) for 500 JPY -> holds reservation under D1=A (committed 400 + reserved 500 = 900/1000)
    mock.queuePostFault('lost_after_commit');
    const r2=await brokerAsk(sock,{
      op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:local',
      op_kind:'stripetest.refund',delegation_sha:stripeDelSha,grant_id:g2.grant_id,
      args:{pi_id:'pi_cli_2',refund_minor:500,currency_code:'JPY',reason:'duplicate'},
    });
    assert.equal(r2.outcome,'UNKNOWN',JSON.stringify(r2));

    // Verify next 200 JPY is refused (400 + 500 + 200 = 1100 > 1000)
    const r3=await brokerAsk(sock,{
      op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:local',
      op_kind:'stripetest.refund',delegation_sha:stripeDelSha,grant_id:g2.grant_id,
      args:{pi_id:'pi_cli_3',refund_minor:200,currency_code:'JPY',reason:'duplicate'},
    });
    assert.equal(r3.verdict,'DENIED',JSON.stringify(r3));
    assert.equal(r3.reason,'GRANT_BUDGET_EXHAUSTED',JSON.stringify(r3));

    // 8. Verify audit log HMAC chain & local anchor via guard anchor verify
    const anc=runGuard(['anchor','verify','--dir',ws,'--json']);
    assert.equal(anc.rc,0,'anchor verify failed: '+anc.err+anc.out);
    const ancJson=JSON.parse(anc.out.trim());
    assert.equal(ancJson.ok,true,JSON.stringify(ancJson));

    // 9. Restart Broker (guard down -> guard up) and confirm journal replay preserves committed + reserved budget
    assert.equal(runGuard(['down','--dir',ws]).rc,0);
    assert.equal(runGuard(['up','--dir',ws]).rc,0);

    const listAfter=runGuard(['grant','list','--dir',ws,'--json']);
    assert.equal(listAfter.rc,0,listAfter.err);
    const grantsAfter=JSON.parse(listAfter.out.trim()).grants;
    const g2After=grantsAfter.find((x)=>x.grant_id===g2.grant_id);
    assert.ok(g2After,'grant v2 survived restart');
    assert.equal(g2After.committed_total,400,'committed_total replayed');
    assert.equal(g2After.reserved_total,500,'reserved_total replayed (D1=A)');
    assert.equal(g2After.remaining_budget,100,'remaining_budget replayed');

    // Confirm 200 JPY still refused after restart, while 100 JPY within remaining budget would hit window cap (900/900)
    const r4=await brokerAsk(sock,{
      op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:local',
      op_kind:'stripetest.refund',delegation_sha:stripeDelSha,grant_id:g2.grant_id,
      args:{pi_id:'pi_cli_3',refund_minor:200,currency_code:'JPY',reason:'duplicate'},
    });
    assert.equal(r4.verdict,'DENIED',JSON.stringify(r4));
    assert.equal(r4.reason,'GRANT_BUDGET_EXHAUSTED',JSON.stringify(r4));
  }finally{
    runGuard(['down','--dir',ws]);
    await mock.stop();
  }
});

test('CLI & Conformance Kit usability errors: unregistered --op, GRANT_TARGET_BAD hint, relative/too-long TMPDIR',{timeout:30000},async()=>{
  const ws=join(BASE,'ws-ux');
  assert.equal(runGuard(['init','--dir',ws]).rc,0);
  try{
    assert.equal(runGuard(['up','--dir',ws]).rc,0);
    // M1: unregistered external op name explains actuator_manifest + Broker restart
    const unreg=runGuard(['grant','issue','--dir',ws,'--op','myservice.update','--target','myservice:*','--uses','3','--ttl','1h']);
    assert.equal(unreg.rc,2,'unregistered op exits 2');
    assert.match(unreg.err,/GUARD_USAGE/);
    assert.match(unreg.err,/unregistered operation "myservice\.update"/);
    assert.match(unreg.err,/actuator_manifest/);
    assert.match(unreg.err,/guard-broker\.json/);

    // L4: GRANT_TARGET_BAD names the allowed character set
    const badTarget=runGuard(['grant','issue','--dir',ws,'--op','git.push_commits','--target','git-commits:bad#ref','--uses','3','--ttl','1h']);
    assert.equal(badTarget.rc,2,'bad target exits 2');
    assert.match(badTarget.err,/GRANT_TARGET_BAD/);
    assert.match(badTarget.err,/\[A-Za-z0-9\._:@\/\+\*-\]/);
  }finally{
    runGuard(['down','--dir',ws]);
  }

  // L2: relative TMPDIR fails immediately with a clean 1-line error (no stack trace, no STRIPE_KEY_FILE_BAD)
  const kitBin=join(ROOT,'tools','conformance-kit.mjs');
  const stripeManifest=join(ROOT,'examples','ops','stripe-test-refund','actuators.json');
  const stripeFixture=join(ROOT,'examples','ops','stripe-test-refund','conformance-fixture.mjs');
  const relRes=spawnSync(process.execPath,[kitBin,'--manifest',stripeManifest,'--op','stripetest.refund','--fixture',stripeFixture],{
    encoding:'utf8',
    env:{PATH:'/usr/bin:/bin',TMPDIR:'./rel-tmp-dir'},
    timeout:15000,
  });
  assert.equal(relRes.status,2,'relative TMPDIR exits 2');
  assert.match(relRes.stderr,/TMPDIR must be an absolute path/);
  assert.ok(!relRes.stderr.includes('STRIPE_KEY_FILE_BAD'),'must not emit STRIPE_KEY_FILE_BAD');
  assert.ok(!relRes.stderr.includes('    at '),'must not emit stack trace');
  assert.equal(relRes.stderr.trim().split('\n').length,1,'single-line error');

  // M2: too-long TMPDIR (>107B projected socket path) fails immediately with a clean 1-line error (no stack trace)
  const longTmp=join(BASE,'a'.repeat(30),'b'.repeat(30),'c'.repeat(30));
  const longRes=spawnSync(process.execPath,[kitBin,'--manifest',stripeManifest,'--op','stripetest.refund','--fixture',stripeFixture],{
    encoding:'utf8',
    env:{PATH:'/usr/bin:/bin',TMPDIR:longTmp},
    timeout:15000,
  });
  assert.equal(longRes.status,2,'too-long TMPDIR exits 2');
  assert.match(longRes.stderr,/107-byte limit/);
  assert.match(longRes.stderr,/short absolute TMPDIR/);
  assert.ok(!longRes.stderr.includes('    at '),'must not emit stack trace');
  assert.equal(longRes.stderr.trim().split('\n').length,1,'single-line error');
});

test('guard CLI exits quietly (exit 0, empty stderr) when a downstream pipe closes early',{timeout:90000},async()=>{
  const {spawn}=await import('node:child_process');
  const ws=join(BASE,'ep-'+randomBytes(3).toString('hex'));
  const init=runGuard(['init','--dir',ws]);
  assert.equal(init.rc,0,init.err);
  const up=runGuard(['up','--dir',ws]);
  try{
    assert.equal(up.rc,0,up.err+up.out);
    // The reader closes stdout as soon as the child starts, before it writes, so the first write meets a closed pipe.
    const closedEarly=(args)=>new Promise((res,rej)=>{
      const child=spawn(process.execPath,[GUARD_BIN,...args],{env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE,HOME:BASE},stdio:['ignore','pipe','pipe']});
      let err='';child.stderr.on('data',(b)=>{err+=b;});
      child.stdout.destroy();
      child.on('error',rej);
      child.on('close',(code,signal)=>res({code,signal,err}));
    });
    for(const args of [['journal','policy','--dir',ws],['--help'],['doctor','--dir',ws],['add','--list']]){
      const r=await closedEarly(args);
      assert.equal(r.signal,null,'guard '+args.join(' ')+' must not be killed by a signal');
      assert.equal(r.code,0,'guard '+args.join(' ')+' exits 0 on a closed pipe, got '+r.code+': '+r.err);
      assert.equal(r.err,'','guard '+args.join(' ')+' writes nothing to stderr on a closed pipe');
    }
    // Same situation through a real shell pipeline.
    const sh=spawnSync('/bin/bash',['-c','"$0" "$1" journal policy --dir "$2" 2>"$3" | head -n 1 >/dev/null; exit ${PIPESTATUS[0]}',process.execPath,GUARD_BIN,ws,join(BASE,'ep.err')],{encoding:'utf8',timeout:30000});
    assert.equal(sh.status,0,'pipeline exit status of guard: '+sh.status+' '+sh.stderr);
    assert.equal(readFileSync(join(BASE,'ep.err'),'utf8'),'','pipeline: no stderr from guard');
    // Unchanged without a pipe: normal output and a usage error still behave as before.
    const full=runGuard(['journal','policy','--dir',ws]);
    assert.equal(full.rc,0,full.err);assert.ok(full.out.split('\n').length>3);
    const bad=runGuard(['no-such-command']);
    assert.equal(bad.rc,2);assert.match(bad.err,/GUARD_USAGE/);
  }finally{runGuard(['down','--dir',ws]);}
});
