// Conformance Kit fixture for stripetest.refund (Archetype 1: Money).
import {writeFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {createMockStripeServer} from './mock-stripe-server.mjs';

export async function createFixture({tmpDir}){
  const canarySecret='rk_test_conformance_canary_0123456789';
  const keyFile=join(tmpDir,'stripe-test.key');
  writeFileSync(keyFile,canarySecret+'\n',{mode:0o600});
  chmodSync(keyFile,0o600);

  const mock=createMockStripeServer({
    expectedApiKey:canarySecret,
    paymentIntents:{
      pi_ck_1:{amount:10000,currency:'jpy'},
      pi_ck_2:{amount:10000,currency:'jpy'},
      pi_ck_3:{amount:10000,currency:'jpy'},
      pi_ck_4:{amount:10000,currency:'jpy'},
      pi_ck_5:{amount:10000,currency:'jpy'},
      pi_other:{amount:10000,currency:'jpy'},
    },
  });
  const {origin}=await mock.start();
  let lastTamperedId=null,lastOrigAmount=null;

  return {
    actuatorConfig:{api_base:origin,key_file:keyFile,http_timeout_ms:5000,max_list_pages:3},
    targetKind:'stripe_test_pi',
    targetPattern:'stripe-test:pi_ck_*',
    delegationConditions:[{fact:'refund_minor',cmp:'le',value:5000}],
    validArgs:{pi_id:'pi_ck_1',refund_minor:1200,currency_code:'JPY',reason:'requested_by_customer'},
    secondValidArgs:{pi_id:'pi_ck_2',refund_minor:1500,currency_code:'JPY',reason:'duplicate'},
    thirdValidArgs:{pi_id:'pi_ck_3',refund_minor:800,currency_code:'JPY',reason:'requested_by_customer'},
    fourthValidArgs:{pi_id:'pi_ck_4',refund_minor:600,currency_code:'JPY',reason:''},
    mcpValidArgs:{pi_id:'pi_ck_5',refund_minor:900,currency_code:'JPY',reason:'requested_by_customer'},
    outOfScopeArgs:{pi_id:'pi_other',refund_minor:500,currency_code:'JPY',reason:''},
    canarySecret,
    countCommitted:()=>mock.getRefunds().length,
    tamperLatest:()=>{
      const all=mock.getRefunds();
      const last=all[all.length-1];
      if(last){lastTamperedId=last.id;lastOrigAmount=last.amount;mock.tamperRefund(last.id,{amount:last.amount+777});}
    },
    restoreLatest:()=>{
      if(lastTamperedId&&lastOrigAmount!==null)mock.tamperRefund(lastTamperedId,{amount:lastOrigAmount});
    },
    injectFault:(name)=>{
      if(name==='lost_after_commit')mock.queuePostFault('lost_after_commit');
      else if(name==='lost_before_commit')mock.queuePostFault('lost_before_commit');
      else if(name==='verify_unreachable')mock.queueGetFault('drop');
    },
    clearFaults:()=>{},
    cleanup:async()=>{await mock.stop();},
  };
}
