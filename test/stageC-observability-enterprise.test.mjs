import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,existsSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {computeMetrics,parseText,renderPrometheus,renderOtlp} from '../tools/guard-metrics.mjs';
import {notifyMeta,notifyOtlp,createNotifyHook} from '../src/notify-hook.mjs';

const GH='ghp_'+'aB3dE5'.repeat(6),SK='sk_live_'+'Zq9x'.repeat(5);
test('C-4.1 guard-metrics in Prometheus 0.0.4 and OTLP/JSON, counts under fixed labels only',()=>{
  const rows=[{type:'card',request_id:'1'.repeat(32),op_kind:'git.push',at:'2026-12-10T10:00:00.000Z',mac:'m',nonce:GH},
    {type:'approve',request_id:'1'.repeat(32),at:'2026-12-10T10:00:03.000Z',mac:'m'},
    {type:'card',request_id:'2'.repeat(32),op_kind:'x"} 1\ninjected_metric 9 '+SK,at:'2026-12-10T10:00:00.000Z',mac:'m',target_id:'ops@example.com'}];
  const m=computeMetrics(parseText(rows.map((r)=>JSON.stringify(r)).join('\n'),'j'),{now:0});
  const p=renderPrometheus(m);
  assert.match(p,/^# TYPE orimusu_broker_cards gauge$/m);
  assert.match(p,/^orimusu_broker_cards 2$/m);
  assert.match(p,/^orimusu_broker_cards_by_op\{op="unknown"\} 1$/m);
  assert.match(p,/^orimusu_broker_approval_latency_ms\{stat="p50"\} 3000$/m);
  const o=renderOtlp(m,{now:1000});const raw=JSON.stringify(o);
  assert.equal(o.resourceMetrics[0].resource.attributes[0].value.stringValue,'orimusu-broker');
  for(const x of [GH,SK,'ops@example.com','injected_metric'])for(const s of [p,raw])assert.ok(!s.includes(x),x);
});

test('C-4.4 the notification hook redacts secrets in targets and can write OTLP/JSON logs',async()=>{
  for(const [t,bad] of [['https://host/'+GH,GH],['api:'+SK,SK],['k:'+GH.slice(0,6)+'\u200b'+GH.slice(6),GH.slice(6)],
    ['Bearer abcdef1234567890','abcdef1234567890'],['-----BEGIN '+'PRIVATE KEY-----\nMIIEvQIBADANBg','MIIEvQIBADANBg'],['x'.repeat(190)+':'+GH,GH.slice(0,9)]]){
    const got=notifyMeta({target:t}).target;assert.ok(!got.includes(bad),got);assert.deepEqual(notifyMeta({target:got}).target,got);}
  for(const t of ['mail:someone@example.com','git-commits:refs/heads/main','slack:bots'])assert.equal(notifyMeta({target:t}).target,t);
  const d=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'sc-'));
  try{
    const out=join(d,'o'),sh=join(d,'h.sh');writeFileSync(sh,'#!/bin/sh\nexec /bin/cat >> '+out+'\n');chmodSync(sh,0o700);
    assert.throws(()=>createNotifyHook({command:sh,format:'grpc'}),/NOTIFY_CONFIG_BAD/);
    createNotifyHook({command:sh,format:'otlp'})({event:'grant_use',grant_id:'a'.repeat(32),op:'slack.post',target:'t:'+GH,risk:'high',uses:1,max_uses:3,nonce:'nn'});
    for(let i=0;i<250&&!(existsSync(out)&&readFileSync(out,'utf8').endsWith('\n'));i++)await new Promise((r)=>setTimeout(r,20));
    const raw=readFileSync(out,'utf8');assert.ok(!raw.includes(GH)&&!raw.includes('nonce'));
    const rec=JSON.parse(raw).resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(rec.severityText,'WARN');assert.equal(rec.attributes.find((a)=>a.key==='orimusu.uses').value.intValue,'1');
    assert.equal(notifyOtlp({},0).resourceLogs[0].scopeLogs[0].logRecords[0].attributes.some((a)=>a.key==='orimusu.target'),false);
  }finally{rmSync(d,{recursive:true,force:true});}
});
