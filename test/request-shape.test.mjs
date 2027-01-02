// Every Broker operation kind refuses unknown request fields and unknown arguments before its target is resolved: nothing is ignored
// silently (for example force_with_lease on git.push), on actuate and on actuate_prepare. The actuator's own resolveTarget is never
// reached for such a request; a request with only known arguments does reach it (so the check is not a blanket refusal).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHmac,randomBytes} from 'node:crypto';
import {createActuatorEngine,ARG_KEYS,REQUEST_FIELDS,requestShapeBad,BUILTIN_TOOL} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import * as GP from '../src/actuators/git-push.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const FB=mkdtempSync(join(ROOT,'.tmp-run','shape-'));test.after(()=>rmSync(FB,{recursive:true,force:true}));
const UNKNOWN_ARGS=(op)=>{const k0=ARG_KEYS[op][0];return [{force_with_lease:true},{force_if_includes:true},{extra:{nested:{deep:1}}},{[k0+'s']:'typo'},{[k0.toUpperCase()]:'x'},
  JSON.parse('{"__proto__":{"polluted":1}}'),{constructor:'x'},{prototype:{}},{'':'empty key'}];};
const BAD_ARGS=[[],'text',7,null,JSON.parse('[{"ref":"x"}]')];
const UNKNOWN_TOP=[{force_with_lease:true},{force:true},JSON.parse('{"__proto__":{"x":1}}'),{constructor:'x'},{argz:{}},{proof_k:'x'}];
function fakeActuator(op){const calls={n:0};
  return {calls,act:{meta:Object.freeze({op_kind:op,tool:BUILTIN_TOOL[op],target_kind:'fake',exit:'EXIT-SEND-PARTNER',target_ns:Object.freeze(['fake:']),reversible:false,widens_authority:false}),
    resolveTarget(){calls.n++;return {ok:false,code:'FAKE_RESOLVED'};},execute(){throw Error('never');},verify(){return {ok:false};}}};}
function engineFor(op){
  const dir=mkdtempSync(join(FB,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:op,target:{kind:'fake',id_pattern:'fake:*'},conditions:[],expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const F=fakeActuator(op);
  const e=createActuatorEngine({actuators:new Map([[op,F.act]]),ctxFor:()=>({config:{}}),journalFile:file,hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([3200])]]),approvalMode:'test',selfUid:4242,verifier:async()=>false});
  const req=(args,extra={})=>({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:op,delegation_sha:delegationSha(d),args,...extra});
  const lines=()=>{try{return readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));}catch{return [];}};
  return {e,req,F,lines};
}
const known=(op)=>Object.fromEntries(ARG_KEYS[op].filter((k)=>k!=='force').map((k)=>[k,'v']));
test('request shape: the field list and every built-in kind are covered',()=>{
  assert.deepEqual([...REQUEST_FIELDS].sort(),['agent','args','declass_grant_id','delegation_sha','grant_id','id','op','op_kind','proof','request_id']);
  assert.deepEqual(Object.keys(ARG_KEYS).sort(),['authority.grant','discord.post','file.delete','file.move','file.write','git.push','git.push_commits','github.pr_create','github.release','http.request','mail.send','mcp.call','payment.refund','resource.delete','slack.post']);
  const builtin=(op)=>({meta:{op_kind:op,tool:BUILTIN_TOOL[op]}});
  assert.equal(requestShapeBad({op_kind:'git.push',args:{ref:'r',path:'p',content:'c',force_with_lease:true}},'git.push',builtin('git.push')),'ARGS_UNKNOWN_FIELD');
  assert.equal(requestShapeBad({op_kind:'some.plugin',args:{anything:1}},'some.plugin',{meta:{op_kind:'some.plugin',tool:'x'}}),null,'a kind outside the list keeps its own checks');
  assert.equal(requestShapeBad({op_kind:'some.plugin',args:{anything:1}},'some.plugin',{meta:{op_kind:'some.plugin',tool:'x',args:['other']}}),'ARGS_UNKNOWN_FIELD','an actuator may declare its own list');
  assert.equal(requestShapeBad({op_kind:'http.request',args:{to:'x'}},'http.request',{meta:{op_kind:'http.request',tool:'toy_http_request'}}),null,'another actuator registered under a built-in kind keeps its own checks');
  assert.equal(requestShapeBad({op_kind:'http.request',args:{},extra:1},'http.request',{meta:{tool:'toy'}}),'REQUEST_FIELD_UNKNOWN','top-level fields are checked for every actuator');
});
for(const op of Object.keys(ARG_KEYS)){
  test('request shape: '+op+': unknown arguments / fields refused on actuate and actuate_prepare before the target is resolved; known ones reach it',async()=>{
    const E=engineFor(op);
    for(const extra of UNKNOWN_ARGS(op)){const args={...known(op)};for(const [k,v] of Object.entries(extra))Object.defineProperty(args,k,{value:v,enumerable:true,writable:true,configurable:true});
      const a=await E.e.request(E.req(args),{uid:3200});assert.deepEqual([a.verdict,a.reason],['DENIED','ARGS_UNKNOWN_FIELD'],op+' '+JSON.stringify(Object.keys(args)));
      const p=await E.e.prepare(E.req(args),{uid:3200});assert.deepEqual([p.verdict,p.reason],['DENIED','ARGS_UNKNOWN_FIELD'],'prepare '+op);}
    for(const args of BAD_ARGS){const a=await E.e.request(E.req(args),{uid:3200});assert.deepEqual([a.verdict,a.reason],['DENIED','ARGS_NOT_OBJECT'],op+' '+JSON.stringify(args));}
    for(const extra of UNKNOWN_TOP){const r=E.req(known(op));for(const [k,v] of Object.entries(extra))Object.defineProperty(r,k,{value:v,enumerable:true,writable:true,configurable:true});
      const a=await E.e.request(r,{uid:3200});assert.deepEqual([a.verdict,a.reason],['DENIED','REQUEST_FIELD_UNKNOWN'],op+' top '+JSON.stringify(Object.keys(extra)));
      const p=await E.e.prepare(r,{uid:3200});assert.deepEqual([p.verdict,p.reason],['DENIED','REQUEST_FIELD_UNKNOWN'],'prepare top '+op);}
    assert.equal(E.F.calls.n,0,'resolveTarget never ran for a refused request');
    assert.equal(E.lines().filter((l)=>l.type==='begin'||l.type==='card').length,0,'nothing begun, no card');
    await E.e.prepare(E.req(known(op)),{uid:3200});
    assert.ok(E.F.calls.n>=1,'known arguments reach the actuator');
  });
}
test('git.push actuator itself: only ref, path and content (force_with_lease, a misspelt key, a false force flag are GIT_ARGS_BAD; a force flag stays GIT_FORCE_REFUSED)',async()=>{
  const d=mkdtempSync(join(FB,'git-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  assert.equal(spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}}).status,0);
  const cfg={bare,work:join(d,'broker-work.git'),refs:['refs/heads/feature/demo'],test_only:true};
  const base={ref:'refs/heads/feature/demo',path:'notes/a.txt',content:'x'};
  for(const extra of [{force_with_lease:true},{force_if_includes:true},{refs:'x'},{force:false},{constructor:'x'}]){
    const r=await GP.resolveTarget({args:{...base,...extra}},{config:cfg});assert.equal(r.code,'GIT_ARGS_BAD',JSON.stringify(extra)+' '+JSON.stringify(r));}
  assert.equal((await GP.resolveTarget({args:{...base,force:true}},{config:cfg})).code,'GIT_FORCE_REFUSED');
});
