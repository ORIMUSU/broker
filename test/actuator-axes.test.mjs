// Decision axes reversible / widens_authority (src/actuators/index.mjs AXES, src/flow.mjs actionFloor, src/actuate.mjs):
// every registered actuator declares both booleans (and its target namespace) exactly as the registry table says; an operation that is
// not reversible or that widens authority is never decided below APPROVE, whatever the recipient ceiling (max_c) or a pre-approving
// delegation says; DENY still wins (AUTO < APPROVE < DENY).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {REGISTRY,AXES,TARGET_NS,axesOf,inTargetNs} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {actionFloor,ownerApprovalRequired,decideFlow} from '../src/flow.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'axes-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const sha=(s)=>createHash('sha256').update(s).digest('hex');

test('every registered actuator declares boolean reversible and widens_authority, equal to the registry table; table, namespaces and registry list the same kinds',async()=>{
  const acts=await loadActuators();const kinds=REGISTRY.map(([k])=>k);
  assert.deepEqual(Object.keys(AXES).sort(),[...kinds].sort());assert.deepEqual(Object.keys(TARGET_NS).sort(),[...kinds].sort());
  let n=0;
  for(const k of kinds){const m=acts.get(k).meta;
    assert.equal(typeof m.reversible,'boolean',k);assert.equal(typeof m.widens_authority,'boolean',k);
    assert.deepEqual({reversible:m.reversible,widens_authority:m.widens_authority},{...AXES[k]},k);
    assert.deepEqual([...m.target_ns],[...TARGET_NS[k]],k);n++;}
  assert.equal(n,15,'15 registered kinds');
  assert.deepEqual(Object.entries(AXES).filter(([,a])=>a.reversible).map(([k])=>k).sort(),['file.delete','file.move']);
  assert.deepEqual(Object.entries(AXES).filter(([,a])=>a.widens_authority).map(([k])=>k),['authority.grant','mcp.call']);
  assert.ok(Object.isFrozen(AXES)&&Object.isFrozen(TARGET_NS)&&Object.values(AXES).every(Object.isFrozen));
  assert.deepEqual({...axesOf('no.such')},{reversible:false,widens_authority:true},'unknown kind: strictest');
});
test('target namespaces: one kind per prefix family; a target of one kind is outside every other kind (except the file.* family)',()=>{
  assert.equal(inTargetNs('discord.post','discord:trial'),true);assert.equal(inTargetNs('discord.post','http:trial'),false);
  assert.equal(inTargetNs('http.request','discord:trial'),false);assert.equal(inTargetNs('discord.post','discord:'),false,'prefix alone is not a target');
  for(const t of ['db:x','bucket:x','branch:x'])assert.equal(inTargetNs('resource.delete',t),true,t);
  for(const t of ['iam:x','oauth:x','apikey:x'])assert.equal(inTargetNs('authority.grant',t),true,t);
  assert.equal(inTargetNs('slack.post','slack:ops'),true);assert.equal(inTargetNs('slack.post','discord:ops'),false);assert.equal(inTargetNs('no.such','x:y'),false);
  const owner=new Map();for(const [k,ns] of Object.entries(TARGET_NS))for(const p of ns){if(!k.startsWith('file.'))assert.ok(!owner.has(p)||owner.get(p).startsWith('file.'),p);owner.set(p,k);}
});
test('actionFloor: reversible:false or widens_authority:true -> never below APPROVE, even when the flow rule says AUTO (highest max_c); DENY wins; reversible and not widening keeps AUTO',()=>{
  const auto=decideFlow({exit:'EXIT-SEND-PARTNER',label:{c:'public',i:'high'},env:'E-P',recipient:{id:'r',kind:'partner',max_c:'confidential'}});
  assert.equal(auto.decision,'AUTO','precondition: the flow rule alone admits (recipient ceiling confidential)');
  assert.deepEqual(actionFloor(auto,{reversible:false,widens_authority:false}),{decision:'APPROVE',reasons:['IRREVERSIBLE_ACTION']});
  assert.deepEqual(actionFloor(auto,{reversible:true,widens_authority:true}),{decision:'APPROVE',reasons:['WIDENS_AUTHORITY']});
  assert.deepEqual(actionFloor(auto,{reversible:false,widens_authority:true}),{decision:'APPROVE',reasons:['IRREVERSIBLE_ACTION','WIDENS_AUTHORITY']});
  assert.deepEqual(actionFloor(auto,{reversible:true,widens_authority:false}),{decision:'AUTO',reasons:[]});
  for(const ax of [null,undefined,{},{reversible:'true',widens_authority:false},{reversible:true}])assert.equal(actionFloor(auto,ax).decision,'APPROVE',JSON.stringify(ax));
  assert.equal(actionFloor({decision:'APPROVE_COVERED',reasons:[]},AXES['authority.grant']).decision,'APPROVE','a covered approval is not an owner signature');
  const deny={decision:'DENY',reasons:['PROVIDER_CEILING']};
  for(const ax of [AXES['slack.post'],AXES['authority.grant'],AXES['file.move'],null])assert.equal(actionFloor(deny,ax).decision,'DENY');
  for(const k of Object.keys(AXES))assert.equal(ownerApprovalRequired(AXES[k]),!(k==='file.move'||k==='file.delete'),k);
});
// Broker engine: a pre-approving delegation from a Guard-host uid (no owner-signed statement) runs only a reversible, non-widening
// operation; every other one takes the owner card path (UNRESOLVED CARD_PENDING) and runs nothing.
const HOST=2000,AGENT=1000;
function engine(kind,meta,pat=meta.target_ns[0]+'*'){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);let calls=0;
  const act={meta:{op_kind:kind,tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],...meta},
    resolveTarget:(req)=>({ok:true,plan:{target_kind:'counter',target_id:req.args.to,facts:{chars:req.args.text.length},body:{content:req.args.text},body_digest:sha(req.args.text)}}),
    async execute(plan,k){calls++;return {outcome:'DELIVERED',record_ref:k,claims:{d:plan.body_digest}};},
    async verify(rc){return {reachable:true,found:true,observed:{d:sha('x')}};}};
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:kind,target:{kind:'counter',id_pattern:pat},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([[kind,act]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([AGENT])]]),approvalMode:'test',guardHostUids:[HOST],guardUidEnabled:true,selfUid:4242,
    verifier:async()=>false});
  const ask=(to)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(d),args:{to,text:'run it'}},{uid:HOST});
  return {ask,calls:()=>calls};
}
test('Broker: under a pre-approving delegation (Guard-host uid, no statement) irreversible or authority-widening operations go to the owner card; a reversible one runs',async()=>{
  const cases=[
    ['http.request',{reversible:false,widens_authority:false,target_ns:['x:']},['UNRESOLVED','CARD_PENDING'],0],
    ['http.request',{reversible:true,widens_authority:true,target_ns:['x:']},['UNRESOLVED','CARD_PENDING'],0],
    ['http.request',{reversible:false,widens_authority:true,target_ns:['x:']},['UNRESOLVED','CARD_PENDING'],0],
    ['mail.send',{target_ns:['x:']},['UNRESOLVED','CARD_PENDING'],0],
    ['http.request',{reversible:true,widens_authority:false,target_ns:['x:']},['ADMITTED','AUTHORIZED'],1],
    ['authority.grant',{target_ns:['apikey:']},['UNRESOLVED','CARD_PENDING'],0],   // no meta axes: the table entry of the kind applies
    ['slack.post',{target_ns:['slack:']},['UNRESOLVED','CARD_PENDING'],0],
  ];
  for(const [kind,meta,want,runs] of cases){const E=engine(kind,meta);const to=meta.target_ns[0]+'t1';
    const r=await E.ask(to);assert.deepEqual([r.verdict,r.reason],want,kind+' '+JSON.stringify(r));assert.equal(E.calls(),runs,kind);}
  {const E=engine('http.request',{reversible:true,widens_authority:false,target_ns:['x:']},'*');const r=await E.ask('y:t1');
   assert.deepEqual([r.verdict,r.reason],['DENIED','TARGET_NAMESPACE_MISMATCH'],'a target outside the declared namespace is refused');assert.equal(E.calls(),0);}
});
