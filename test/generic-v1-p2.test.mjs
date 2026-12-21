// P2 unit tests: C1 manifest security checks, C2 op-name union, C3 legacy begin backward compatibility,
// C4 NOT_FOUND vs UNKNOWN reconciliation semantics, H10 guard-approve-cli manifest metadata.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,symlinkSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import {loadActuators} from '../src/actuators/load.mjs';
import {REGISTRY} from '../src/actuators/index.mjs';
import {OP_KINDS} from '../src/actuator-types.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {openJournal,journalWrite} from '../src/actuator-journal.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {grantStatementFor,loadWorkspaceMeta} from '../src/cli/guard-approve-cli.mjs';

const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gv1-p2-'));
chmodSync(base,0o700);
test.after(()=>rmSync(base,{recursive:true,force:true}));

const UID=typeof process.getuid==='function'?process.getuid():1000;
const makeHmac=()=>{const k=randomBytes(32);return (raw,dom)=>createHmac('sha256',k).update(dom+'\u0000'+raw).digest('hex');};

function sampleAdapterSource({op_kind='ext.ping',target_ns=['extping:'],target_kind='ping_box',args=['target','note'],lookup='attempt_key'}={}){
  return `import {createHash} from 'node:crypto';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({
  op_kind:${JSON.stringify(op_kind)},
  tool:'ext_ping',
  exit:'EXIT-SEND-PARTNER',
  control:['target'],
  target_kind:${JSON.stringify(target_kind)},
  target_ns:Object.freeze(${JSON.stringify(target_ns)}),
  reversible:false,
  widens_authority:false,
  args:Object.freeze(${JSON.stringify(args)}),
  reconcile:Object.freeze({lookup:${JSON.stringify(lookup)}})
});
export function resolveTarget(req){
  const a=req.args||{};
  if(typeof a.target!=='string'||typeof a.note!=='string')return {ok:false,code:'BAD_ARGS'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:${JSON.stringify(target_ns[0])}+a.target,facts:{chars:a.note.length},body:{content:a.note},body_digest:sha(a.note),bind:{target:a.target,note_sha256:sha(a.note)},expected_claims:{target:a.target,note_sha256:sha(a.note)}}};
}
export async function execute(plan,key){return {outcome:'DELIVERED',record_ref:key,claims:{target:plan.bind.target,note_sha256:plan.bind.note_sha256}};}
export async function verify(){return {reachable:true,found:true,lookup_complete:true,observed:{}};}
`;
}

const v2Spec=(mod)=>typeof mod==='string'?{module:mod,risk_class:'state_change',reversible:false,precondition_mode:'broker_recheck',max_evidence_tier:'E3',settle_delay_s:0}:mod;
function makeManifestDir(name,opsObj,adapterFiles={}){
  const d=mkdtempSync(join(base,name+'-'));chmodSync(d,0o700);
  for(const [rel,src] of Object.entries(adapterFiles)){
    const full=join(d,rel);
    writeFileSync(full,src,{mode:0o600});chmodSync(full,0o600);
  }
  const mf=join(d,'manifest.json');
  const v2Ops=Object.fromEntries(Object.entries(opsObj).map(([k,v])=>[k,v2Spec(v)]));
  writeFileSync(mf,JSON.stringify({v:2,operations:v2Ops}),{mode:0o600});chmodSync(mf,0o600);
  return {d,mf};
}

test('C1: default OFF (no manifestPath) loads exact built-in OP_KINDS',async()=>{
  const acts=await loadActuators();
  assert.deepEqual([...acts.keys()],OP_KINDS);
});

test('C1: valid manifest loads external adapter and merges with built-ins',async()=>{
  const {mf}=makeManifestDir('ok',{'ext.ping':'ext-ping.mjs'},{'ext-ping.mjs':sampleAdapterSource()});
  const acts=await loadActuators(REGISTRY,{manifestPath:mf});
  assert.ok(acts.has('ext.ping'));
  assert.equal(acts.size,OP_KINDS.length+1);
});

test('C1 security: rejects symlink manifest, symlink module, path traversal, group/world-writable perms, built-in op & ns collisions, bad meta.args',async()=>{
  // 1. Symlink manifest
  const {d:d1,mf:mf1}=makeManifestDir('symm',{'ext.s1':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'ext.s1',target_ns:['exts1:']})});
  const symMf=join(d1,'link.json');symlinkSync(mf1,symMf);
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:symMf}),(e)=>e.code==='ACTUATOR_MANIFEST_SYMLINK');

  // 2. Symlink module
  const d2=mkdtempSync(join(base,'symmod-'));chmodSync(d2,0o700);
  const realMod=join(d2,'real.mjs');writeFileSync(realMod,sampleAdapterSource({op_kind:'ext.s2',target_ns:['exts2:']}),{mode:0o600});
  symlinkSync(realMod,join(d2,'link.mjs'));
  const mf2=join(d2,'manifest.json');writeFileSync(mf2,JSON.stringify({v:2,operations:{'ext.s2':v2Spec('link.mjs')}}),{mode:0o600});
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mf2}),(e)=>e.code==='ACTUATOR_MODULE_SYMLINK');

  // 3. Path traversal
  for(const badRel of ['../escape.mjs','/etc/passwd.mjs','sub/../a.mjs','./a.mjs','a.js']){
    const {mf}=makeManifestDir('trav',{'ext.tr':badRel});
    await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mf}),(e)=>e.code==='ACTUATOR_MANIFEST_TRAVERSAL');
  }

  // 4. Group/world-writable manifest
  const {mf:mfPerm}=makeManifestDir('mperm',{'ext.p1':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'ext.p1',target_ns:['extp1:']})});
  chmodSync(mfPerm,0o660);
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mfPerm}),(e)=>e.code==='ACTUATOR_MANIFEST_BAD_PERMS');

  // 5. Group/world-writable module
  const {d:dPerm,mf:mfModPerm}=makeManifestDir('modperm',{'ext.p2':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'ext.p2',target_ns:['extp2:']})});
  chmodSync(join(dPerm,'a.mjs'),0o664);
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mfModPerm}),(e)=>e.code==='ACTUATOR_MODULE_BAD_PERMS');

  // 6. Built-in op name collision
  const {mf:mfCol}=makeManifestDir('opcol',{'git.push':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'git.push',target_ns:['extgp:']})});
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mfCol}),(e)=>e.code==='ACTUATOR_MANIFEST_COLLISION');

  // 7. Built-in namespace collision
  const {mf:mfNs}=makeManifestDir('nscol',{'ext.ns':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'ext.ns',target_ns:['git:']})});
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mfNs}),(e)=>e.code==='ACTUATOR_NAMESPACE_COLLISION');

  // 8. Missing/empty meta.args
  const {mf:mfArgs}=makeManifestDir('argsbad',{'ext.ba':'a.mjs'},{'a.mjs':sampleAdapterSource({op_kind:'ext.ba',target_ns:['extba:'],args:[]})});
  await assert.rejects(()=>loadActuators(REGISTRY,{manifestPath:mfArgs}),(e)=>e.code==='ACTUATOR_META_ARGS_BAD');
});

test('C3 backward compatibility: legacy begin journal line without lookup_k/claims_k/claim_keys loads as UNKNOWN and never re-executes',async()=>{
  const dir=mkdtempSync(join(base,'legacy-'));chmodSync(dir,0o700);
  const jFile=join(dir,'actuator-journal.jsonl');
  const hmac=makeHmac();
  const rid='aa'.repeat(16);
  // Write a legacy rc10.3 begin line (no lookup_k, no claims_k, no claim_keys) using openJournal + journalWrite
  const legacySpec={
    domain:'ajournal',badCode:'ACTUATOR_JOURNAL_BAD',writeCode:'ACTUATOR_JOURNAL_WRITE_FAILED',
    anchor:{domain:'ajanchor',codes:{missing:'M',bad:'B',truncated:'T',diverged:'D',behind:'H'}},
    anchorStats:(st)=>({attempts:st.nBegin,proofs:0,proofs_h:'0'.repeat(64)}),
    init:()=>({nBegin:0}),
    apply:(st,r)=>{if(r.type==='begin')st.nBegin++;}
  };
  const J0=openJournal(jFile,hmac,legacySpec);
  assert.equal(J0.ok,true);
  journalWrite(J0,hmac,{type:'begin',attempt_id:rid,op_kind:'ext.legacy',ref:rid.slice(0,12),body_k:'bb'.repeat(32),plan_k:'cc'.repeat(32),req_k:null,delegation_k:'dd'.repeat(32),target_id:'extleg:t1'});

  let execCalls=0;
  const act={
    meta:{op_kind:'ext.legacy',tool:'ext_legacy',exit:'EXIT-SEND-PARTNER',control:['t'],target_kind:'leg_t',target_ns:['extleg:'],reversible:false,widens_authority:false,args:['t']},
    resolveTarget:()=>({ok:true,plan:{target_kind:'leg_t',target_id:'extleg:t1',facts:{},body:{content:'hi'},body_digest:'11'.repeat(32),bind:{t:'t1'}}}),
    execute:async()=>{execCalls++;return {outcome:'DELIVERED',record_ref:'r1',claims:{}};},
    verify:async()=>({reachable:true,found:false,observed:{}})
  };
  const del={v:1,delegator:'owner:local',agent:'agent:1',op_kind:'ext.legacy',target:{kind:'leg_t',id:'extleg:t1'},conditions:[],expires_at:new Date(Date.now()+60000).toISOString(),approval:'pre'};
  const dSha=delegationSha(del);
  const engine=createActuatorEngine({
    actuators:new Map([['ext.legacy',act]]),ctxFor:()=>({}),journalFile:jFile,hmac,
    delegations:{get:(s)=>s===dSha?del:null},agents:new Map([['agent:1',new Set([UID])]]),
    verifier:async()=>true,approvalMode:'test'
  });
  assert.equal(engine.ok(),true);
  const pend=engine.pending();
  assert.equal(pend.attempts.length,1);
  assert.equal(pend.attempts[0].attempt_id,rid);
  assert.equal(pend.attempts[0].state,'UNKNOWN');
  assert.equal(pend.attempts[0].why,'BROKER_RESTART_MID_SEND');

  // Repeat of same request_id must return duplicate UNKNOWN and NOT call execute
  const dup=await engine.request({request_id:rid,agent:'agent:1',op_kind:'ext.legacy',delegation_sha:dSha,args:{t:'t1'}},{uid:UID});
  assert.equal(dup.verdict,'ADMITTED');
  assert.equal(dup.outcome,'UNKNOWN');
  assert.equal(dup.duplicate,true);
  assert.equal(execCalls,0);

  // Verify on legacy attempt returns NOT_FOUND and stays UNKNOWN (lookup=none)
  const vr=await engine.verify({attempt_id:rid});
  assert.equal(vr.result,'NOT_FOUND');
  assert.equal(vr.resolved,null);

  // Owner resolve works cleanly
  const res=engine.resolve({attempt_id:rid,resolution:'not_delivered'});
  assert.equal(res.resolved,'not_delivered');
  assert.equal(engine.pending().attempts.length,0);
});

test('C4: NOT_FOUND resolves as not_executed ONLY when lookup=attempt_key AND lookup_complete=true; otherwise stays UNKNOWN',async()=>{
  async function runScenario({lookupMode,verifyRes}){
    const dir=mkdtempSync(join(base,'c4-'));chmodSync(dir,0o700);
    const jFile=join(dir,'actuator-journal.jsonl');
    const hmac=makeHmac();
    let execCalls=0;
    const act={
      meta:{op_kind:'ext.c4',tool:'ext_c4',exit:'EXIT-SEND-PARTNER',control:['t'],target_kind:'c4_t',target_ns:['extc4:'],reversible:false,widens_authority:false,args:['t'],reconcile:{lookup:lookupMode}},
      resolveTarget:(req)=>({ok:true,plan:{target_kind:'c4_t',target_id:'extc4:'+req.args.t,facts:{},body:{content:'payload'},body_digest:'22'.repeat(32),bind:{t:req.args.t},expected_claims:{t:req.args.t}}}),
      execute:async()=>{execCalls++;return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'LOST'};},
      verify:async(rc)=>verifyRes(rc)
    };
    const del={v:1,delegator:'owner:local',agent:'agent:1',op_kind:'ext.c4',target:{kind:'c4_t',id_pattern:'extc4:*'},conditions:[],expires_at:new Date(Date.now()+60000).toISOString(),approval:'pre'};
    const dSha=delegationSha(del);
    const engine=createActuatorEngine({
      actuators:new Map([['ext.c4',act]]),ctxFor:()=>({}),journalFile:jFile,hmac,
      delegations:{get:(s)=>s===dSha?del:null},agents:new Map([['agent:1',new Set([UID])]]),
      verifier:async()=>true,approvalMode:'test'
    });
    const rid=randomBytes(16).toString('hex');
    const stmt=buildStatement({kind:'approve',nonce:randomBytes(16).toString('hex'),op:'ext.c4',env:'E-C',recipient:{id:'extc4:item1'},preview:{text:'payload'},labels:{c:'public',i:'clean'},expires_at:new Date(Date.now()+60000).toISOString(),bind_sha256:bindSha256({t:'item1'}),op_kind:'ext.c4'}).bytes.toString('utf8');
    const r=await engine.request({request_id:rid,agent:'agent:1',op_kind:'ext.c4',delegation_sha:dSha,args:{t:'item1'},proof:{statement:stmt,sig:'ok'}},{uid:UID});
    assert.equal(r.outcome,'UNKNOWN');
    assert.equal(execCalls,1);
    const vr=await engine.verify({attempt_id:rid});
    return {vr,pending:engine.pending().attempts,execCalls};
  }

  // 1. lookup=attempt_key + NOT_FOUND + lookup_complete=true -> resolved not_executed
  const s1=await runScenario({lookupMode:'attempt_key',verifyRes:(rc)=>{assert.ok(rc.attempt_id&&rc.lookup_k);return {reachable:true,found:false,lookup_complete:true,observed:{}};}});
  assert.equal(s1.vr.result,'NOT_FOUND');assert.equal(s1.vr.resolved,'not_executed');assert.equal(s1.pending.length,0);assert.equal(s1.execCalls,1);

  // 2. lookup=attempt_key + NOT_FOUND + lookup_complete=false -> stays UNKNOWN
  const s2=await runScenario({lookupMode:'attempt_key',verifyRes:()=>({reachable:true,found:false,lookup_complete:false,observed:{}})});
  assert.equal(s2.vr.result,'NOT_FOUND');assert.equal(s2.vr.resolved,null);assert.equal(s2.pending.length,1);

  // 3. lookup=none + NOT_FOUND + lookup_complete=true -> stays UNKNOWN
  const s3=await runScenario({lookupMode:'none',verifyRes:()=>({reachable:true,found:false,lookup_complete:true,observed:{}})});
  assert.equal(s3.vr.result,'NOT_FOUND');assert.equal(s3.vr.resolved,null);assert.equal(s3.pending.length,1);

  // 4. lookup=attempt_key + UNREACHABLE -> stays UNKNOWN
  const s4=await runScenario({lookupMode:'attempt_key',verifyRes:()=>({reachable:false,found:false,observed:{}})});
  assert.equal(s4.vr.result,'UNREACHABLE');assert.equal(s4.vr.resolved,null);assert.equal(s4.pending.length,1);

  // 5. lookup=attempt_key + MATCH -> resolved delivered
  const s5=await runScenario({lookupMode:'attempt_key',verifyRes:()=>({reachable:true,found:true,lookup_complete:true,observed:{t:'item1'}})});
  assert.equal(s5.vr.result,'MATCH');assert.equal(s5.vr.resolved,'delivered');assert.equal(s5.pending.length,0);

  // 6. lookup=attempt_key + MISMATCH -> stays UNKNOWN with verify=MISMATCH
  const s6=await runScenario({lookupMode:'attempt_key',verifyRes:()=>({reachable:true,found:true,lookup_complete:true,observed:{t:'tampered'}})});
  assert.equal(s6.vr.result,'MISMATCH');assert.equal(s6.vr.resolved,null);assert.equal(s6.pending.length,1);assert.equal(s6.pending[0].verify,'MISMATCH');
});

test('H10: guard-approve-cli loads manifest meta and issues grant for manifest-registered op without core TARGET_KINDS edit',async()=>{
  const {mf}=makeManifestDir('h10',{'ext.h10':'h10.mjs'},{'h10.mjs':sampleAdapterSource({op_kind:'ext.h10',target_ns:['exth10:'],target_kind:'h10_box'})});
  const brokerDir=mkdtempSync(join(base,'h10-brk-'));chmodSync(brokerDir,0o700);
  writeFileSync(join(brokerDir,'guard-broker.json'),JSON.stringify({actuator_manifest:mf}),{mode:0o600});
  const {axesMap,targetKinds}=await loadWorkspaceMeta(brokerDir);
  assert.equal(targetKinds['ext.h10'],'h10_box');
  assert.deepEqual(axesMap['ext.h10'],{reversible:false,widens_authority:false});
  const g=grantStatementFor({op:'ext.h10',target:'exth10:box-*',uses:'3',ttl:'1h'},{now:Date.now(),fingerprint:'SHA256:'+'A'.repeat(43),agent:'agent:1',axesMap,targetKinds});
  assert.equal(g.ok,true,g.code);
  assert.equal(g.grant.op_kind,'ext.h10');
  assert.equal(g.grant.target_kind,'h10_box');
});
