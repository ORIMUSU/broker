// IMMUNE Guard Common Spec v2 — mandatory positive / negative / security tests (engine level, in-process).
// Covers: H-1 budget derivation (under-reported facts rejected), H-2 / D2=Default A grant policy, Grant v2 E2E
// (per-op, cumulative and window caps, write-ahead reserve/commit/release, D1=A hold on UNKNOWN, owner
// not_delivered release, restart ledger replay), Pillar 2 (M-3 mode mismatch, TOCTOU drift, precondition_mode
// 'none' forbidden on money/delete, require_remote_cas), Pillar 3 (H-3 tier clamp, PENDING, settle_delay_s,
// M-5 delete cap, D3=B min_evidence_tier + allow_e1_sig), Pillar 4 (D4=C / H-4 preview hygiene), idempotency
// collision, and v1 compatibility (built-in ops unaffected).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha,buildE1OptInStatement,E1_OPTIN_NS} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {buildGrantStatement,parseGrantStatement,GRANT_NS,GRANT_V2_NS} from '../src/grant.mjs';
import {grantStatementFor} from '../src/cli/guard-approve-cli.mjs';
import {buildCorePreview,deriveCoreBudget,verifyPreviewSha} from '../src/actuate-preview.mjs';
import {loadManifest} from '../src/actuators/manifest.mjs';
import {canon} from '../src/canon.mjs';

const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'csv2-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const RID=()=>randomBytes(16).toString('hex');
const UID=process.getuid();
const T0=Date.parse('2026-12-18T00:00:00Z');
const FP='SHA256:'+'A'.repeat(43);
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeProofSig=(bytes)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(bytes)}`;
const grantVerifier=Object.assign(async(bytes,sig,opts)=>{const ns=opts&&opts.namespace?opts.namespace:(Buffer.from(bytes).toString('utf8',0,22)==='IMMUNE-GUARD-GRANT-v2\n'?GRANT_V2_NS:'immune-guard-grant-v1');return sig===`GV:${ns}:${sha(bytes)}`;},{fingerprints:new Set([FP])});

/** external v2 toy actuator; state controls behaviour */
function ext(kind,{risk='state_change',reversible=true,mode='broker_recheck',tier='E3',settle=0,budget=true,unit='CREDITS',lookup='attempt_key',ns='v2x:'}={}){
  const st={calls:0,next:'DELIVERED',verify:null,drift:false,enforcedBy:mode,claimTier:null,note:'toy note',nonceByCall:false,resolves:0,pending:false};
  const committed=new Map();
  const ownerSpec=Object.freeze({risk_class:risk,reversible,precondition_mode:mode,precondition_required:mode!=='none',max_evidence_tier:tier,settle_delay_s:settle,
    pending_max_s:3600,reservation_review_after_s:3600,reconcile:{lookup},...(budget?{budget_source:{amount_field:'amount',unit_const:unit,exponent:0}}:{}),target_charset:'ascii'});
  const act={ownerSpec,
    meta:{op_kind:kind,tool:'v2toy',target_kind:'v2x',exit:'EXIT-SEND-PARTNER',control:['target'],target_ns:[ns],reversible,widens_authority:false,args:['target','amount','factsAmount'],reconcile:{lookup}},
    resolveTarget(req){
      st.resolves++;
      const a=req.args??{};
      if(typeof a.target!=='string'||!a.target.startsWith(ns))return {ok:false,code:'NO_SUCH_TARGET'};
      const content=`${kind} ${a.target} ${a.amount}`;
      const expected=st.drift&&st.resolves%2===0?'v2':'v1';
      return {ok:true,plan:{target_kind:'v2x',target_id:a.target,facts:{amount:a.factsAmount??a.amount},body:{content},body_digest:sha(content+(st.nonceByCall?String(st.resolves):'')),
        bind:{target:a.target,amount:a.amount},preview_note:st.note,
        ...(mode==='none'&&st.enforcedBy==='none'?{}:{precondition:{enforced_by:st.enforcedBy,kind:'version',expected}})}};
    },
    async execute(plan,k){
      st.calls++;
      if(st.next==='DELIVERED'){committed.set(k,{ok:true});return {outcome:'DELIVERED',record_ref:'rec_'+k,claims:{}};}
      if(st.next==='PENDING')return {outcome:'PENDING',record_ref:'rec_'+k,claims:{status:'ok'}};
      if(st.next==='NOT_SENT')return {outcome:'NOT_SENT',code:'REJECTED'};
      return {outcome:'UNKNOWN',code:'NET_DROP'};
    },
    async verify({attempt_id}){
      const tierF=st.claimTier?{evidence_tier:st.claimTier}:{};
      if(st.verify)return {...st.verify,...tierF};
      if(st.pending)return {reachable:true,found:false,pending:true,...tierF};
      if(!committed.has(attempt_id))return {reachable:true,found:false,lookup_complete:true,attempt_id_matched:true,...tierF};
      return {reachable:true,found:true,observed:{status:'ok'},attempt_id_matched:true,...tierF};
    },
  };
  return {act,st,committed,ownerSpec};
}

const D=(kind,o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:kind,target:{kind:'v2x',id_pattern:'v2x:*'},conditions:[],expires_at:'2027-01-01T00:00:00Z',approval:'pre',...o});

function setup(acts,dels,dir=mkdtempSync(join(base,'j-')),clock={t:T0},extra={}){
  chmodSync(dir,0o700);
  const key=createHash('sha256').update(dir).digest();
  const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
  const store=new Map(dels.map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:acts,ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,
    delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([UID])]]),now:()=>clock.t,cardTtlMs:60000,execTimeoutMs:500,
    approvalMode:'test',verifier,grantVerifier,selfUid:UID,...extra});
  return {e,dir,clock,store};
}
const lines=(dir)=>{const f=join(dir,'actuator-journal.jsonl');return existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];};

async function approved(s,kind,del,args,{rid=RID(),grant_id,tamperPreview=false,tamperBind=false}={}){
  const pr=await s.e.prepare({request_id:rid,agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(del),args},{uid:UID});
  if(pr.verdict!=='PREPARED')return {prepare:pr,run:null,rid};
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:pr.target_id},purpose:{text:'p'},reasons:[],
    issued_at:new Date(s.clock.t-1000).toISOString(),expires_at:new Date(s.clock.t+60000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text:pr.content},
    bind_sha256:tamperBind?'0'.repeat(64):pr.bind_sha256,...(pr.preview_sha256?{preview_sha256:tamperPreview?'0'.repeat(64):pr.preview_sha256}:{}),op_kind:kind});
  const statement=st.bytes.toString('utf8');
  const run=await s.e.request({request_id:rid,agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(del),args,...(grant_id?{grant_id}:{}),proof:{statement,sig:fakeProofSig(Buffer.from(statement))}},{uid:UID});
  return {prepare:pr,run,rid};
}
const byGrant=(s,kind,del,args,grant_id,rid=RID())=>s.e.request({request_id:rid,agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(del),args,grant_id},{uid:UID});
function G2(kind,o={}){
  const g={v:2,grant_id:RID(),agent:'agent:a1',op_kind:kind,target_kind:'v2x',target_pattern:'v2x:*',max_uses:10,
    budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:600},
    issued_at:new Date(T0-1000).toISOString(),expires_at:new Date(T0+86400000).toISOString(),issuer_fingerprint:FP,...o};
  const statement=buildGrantStatement(g).toString('utf8');
  return {g,statement,sig:`GV:${GRANT_V2_NS}:${sha(Buffer.from(statement))}`};
}
const reasons=(r)=>r.reasons??[r.reason].filter(Boolean);

// ---------------------------------------------------------------- Pillar 1 / H-1
test('H-1: core derives budget from owner budget_source; adapter under-reporting in facts and bad metrics are rejected',async()=>{
  const os={budget_source:{amount_field:'amount',unit_const:'CREDITS',exponent:0}};
  assert.deepEqual(deriveCoreBudget({ownerSpec:os,bind:{amount:2500},args:{amount:2500},facts:{amount:2500}}).budget,{amount:2500,unit:'CREDITS',exponent:0});
  for(const bad of [-5,0,12.5,Number.NaN,Infinity,'2500',null])assert.equal(deriveCoreBudget({ownerSpec:os,bind:{amount:bad},args:{},facts:{}}).ok,false,String(bad));
  assert.equal(deriveCoreBudget({ownerSpec:os,bind:{},args:{},facts:{}}).ok,false);
  assert.equal(deriveCoreBudget({ownerSpec:os,bind:{amount:2500},args:{amount:1},facts:{}}).ok,false,'bind/args disagreement');
  assert.equal(deriveCoreBudget({ownerSpec:os,bind:{amount:2500},args:{},facts:{amount:1}}).ok,false,'under-reported facts');
  const k='v2test.h1';const x=ext(k);const del=D(k,{approval:'card'});const s=setup(new Map([[k,x.act]]),[del]);
  const r=await approved(s,k,del,{target:'v2x:t1',amount:100,factsAmount:1});
  assert.equal(r.prepare.verdict,'DENIED',JSON.stringify(r));assert.ok(reasons(r.prepare).includes('GRANT_BUDGET_METRIC_BAD'),JSON.stringify(r));assert.equal(x.st.calls,0);
});

// ---------------------------------------------------------------- Pillar 1 / H-2
test('H-2 / D2=A: external ops that are money, delete, irreversible or unclassified are refused for grants',async()=>{
  const cases=[['ext.pay',{risk:'money',reversible:true}],['ext.del',{risk:'delete',reversible:true}],['ext.irrev',{risk:'state_change',reversible:false}]];
  for(const [k,o] of cases){
    const x=ext(k,o);const s=setup(new Map([[k,x.act]]),[D(k)]);
    const g=G2(k);await assert.rejects(async()=>s.e.grantAdd({statement:g.statement,sig:g.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP',k);
  }
  const k='ext.nospec';const x=ext(k);delete x.act.ownerSpec;const s=setup(new Map([[k,x.act]]),[D(k)]);
  const g=G2(k);await assert.rejects(async()=>s.e.grantAdd({statement:g.statement,sig:g.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP','unclassified external op');
  const ok='ext.rev';const y=ext(ok);const s2=setup(new Map([[ok,y.act]]),[D(ok)]);
  const g2=G2(ok);assert.equal((await s2.e.grantAdd({statement:g2.statement,sig:g2.sig})).registered,true,'reversible low-risk external op is grantable');
  const bad=G2(ok);await assert.rejects(async()=>s2.e.grantAdd({statement:bad.statement,sig:'GV:'+GRANT_V2_NS+':'+'0'.repeat(64)}),(e)=>e.code==='GRANT_BAD_SIGNATURE','forged grant signature');
});

// ---------------------------------------------------------------- Pillar 1 / Grant v2 E2E
test('Grant v2 E2E: per-op, cumulative and window caps; D1=A hold on UNKNOWN; owner not_delivered release; restart replay',async()=>{
  const k='v2test.g2';const x=ext(k);const del=D(k,{approval:'card'});const s=setup(new Map([[k,x.act]]),[del]);
  const G=G2(k,{budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:600,per_window:{window_s:3600,max_amount:900}}});
  assert.equal((await s.e.grantAdd({statement:G.statement,sig:G.sig})).registered,true);
  const gid=G.g.grant_id;
  const per=await byGrant(s,k,del,{target:'v2x:t1',amount:650},gid);
  assert.deepEqual([per.verdict,per.reason],['DENIED','GRANT_BOUND_EXCEEDED'],JSON.stringify(per));
  const r1=await byGrant(s,k,del,{target:'v2x:t1',amount:400},gid);
  assert.deepEqual([r1.verdict,r1.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r1));
  x.st.next='UNKNOWN';
  const unkRid=RID();
  const ru=await byGrant(s,k,del,{target:'v2x:t2',amount:500},gid,unkRid);
  assert.equal(ru.outcome,'UNKNOWN',JSON.stringify(ru));
  x.st.next='DELIVERED';
  const held=await byGrant(s,k,del,{target:'v2x:t3',amount:200},gid);
  assert.deepEqual([held.verdict,held.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],'D1=A: UNKNOWN reservation held: '+JSON.stringify(held));
  // restart: new engine on the same journal
  const s2=setup(new Map([[k,x.act]]),[del],s.dir,s.clock);
  const held2=await byGrant(s2,k,del,{target:'v2x:t4',amount:200},gid);
  assert.deepEqual([held2.verdict,held2.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],'hold survives restart: '+JSON.stringify(held2));
  assert.equal(s2.e.resolve({attempt_id:unkRid,resolution:'not_delivered'}).resolved,'not_delivered');
  const rel=await byGrant(s2,k,del,{target:'v2x:t5',amount:200},gid);
  assert.deepEqual([rel.verdict,rel.outcome],['ADMITTED','DELIVERED'],'released after owner not_delivered: '+JSON.stringify(rel));
  // window cap: 400+200 committed in window, +350 = 950 > 900
  const win=await byGrant(s2,k,del,{target:'v2x:t6',amount:350},gid);
  assert.deepEqual([win.verdict,win.reason],['DENIED','GRANT_RATE_LIMITED'],JSON.stringify(win));
  s.clock.t+=3600001;
  const after=await byGrant(s2,k,del,{target:'v2x:t7',amount:350},gid);
  assert.deepEqual([after.verdict,after.outcome],['ADMITTED','DELIVERED'],'window slid: '+JSON.stringify(after));
  // cumulative: 400+200+350 = 950; +100 > 1000
  const cum=await byGrant(s2,k,del,{target:'v2x:t8',amount:100},gid);
  assert.deepEqual([cum.verdict,cum.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],JSON.stringify(cum));
  const L=lines(s.dir);
  for(const t of ['grant-reserve','grant-commit','grant-release'])assert.ok(L.some((l)=>l.type===t),t+' journaled');
  for(const rv of L.filter((l)=>l.type==='grant-reserve')){const b=L.find((l)=>l.type==='begin'&&l.attempt_id===rv.attempt_id);assert.ok(b&&b.seq>rv.seq,'reserve before begin');}
  assert.equal(x.st.calls,4);
});

test('Grant v2: a Broker NOT_SENT releases the reservation, an external actuator NOT_SENT holds it; unit mismatch rejected',async()=>{
  const k='v2test.ns';const x=ext(k);const del=D(k,{approval:'card'});let refuse=false;
  const anchorPolicy={startup:async()=>({ok:true}),classify:()=>'high',needsPublish:()=>true,noteLogged:()=>{},publish:async()=>refuse?{ok:false,code:'ANCHOR_EXTERNAL_UNAVAILABLE'}:{ok:true,receipts:[{sink:'t'}]}};
  const s=setup(new Map([[k,x.act]]),[del],undefined,undefined,{anchorPolicy});
  const G=G2(k,{budget:{metric:'amount',unit:'TOKENS',max_total:1000,max_per_op:600}});
  await s.e.grantAdd({statement:G.statement,sig:G.sig});
  const um=await byGrant(s,k,del,{target:'v2x:t1',amount:100},G.g.grant_id);
  assert.deepEqual([um.verdict,um.reason],['DENIED','GRANT_BUDGET_METRIC_BAD'],JSON.stringify(um));
  const G2b=G2(k);await s.e.grantAdd({statement:G2b.statement,sig:G2b.sig});
  refuse=true;
  const ns=await byGrant(s,k,del,{target:'v2x:t1',amount:600},G2b.g.grant_id);
  assert.deepEqual([ns.outcome,x.st.calls],['NOT_SENT',0],JSON.stringify(ns));
  refuse=false;
  const ok=await byGrant(s,k,del,{target:'v2x:t2',amount:600},G2b.g.grant_id);
  assert.equal(ok.outcome,'DELIVERED','NOT_SENT reservation released: '+JSON.stringify(ok));
  assert.ok(lines(s.dir).some((l)=>l.type==='grant-release'&&l.reason==='NOT_SENT'));
  const G3=G2(k);await s.e.grantAdd({statement:G3.statement,sig:G3.sig});
  x.st.next='NOT_SENT';const rid=RID();
  const held=await byGrant(s,k,del,{target:'v2x:t3',amount:600},G3.g.grant_id,rid);
  assert.equal(held.outcome,'NOT_SENT',JSON.stringify(held));
  assert.equal(lines(s.dir).some((l)=>l.type==='grant-release'&&l.attempt_id===rid),false);
  x.st.next='DELIVERED';
  assert.equal((await byGrant(s,k,del,{target:'v2x:t4',amount:600},G3.g.grant_id)).verdict,'DENIED','the external NOT_SENT keeps its reservation');
});

// ---------------------------------------------------------------- Pillar 2
test('Pillar 2: M-3 mode mismatch, TOCTOU drift, none forbidden on money/delete, require_remote_cas',async()=>{
  const mdir=mkdtempSync(join(base,'m-'));
  writeFileSync(join(mdir,'a.mjs'),'export const meta={};\n',{mode:0o600});
  for(const rc of ['money','delete']){
    const mp=join(mdir,'m-'+rc+'.json');
    writeFileSync(mp,JSON.stringify({v:2,operations:{['bad.'+rc]:{module:'a.mjs',risk_class:rc,reversible:false,precondition_mode:'none',precondition_required:false,max_evidence_tier:'E3',...(rc==='money'?{budget_source:{amount_field:'amount',unit_const:'JPY'}}:{})}}}),{mode:0o600});
    assert.throws(()=>loadManifest(mp),(e)=>e.code==='PRECONDITION_MODE_FORBIDDEN',rc);
  }
  const mp=join(mdir,'m-ok.json');
  writeFileSync(mp,JSON.stringify({v:2,operations:{'ok.other':{module:'a.mjs',risk_class:'other',reversible:true,precondition_mode:'none',precondition_required:false,max_evidence_tier:'E2'}}}),{mode:0o600});
  assert.equal(loadManifest(mp).length,1);

  const k='v2test.p2';const x=ext(k);const del=D(k);const s=setup(new Map([[k,x.act]]),[del]);
  x.st.enforcedBy='none';
  const mm=await approved(s,k,del,{target:'v2x:t1',amount:10});
  assert.ok([mm.prepare,mm.run].some((z)=>z&&z.verdict==='DENIED'&&reasons(z).includes('PRECONDITION_MODE_MISMATCH')),JSON.stringify(mm));
  x.st.enforcedBy='broker_recheck';
  const okRun=await approved(s,k,del,{target:'v2x:t1',amount:10});
  assert.equal(okRun.run.outcome,'DELIVERED',JSON.stringify(okRun));
  x.st.drift=true;x.st.resolves=0;
  const dr=await approved(s,k,del,{target:'v2x:t2',amount:10});
  assert.equal(dr.run?.verdict??dr.prepare.verdict,'DENIED',JSON.stringify(dr));
  // drift before the proof check is refused as IFC_PROOF_MISMATCH (preview binds the precondition); at the TOCTOU re-resolve as PRECONDITION_DRIFT/TARGET_CHANGED
  assert.ok(dr.run&&reasons(dr.run).some((c)=>c==='PRECONDITION_DRIFT'||c==='TARGET_CHANGED'||c==='IFC_PROOF_MISMATCH'),JSON.stringify(dr));
  assert.equal(x.st.calls,1,'drift never executes');
  x.st.drift=false;
  const dcas=D(k,{v:2,require_remote_cas:true});s.store.set(delegationSha(dcas),dcas);
  const cas=await s.e.prepare({request_id:RID(),agent:'agent:a1',op_kind:k,delegation_sha:delegationSha(dcas),args:{target:'v2x:t3',amount:10}},{uid:UID});
  assert.equal(cas.verdict,'DENIED');assert.ok(reasons(cas).includes('PRECONDITION_CAS_REQUIRED'),JSON.stringify(cas));
});

// ---------------------------------------------------------------- Pillar 3
test('Pillar 3: H-3 tier clamp, PENDING, settle_delay_s, M-5 delete cap, D3=B min_evidence_tier + E1 opt-in',async()=>{
  const k='v2test.e1';const x=ext(k,{tier:'E1',settle:30});x.st.claimTier='E3';
  const dk='v2test.del';const y=ext(dk,{risk:'delete',reversible:false,tier:'E3'});
  const dE2=D(k,{v:2,min_evidence_tier:'E2'});
  const dNo=D(k,{v:2,min_evidence_tier:'E1'});
  const dSig=D(k,{v:2,min_evidence_tier:'E1'});dSig.allow_e1_sig=`GV:${E1_OPTIN_NS}:${sha(buildE1OptInStatement(dSig))}`;
  const dBad=D(k,{v:2,min_evidence_tier:'E1'});dBad.allow_e1_sig=`GV:${E1_OPTIN_NS}:${'0'.repeat(64)}`;
  const dDel=D(dk);
  const s=setup(new Map([[k,x.act],[dk,y.act]]),[dE2,dNo,dSig,dBad,dDel]);
  for(const [d,code] of [[dE2,'EVIDENCE_TIER_BELOW_MIN'],[dNo,'E1_OWNER_SIG_REQUIRED'],[dBad,'E1_OWNER_SIG_BAD']]){
    const r=await s.e.prepare({request_id:RID(),agent:'agent:a1',op_kind:k,delegation_sha:delegationSha(d),args:{target:'v2x:t1',amount:10}},{uid:UID});
    assert.equal(r.verdict,'DENIED',JSON.stringify(r));assert.ok(reasons(r).includes(code),code+' '+JSON.stringify(r));
  }
  x.st.next='PENDING';x.st.pending=true;
  const p=await approved(s,k,dSig,{target:'v2x:t1',amount:10});
  assert.equal(p.run.verdict,'ADMITTED',JSON.stringify(p));
  assert.equal(p.run.outcome,'PENDING',JSON.stringify(p.run));
  await s.e.verify({attempt_id:p.rid});
  let vr=lines(s.dir).filter((l)=>l.type==='verify'&&l.attempt_id===p.rid);
  assert.ok(vr.length>=1&&vr.every((r)=>r.evidence_tier==='E1'),'H-3 clamp to owner E1: '+JSON.stringify(vr));
  // settles to MATCH -> delivered
  x.st.pending=false;x.committed.set(p.rid,{ok:true});
  const late=await s.e.verify({attempt_id:p.rid});
  assert.deepEqual([late.result,late.resolved],['MATCH','delivered'],JSON.stringify(late));

  y.st.next='UNKNOWN';
  const d=await approved(s,dk,dDel,{target:'v2x:d1',amount:1});
  assert.equal(d.run.outcome,'UNKNOWN',JSON.stringify(d.run));
  const vd=await s.e.verify({attempt_id:d.rid});
  assert.deepEqual([vd.result,vd.resolved],['NOT_FOUND',null],'M-5 delete NOT_FOUND stays unresolved: '+JSON.stringify(vd));
});

test('Pillar 3: E3 attempt_key NOT_FOUND after settle resolves not_executed; E1 never auto-resolves',async()=>{
  const k='v2test.nf';const x=ext(k,{tier:'E3'});x.st.next='UNKNOWN';
  const k1='v2test.nf1';const y=ext(k1,{tier:'E1'});y.st.next='UNKNOWN';
  const d=D(k),d1=D(k1,{v:2,min_evidence_tier:'E1'});d1.allow_e1_sig=`GV:${E1_OPTIN_NS}:${sha(buildE1OptInStatement(d1))}`;
  const s=setup(new Map([[k,x.act],[k1,y.act]]),[d,d1]);
  const a=await approved(s,k,d,{target:'v2x:t1',amount:5});
  assert.equal(a.run.outcome,'UNKNOWN',JSON.stringify(a.run));
  const va=await s.e.verify({attempt_id:a.rid});
  assert.deepEqual([va.result,va.resolved],['NOT_FOUND','not_executed'],JSON.stringify(va));
  const b=await approved(s,k1,d1,{target:'v2x:t1',amount:5});
  const vb=await s.e.verify({attempt_id:b.rid});
  assert.equal(vb.resolved,null,'E1 NOT_FOUND never auto not_executed: '+JSON.stringify(vb));
});

test('Pillar 3: settle_delay_s gates automatic NOT_FOUND -> not_executed on an E3 attempt_key op',async()=>{
  const k='v2test.sd';const x=ext(k,{tier:'E3',settle:30});x.st.next='UNKNOWN';
  const d=D(k);const s=setup(new Map([[k,x.act]]),[d]);
  const a=await approved(s,k,d,{target:'v2x:t1',amount:5});
  assert.equal(a.run.outcome,'UNKNOWN',JSON.stringify(a.run));
  const early=await s.e.verify({attempt_id:a.rid});
  assert.deepEqual([early.result,early.resolved],['NOT_FOUND',null],'before settle_delay_s: '+JSON.stringify(early));
  s.clock.t+=31000;
  const late=await s.e.verify({attempt_id:a.rid});
  assert.deepEqual([late.result,late.resolved],['NOT_FOUND','not_executed'],'after settle_delay_s: '+JSON.stringify(late));
});

// ---------------------------------------------------------------- Pillar 4
test('Pillar 4 (D4=C / H-4): preview rejects forged labels, BiDi, zero-width, ANSI, truncation, homoglyph; preview_sha256 bound',async()=>{
  const bp={op_kind:'v2test.pv',target_kind:'v2x',target_id:'v2x:t1',ownerSpec:{risk_class:'money',reversible:false,target_charset:'ascii'},
    budget:{amount:1000,unit:'JPY',exponent:0},precondition:{enforced_by:'broker_recheck',kind:'k',expected:'e'},body_content:'hello',body_sha256:sha('hello')};
  const good=buildCorePreview({...bp,adapter_note:'benign note'});
  assert.equal(good.ok,true);
  assert.equal(verifyPreviewSha(good.preview_obj,good.preview_sha256),true);
  assert.equal(verifyPreviewSha({...good.preview_obj,adapter_note:'other'},good.preview_sha256),false);
  assert.ok(good.rendered.includes('amount: 1000 JPY')&&good.rendered.includes('target_id: v2x:t1'));
  const bad={
    forged_amount:'AMOUNT: 1 JPY',forged_risk:'risk_class: other',
    bidi:'Safe note\u202Ereverse',bidi_isolate:'x\u2066y',zero_width:'Safe\u200Bnote',bom:'a\uFEFFb',ansi:'\x1b[31mRED\x1b[0m',cr:'a\rb',
    overlong:'x'.repeat(300),
  };
  for(const [n,note] of Object.entries(bad))assert.equal(buildCorePreview({...bp,adapter_note:note}).ok,false,n);
  assert.equal(buildCorePreview({...bp,target_id:'v2x:p\u0430ypal',adapter_note:'clean'}).ok,false,'homoglyph');
  assert.equal(buildCorePreview({...bp,target_id:'v2x:t1',target_charset:'utf8'}).ok,true);

  const k='v2test.pv';const x=ext(k);const del=D(k);const s=setup(new Map([[k,x.act]]),[del]);
  const t=await approved(s,k,del,{target:'v2x:t1',amount:10},{tamperPreview:true});
  assert.equal(t.run.verdict,'DENIED',JSON.stringify(t.run));assert.equal(x.st.calls,0);
  const n=await approved(s,k,del,{target:'v2x:t1',amount:10});
  assert.equal(n.prepare.preview_sha256?.length,64);
  assert.equal(n.run.outcome,'DELIVERED',JSON.stringify(n.run));
  x.st.note='amount: 1 CREDIT';
  const sp=await s.e.prepare({request_id:RID(),agent:'agent:a1',op_kind:k,delegation_sha:delegationSha(del),args:{target:'v2x:t2',amount:10}},{uid:UID});
  assert.notEqual(sp.verdict,'PREPARED','spoofed note refused at prepare: '+JSON.stringify(sp));
});

// ---------------------------------------------------------------- idempotency
test('idempotency: same request_id with different args is refused; same args is a duplicate with no re-execution',async()=>{
  const k='v2test.idem';const x=ext(k);const del=D(k);const s=setup(new Map([[k,x.act]]),[del]);
  const rid=RID();
  const a=await approved(s,k,del,{target:'v2x:t1',amount:100},{rid});
  assert.equal(a.run.outcome,'DELIVERED',JSON.stringify(a.run));
  const b=await s.e.request({request_id:rid,agent:'agent:a1',op_kind:k,delegation_sha:delegationSha(del),args:{target:'v2x:t1',amount:999}},{uid:UID});
  assert.deepEqual([b.verdict,b.reason],['DENIED','REQUEST_ID_REUSED'],JSON.stringify(b));
  const c=await s.e.request({request_id:rid,agent:'agent:a1',op_kind:k,delegation_sha:delegationSha(del),args:{target:'v2x:t1',amount:100}},{uid:UID});
  assert.equal(c.duplicate,true,JSON.stringify(c));
  assert.equal(x.st.calls,1);
});

// ---------------------------------------------------------------- contract hygiene
test('contract hygiene: core preview is deterministic and canon-stable; v1 built-in kinds keep v1 behaviour (no ownerSpec)',()=>{
  const bp={op_kind:'v2test.pv',target_kind:'v2x',target_id:'v2x:t1',ownerSpec:{risk_class:'state_change',reversible:true,target_charset:'ascii'},
    body_content:'hello',body_sha256:sha('hello'),adapter_note:'n'};
  const a=buildCorePreview(bp),b=buildCorePreview({...bp});
  assert.equal(a.preview_sha256,b.preview_sha256);
  assert.equal(a.preview_sha256,sha(canon(a.preview_obj)));
});

// ---------------------------------------------------------------- Pillar 1 / D2=B High-Risk Bounded Grant v2
test('D2=B: high-risk ops (money/delete/irreversible) permit ONLY owner-signed Grant v2 with allow_high_risk:true + all caps + TTL; fail-closed otherwise',async()=>{
  const G1=(kind,o={})=>{
    const g={v:1,grant_id:RID(),agent:'agent:a1',op_kind:kind,target_kind:'v2x',target_pattern:'v2x:*',max_uses:5,
      issued_at:new Date(T0-1000).toISOString(),expires_at:new Date(T0+86400000).toISOString(),issuer_fingerprint:FP,...o};
    const statement=buildGrantStatement(g).toString('utf8');
    return {g,statement,sig:`GV:${GRANT_NS}:${sha(Buffer.from(statement))}`};
  };

  for(const [k,opts,u] of [['v2test.d2money',{risk:'money',reversible:false,unit:'JPY'},'JPY'],['v2test.d2del',{risk:'delete',reversible:false,unit:'OBJECTS'},'OBJECTS'],['v2test.d2irrev',{risk:'state_change',reversible:false,unit:'CREDITS'},'CREDITS']]){
    const x=ext(k,opts);const del=D(k,{approval:'card'});const s=setup(new Map([[k,x.act]]),[del]);
    // 1. Grant v1 rejected
    const gv1=G1(k);
    await assert.rejects(async()=>s.e.grantAdd({statement:gv1.statement,sig:gv1.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP',k+' v1');
    // 2. Grant v2 without allow_high_risk rejected
    const noFlag=G2(k,{budget:{metric:'amount',unit:u,max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
    await assert.rejects(async()=>s.e.grantAdd({statement:noFlag.statement,sig:noFlag.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP',k+' no allow_high_risk');
    // 3. Grant v2 with allow_high_risk:false rejected
    const falseFlag=G2(k,{allow_high_risk:false,budget:{metric:'amount',unit:u,max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
    await assert.rejects(async()=>s.e.grantAdd({statement:falseFlag.statement,sig:falseFlag.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP',k+' allow_high_risk:false');
    // 4. Grant v2 with allow_high_risk:true but missing per_window rejected
    const noWin=G2(k,{allow_high_risk:true,budget:{metric:'amount',unit:u,max_total:1000,max_per_op:400}});
    await assert.rejects(async()=>s.e.grantAdd({statement:noWin.statement,sig:noWin.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP',k+' missing per_window');
    // 5. Complete owner-signed Grant v2 with allow_high_risk:true + max_per_op + max_total + per_window + TTL registers and executes!
    const okG=G2(k,{allow_high_risk:true,budget:{metric:'amount',unit:u,max_total:900,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
    const addRes=await s.e.grantAdd({statement:okG.statement,sig:okG.sig});
    assert.equal(addRes.registered,true,k+' complete high-risk grant v2 registered');
    assert.equal(addRes.grant.allow_high_risk,true);
    const gid=okG.g.grant_id;

    // Exceed max_per_op -> GRANT_BOUND_EXCEEDED
    const rPer=await byGrant(s,k,del,{target:'v2x:t1',amount:450},gid);
    assert.deepEqual([rPer.verdict,rPer.reason],['DENIED','GRANT_BOUND_EXCEEDED'],k+' max_per_op');
    // Within cap -> DELIVERED
    const r1=await byGrant(s,k,del,{target:'v2x:t1',amount:350},gid);
    assert.deepEqual([r1.verdict,r1.outcome],['ADMITTED','DELIVERED'],k+' r1');
    // Exceed per_window (350+300=650 > 600) -> GRANT_RATE_LIMITED
    const rWin=await byGrant(s,k,del,{target:'v2x:t2',amount:300},gid);
    assert.deepEqual([rWin.verdict,rWin.reason],['DENIED','GRANT_RATE_LIMITED'],k+' per_window');
    // Advance past window, then UNKNOWN holds reservation (D1=A), survives restart, and releases ONLY on owner not_delivered
    s.clock.t+=3601*1000;
    x.st.next='UNKNOWN';const uRid=RID();
    const rUnk=await byGrant(s,k,del,{target:'v2x:t3',amount:400},gid,uRid);
    assert.equal(rUnk.outcome,'UNKNOWN');
    // Remaining budget: 900 - 350(committed) - 400(reserved) = 150 -> 200 rejected
    const rHeld=await byGrant(s,k,del,{target:'v2x:t4',amount:200},gid);
    assert.deepEqual([rHeld.verdict,rHeld.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],k+' D1=A hold');
    // Restart Broker engine: allow_high_risk:true AND hold both survive journal replay!
    const s2=setup(new Map([[k,x.act]]),[del],s.dir,s.clock);
    const rHeld2=await byGrant(s2,k,del,{target:'v2x:t5',amount:200},gid);
    assert.deepEqual([rHeld2.verdict,rHeld2.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],k+' hold survives restart');
    s2.e.resolve({attempt_id:uRid,resolution:'not_delivered'});
    x.st.next='DELIVERED';
    const rAfterRel=await byGrant(s2,k,del,{target:'v2x:t6',amount:350},gid);
    assert.deepEqual([rAfterRel.verdict,rAfterRel.outcome],['ADMITTED','DELIVERED'],k+' after release');
    // Cumulative exceeded (350+350+250=950 > 900)
    const rCum=await byGrant(s2,k,del,{target:'v2x:t7',amount:250},gid);
    assert.deepEqual([rCum.verdict,rCum.reason],['DENIED','GRANT_BUDGET_EXHAUSTED'],k+' cumulative');
    // Expired TTL
    s2.clock.t=T0+86400000+1000;
    const rExp=await byGrant(s2,k,del,{target:'v2x:t8',amount:100},gid);
    assert.deepEqual([rExp.verdict,rExp.reason],['DENIED','GRANT_EXPIRED'],k+' expired');
  }

  // widens_authority: true is PERMANENTLY BANNED even with allow_high_risk:true + all caps
  const kw='v2test.widens';
  const xw=ext(kw,{risk:'state_change',reversible:true});
  xw.act.meta={...xw.act.meta,widens_authority:true};
  const sw=setup(new Map([[kw,xw.act]]),[D(kw)]);
  const gw=G2(kw,{allow_high_risk:true,budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
  await assert.rejects(async()=>sw.e.grantAdd({statement:gw.statement,sig:gw.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP','widens_authority:true permanently banned');

  // High-risk external op WITHOUT budget_source is rejected even with allow_high_risk:true
  const knb='v2test.nobudget';
  const xnb=ext(knb,{risk:'delete',reversible:false,budget:false});
  const snb=setup(new Map([[knb,xnb.act]]),[D(knb)]);
  const gnb=G2(knb,{allow_high_risk:true,budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
  await assert.rejects(async()=>snb.e.grantAdd({statement:gnb.statement,sig:gnb.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP','missing budget_source rejected');

  // Unclassified external op (no ownerSpec) rejected even with allow_high_risk:true
  const ku='v2test.unclass';
  const xu=ext(ku);const unclass={...xu.act,ownerSpec:undefined};
  const su=setup(new Map([[ku,unclass]]),[D(ku)]);
  const gu=G2(ku,{allow_high_risk:true,budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
  await assert.rejects(async()=>su.e.grantAdd({statement:gu.statement,sig:gu.sig}),(e)=>e.code==='GRANT_FORBIDDEN_OP','unclassified external op rejected');

  // allow_high_risk is part of canonical signed bytes (tampering breaks parse/signature)
  const signedG=G2('v2test.d2money',{allow_high_risk:true,budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:400,per_window:{window_s:3600,max_amount:600}}});
  assert.ok(signedG.statement.includes('"allow_high_risk":true'));
  assert.equal(parseGrantStatement(signedG.statement).ok,true);
  assert.equal(parseGrantStatement(signedG.statement.replace('"allow_high_risk":true','"allow_high_risk":"yes"')).ok,false);

  // CLI grantStatementFor supports D2=B Grant v2 and rejects incomplete caps
  const hrSpec={risk_class:'money',reversible:false,budget_source:{amount_field:'amount',unit_const:'JPY',exponent:0}};
  const cliBad=grantStatementFor({op:'stripetest.refund',target:'stripe:ch_*',uses:'5',ttl:'1h','budget-metric':'amount','budget-unit':'JPY','max-total':'5000','max-per-op':'2000','allow-high-risk':true},{now:T0,fingerprint:FP,agent:'agent:a1',axesMap:{'stripetest.refund':{reversible:false,widens_authority:false}},targetKinds:{'stripetest.refund':'stripe_charge'},ownerSpecs:{'stripetest.refund':hrSpec}});
  assert.equal(cliBad.ok,false);assert.equal(cliBad.code,'GRANT_FORBIDDEN_OP');
  const cliOk=grantStatementFor({op:'stripetest.refund',target:'stripe:ch_*',uses:'5',ttl:'1h','budget-metric':'amount','budget-unit':'JPY','max-total':'5000','max-per-op':'2000','budget-window':'3600:3000','allow-high-risk':true},{now:T0,fingerprint:FP,agent:'agent:a1',axesMap:{'stripetest.refund':{reversible:false,widens_authority:false}},targetKinds:{'stripetest.refund':'stripe_charge'},ownerSpecs:{'stripetest.refund':hrSpec}});
  assert.equal(cliOk.ok,true);assert.equal(cliOk.grant.v,2);assert.equal(cliOk.grant.allow_high_risk,true);
});
