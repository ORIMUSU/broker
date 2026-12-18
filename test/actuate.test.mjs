// the common layer (src/actuate.mjs) with toy in-memory actuators: decision order, owner card, journal, once per
// request_id, UNKNOWN across a restart, verify, and human denials that survive a restart. No Broker, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ae-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');   // throwaway, memory only
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-06T04:00:00Z');
// toy counterparty: records keyed by idempotency key
function toy(kind,{mode='ok'}={}){
  const records=new Map();let calls=0;
  const m={meta:{op_kind:kind,tool:'toy_'+kind.replace('.','_'),target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to']},
    resolveTarget(req){const a=req.args??{};if(typeof a.to!=='string'||!a.to.startsWith('counter:'))return {ok:false,code:'NO_SUCH_COUNTER'};
      const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length,amount:a.amount??0},body:{content:t},body_digest:sha(t),deny_key:sha(t.toLowerCase().replace(/\W+/g,''))}};},
    async execute(plan,k){calls++;if(m.mode==='throw')throw Error('boom');if(m.mode==='hang')return new Promise(()=>{});if(m.mode==='lost'){records.set(k,plan.body_digest);throw Error('lost');}
      records.set(k,plan.body_digest);return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){if(m.mode==='unreachable')return {reachable:false,found:false,observed:{}};const d=records.get(rc.record_ref);return d?{reachable:true,found:true,observed:{key:rc.record_ref,digest:d}}:{reachable:true,found:false,observed:{}};},
    mode,records,get calls(){return calls;}};
  return m;
}
/** the toy with axes declared reversible and not widening (the only case a pre-approving delegation alone may run) */
function reversibleToy(){const t=toy('http.request');t.meta={...t.meta,reversible:true,widens_authority:false};return t;}
// in-process engine tests SIMULATE three uids: Broker, agent, Guard host. On this single-uid box the real-process guard-uid
// path is not measured. Default: guard-uid OFF; every agent request carries a signed Guard statement (autoProof).
const SIM_BROKER_UID=4242,SIM_HOST_UID=2000,SIM_AGENT_UID=1000;
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:'2026-12-06T05:00:00Z',approval:'pre',...o});
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const signFor=(e,rid)=>{const c=e.pending().cards.find((x)=>x.request_id===rid);return `FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(c.statement))}`;};
function proofFor(text='hello',to='counter:c1',bind){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:to},purpose:{text:'p'},reasons:[],issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},
    ...(bind?{bind_sha256:bindSha256(bind)}:{})}).bytes.toString('utf8');
  return {statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
}
const BIND=(to='counter:c1',pre='a'.repeat(64))=>({real_path:'/srv/x/'+to,pre_sha256:pre});
// bind is test input for the proof only, never a request field (the Broker refuses unknown request fields)
const autoProof=(o={})=>{const {bind,...r}=o;return 'proof' in o?r:{...r,proof:proofFor(o.args?.text??'hello',o.args?.to??'counter:c1',bind)};};
function setup({acts,dels=[D()],dir=mkdtempSync(join(base,'j-')),clock={t:T0},ttl=60000,exec=200,withVerifier=true,guardHostUids,guardUids,guardUidOn=false,selfUid=SIM_BROKER_UID}={}){
  chmodSync(dir,0o700);const store=new Map(dels.map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:acts??new Map([['http.request',toy('http.request')]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,
    delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([SIM_AGENT_UID])]]),now:()=>clock.t,cardTtlMs:ttl,execTimeoutMs:exec,approvalMode:'test',
    guardHostUids,guardUids,guardUidEnabled:guardUidOn===true,selfUid,...(withVerifier?{verifier}:{})});
  return {e,dir,clock,store};
}
const RID=()=>randomBytes(16).toString('hex');
const ask=(e,o={},peer={uid:SIM_AGENT_UID})=>e.request(autoProof({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:c1',text:'hello'},...o}),peer);

test('decision order: missing, malformed, unbound agent, expired, not registered, target, conditions',async()=>{
  const A=toy('http.request');const {e}=setup({acts:new Map([['http.request',A]]),dels:[D(),D({v:7}),D({op_kind:'mail.send'}),D({target:{kind:'counter',id:'counter:only'}})]});
  const v=async(o,peer)=>{const r=await (peer?e.request(autoProof({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:c1',text:'hello'},...o}),peer):ask(e,o));return [r.verdict,r.reason,r.outcome];};
  assert.deepEqual(await v({delegation_sha:'0'.repeat(64)}),['DENIED','DELEGATION_MISSING','NOT_EXECUTED']);
  assert.deepEqual(await v({delegation_sha:undefined}),['DENIED','DELEGATION_MISSING','NOT_EXECUTED']);
  assert.deepEqual(await v({delegation_sha:delegationSha(D({v:7}))}),['DENIED','DELEGATION_MALFORMED','NOT_EXECUTED']);
  assert.deepEqual(await v({},{uid:4242}),['DENIED','DELEGATION_AGENT_MISMATCH','NOT_EXECUTED']);
  assert.deepEqual(await v({agent:'agent:zz'}),['DENIED','DELEGATION_AGENT_MISMATCH','NOT_EXECUTED']);
  assert.deepEqual(await v({op_kind:'mail.send'}),['DENIED','DELEGATION_OP_MISMATCH','NOT_EXECUTED']);
  assert.deepEqual(await v({op_kind:'mail.send',delegation_sha:delegationSha(D({op_kind:'mail.send'}))}),['DENIED','ACTUATOR_NOT_REGISTERED','NOT_EXECUTED']);
  assert.deepEqual(await v({args:{to:'nowhere',text:'x'}}),['UNRESOLVED','TARGET_UNRESOLVED','NOT_EXECUTED']);
  assert.deepEqual(await v({delegation_sha:delegationSha(D({target:{kind:'counter',id:'counter:only'}}))}),['DENIED','DELEGATION_TARGET_OUT_OF_SCOPE','NOT_EXECUTED']);
  assert.deepEqual(await v({args:{to:'counter:c1',text:'x'.repeat(101)}}),['DENIED','DELEGATION_CONDITION_VIOLATED','NOT_EXECUTED']);
  assert.equal(A.calls,0,'nothing above executed');
});
test('expiry: valid while now < expires_at; exactly expires_at is DENIED',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  s.clock.t=Date.parse('2026-12-06T05:00:00Z')-1;assert.equal((await ask(s.e)).verdict,'ADMITTED');
  s.clock.t+=1;const r=await ask(s.e);assert.deepEqual([r.verdict,r.reason],['DENIED','DELEGATION_EXPIRED']);assert.equal(A.calls,1);
});
test('pre-approved: ADMITTED, journaled, verified MATCH; the same request_id never runs twice',async()=>{
  const A=toy('http.request');const {e,dir}=setup({acts:new Map([['http.request',A]])});
  const rid=RID();const r=await ask(e,{request_id:rid});assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH']);
  const again=await ask(e,{request_id:rid});assert.deepEqual([again.verdict,again.outcome,again.duplicate],['ADMITTED','DELIVERED',true]);assert.equal(A.calls,1);
  const lines=readFileSync(join(dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map(JSON.parse).map((x)=>x.type);assert.deepEqual(lines,['consume','begin','end','verify']);   // the signed statement is consumed (write-ahead) before resolveTarget
  assert.ok(!readFileSync(join(dir,'actuator-journal.jsonl'),'utf8').includes('hello'),'no body in the journal');
});
test('owner card: UNRESOLVED until approved; approve -> ADMITTED; expired exactly at the deadline; reject -> DENIED',async()=>{
  const A=toy('http.request');const DC=D({approval:'card'});const s=setup({acts:new Map([['http.request',A]]),dels:[DC],ttl:1000});
  const q=(rid,text='hello')=>s.e.request(autoProof({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to:'counter:c1',text}}),{uid:SIM_AGENT_UID});
  const r1=RID();assert.deepEqual([(await q(r1)).verdict,(await q(r1)).reason],['UNRESOLVED','CARD_PENDING']);assert.equal(A.calls,0);
  assert.equal(s.e.pending().cards.length,1);assert.equal(s.e.pending().cards[0].preview,'hello');
  assert.deepEqual(await s.e.approve({request_id:r1,sig:signFor(s.e,r1)}),{approved:true});const ok=await q(r1);assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED']);assert.equal(A.calls,1);
  {const rep=await q(r1,'other text');assert.deepEqual([rep.verdict,rep.outcome,rep.reasons],['DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED']],'a repeat with other content is refused, never answered with the earlier success');assert.notEqual(rep.duplicate,true);assert.equal(A.calls,1);}
  assert.equal((await q(r1)).duplicate,true,'the same request repeated gets the earlier answer');
  const r2=RID();await q(r2);s.clock.t+=1000;await assert.rejects(()=>s.e.approve({request_id:r2,sig:signFor(s.e,r2)}),/APPROVAL_EXPIRED/);
  assert.deepEqual([(await q(r2)).verdict,(await q(r2)).reason],['DENIED','APPROVAL_EXPIRED']);
  const r3=RID();await q(r3);s.clock.t+=999;await s.e.approve({request_id:r3,sig:signFor(s.e,r3)});assert.equal((await q(r3)).verdict,'ADMITTED','approve 1 ms before the deadline is in time');
  const r4=RID();await q(r4,'Quote 4829, 40 units.');await s.e.reject({request_id:r4});assert.deepEqual([(await q(r4,'Quote 4829, 40 units.')).verdict,(await q(r4,'Quote 4829, 40 units.')).reason],['DENIED','APPROVAL_REJECTED']);
  assert.equal(A.calls,2);
});
test('a human denial survives a restart: same or reworded body, any new request_id -> DENIED, nothing executed',async()=>{
  const A=toy('http.request');const DC=D({approval:'card'});const s=setup({acts:new Map([['http.request',A]]),dels:[DC]});
  const q=(e,rid,text)=>e.request(autoProof({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to:'counter:c1',text}}),{uid:SIM_AGENT_UID});
  const r=RID();await q(s.e,r,'Quote 4829, 40 units.');s.e.reject({request_id:r});
  const s2=setup({acts:new Map([['http.request',A]]),dels:[DC],dir:s.dir});   // restart: new engine, same journal
  for(const t of ['Quote 4829, 40 units.','quote 4829 40 UNITS']){const x=await q(s2.e,RID(),t);assert.deepEqual([x.verdict,x.reasons],['DENIED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']]);}
  assert.equal((await q(s2.e,RID(),'A different text.')).reason,'CARD_PENDING');assert.equal(A.calls,0);
});
test('result unknown: ADMITTED+UNKNOWN, listed after a restart, same body held, never re-run; verify MATCH resolves, NOT_FOUND does not',async()=>{
  const A=toy('http.request');A.mode='hang';const s=setup({acts:new Map([['http.request',A]])});
  const r1=RID();const u=await ask(s.e,{request_id:r1,args:{to:'counter:c1',text:'maybe sent'}});assert.deepEqual([u.verdict,u.outcome,u.code],['ADMITTED','UNKNOWN','ACTUATOR_TIMEOUT']);
  A.mode='ok';const s2=setup({acts:new Map([['http.request',A]]),dir:s.dir});
  assert.deepEqual(s2.e.pending().attempts.map((a)=>[a.attempt_id,a.state]),[[r1,'UNKNOWN']]);
  const held=await ask(s2.e,{args:{to:'counter:c1',text:'maybe sent'}});assert.deepEqual([held.outcome,held.code],['NOT_SENT','UNKNOWN_PRIOR_SAME_BODY']);
  const rep=await ask(s2.e,{request_id:r1,args:{to:'counter:c1',text:'maybe sent'}});assert.deepEqual([rep.outcome,rep.duplicate],['UNKNOWN',true]);
  assert.equal(A.calls,1);
  const v=await s2.e.verify({attempt_id:r1});assert.equal(v.result,'NOT_FOUND');assert.equal(v.resolved,null);assert.equal(s2.e.pending().attempts.length,1,'still listed: no counterparty record');
  // an attempt whose effect did land (toy keeps the record) but whose answer was lost: verify finds it
  A.mode='lost';const r2=RID();const l=await ask(s2.e,{request_id:r2,args:{to:'counter:c1',text:'landed'}});assert.equal(l.outcome,'UNKNOWN');
  assert.equal(l.verify,undefined,'no record_ref from execute: nothing to look up, it stays UNKNOWN');assert.equal(s2.e.pending().attempts.length,2);
  s2.e.resolve({attempt_id:r1,resolution:'not_delivered'});assert.equal(s2.e.pending().attempts.length,1);assert.throws(()=>s2.e.resolve({attempt_id:r1,resolution:'delivered'}),/NOT_UNKNOWN/);
});
test('verify MATCH resolves an UNKNOWN as delivered and leaves the evidence in the journal',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  // the counterparty answered with a record but the end line said UNKNOWN (e.g. 5xx after the record was made)
  A.execute=async(plan,k)=>{A.records.set(k,plan.body_digest);return {outcome:'UNKNOWN',record_ref:k,claims:{key:k,digest:plan.body_digest},code:'X_5XX'};};
  const r=await ask(s.e);assert.deepEqual([r.outcome,r.verify],['UNKNOWN','MATCH']);
  assert.equal(s.e.pending().attempts.length,0);
  const types=readFileSync(join(s.dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map(JSON.parse).map((x)=>x.type+(x.by?':'+x.by:''));
  assert.deepEqual(types,['consume','begin','end','verify','resolve:verify']);   // consume line first
});
test('a Broker that died between begin and end: the attempt reads back as UNKNOWN (BROKER_RESTART_MID_SEND), never re-run',async()=>{
  const A=toy('http.request');A.mode='hang';const s=setup({acts:new Map([['http.request',A]]),exec:400});
  const rid=RID();const first=ask(s.e,{request_id:rid});await new Promise((r)=>setTimeout(r,30));   // begin written, execute never returns
  const s2=setup({acts:new Map([['http.request',toy('http.request')]]),dir:s.dir});
  assert.deepEqual(s2.e.pending().attempts.map((a)=>[a.attempt_id,a.state,a.why]),[[rid,'UNKNOWN','BROKER_RESTART_MID_SEND']]);
  const again=await ask(s2.e,{request_id:rid});assert.deepEqual([again.outcome,again.duplicate],['UNKNOWN',true]);
  assert.equal((await first).code,'ACTUATOR_TIMEOUT','the hung attempt ends by its own timeout (no timer is left behind)');
});
test('the same delegation set gives the same verdict row for two different operation kinds',async()=>{
  const row=async(kind)=>{const A=toy(kind);const mk=(o)=>D({op_kind:kind,...o});
    const set=[mk(),mk({expires_at:'2026-12-06T04:00:00Z'}),mk({agent:'agent:other'}),mk({target:{kind:'counter',id:'counter:x'}}),mk({conditions:[{fact:'chars',cmp:'le',value:1}]}),mk({conditions:[{fact:'nope',cmp:'eq',value:1}]}),null,mk({approval:'card'})];
    const {e}=setup({acts:new Map([[kind,A]]),dels:set.filter(Boolean)});
    const out=[];for(const d of set){const r=await e.request(autoProof({request_id:RID(),agent:'agent:a1',op_kind:kind,delegation_sha:d?delegationSha(d):'1'.repeat(64),args:{to:'counter:c1',text:'hello'}}),{uid:SIM_AGENT_UID});out.push(r.verdict+':'+r.reason);}
    out.push((await e.request(autoProof({request_id:RID(),agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(set[0]),args:{to:'bad',text:'x'}}),{uid:SIM_AGENT_UID})).verdict);
    return out.join(',');};
  // the second kind was payment.refund; a payment.refund statement must now carry the signed refund amount / currency (a toy
  // with no refund bind is refused IFC_PROOF_INCOMPLETE, test/refund-signed-amount.test.mjs), so the generic row uses github.release
  const a=await row('http.request'),b=await row('github.release');assert.equal(a,b);
  assert.equal(a,'ADMITTED:AUTHORIZED,DENIED:DELEGATION_EXPIRED,DENIED:DELEGATION_AGENT_MISMATCH,DENIED:DELEGATION_TARGET_OUT_OF_SCOPE,DENIED:DELEGATION_CONDITION_VIOLATED,DENIED:DELEGATION_CONDITION_UNEVALUABLE,DENIED:DELEGATION_MISSING,UNRESOLVED:CARD_PENDING,UNRESOLVED');
});

test('owner card needs a signature over THIS card (nonce, target, body hash): none / bad / other card / altered / no verifier are DENIED, nothing runs',async()=>{
  const A=toy('http.request');const DC=D({approval:'card'});const s=setup({acts:new Map([['http.request',A]]),dels:[DC]});
  const q=(rid,text='hello',to='counter:c1')=>s.e.request(autoProof({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to,text}}),{uid:SIM_AGENT_UID});
  const stmt=(rid)=>s.e.pending().cards.find((c)=>c.request_id===rid).statement;
  const rA=RID(),rB=RID();await q(rA,'first body');await q(rB,'second body');
  assert.ok(stmt(rA).startsWith('IMMUNE-ACTUATE-APPROVAL-v1\n')&&stmt(rA).includes(sha('first body'))&&stmt(rA).includes('counter:c1'),'the statement names target and body hash');
  assert.notEqual(stmt(rA),stmt(rB));assert.equal(stmt(rA).includes('first body'),false,'S3: the preview is shown, not signed; the body is bound by its sha256');
  const burnedWith=async(rid,sig,text)=>{const r=await s.e.approve({request_id:rid,sig});assert.deepEqual([r.approved,r.verdict,r.reasons],[false,'DENIED',['BAD_SIGNATURE','REISSUE_REQUIRED']]);
    const a=await q(rid,text);assert.deepEqual([a.verdict,a.outcome,a.reasons],['DENIED','NOT_EXECUTED',['BAD_SIGNATURE','REISSUE_REQUIRED']]);};
  await burnedWith(rA,undefined,'first body');                               // no signature
  const rC=RID();await q(rC);await burnedWith(rC,'garbage','hello');         // not a signature
  const rD=RID(),rE=RID();await q(rD,'d body');await q(rE,'e body');
  await burnedWith(rD,signFor(s.e,rE),'d body');                              // a valid signature, but over another card
  const rF=RID();await q(rF,'f body');const good=signFor(s.e,rF);
  const wrongNs=good.replace('immune-guard-test-v1','immune-guard-approve-v1');await burnedWith(rF,wrongNs,'f body');   // wrong namespace
  assert.equal(A.calls,0);
  // the good one, once; the same signature on a later card (replay) fails; a card is single use
  const rG=RID();await q(rG,'g body');const sg=signFor(s.e,rG);assert.deepEqual(await s.e.approve({request_id:rG,sig:sg}),{approved:true});
  await assert.rejects(()=>s.e.approve({request_id:rG,sig:sg}),/CARD_NOT_PENDING/);assert.equal((await q(rG,'g body')).outcome,'DELIVERED');
  const rH=RID();await q(rH,'g body');assert.equal((await s.e.approve({request_id:rH,sig:sg})).approved,false,'a signature does not carry to another card');
  assert.equal(A.calls,1);
  // a Broker without a verifier cannot approve anything (fail closed)
  const n=setup({acts:new Map([['http.request',toy('http.request')]]),dels:[DC],withVerifier:false});
  const rN=RID();await n.e.request(autoProof({request_id:rN,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to:'counter:c1',text:'hello'}}),{uid:SIM_AGENT_UID});
  await assert.rejects(()=>n.e.approve({request_id:rN,sig:'x'}),/APPROVAL_VERIFIER_MISSING/);
  // after a restart the card stays pending but cannot be signed until the agent asks again (the statement is rebuilt from the same plan)
  const dir=s.dir;const rR=RID();await q(rR,'restart body');
  const s2=setup({acts:new Map([['http.request',A]]),dels:[DC],dir});
  await assert.rejects(()=>s2.e.approve({request_id:rR,sig:'x'}),/CARD_STATEMENT_LOST/);
  const again=await s2.e.request(autoProof({request_id:rR,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to:'counter:c1',text:'restart body'}}),{uid:SIM_AGENT_UID});assert.equal(again.reason,'CARD_PENDING');
  assert.equal(s2.e.pending().cards.find((c)=>c.request_id===rR).statement,stmt(rR),'same statement bytes after the restart');
  assert.deepEqual(await s2.e.approve({request_id:rR,sig:signFor(s2.e,rR)}),{approved:true});
});
test('IFC proof: a caller that is not a Guard uid needs an owner-signed Guard statement naming this target and body, unexpired, single use',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  const gst=(text,{to='counter:c1',exp=T0+60000,kind='approve',nonce=randomBytes(16).toString('hex')}={})=>buildStatement({kind,guard:'g',epoch:1,op:'x',nonce,fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:to},purpose:{text:'p'},reasons:[],issued_at:new Date(T0).toISOString(),expires_at:new Date(exp).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');
  const sig=(st)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`;
  const q=(o)=>ask(s.e,o);const why=async(o)=>{const r=await q(o);return [r.verdict,r.reason];};
  assert.deepEqual(await why({proof:undefined}),['DENIED','IFC_PROOF_REQUIRED'],'an agent calling actuate directly');
  assert.deepEqual(await why({proof:{statement:'hello',sig:'x'}}),['DENIED','IFC_PROOF_BAD']);
  const st=gst('hello');
  assert.deepEqual(await why({proof:{statement:st,sig:'FAKE:forged'}}),['DENIED','IFC_PROOF_BAD_SIGNATURE'],'the agent cannot make the owner signature');
  assert.deepEqual(await why({proof:{statement:st,sig:sig(st)},args:{to:'counter:c1',text:'hello!'}}),['DENIED','IFC_PROOF_MISMATCH'],'other body');
  assert.deepEqual(await why({proof:{statement:st,sig:sig(st)},args:{to:'counter:c2',text:'hello'}}),['DENIED','IFC_PROOF_MISMATCH'],'other target');
  const old=gst('hello',{exp:T0});assert.deepEqual(await why({proof:{statement:old,sig:sig(old)}}),['DENIED','IFC_PROOF_EXPIRED'],'exactly at expires_at');
  const dc=gst('hello',{kind:'declassify'});assert.deepEqual(await why({proof:{statement:dc,sig:sig(dc)}}),['DENIED','IFC_PROOF_BAD']);
  assert.equal(A.calls,0);
  const ok=await q({proof:{statement:st,sig:sig(st)}});assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED']);assert.equal(A.calls,1);
  assert.deepEqual(await why({proof:{statement:st,sig:sig(st)}}),['DENIED','IFC_PROOF_REUSED'],'single use, new request_id');
  const s2=setup({acts:new Map([['http.request',A]]),guardUids:[],dir:s.dir});
  assert.deepEqual([(await ask(s2.e,{proof:{statement:st,sig:sig(st)}})).reason],['IFC_PROOF_REUSED'],'still used after a restart');
  const nv=setup({acts:new Map([['http.request',A]]),guardUids:[],withVerifier:false});const st2=gst('hello');
  assert.equal((await ask(nv.e,{proof:{statement:st2,sig:sig(st2)}})).reason,'IFC_PROOF_UNVERIFIABLE');
  // a Guard-host uid caller needs no statement for a REVERSIBLE operation (guard_uid_enabled + guard_host_uids); an irreversible one
  // still goes to the owner card (decision floor, src/flow.mjs actionFloor)
  const R=reversibleToy();const hostR=setup({acts:new Map([['http.request',R]]),guardHostUids:[SIM_HOST_UID],guardUidOn:true});
  assert.equal((await ask(hostR.e,{proof:undefined},{uid:SIM_HOST_UID})).verdict,'ADMITTED','a Guard-host uid caller needs no statement for a reversible operation');
  const host=setup({acts:new Map([['http.request',A]]),guardHostUids:[SIM_HOST_UID],guardUidOn:true});
  {const h=await ask(host.e,{proof:undefined},{uid:SIM_HOST_UID});assert.deepEqual([h.verdict,h.reason],['UNRESOLVED','CARD_PENDING'],'an irreversible operation is never run on a pre-approving delegation alone');}
  const off=await ask(setup({acts:new Map([['http.request',A]]),guardHostUids:[SIM_HOST_UID],guardUidOn:false}).e,{proof:undefined},{uid:SIM_AGENT_UID});
  assert.deepEqual([off.verdict,off.reasons],['DENIED',['IFC_PROOF_REQUIRED']],'S3: guard_host_uids alone does nothing; guard-uid is off unless enabled');
  assert.equal(A.calls,1,'the irreversible toy ran only with the owner-signed statement');assert.equal(R.calls,1);
});
test('every verify read is journaled with time, op_kind, record_ref and result; no body, no URL',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  const r=await ask(s.e,{args:{to:'counter:c1',text:'secret body text'}});assert.equal(r.verify,'MATCH');
  A.mode='unreachable';await s.e.verify({attempt_id:r.request_id});
  const lines=readFileSync(join(s.dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map((l)=>JSON.parse(l)).filter((x)=>(x.rec??x).type==='verify').map((x)=>x.rec??x);
  assert.equal(lines.length,2);
  for(const v of lines){assert.ok(Number.isFinite(Date.parse(v.at)),'time of the read');assert.equal(v.op_kind,'http.request');assert.equal(v.record_ref,r.request_id);}
  assert.deepEqual(lines.map((v)=>v.result),['MATCH','UNREACHABLE']);
  const raw=readFileSync(join(s.dir,'actuator-journal.jsonl'),'utf8');assert.ok(!raw.includes('secret body')&&!/https?:\/\//.test(raw));
});
// S3 hash binding / TOCTOU / reused-statement discrepancy (common layer, every operation)
function bound(kind){const m=toy(kind);const r0=m.resolveTarget.bind(m);m.pre='a'.repeat(64);m.resolves=0;m.flipAt=0;
  m.resolveTarget=(req)=>{m.resolves++;const r=r0(req);if(r.ok){if(m.flipAt&&m.resolves>=m.flipAt)m.pre='b'.repeat(64);r.plan.bind={real_path:'/srv/x/'+r.plan.target_id,pre_sha256:m.pre};}return r;};return m;}
test('S3 hash binding: the card statement names the declared binding; a change after signing (pre-execution sha256) is DENIED TARGET_CHANGED, nothing runs',async()=>{
  const A=bound('http.request');const DC=D({approval:'card'});const s=setup({acts:new Map([['http.request',A]]),dels:[DC]});
  const q=(rid)=>s.e.request(autoProof({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(DC),args:{to:'counter:c1',text:'hello'},bind:BIND('counter:c1',A.pre)}),{uid:SIM_AGENT_UID});
  const rid=RID();assert.equal((await q(rid)).reason,'CARD_PENDING');
  const card=s.e.pending().cards.find((c)=>c.request_id===rid);assert.ok(card.statement.includes('"pre_sha256":"'+'a'.repeat(64)+'"')&&card.statement.includes('/srv/x/counter:c1'),'binding is in the signed bytes');
  assert.equal(card.statement.includes('hello'),false,'preview not signed');assert.equal(card.preview,'hello');assert.equal(card.body_sha256,sha('hello'));
  assert.deepEqual(await s.e.approve({request_id:rid,sig:signFor(s.e,rid)}),{approved:true});
  A.pre='c'.repeat(64);const r=await q(rid);assert.deepEqual([r.verdict,r.outcome,r.reasons],['DENIED','NOT_EXECUTED',['TARGET_CHANGED']]);assert.equal(A.calls,0);
});
test('S3 TOCTOU: the target is resolved again right before the begin line; a change between check and use is DENIED TARGET_CHANGED, nothing runs',async()=>{
  const A=bound('http.request');A.flipAt=2;const s=setup({acts:new Map([['http.request',A]])});
  const r=await ask(s.e,{bind:BIND()});assert.deepEqual([r.verdict,r.reasons],['DENIED',['TARGET_CHANGED']]);assert.equal(A.calls,0);assert.equal(A.resolves,2);
  A.flipAt=0;A.pre='a'.repeat(64);const ok=await ask(s.e,{bind:BIND()});assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED']);
});
test('S3 discrepancy: a signed statement already used by another request that was sent -> the reuse is DENIED and the owner list warns (Guard "not sent" vs Broker "sent"), once, across a restart',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]]),guardUids:[]});
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:'counter:c1'},purpose:{text:'p'},reasons:[],
    issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+60000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text:'hello'}}).bytes.toString('utf8');
  const proof={statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
  const thief=RID(),guardRid=RID();
  const a=await ask(s.e,{request_id:thief,proof});assert.deepEqual([a.verdict,a.outcome],['ADMITTED','DELIVERED'],'the stolen statement got there first');
  const b=await ask(s.e,{request_id:guardRid,proof});assert.deepEqual([b.verdict,b.reason],['DENIED','IFC_PROOF_REUSED']);
  await ask(s.e,{request_id:guardRid,proof});
  const w=s.e.pending().warnings;assert.equal(w.length,1);
  assert.deepEqual([w[0].kind,w[0].sent_attempt_id,w[0].sent_state,w[0].refused_request_id],['APPROVAL_USED_BY_OTHER_REQUEST',thief,'DELIVERED',guardRid]);
  const s2=setup({acts:new Map([['http.request',A]]),guardUids:[],dir:s.dir});assert.deepEqual(s2.e.pending().warnings.map((x)=>x.refused_request_id),[guardRid],'kept across a restart');
  assert.equal(A.calls,1);
  const c=await ask(s2.e,{request_id:RID(),proof:undefined});assert.equal(c.reason,'IFC_PROOF_REQUIRED');assert.equal(s2.e.pending().warnings.length,1,'no proof, no warning');
});
function hostActs(){return new Map([['http.request',toy('http.request')]]);}
test('S3 guard_host_uids overlapping the Broker uid: the engine is not ok (GUARD_HOST_UID_IS_BROKER) and every request is refused',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]]),guardHostUids:[SIM_BROKER_UID],guardUidOn:true,selfUid:SIM_BROKER_UID});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UID_IS_BROKER']);
  assert.equal((await ask(s.e,{proof:undefined},{uid:SIM_BROKER_UID})).reason,'GUARD_HOST_UID_IS_BROKER');assert.equal(A.calls,0);
});
test('S3 guard_host_uids overlapping an agents-table uid: the engine is not ok (GUARD_HOST_UID_OVERLAPS_AGENT)',()=>{
  const s=setup({acts:hostActs(),guardHostUids:[SIM_AGENT_UID],guardUidOn:true});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UID_OVERLAPS_AGENT']);
});
test('S3 legacy guard_uids alone, when enabled, is not honoured (GUARD_HOST_UIDS_LEGACY)',()=>{
  const s=setup({acts:hostActs(),guardUids:[SIM_HOST_UID],guardUidOn:true});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UIDS_LEGACY']);
});
test('S3 both guard_host_uids and legacy guard_uids, when enabled, refuse (GUARD_HOST_UIDS_CONFLICT)',()=>{
  const s=setup({acts:hostActs(),guardUids:[SIM_HOST_UID],guardHostUids:[SIM_HOST_UID],guardUidOn:true});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UIDS_CONFLICT']);
});
test('S3 guard_host_uids of a bad shape, when enabled, refuse (GUARD_HOST_UIDS_BAD)',()=>{
  const s=setup({acts:hostActs(),guardHostUids:'not-a-list',guardUidOn:true});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UIDS_BAD']);
});
test('guard_host_uids:[] when guard-uid is enabled refuses (GUARD_HOST_UIDS_EMPTY); disabled with [] is fine',()=>{
  const s=setup({acts:hostActs(),guardHostUids:[],guardUidOn:true});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UIDS_EMPTY']);
  const off=setup({acts:hostActs(),guardHostUids:[],guardUidOn:false});assert.equal(off.e.ok(),true);
});
test('S3 a missing Broker uid, when guard-uid is enabled, is indistinguishable (GUARD_HOST_UID_INDISTINGUISHABLE)',()=>{
  const s=setup({acts:hostActs(),guardHostUids:[SIM_HOST_UID],guardUidOn:true,selfUid:null});
  assert.deepEqual([s.e.ok(),s.e.code()],[false,'GUARD_HOST_UID_INDISTINGUISHABLE']);
});
test('S3 leftover guard_host_uids that would clash are ignored when the path is off (default remains off)',()=>{
  const s=setup({acts:hostActs(),guardHostUids:[SIM_BROKER_UID],guardUidOn:false,selfUid:SIM_BROKER_UID});
  assert.equal(s.e.ok(),true);
});
test('S3 a distinct Guard-host uid, when enabled, admits without a statement; an agent uid still needs one',async()=>{
  const A=reversibleToy();const s=setup({acts:new Map([['http.request',A]]),guardHostUids:[SIM_HOST_UID],guardUidOn:true,selfUid:SIM_BROKER_UID});
  assert.equal(s.e.ok(),true);
  assert.equal((await ask(s.e,{proof:undefined},{uid:SIM_HOST_UID})).verdict,'ADMITTED');
  assert.equal((await ask(s.e,{proof:undefined},{uid:SIM_AGENT_UID})).reason,'IFC_PROOF_REQUIRED','the agent uid is not a host uid');
  assert.equal(A.calls,1);
});

test('request_id reuse: a repeat with other arguments is refused (REQUEST_ID_REUSED), also after a restart; the same request gets the earlier answer',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  const rid=RID();const ok=await ask(s.e,{request_id:rid});assert.deepEqual([ok.verdict,ok.outcome],['ADMITTED','DELIVERED']);
  const bad=await ask(s.e,{request_id:rid,args:{to:'counter:c1',text:'other'}});assert.deepEqual([bad.verdict,bad.outcome,bad.reasons],['DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED']]);
  const s2=setup({acts:new Map([['http.request',A]]),dir:s.dir});
  const bad2=await ask(s2.e,{request_id:rid,args:{to:'counter:c1',text:'other'}});assert.deepEqual([bad2.verdict,bad2.reasons],['DENIED',['REQUEST_ID_REUSED']]);
  const same=await ask(s2.e,{request_id:rid});assert.deepEqual([same.verdict,same.outcome,same.duplicate],['ADMITTED','DELIVERED',true]);
  assert.equal(A.calls,1,'nothing ran a second time');
});
