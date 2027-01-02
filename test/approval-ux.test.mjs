// Approval UX in the common layer (src/actuate.mjs): budgeted grants (durable budget across a restart, fail-closed refusals), the
// generalized logged path (slack.post logged_channels), batch approval (same kind, at most 10, no high risk, single use) and the
// metadata-only notification hook. In-process engine with toy actuators: no Broker process, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine,LOGGED_OPS} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {buildBatchStatement,BATCH_MAX} from '../src/actuate-approval.mjs';
import {buildGrantStatement,parseGrantStatement,grantTargetProblem,grantTargetProtected,grantOpProblem,GRANT_NS} from '../src/grant.mjs';
import {parseRefPolicy} from '../src/actuators/git-ref-policy.mjs';
import * as slack from '../src/actuators/slack-post.mjs';
import {notifyMeta} from '../src/notify-hook.mjs';
import {computeMetrics,parseText} from '../tools/guard-metrics.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'aux-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-14T01:00:00Z');
const AGENT_UID=1000,HOST_UID=2000,BROKER_UID=4242;
const FP='SHA256:'+'A'.repeat(43),FP_OTHER='SHA256:'+'B'.repeat(43);
// toy counterparty; meta.target_ns and the axes are set per test
function toy(kind,{ns='counter:',tk='counter',axes}={}){
  let calls=0;const m={meta:{op_kind:kind,tool:'toy',target_kind:tk,exit:'EXIT-SEND-PARTNER',control:['to'],target_ns:[ns],...(axes??{})},
    resolveTarget(req){const a=req.args??{};if(typeof a.to!=='string'||!a.to.startsWith(ns))return {ok:false,code:'NO_SUCH_TARGET'};
      const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:tk,target_id:a.to,facts:{chars:t.length,bytes:Buffer.byteLength(t)},body:{content:t},body_digest:sha(kind+t),deny_key:sha(kind+t)}};},
    async execute(plan,k){calls++;return {outcome:'DELIVERED',record_ref:k,claims:{}};},
    async verify(){return {reachable:true,found:false,observed:{}};},get calls(){return calls;}};
  return m;
}
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:'2026-12-20T00:00:00Z',approval:'pre',...o});
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeSig=(bytes)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(bytes)}`;
const grantVerifier=Object.assign(async(bytes,sig)=>sig==='GRANT:'+sha(bytes),{fingerprints:new Set([FP])});
function setup({acts,dels=[D()],dir=mkdtempSync(join(base,'j-')),clock={t:T0},config={},notify,host=false,loggedUids}={}){
  chmodSync(dir,0o700);const store=new Map(dels.map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:acts,ctxFor:(op)=>({config:config[op]}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,
    delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([AGENT_UID])],['agent:b2',new Set([AGENT_UID+1])]]),now:()=>clock.t,cardTtlMs:60000,execTimeoutMs:200,
    approvalMode:'test',verifier,grantVerifier,selfUid:BROKER_UID,...(host?{guardUidEnabled:true,guardHostUids:[HOST_UID]}:{}),...(loggedUids?{loggedPushUids:loggedUids}:{}),...(notify?{notify}:{})});
  return {e,dir,clock,store};
}
const RID=()=>randomBytes(16).toString('hex');
const G=(o={})=>({grant_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',target_kind:'counter',target_pattern:'counter:team-*',max_uses:3,
  issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+2*3600000).toISOString(),issuer_fingerprint:FP,...o});
const signed=(g)=>{const statement=buildGrantStatement(g).toString('utf8');return {statement,sig:'GRANT:'+sha(Buffer.from(statement))};};
const useGrant=(e,gid,o={},peer={uid:AGENT_UID})=>e.request({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:team-1',text:'hello'},grant_id:gid,...o},peer);
const lines=(dir)=>readFileSync(join(dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map((l)=>JSON.parse(l));

test('grant: issue, run up to max_uses, refuse max_uses+1, and the spent budget survives a Broker restart',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  const g=G();const reg=await s.e.grantAdd(signed(g));assert.equal(reg.registered,true);assert.deepEqual([reg.grant.uses,reg.grant.remaining,reg.grant.state],[0,3,'active']);
  for(let i=0;i<3;i++){const r=await useGrant(s.e,g.grant_id);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));}
  const over=await useGrant(s.e,g.grant_id);assert.deepEqual([over.verdict,over.reason],['DENIED','GRANT_BUDGET_EXHAUSTED']);assert.equal(A.calls,3);
  // restart: a new engine on the same journal rebuilds the count from the grant-use lines
  const s2=setup({acts:new Map([['http.request',A]]),dir:s.dir});
  const after=await useGrant(s2.e,g.grant_id);assert.deepEqual([after.verdict,after.reason],['DENIED','GRANT_BUDGET_EXHAUSTED']);
  assert.deepEqual(s2.e.grantList().grants.map((x)=>[x.grant_id,x.uses,x.remaining,x.state]),[[g.grant_id,3,0,'exhausted']]);
  const L=lines(s.dir);assert.equal(L.filter((x)=>x.type==='grant-use').length,3);assert.equal(L.filter((x)=>x.type==='begin'&&x.grant_id===g.grant_id).length,3);
  // every use line is written BEFORE its begin line, and no body or signature is in the journal
  for(const u of L.filter((x)=>x.type==='grant-use')){const b=L.find((x)=>x.type==='begin'&&x.attempt_id===u.request_id);assert.ok(b&&b.seq>u.seq);}
  const raw=readFileSync(join(s.dir,'actuator-journal.jsonl'),'utf8');assert.ok(!raw.includes('hello')&&!raw.includes('GRANT:'));
});
test('grant: per-window budget and byte bound; a partly used budget is also kept across a restart',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]])});
  const g=G({max_uses:10,per_window:{window_s:3600,max:2},max_bytes:8});await s.e.grantAdd(signed(g));
  assert.equal((await useGrant(s.e,g.grant_id)).outcome,'DELIVERED');
  assert.equal((await useGrant(s.e,g.grant_id,{args:{to:'counter:team-1',text:'too long text'}})).reason,'GRANT_BOUND_EXCEEDED');
  const s2=setup({acts:new Map([['http.request',A]]),dir:s.dir,clock:s.clock});
  assert.equal((await useGrant(s2.e,g.grant_id)).outcome,'DELIVERED');
  assert.equal((await useGrant(s2.e,g.grant_id)).reason,'GRANT_RATE_LIMITED');
  s.clock.t+=3600001;assert.equal((await useGrant(s2.e,g.grant_id)).outcome,'DELIVERED');
  assert.deepEqual(s2.e.grantList().grants.map((x)=>[x.uses,x.remaining]),[[3,7]]);
});
test('grant: expired, revoked, other agent, other kind, target outside the pattern -> refused before anything runs',async()=>{
  const A=toy('http.request'),M=toy('mail.send');const s=setup({acts:new Map([['http.request',A],['mail.send',M]]),dels:[D(),D({op_kind:'mail.send'})]});
  const g=G();await s.e.grantAdd(signed(g));
  assert.equal((await useGrant(s.e,g.grant_id,{args:{to:'counter:other',text:'x'}})).reason,'GRANT_TARGET_OUT_OF_SCOPE');
  assert.equal((await s.e.request({request_id:RID(),agent:'agent:a1',op_kind:'mail.send',delegation_sha:delegationSha(D({op_kind:'mail.send'})),args:{to:'counter:team-1',text:'x'},grant_id:g.grant_id},{uid:AGENT_UID})).reason,'GRANT_OP_MISMATCH');
  const gb=G({agent:'agent:b2'});await s.e.grantAdd(signed(gb));assert.equal((await useGrant(s.e,gb.grant_id)).reason,'GRANT_AGENT_MISMATCH');
  assert.equal((await useGrant(s.e,'f'.repeat(32))).reason,'GRANT_UNKNOWN');
  assert.deepEqual(s.e.grantRevoke({grant_id:g.grant_id}),{revoked:true});assert.equal((await useGrant(s.e,g.grant_id)).reason,'GRANT_REVOKED');
  assert.throws(()=>s.e.grantRevoke({grant_id:g.grant_id}),/GRANT_REVOKED/);
  const ge=G();await s.e.grantAdd(signed(ge));s.clock.t=Date.parse(ge.expires_at);assert.equal((await useGrant(s.e,ge.grant_id)).reason,'GRANT_EXPIRED');
  const s2=setup({acts:new Map([['http.request',A]]),dir:s.dir});assert.equal((await useGrant(s2.e,g.grant_id)).reason,'GRANT_REVOKED','revocation survives a restart');
  assert.equal(A.calls,0);assert.equal(M.calls,0);
});
test('grant registration: owner signature only, bounded fields, no reuse, never for authority-widening or high-risk kinds',async()=>{
  const acts=new Map([['http.request',toy('http.request')],['authority.grant',toy('authority.grant',{ns:'iam:',tk:'authority_target',axes:{reversible:false,widens_authority:true}})],
    ['payment.refund',toy('payment.refund',{ns:'stripe:',tk:'payment_intent'})],['mcp.call',toy('mcp.call',{ns:'mcp:',tk:'mcp_tool',axes:{reversible:false,widens_authority:true}})]]);
  const s=setup({acts});const g=G();
  await assert.rejects(()=>s.e.grantAdd({...signed(g),sig:'GRANT:'+'0'.repeat(64)}),/GRANT_BAD_SIGNATURE/,'a signature that is not the owner key');
  await assert.rejects(()=>s.e.grantAdd({statement:signed(g).statement,sig:fakeSig(Buffer.from(signed(g).statement))}),/GRANT_BAD_SIGNATURE/,'an approval-card signature is not a grant signature');
  await assert.rejects(()=>s.e.grantAdd(signed(G({issuer_fingerprint:FP_OTHER}))),/GRANT_ISSUER_MISMATCH/);
  await assert.rejects(()=>s.e.grantAdd(signed(G({op_kind:'authority.grant',target_kind:'authority_target',target_pattern:'iam:*'}))),/GRANT_FORBIDDEN_OP/);
  await assert.rejects(()=>s.e.grantAdd(signed(G({op_kind:'mcp.call',target_kind:'mcp_tool',target_pattern:'mcp:fs/*'}))),/GRANT_FORBIDDEN_OP/);
  await assert.rejects(()=>s.e.grantAdd(signed(G({op_kind:'payment.refund',target_kind:'payment_intent',target_pattern:'stripe:*'}))),/GRANT_FORBIDDEN_OP/);
  await assert.rejects(()=>s.e.grantAdd(signed(G({target_pattern:'http:other-*'}))),/GRANT_TARGET_BAD/,'outside the kind\'s namespace');
  await assert.rejects(()=>s.e.grantAdd(signed(G({agent:'agent:nobody'}))),/GRANT_AGENT_UNKNOWN/);
  await assert.rejects(()=>s.e.grantAdd(signed(G({expires_at:new Date(T0-1).toISOString(),issued_at:new Date(T0-3600000).toISOString()}))),/GRANT_EXPIRED/);
  await assert.rejects(()=>s.e.grantAdd({...signed(g),statement:signed(g).statement.replace('"max_uses":3','"max_uses":30')}),/GRANT_BAD_SIGNATURE/,'an edited statement no longer carries the signature');
  for(const bad of [G({max_uses:0}),G({max_uses:1001}),G({expires_at:new Date(T0+8*86400000).toISOString()}),G({per_window:{window_s:10,max:1}}),G({max_bytes:0})])
    await assert.rejects(()=>s.e.grantAdd(signed(bad)),/GRANT_(BUDGET|TIME)_BAD/);
  assert.equal((await s.e.grantAdd(signed(g))).registered,true);await assert.rejects(()=>s.e.grantAdd(signed(g)),/GRANT_REUSED/,'the same grant twice');
  assert.equal(parseGrantStatement(signed(g).statement.replace('\n{','\n {')).ok,false,'only the canonical form');
  assert.equal(GRANT_NS,'immune-guard-grant-v1');assert.equal(grantOpProblem('mcp.call',{reversible:false,widens_authority:true}),'GRANT_FORBIDDEN_OP');
  assert.equal(grantOpProblem('git.push_commits',{reversible:false,widens_authority:false}),null);
});
test('grant: hard-protected and configured protected refs are never covered (registration and every use)',()=>{
  const ns=['git-commits:'];
  for(const p of ['git-commits:refs/heads/main','git-commits:refs/heads/master','git-commits:refs/heads/release/*','git-commits:refs/tags/*','git-commits:refs/heads/*','git-commits:*','git-commits:refs/*','git-commits:refs/heads/MAIN'])
    assert.equal(grantTargetProblem('git.push_commits',p,{target_ns:ns}),'GRANT_PROTECTED_TARGET',p);
  assert.equal(grantTargetProblem('git.push_commits','git-commits:refs/heads/staging',{target_ns:ns,config:{protected_refs:['refs/heads/staging']}}),'GRANT_PROTECTED_TARGET');
  assert.equal(grantTargetProblem('git.push_commits','git-commits:refs/heads/feature/*',{target_ns:ns}),null);
  assert.equal(grantTargetProblem('git.push','git:refs/heads/main',{target_ns:['git:']}),'GRANT_PROTECTED_TARGET');
  assert.equal(grantTargetProtected('git.push_commits','git-commits:refs/heads/main',undefined),true);
  assert.equal(grantTargetProtected('git.push_commits','git-commits:refs/heads/feature/x',{protected_refs:['refs/heads/feature/x']}),true);
  assert.equal(grantTargetProtected('git.push_commits','git-commits:refs/heads/feature/x',undefined),false);
  assert.equal(grantTargetProtected('git.push_commits','git-commits:refs/heads/feature/x',{protected_refs:'bad'}),true,'a bad policy counts as protected');
});
test('grant on a git kind: a covered ref that becomes protected later is refused at use time',async()=>{
  const GP=toy('git.push_commits',{ns:'git-commits:',tk:'git_ref'});const DG=D({op_kind:'git.push_commits',target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'}});
  const config={'git.push_commits':{}};const s=setup({acts:new Map([['git.push_commits',GP]]),dels:[DG],config});
  const g=G({op_kind:'git.push_commits',target_kind:'git_ref',target_pattern:'git-commits:refs/heads/feature/*'});await s.e.grantAdd(signed(g));
  const go=(ref)=>s.e.request({request_id:RID(),agent:'agent:a1',op_kind:'git.push_commits',delegation_sha:delegationSha(DG),args:{to:'git-commits:'+ref,text:'c'},grant_id:g.grant_id},{uid:AGENT_UID});
  assert.equal((await go('refs/heads/feature/a')).outcome,'DELIVERED');
  config['git.push_commits']={protected_refs:['refs/heads/feature/locked']};
  assert.equal((await go('refs/heads/feature/locked')).reason,'GRANT_PROTECTED_TARGET');
  assert.equal((await go('refs/heads/main')).reason,'GRANT_TARGET_OUT_OF_SCOPE');assert.equal(GP.calls,1);
});
test('logged path generalized: per-kind scopes, default [] = owner card; slack.post logged_channels runs and is journaled',async()=>{
  assert.deepEqual([...LOGGED_OPS].sort(),['git.push','git.push_commits','slack.post']);assert.ok(!LOGGED_OPS.has('mcp.call'),'mcp.call is never logged in the Broker');
  // git: a protected ref in logged_refs is refused (fail closed at start)
  assert.equal(parseRefPolicy({logged_refs:['refs/heads/main']}).code,'PROTECTED_REF_IN_LOGGED_REFS');assert.deepEqual(parseRefPolicy({}).logged,[]);
  // slack.post policy (no network): default [] and a channel that is not configured refuses the start
  const tk=join(base,'slack-token');writeFileSync(tk,'xoxb-test-token-0000\n',{mode:0o600});
  const cfg=(o={})=>({api_base:'http://127.0.0.1:9',token_path:tk,channels:{bots:'C0BOTS',team:'C0TEAM'},...o});
  assert.deepEqual(slack.policy.checkConfig({config:cfg()}),{ok:true});
  assert.deepEqual(slack.policy.checkConfig({config:cfg({logged_channels:['nope']})}),{ok:false,code:'SLACK_LOGGED_CHANNELS_BAD'});
  assert.deepEqual(slack.policy.checkConfig({config:cfg({logged_channels:'bots'})}),{ok:false,code:'SLACK_LOGGED_CHANNELS_BAD'});
  assert.equal(slack.policy.loggedRef('bots',{config:cfg()}).ok,false,'default: nothing logged');
  assert.deepEqual(slack.policy.loggedRef('bots',{config:cfg({logged_channels:['bots']})}),{ok:true,pattern:'bots'});
  const rt=slack.resolveTarget({args:{channel:'bots',text:'build green'}},{config:cfg({logged_channels:['bots']})});assert.equal(rt.ok,true);
  assert.equal(slack.policy.loggedPush(rt.plan,{config:cfg({logged_channels:['bots']})}).ok,true);
  assert.equal(slack.policy.loggedPush(rt.plan,{config:cfg()}).ok,false);
  const rt2=slack.resolveTarget({args:{channel:'team',text:'x'}},{config:cfg({logged_channels:['bots']})});assert.equal(slack.policy.loggedPush(rt2.plan,{config:cfg({logged_channels:['bots']})}).code,'SLACK_NOT_LOGGED');
  // the engine with a slack-shaped actuator: a logged-path caller without a statement
  const SL=toy('slack.post',{ns:'slack:',tk:'slack_channel'});SL.meta.target_from={arg:'to',prefix:''};
  let logged=new Set();SL.policy={loggedRef:(id)=>logged.has(id)?{ok:true,pattern:id}:{ok:false,code:'SLACK_NOT_LOGGED'},loggedPush:(plan)=>logged.has(plan.target_id.slice(6))?{ok:true,ref:plan.target_id,pattern:plan.target_id.slice(6)}:{ok:false,code:'SLACK_NOT_LOGGED'}};
  const DS=D({op_kind:'slack.post',target:{kind:'slack_channel',id_pattern:'slack:*'}});
  const s=setup({acts:new Map([['slack.post',SL]]),dels:[DS],loggedUids:[AGENT_UID]});
  const post=()=>s.e.request({request_id:RID(),agent:'agent:a1',op_kind:'slack.post',delegation_sha:delegationSha(DS),args:{to:'slack:bots',text:'build green'}},{uid:AGENT_UID});
  const r0=await post();assert.deepEqual([r0.verdict,r0.reasons[0]],['DENIED','IFC_PROOF_REQUIRED'],'default []: no logged run');assert.equal(SL.calls,0);
  logged=new Set(['bots']);const r1=await post();assert.deepEqual([r1.verdict,r1.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r1));
  const L=lines(s.dir);const intent=L.find((x)=>x.type==='op-logged'&&x.phase==='intent'),result=L.find((x)=>x.type==='op-logged'&&x.phase==='result');
  assert.ok(intent&&result&&intent.target==='slack:bots'&&result.outcome==='DELIVERED');
  assert.ok(intent.seq<L.find((x)=>x.type==='begin').seq,'the audit line comes before the begin line');
  assert.ok(!readFileSync(join(s.dir,'actuator-journal.jsonl'),'utf8').includes('build green'),'no message text in the journal');
});
// ---- batch approval (Guard-host path: cards without a statement match, as the Broker issues them for a host uid)
function cards(s,op,n,{to='counter:c',text='t'}={}){const D2=s.store.get([...s.store.keys()].find((k)=>s.store.get(k).op_kind===op));
  const ids=[];return (async()=>{for(let i=0;i<n;i++){const rid=RID();const r=await s.e.request({request_id:rid,agent:'agent:a1',op_kind:op,delegation_sha:delegationSha(D2),args:{to:to+i,text:text+i}},{uid:HOST_UID});
    assert.equal(r.reason,'CARD_PENDING',JSON.stringify(r));ids.push(rid);}return ids;})();}
const batchSig=(s,ids)=>{const cs=s.e.pending().cards;const items=ids.map((id)=>{const c=cs.find((x)=>x.request_id===id);return {request_id:id,statement_sha256:sha(Buffer.from(c.statement))};});
  return fakeSig(buildBatchStatement({op_kind:cs.find((x)=>x.request_id===ids[0]).op_kind,cards:items}));};
test('batch: one signature approves up to 10 cards of one kind; each card runs once; replay and single re-approval refused',async()=>{
  const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]]),host:true});const ids=await cards(s,'http.request',3);
  await assert.rejects(()=>s.e.approveBatch({request_ids:ids,sig:'FAKE:wrong'}).then((r)=>{if(!r.approved)throw Error(r.reasons[0]);}),/BATCH_BAD_SIGNATURE/);
  assert.equal(s.e.pending().cards.length,3,'a refused batch burns nothing');
  const sig=batchSig(s,ids);assert.deepEqual(await s.e.approveBatch({request_ids:ids,sig}),{approved:true,count:3,op_kind:'http.request'});
  await assert.rejects(()=>s.e.approveBatch({request_ids:ids,sig}),/BATCH_CARD_NOT_PENDING/,'the same batch again');
  await assert.rejects(()=>s.e.approve({request_id:ids[0],sig:fakeSig(Buffer.from('x'))}),/CARD_NOT_PENDING/,'a batch-approved card cannot be approved again');
  const D0=D();for(const [i,id] of ids.entries()){const r=await s.e.request({request_id:id,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D0),args:{to:'counter:c'+i,text:'t'+i}},{uid:HOST_UID});assert.equal(r.outcome,'DELIVERED');}
  assert.equal(A.calls,3);const L=lines(s.dir);assert.equal(L.filter((x)=>x.type==='batch-approve').length,1);assert.equal(L.filter((x)=>x.type==='approve'&&x.via==='batch').length,3);
});
test('batch: more than 10, duplicates, mixed kinds, high risk, expired or unknown cards -> refused as a whole',async()=>{
  const acts=new Map([['http.request',toy('http.request')],['mail.send',toy('mail.send',{ns:'mail:',tk:'mail_recipient'})],
    ['authority.grant',toy('authority.grant',{ns:'iam:',tk:'authority_target',axes:{reversible:false,widens_authority:true}})],['resource.delete',toy('resource.delete',{ns:'db:',tk:'external_resource'})]]);
  const dels=[D(),D({op_kind:'mail.send',target:{kind:'mail_recipient',id_pattern:'mail:*'}}),D({op_kind:'authority.grant',target:{kind:'authority_target',id_pattern:'iam:*'}}),D({op_kind:'resource.delete',target:{kind:'external_resource',id_pattern:'db:*'}})];
  const s=setup({acts,dels,host:true});
  const many=await cards(s,'http.request',BATCH_MAX+1);
  await assert.rejects(()=>s.e.approveBatch({request_ids:many,sig:'x'}),/BATCH_TOO_LARGE/);
  assert.equal((await s.e.approveBatch({request_ids:many.slice(0,BATCH_MAX),sig:batchSig(s,many.slice(0,BATCH_MAX))})).count,10,'exactly 10 is fine');
  const two=await cards(s,'http.request',2,{to:'counter:d'});
  await assert.rejects(()=>s.e.approveBatch({request_ids:[two[0],two[0]],sig:'x'}),/BATCH_DUPLICATE/);
  await assert.rejects(()=>s.e.approveBatch({request_ids:[],sig:'x'}),/BATCH_EMPTY/);
  const mail=await cards(s,'mail.send',1,{to:'mail:a'});await assert.rejects(()=>s.e.approveBatch({request_ids:[two[0],mail[0]],sig:'x'}),/BATCH_MIXED_OPS/);
  const wid=await cards(s,'authority.grant',2,{to:'iam:r'});await assert.rejects(()=>s.e.approveBatch({request_ids:wid,sig:batchSig(s,wid)}),/BATCH_HIGH_RISK/);
  const del=await cards(s,'resource.delete',2,{to:'db:t'});await assert.rejects(()=>s.e.approveBatch({request_ids:del,sig:batchSig(s,del)}),/BATCH_HIGH_RISK/);
  await assert.rejects(()=>s.e.approveBatch({request_ids:[two[0],'e'.repeat(32)],sig:'x'}),/BATCH_CARD_NOT_PENDING/);
  s.clock.t+=60000;await assert.rejects(()=>s.e.approveBatch({request_ids:two,sig:batchSig(s,two)}),/BATCH_CARD_EXPIRED/);
  assert.equal(lines(s.dir).filter((x)=>x.type==='batch-approve').length,1,'only the good batch was written');
});
test('notification hook: card and grant use, metadata only (never the body, a statement or a nonce)',async()=>{
  const got=[];const A=toy('http.request');const s=setup({acts:new Map([['http.request',A]]),host:true,notify:(m)=>{got.push(m);}});
  const rid=RID();await s.e.request({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:team-9',text:'secret body 4829'}},{uid:HOST_UID});
  const g=G();await s.e.grantAdd(signed(g));await useGrant(s.e,g.grant_id,{args:{to:'counter:team-1',text:'another secret'}});
  await new Promise((r)=>setTimeout(r,10));
  assert.equal(got.length,2);
  assert.deepEqual(Object.keys(got[0]).sort(),['card_id','event','expires_at','op','risk','target']);assert.deepEqual([got[0].event,got[0].card_id,got[0].op,got[0].target,got[0].risk],['card',rid,'http.request','counter:team-9','normal']);
  assert.deepEqual(Object.keys(got[1]).sort(),['event','grant_id','max_uses','op','risk','target','uses']);assert.deepEqual([got[1].event,got[1].uses,got[1].max_uses],['grant_use',1,3]);
  const all=JSON.stringify(got);const card=s.e.pending().cards[0];
  for(const bad of ['secret body','another secret',card.nonce,card.body_sha256])assert.ok(!all.includes(bad),'no '+bad);
  // the sanitiser: fixed keys only, hidden characters replaced, a query / fragment cut off the target
  const m=notifyMeta({event:'card',op:'slack.post',target:'http:api.example/x?token=abc#f',card_id:'a'.repeat(32),risk:'high',preview:'body',nonce:'n',sig:'s'});
  assert.deepEqual(m,{event:'card',op:'slack.post',target:'http:api.example/x',risk:'high',card_id:'a'.repeat(32)});
  assert.equal(notifyMeta({target:'slack:\u202ebad\u200b\u{e0041}'}).target,'slack:?bad??');
  // a throwing hook changes nothing
  const s2=setup({acts:new Map([['http.request',toy('http.request')]]),host:true,notify:()=>{throw Error('x');}});
  assert.equal((await s2.e.request({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:z',text:'t'}},{uid:HOST_UID})).reason,'CARD_PENDING');
});
test('guard-metrics: grant consumption rate, batch ratio and approval latency from journal lines',()=>{
  const at=(ms)=>new Date(Date.parse('2026-12-14T00:00:00Z')+ms).toISOString();const j=(o)=>JSON.stringify({...o,mac:'m'})+'\n';
  const text=[j({type:'grant',grant_id:'g1',max_uses:4,at:at(0)}),j({type:'grant',grant_id:'g2',max_uses:6,at:at(0)}),
    j({type:'grant-use',grant_id:'g1',request_id:'r1',at:at(10)}),j({type:'grant-use',grant_id:'g1',request_id:'r2',at:at(20)}),j({type:'grant-use',grant_id:'g1',request_id:'r3',at:at(30)}),
    j({type:'begin',attempt_id:'r1',grant_id:'g1',at:at(11)}),j({type:'grant-revoke',grant_id:'g2',at:at(40)}),
    j({type:'card',request_id:'c1',op_kind:'http.request',deadline:9e15,at:at(0)}),j({type:'card',request_id:'c2',op_kind:'http.request',deadline:9e15,at:at(0)}),
    j({type:'card',request_id:'c3',op_kind:'http.request',deadline:9e15,at:at(0)}),
    j({type:'batch-approve',batch_k:'b',op_kind:'http.request',n:1,at:at(1000)}),j({type:'approve',request_id:'c1',via:'batch',batch_k:'b',at:at(1000)}),
    j({type:'approve',request_id:'c2',at:at(3000)}),j({type:'approve',request_id:'c3',at:at(5000)}),
    j({type:'op-logged',phase:'intent',request_id:'s1',op_kind:'slack.post',at:at(6000)})].join('');
  const m=computeMetrics(parseText(text,'j.jsonl'),{now:Date.parse('2026-12-14T01:00:00Z')});
  assert.deepEqual(m.grants,{registered:2,revoked:1,exhausted:0,uses:3,budget:10,consumption_rate:0.3,runs:1});
  assert.deepEqual(m.batch,{batches:1,approved_via_batch:1,approved_total:3,batch_ratio:0.3333});
  assert.deepEqual(m.approval_latency_ms,{count:3,avg:3000,p50:3000,p95:5000,max:5000});
  assert.deepEqual(m.logged_runs,{git_push:0,other_kinds:1});
});

test('chained delegation: runs only while every link from the root down narrows',async()=>{
  const A=toy('http.request');const acts=new Map([['http.request',A]]);
  const root=D({conditions:[{fact:'chars',cmp:'le',value:20}]});
  const kid=(o={})=>D({delegator:'agent:a1',agent:'agent:b2',parent:delegationSha(root),target:{kind:'counter',id_pattern:'counter:team-*'},conditions:[{fact:'chars',cmp:'le',value:10}],expires_at:'2026-12-19T00:00:00Z',...o});
  const child=kid();const s=setup({acts,dels:[root,child]});
  const req=(d)=>({request_id:RID(),agent:'agent:b2',op_kind:'http.request',delegation_sha:delegationSha(d),args:{to:'counter:team-1',text:'hi'}});
  const b2={uid:AGENT_UID+1};
  assert.equal((await s.e.prepare(req(child),b2)).verdict,'PREPARED');
  for(const [o,code] of [[{target:{kind:'counter',id_pattern:'*'}},'DELEGATION_CHAIN_WIDENS'],[{conditions:[{fact:'chars',cmp:'le',value:30}]},'DELEGATION_CHAIN_WIDENS'],[{conditions:[]},'DELEGATION_CHAIN_WIDENS'],
    [{expires_at:'2026-12-21T00:00:00Z'},'DELEGATION_CHAIN_WIDENS'],[{delegator:'owner:s'},'DELEGATION_CHAIN_BAD']]){
    const w=kid(o);s.store.set(delegationSha(w),w);
    assert.equal((await s.e.request(req(w),b2)).reason,code,JSON.stringify(o));
    assert.equal((await s.e.prepare(req(w),b2)).reason,code);
  }
  const strict={...root,approval:'card'};const loose=kid({parent:delegationSha(strict)});
  s.store.set(delegationSha(strict),strict);s.store.set(delegationSha(loose),loose);
  assert.equal((await s.e.request(req(loose),b2)).reason,'DELEGATION_CHAIN_WIDENS');
  // a chain of five
  let top=child;for(let i=0;i<3;i++){const nx={...top,parent:delegationSha(top),delegator:'agent:b2'};s.store.set(delegationSha(nx),nx);top=nx;}
  assert.equal((await s.e.request(req(top),b2)).reason,'DELEGATION_CHAIN_TOO_DEEP');
  const g=G({agent:'agent:b2'});await s.e.grantAdd(signed(g));
  assert.equal((await s.e.request({...req(child),grant_id:g.grant_id},b2)).outcome,'DELIVERED');
  // the root is taken away while the target is being resolved
  const resolve0=A.resolveTarget;A.resolveTarget=(r)=>{s.store.delete(delegationSha(root));return resolve0(r);};
  assert.equal((await s.e.request({...req(child),grant_id:g.grant_id,args:{to:'counter:team-1',text:'yo'}},b2)).reason,'DELEGATION_PARENT_MISSING');
  assert.equal(A.calls,1);
});

test('chained grant: bounded by its parent, spends from it and ends with it',async()=>{
  const A=toy('http.request');const acts=new Map([['http.request',A]]);
  const s=setup({acts});
  const p=G({max_uses:3,max_bytes:10});await s.e.grantAdd(signed(p));
  const sub=(o={})=>G({parent_grant_id:p.grant_id,target_pattern:'counter:team-1*',max_uses:2,max_bytes:10,expires_at:new Date(T0+3600000).toISOString(),...o});
  const why=async(g)=>{try{await s.e.grantAdd(signed(g));return 'ok';}catch(e){return e.code;}};
  assert.equal(await why(sub({parent_grant_id:'ab'.repeat(16)})),'GRANT_PARENT_MISSING');
  for(const o of [{max_uses:4},{max_bytes:11},{target_pattern:'counter:*'},{expires_at:new Date(T0+3*3600000).toISOString()}])assert.equal(await why(sub(o)),'GRANT_CHAIN_WIDENS',JSON.stringify(o));
  const noBound=sub();delete noBound.max_bytes;assert.equal(await why(noBound),'GRANT_CHAIN_WIDENS');
  const c1=sub(),c2=sub();assert.equal(await why(c1),'ok');assert.equal(await why(c2),'ok');
  assert.equal((await useGrant(s.e,c1.grant_id)).outcome,'DELIVERED');
  assert.equal((await useGrant(s.e,c1.grant_id)).outcome,'DELIVERED');
  assert.equal((await useGrant(s.e,c2.grant_id)).outcome,'DELIVERED');
  const s2=setup({acts,dir:s.dir});
  assert.equal(s2.e.grantList().grants.find((x)=>x.grant_id===p.grant_id).uses,3);
  assert.equal((await useGrant(s2.e,c2.grant_id)).reason,'GRANT_BUDGET_EXHAUSTED');
  const q=G();await s2.e.grantAdd(signed(q));const under=G({parent_grant_id:q.grant_id,max_uses:1});await s2.e.grantAdd(signed(under));
  s2.e.grantRevoke({grant_id:q.grant_id});
  assert.equal((await useGrant(s2.e,under.grant_id)).reason,'GRANT_REVOKED');
  const row=s2.e.grantList().grants.find((x)=>x.grant_id===under.grant_id);
  assert.deepEqual([row.parent_grant_id,row.state],[q.grant_id,'revoked']);
});
