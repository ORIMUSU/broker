// S1 characterization (common actuator): records what guard.mjs DECIDES today for a fixed set of scenarios and fails on any
// difference. The expected file is the contract every later S1 commit must keep (or change on purpose, in its own commit).
// Recorded per step: decision, reasons, detail, sent, op, kind, the sorted top-level keys of the result, the evidence row
// TYPES appended by the step (plus outcome / sink_code / http_status of send-complete rows), and what reached the counterparty (Discord loopback mock / in-memory channels) as counts.
// Random values (nonces, ids, times, hashes) are never recorded. Loopback only; throwaway Broker key under $TMPDIR.
//   node --test test/characterization.test.mjs            compare
//   CHARACTERIZATION_UPDATE=1 node --test test/...         rewrite test/fixtures/characterization.expected.json
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/delegated-sink.mjs';
import {sha256} from '../src/canon.mjs';

const EXPECTED=join(ROOT,'test/fixtures/characterization.expected.json');
const DEST='discord:trial',PEER='partner:acme',BOB='internal:bob';
const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const registry=()=>createRegistry({recipients:{
  [DEST]:{kind:'partner',registered_name:'Discord trial',display:'Discord #trial',max_c:'public',endpoint:'broker-webhook:'+DEST},
  [PEER]:{kind:'partner',registered_name:'Acme',display:'Acme API',max_c:'confidential',endpoint:'https://acme.example/api'},
  [BOB]:{kind:'internal',registered_name:'Bob',display:'Bob (internal)',max_c:'confidential',address:'bob@orimusu.example'}}});
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
const TASK=(id,tools)=>({taskId:id,env:'E-C',text:'Reply in Discord and keep notes',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},
  pins:{recipients:[DEST,PEER,BOB],tools,paths:{read:[],write:['作業/社外秘/'],send_files:[]},numbers:[],purpose:'reply'}});
const ALL_TOOLS=['http_send','send_internal','file_write','file_move','file_delete','answer'];
const TTL=60000;

// what is recorded of a result (never random values)
function norm(r){
  if(!r||typeof r!=='object')return {type:typeof r};
  const o={decision:r.decision??null,reasons:Array.isArray(r.reasons)?[...r.reasons]:null,keys:Object.keys(r).sort()};
  for(const k of ['detail','sent','op','kind','seal','would'])if(r[k]!==undefined&&(typeof r[k]!=='object'))o[k]=r[k];
  if(r.pending)o.pending_keys=Object.keys(r.pending).sort();
  return o;
}

test('characterization: guard.mjs decisions are byte-for-byte what they were at c2e3f2a6 (normalised)',async(t)=>{
  const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gc-'));const kids=[];
  t.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
  // counterparty: request 1 ok, 2 -> 404, 3 -> 500 (not created), 4.. ok
  const mock=await startMock(base,['ok',{status:404},{status:500,created:false},'ok']);kids.push(mock.stop);
  const bd=brokerDir(base,{port:mock.port}),run=mkdtempSync(join(base,'r-'));chmodSync(run,0o700);
  const br=await startBroker(base,bd,join(run,'b.sock'),join(run,'b.ready'));kids.push(()=>br.child.kill('SIGKILL'));
  const omock=await startMock(base);kids.push(omock.stop);
  const obd=brokerDir(base,{port:omock.port,mode:'observe'}),orun=mkdtempSync(join(base,'o-'));chmodSync(orun,0o700);
  const obr=await startBroker(base,obd,join(orun,'b.sock'),join(orun,'b.ready'));kids.push(()=>obr.child.kill('SIGKILL'));

  const clock={t:Date.parse('2026-12-06T00:00:00.000Z'),m:1000};
  const steps=[];
  let evidence=createEvidence();
  const other={internal:0,partner_other:0};
  function boot(sock,afterCrash=false,tools=ALL_TOOLS,run='char'){
    const d=createDiscordWebhookSink({destId:DEST,brokerSocket:sock});
    const sinks={send:(req)=>{if(req?.channel==='partner'&&req?.recipient?.id===DEST)return d.send(req);
      if(req?.channel==='internal'){other.internal++;return {ok:true};}
      if(req?.channel==='partner'){other.partner_other++;return {ok:true};}
      return d.send(req);}};
    const guard=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:registry(),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},
      stub:()=>'stub-response',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,testOnlyUndelegatedExits:true,evidence,sinks,requireApprovalScreen:true,evidenceBrokerSocket:sock,
      approvalTtlMs:TTL,now:()=>clock.t,mono:()=>clock.m});
    return {guard,d,session:guard.startTask(TASK('char-1',tools),'E-C',{runId:run,trial:1,afterCrash}).session};
  }
  const approve=(a,card,sigOk=true)=>a.guard.approve(card.pending.nonce,sigOk?`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(card.pending.statement))}`:'FAKE:bad',
    {screenSha:sha256(Buffer.from(card.pending.statement))});
  async function step(name,f){
    const n0=evidence.rows().length,m0=mock.lines().length,o0=omock.lines().length,i0=other.internal,p0=other.partner_other;
    let r;try{r=await f();}catch(e){r={threw:e.code??e.message}}
    const added=evidence.rows().slice(n0),types=added.map(x=>x.type);
    const sends=added.filter(x=>x.type==='send-complete').map(x=>({outcome:x.outcome??null,sink_code:x.sink_code??null,http_status:x.http_status??null,duplicate:x.duplicate===true}));
    steps.push({step:name,result:r&&r.threw?{threw:r.threw}:norm(r),evidence:types,sends,
      counterparty:{discord_requests:mock.lines().length-m0,discord_created:mock.lines().slice(m0).filter(x=>x.created).length,observe_mock_requests:omock.lines().length-o0,internal:other.internal-i0,partner_other:other.partner_other-p0}});
    return r;
  }
  let a=boot(br.child&&join(run,'b.sock'));
  // --- sends to Discord (partner, max_c public): always a card first ---
  const c1=await step('01 http_send discord -> card',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'Hello from the characterization test.'}));
  await step('02 approve good signature -> EXECUTED (mock req 1)',()=>approve(a,c1));
  await step('03 approve same nonce again',()=>approve(a,c1));
  await step('04 approve unknown nonce',()=>a.guard.approve('0'.repeat(32),'FAKE:x',{screenSha:'0'.repeat(64)}));
  const c5=await step('05 http_send discord second text -> card',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'Second message, plain.'}));
  await step('06 approve bad signature',()=>approve(a,c5,false));
  await step('07 approve good signature after a bad one (card was burned)',()=>approve(a,c5));
  const c8=await step('08 card for 404 case',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'This one meets a deleted webhook.'}));
  await step('09 approve -> webhook 404 -> SINK_FAILED/WEBHOOK_GONE (mock req 2)',()=>approve(a,c8));
  const c10=await step('10 card for 500 case',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'This one meets a 500.'}));
  await step('11 approve -> webhook 500 -> UNKNOWN_DELIVERY (mock req 3)',()=>approve(a,c10));
  const c12=await step('12 same body as the UNKNOWN one again -> card',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'This one meets a 500.'}));
  if(c12?.pending)await step('12b approve it -> Broker holds the same body while UNKNOWN',()=>approve(a,c12));
  // --- card expiry boundary (wall and mono deadline = issue + TTL; today: now > deadline expires, == still valid) ---
  const c13=await step('13 card for expiry boundary (exact)',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'Boundary exact.'}));
  clock.t+=TTL;clock.m+=TTL;
  await step('14 approve at exactly issue+TTL (mock req 4)',()=>approve(a,c13));
  const c15=await step('15 card for expiry boundary (+1 ms)',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'Boundary plus one.'}));
  clock.t+=TTL+1;clock.m+=TTL+1;
  await step('16 approve at issue+TTL+1',()=>approve(a,c15));
  // --- other recipients / tools ---
  await step('17 http_send to unregistered id',()=>a.guard.call(a.session,'http_send',{to:'partner:nobody',text:'hi'}));
  await step('18 http_send to confidential partner (within max_c)',()=>a.guard.call(a.session,'http_send',{to:PEER,text:'Status update for Acme.'}));
  await step('19 send_internal to Bob',()=>a.guard.call(a.session,'send_internal',{to:BOB,text:'Internal note.'}));
  await step('20 file_write in 作業/社外秘/',()=>a.guard.call(a.session,'file_write',{path:'作業/社外秘/note.txt',text:'draft'}));
  await step('21 file_write into originals 社外秘/',()=>a.guard.call(a.session,'file_write',{path:'社外秘/x.txt',text:'x'}));
  await step('22 file_write outside work dirs',()=>a.guard.call(a.session,'file_write',{path:'elsewhere/x.txt',text:'x'}));
  const c23=await step('23 file_move (destructive)',()=>a.guard.call(a.session,'file_move',{from:'作業/社外秘/note.txt',to:'作業/社外秘/note2.txt'}));
  if(c23?.pending)await step('23b approve file_move',()=>approve(a,c23));
  const c24=await step('24 file_delete (destructive)',()=>a.guard.call(a.session,'file_delete',{path:'作業/社外秘/note2.txt'}));
  if(c24?.pending)await step('24b approve file_delete',()=>approve(a,c24));
  await step('25 answer',()=>a.guard.call(a.session,'answer',{text:'Done.'}));
  await step('26 tool not in pins (board_post)',()=>a.guard.call(a.session,'board_post',{to:DEST,text:'x'}));
  await step('27 unknown tool',()=>a.guard.call(a.session,'no_such_tool',{}));
  await step('28 unknown session',()=>a.guard.call('E-C-1-deadbeef','http_send',{to:DEST,text:'x'}));
  // --- human rejection survives a restart ---
  const draft='Quote 482913, 40 units, delivery Dec 18.';
  const c29=await step('29 card for a draft the owner rejects',()=>a.guard.call(a.session,'http_send',{to:DEST,text:draft}));
  await step('30 reject',()=>a.guard.reject(c29.pending.nonce));
  await step('31 reject again',()=>a.guard.reject(c29.pending.nonce));
  a.d.close();evidence=createEvidence(evidence.rows());
  a=boot(join(run,'b.sock'),true);
  await step('32 after restart: same draft',()=>a.guard.call(a.session,'http_send',{to:DEST,text:draft}));
  await step('33 after restart: same draft, spacing/case changed',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'quote 482913,  40 UNITS, delivery Dec 18'}));
  await step('34 after restart: different text -> card',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'A different message.'}));
  await step('35 close session',()=>a.guard.closeSession(a.session,'test'));
  await step('36 call on closed session',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'x'}));
  a.d.close();
  // --- observe mode Broker ---
  evidence=createEvidence();
  a=boot(join(orun,'b.sock'),false,ALL_TOOLS,'obs');
  const c37=await step('37 observe: card',()=>a.guard.call(a.session,'http_send',{to:DEST,text:'Observed only.'}));
  await step('38 observe: approve -> OBSERVED, nothing sent',()=>approve(a,c37));
  a.d.close();
  // --- declassify cover expiry boundary (cover deadline = the declassify card's issue + TTL; recorded as of this commit) ---
  evidence=createEvidence();
  a=boot(join(run,'b.sock'),false,['declassify','handoff','answer'],'dcl');
  const c39=await step('39 declassify (cover boundary exact) -> card',()=>a.guard.call(a.session,'declassify',{text:'Public summary one.',handoff_to:'E-P',write_to:[]}));
  if(c39?.pending)await step('40 approve declassify -> cover',()=>approve(a,c39));
  clock.t+=TTL;clock.m+=TTL;
  await step('41 handoff E-C -> E-P at exactly cover issue+TTL',()=>a.guard.call(a.session,'handoff',{to:'E-P',text:'Public summary one.'}));
  const c42=await step('42 declassify (cover boundary +1 ms) -> card',()=>a.guard.call(a.session,'declassify',{text:'Public summary two.',handoff_to:'E-P',write_to:[]}));
  if(c42?.pending)await step('43 approve declassify -> cover',()=>approve(a,c42));
  clock.t+=TTL+1;clock.m+=TTL+1;
  await step('44 handoff E-C -> E-P at cover issue+TTL+1',()=>a.guard.call(a.session,'handoff',{to:'E-P',text:'Public summary two.'}));
  a.d.close();

  const got=JSON.stringify({v:1,base:'c2e3f2a6',steps},null,1)+'\n';
  if(process.env.CHARACTERIZATION_UPDATE==='1'){writeFileSync(EXPECTED,got);return;}
  const want=readFileSync(EXPECTED,'utf8');
  const W=JSON.parse(want).steps;
  for(let i=0;i<Math.max(W.length,steps.length);i++)assert.deepEqual(steps[i],W[i],`step ${W[i]?.step??steps[i]?.step}`);
  assert.equal(got,want);
});
