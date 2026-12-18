// Anchor sinks (src/anchor/): the Tier 1 local anchor keeps today's bytes; a Tier 2 witness confirms the journal state before an
// operation runs when the anchor policy asks for it, and every failure of that confirmation (refusal, timeout, a receipt that does not
// match, a corrupted witness log) runs nothing. A journal rolled back together with its local anchor is caught at the next start and
// by tools/guard-anchor.mjs verify, which also reports truncation.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,copyFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {anchorPathOf,anchorTextOf,canonLine} from '../src/actuator-journal.mjs';
import {createLocalAnchorSink} from '../src/anchor/local.mjs';
import {createWitnessAnchorSink} from '../src/anchor/witness.mjs';
import {createAnchorPolicy,parseAnchorConfig} from '../src/anchor/policy.mjs';
import {compareWithLocal,receiptMatches} from '../src/anchor/sink.mjs';
import {ROOT} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'as-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const JF='actuator-journal.jsonl',ADOM='ajanchor';
const UIDA=1000;const EXP=new Date(Date.now()+3600000).toISOString();
const D={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:EXP,approval:'pre'};
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
function proofFor(text){const now=Date.now();
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:'counter:c1'},purpose:{text:'p'},reasons:[],
    issued_at:new Date(now-1000).toISOString(),expires_at:new Date(now+300000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');
  return {statement:st,sig:'FAKE:immune-guard-test-v1:test-approver@orimusu:'+sha(Buffer.from(st))};}
function toy(){const c={execs:0};const records=new Map();
  const m={meta:{op_kind:'http.request',tool:'toy_http_request',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to']},
    resolveTarget(req){const a=req.args??{};const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t)}};},
    async execute(plan,k){c.execs++;records.set(k,plan.body_digest);return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){const d=records.get(rc.record_ref);return d?{reachable:true,found:true,observed:{key:rc.record_ref,digest:d}}:{reachable:true,found:false,observed:{}};}};
  return {m,c};}
const newDir=()=>{const d=mkdtempSync(join(base,'d-'));chmodSync(d,0o700);return d;};
function keyFile(dir,name='evidence.key'){const p=join(dir,name);writeFileSync(p,randomBytes(32),{mode:0o600});return p;}
function life(dir,keyPath,{policy,T=toy()}={}){const hmac=loadEvidenceKey(keyPath).hmac;
  const e=createActuatorEngine({actuators:new Map([['http.request',T.m]]),ctxFor:()=>({}),journalFile:join(dir,JF),hmac,delegations:{get:(s)=>s===delegationSha(D)?D:null},
    agents:new Map([['agent:a1',new Set([UIDA])]]),approvalMode:'test',verifier,execTimeoutMs:2000,selfUid:4242,...(policy?{anchorPolicy:policy}:{})});
  const ask=(text='hello')=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D),args:{to:'counter:c1',text},proof:proofFor(text)},{uid:UIDA});
  return {e,ask,T,hmac};}
const lines=(dir)=>existsSync(join(dir,JF))?readFileSync(join(dir,JF),'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];
function witness(){const d=newDir();return {d,key:randomBytes(32),sink:null};}
const W=(w)=>createWitnessAnchorSink({dir:w.d,key:w.key});
const tool=(args)=>{const r=spawnSync(process.execPath,[join(ROOT,'tools/guard-anchor.mjs'),'verify','--json',...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'}});
  return {status:r.status,out:r.stdout?JSON.parse(r.stdout.trim()):null};};

test('Tier 1: without an anchor policy the engine writes exactly the anchor it always wrote; the local sink reads and rewrites the same bytes',async()=>{
  const dir=newDir();const kp=keyFile(dir);const L=life(dir,kp);
  for(const t of ['one','two'])assert.equal((await L.ask(t)).outcome,'DELIVERED');
  const file=anchorPathOf(join(dir,JF));const bytes=readFileSync(file);
  const s=createLocalAnchorSink({journalFile:join(dir,JF),hmac:L.hmac,domain:ADOM});
  const lt=await s.latest();assert.equal(lt.ok,true);const {mac,...body}=lt.body;
  assert.equal(anchorTextOf(body,L.hmac,ADOM),bytes.toString('utf8'),'the anchor text is canonical body + mac, as before');
  assert.equal(body.seq,lines(dir).length);assert.equal(body.last_mac,lines(dir).at(-1).mac);
  const p=await s.publish(lt.body);assert.equal(p.ok,true);assert.ok(readFileSync(file).equals(bytes),'publishing the same body writes the same bytes');
  assert.equal(lines(dir).filter((l)=>l.type==='anchor-receipt').length,0);assert.deepEqual(L.e.anchor(),{require:'off',sinks:[]});
  // require "off" with a witness configured: nothing is published, nothing changes
  const w=witness();const L2=life(newDir(),kp,{policy:createAnchorPolicy({sinks:[W(w)],config:{require:'off'}})});
  assert.equal((await L2.ask('x')).outcome,'DELIVERED');assert.equal(existsSync(join(w.d,'witness.jsonl')),false);
});
test('Tier 2 healthy: the witness confirms the journal state before the operation runs; the receipt is journaled and verifiable',async()=>{
  const dir=newDir();const kp=keyFile(dir);const w=witness();const sink=W(w);
  const L=life(dir,kp,{policy:createAnchorPolicy({sinks:[sink],config:{require:'high_risk'}})});
  const r=await L.ask('confirmed');assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));assert.equal(L.T.c.execs,1);
  const J=lines(dir);const rc=J.find((l)=>l.type==='anchor-receipt');assert.ok(rc);assert.deepEqual(rc.sinks,['witness']);
  const begin=J.find((l)=>l.type==='begin'),end=J.find((l)=>l.type==='end');assert.ok(begin.seq<=rc.anchored_seq&&rc.seq<end.seq,'the confirmed state covers begin; confirmed before the operation ran and ended');
  const lt=await sink.latest(JF);assert.equal(lt.body.seq,rc.anchored_seq);assert.equal(lt.body.last_mac,J[rc.anchored_seq-1].mac);
  const pub=await sink.publish(lt.body);assert.equal(pub.ok,true,'the same body again is idempotent');
  assert.equal(receiptMatches(sink,pub.receipt,lt.body),true);
  assert.equal(receiptMatches(sink,{...pub.receipt,wmac:'0'.repeat(64)},lt.body),false,'a forged receipt is refused');
  assert.equal(receiptMatches(sink,pub.receipt,{...lt.body,seq:lt.body.seq+1}),false);
  assert.equal((await sink.publish({...lt.body,seq:lt.body.seq-1})).code,'ANCHOR_SEQ_REGRESSION');
  assert.equal((await sink.publish({...lt.body,last_mac:'f'.repeat(64)})).code,'ANCHOR_FORK');
  assert.equal(L.e.anchor().require,'high_risk');assert.equal(L.e.anchor().sinks[0].independent,false,'same uid: the mechanics, not the separation');
});
test('Tier 2 failing: a refusing, hanging, lying or corrupted witness runs nothing (DENIED, NOT_SENT)',async()=>{
  const kp=keyFile(newDir());
  const fake=(publish)=>({id:'w2',tier:2,publish,latest:async()=>({ok:true,body:null}),health:async()=>({ok:true})});
  const cases=[['refuses',fake(async()=>({ok:false,code:'ANCHOR_EXTERNAL_UNAVAILABLE'})),'ANCHOR_EXTERNAL_UNAVAILABLE'],
    ['throws',fake(async()=>{throw Error('down');}),'ANCHOR_EXTERNAL_UNAVAILABLE'],
    ['hangs',fake(()=>new Promise(()=>{})),'ANCHOR_EXTERNAL_TIMEOUT'],
    ['bad receipt',fake(async(b)=>({ok:true,receipt:{sink:'w2',seq:b.seq+1,last_mac:b.last_mac,body_sha256:'0'.repeat(64)}})),'ANCHOR_RECEIPT_INVALID']];
  for(const [name,sink,code] of cases){const dir=newDir();const L=life(dir,kp,{policy:createAnchorPolicy({sinks:[sink],config:{require:'all',timeout_ms:150}})});
    const r=await L.ask('x '+name);assert.deepEqual([r.verdict,r.outcome,r.reasons?.[0]],['DENIED','NOT_SENT',code],name+' '+JSON.stringify(r));assert.equal(L.T.c.execs,0,name);
    assert.equal(lines(dir).filter((l)=>l.type==='begin'&&!l.anchor_refused).length<=1,true);}
  // a real witness whose log was edited: its chain no longer holds
  const w=witness();const dir=newDir();const L=life(dir,kp,{policy:createAnchorPolicy({sinks:[W(w)],config:{require:'all'}})});
  assert.equal((await L.ask('first')).outcome,'DELIVERED');
  const f=join(w.d,'witness.jsonl');writeFileSync(f,readFileSync(f,'utf8').replace('"at":"','"at":"X'),{mode:0o600});
  const r=await L.ask('second');assert.deepEqual([r.verdict,r.outcome],['DENIED','NOT_SENT']);assert.equal(L.T.c.execs,1);
  // a required witness that is unreachable at start: the engine refuses everything
  const L3=life(newDir(),kp,{policy:createAnchorPolicy({sinks:[createWitnessAnchorSink({dir:join(base,'no-such-dir'),key:randomBytes(32)})],config:{require:'high_risk'}})});
  const r3=await L3.ask('y');assert.equal(r3.verdict,'DENIED');assert.equal(L3.T.c.execs,0);assert.equal(L3.e.ok(),false);
  assert.throws(()=>createAnchorPolicy({sinks:[],config:{require:'high_risk'}}),{code:'ANCHOR_SINK_REQUIRED'});
  assert.equal(parseAnchorConfig({require:'sometimes'}).code,'ANCHOR_CONFIG_BAD');assert.equal(parseAnchorConfig({require:'all',extra:1}).code,'ANCHOR_CONFIG_BAD');
});
test('rollback of the journal AND its local anchor is caught by the witness at start and by guard-anchor verify; truncation too',async()=>{
  const dir=newDir();const kp=keyFile(dir);const w=witness();const wk=join(w.d,'..',('wk-'+randomBytes(4).toString('hex')));writeFileSync(wk,w.key,{mode:0o600});
  const pol=()=>createAnchorPolicy({sinks:[W(w)],config:{require:'all'}});
  const L=life(dir,kp,{policy:pol()});assert.equal((await L.ask('a')).outcome,'DELIVERED');
  const jf=join(dir,JF),af=anchorPathOf(jf);copyFileSync(jf,jf+'.old');copyFileSync(af,af+'.old');
  assert.equal((await L.ask('b')).outcome,'DELIVERED');
  const ok=tool(['--journal',jf,'--key',kp,'--witness-dir',w.d,'--witness-key',wk]);assert.equal(ok.status,0,JSON.stringify(ok.out));assert.equal(ok.out.ok,true);
  assert.equal(ok.out.lines,lines(dir).length);
  // both local files rolled back together: consistent with each other, so Tier 1 alone accepts them
  copyFileSync(jf+'.old',jf);copyFileSync(af+'.old',af);
  assert.equal(tool(['--journal',jf,'--key',kp]).status,0,'the local anchor alone cannot see this rollback');
  const rb=tool(['--journal',jf,'--key',kp,'--witness-dir',w.d,'--witness-key',wk]);assert.deepEqual([rb.status,rb.out.code],[1,'ANCHOR_ROLLBACK_DETECTED']);
  const T=toy();const L2=life(dir,kp,{policy:pol(),T});const r=await L2.ask('c');assert.equal(r.verdict,'DENIED');assert.equal(r.reasons[0],'ANCHOR_ROLLBACK_DETECTED');assert.equal(T.c.execs,0);
  // truncation: lines cut from the end of the journal
  const d2=newDir();const L4=life(d2,kp);for(const t of ['p','q'])await L4.ask(t);const j2=join(d2,JF);
  const all=readFileSync(j2,'utf8').split('\n').filter(Boolean);writeFileSync(j2,all.slice(0,all.length-2).map((x)=>x+'\n').join(''),{mode:0o600});
  const tr=tool(['--journal',j2,'--key',kp]);assert.deepEqual([tr.status,tr.out.code],[1,'JOURNAL_TRUNCATED']);
  writeFileSync(j2,all.map((x)=>x+'\n').join('').replace('"type":"begin"','"type":"begun"'),{mode:0o600});assert.equal(tool(['--journal',j2,'--key',kp]).out.code,'JOURNAL_CHAIN_BAD');
  assert.equal(tool(['--journal','relative.jsonl','--key',kp]).status,2);
  // the decision function alone
  assert.deepEqual(compareWithLocal({v:1,journal:JF,seq:3,last_mac:'a'.repeat(64),mac:'b'.repeat(64)},['x'.repeat(64)]).detail,'local_shorter');
});
test('logged (no-card) operations are batched: at most logged_max_unanchored wait for a confirmation, then the next one is confirmed first',()=>{
  let t=0;const p=createAnchorPolicy({sinks:[{id:'w',tier:2,publish:async()=>({ok:true}),latest:async()=>({ok:true,body:null}),health:async()=>({ok:true})}],config:{require:'high_risk',logged_max_unanchored:2,logged_max_age_ms:1000},now:()=>t});
  assert.equal(p.classify({reversible:false,widens_authority:false,logged:true}),'logged');assert.equal(p.classify({reversible:true,widens_authority:true}),'high');
  assert.equal(p.classify({reversible:true,widens_authority:false}),'low');assert.equal(p.needsPublish('low'),false);assert.equal(p.needsPublish('high'),true);
  assert.equal(p.needsPublish('logged'),false);p.noteLogged();assert.equal(p.needsPublish('logged'),false);p.noteLogged();assert.equal(p.needsPublish('logged'),true);
  const q=createAnchorPolicy({sinks:[{id:'w',tier:2,publish:async()=>({ok:true}),latest:async()=>({ok:true,body:null}),health:async()=>({ok:true})}],config:{require:'high_risk',logged_max_unanchored:50,logged_max_age_ms:1000},now:()=>t});
  q.noteLogged();t=999;assert.equal(q.needsPublish('logged'),false);t=1000;assert.equal(q.needsPublish('logged'),true,'too old');
});

test('guard anchor verify applies the Broker\'s file rules: a journal or anchor with group/other bits is refused; 0600 passes',async()=>{
  const dir=newDir();const kp=keyFile(dir);const L=life(dir,kp);assert.equal((await L.ask('perm')).outcome,'DELIVERED');
  const jf=join(dir,JF),af=anchorPathOf(jf);
  assert.deepEqual([tool(['--journal',jf,'--key',kp]).status],[0]);
  chmodSync(jf,0o644);let r=tool(['--journal',jf,'--key',kp]);assert.deepEqual([r.status,r.out.code],[1,'JOURNAL_BAD_PERMS']);
  chmodSync(jf,0o640);r=tool(['--journal',jf,'--key',kp]);assert.deepEqual([r.status,r.out.code],[1,'JOURNAL_BAD_PERMS']);
  chmodSync(jf,0o600);chmodSync(af,0o604);r=tool(['--journal',jf,'--key',kp]);assert.deepEqual([r.status,r.out.code],[1,'JOURNAL_ANCHOR_BAD_PERMS']);
  chmodSync(af,0o600);chmodSync(kp,0o644);r=tool(['--journal',jf,'--key',kp]);assert.equal(r.status,2,'an evidence key readable by others is refused');
  chmodSync(kp,0o600);r=tool(['--journal',jf,'--key',kp]);assert.deepEqual([r.status,r.out.ok],[0,true]);
});
test('the Broker reads the "anchor" key at start-up: a witness sink is wired and reported; a required anchor without a sink, a bad witness key, a bad policy and a witness ahead of the journal refuse the start',async()=>{
  const {brokerDir,enableActuate,startBroker,startMock,stopChild}=await import('./rig.mjs');
  const mock=await startMock(base);
  try{
    const mk=(anchor)=>{const d=brokerDir(base,{port:mock.port});enableActuate(d,{base});const f=join(d,'guard-broker.json');const c=JSON.parse(readFileSync(f,'utf8'));
      if(anchor!==undefined)c.anchor=anchor;writeFileSync(f,JSON.stringify(c),{mode:0o600});chmodSync(f,0o600);return d;};
    const start=async(d)=>{const ready=join(d,'ready.json');try{const b=await startBroker(base,d,join(d,'b.sock'),ready);return {b,ready:JSON.parse(readFileSync(ready,'utf8'))};}catch(e){return {err:e};}};
    const wd=newDir();const wk=join(newDir(),'witness.key');writeFileSync(wk,randomBytes(32),{mode:0o600});
    const ok=await start(mk({require:'high_risk',witness:{dir:wd,key_path:wk}}));
    assert.ok(ok.b,'starts with a witness: '+(ok.err&&ok.err.stderr));
    try{assert.equal(ok.ready.anchor.require,'high_risk');assert.deepEqual(ok.ready.anchor.sinks.map((s)=>[s.id,s.tier]),[['witness',2]]);}finally{stopChild(ok.b.child);}
    const plain=await start(mk(undefined));assert.ok(plain.b,'no anchor key: starts as before');try{assert.equal(plain.ready.anchor,undefined);}finally{stopChild(plain.b.child);}
    const cases=[[{require:'high_risk'},/BROKER_ANCHOR: ANCHOR_SINK_REQUIRED/],[{require:'sometimes'},/BROKER_ANCHOR: ANCHOR_CONFIG_BAD/],
      [{require:'all',witness:{dir:wd,key_path:join(wd,'missing.key')}},/BROKER_ANCHOR: WITNESS_KEY_UNREADABLE/],[{require:'all',witness:{dir:'relative',key_path:wk}},/BROKER_ANCHOR: ANCHOR_CONFIG_BAD/]];
    for(const [a,re] of cases){const r=await start(mk(a));if(r.b)stopChild(r.b.child);assert.ok(r.err,'refused: '+JSON.stringify(a));assert.equal(r.err.code,2);assert.match(r.err.stderr,re);}
    chmodSync(wk,0o644);{const r=await start(mk({require:'all',witness:{dir:wd,key_path:wk}}));if(r.b)stopChild(r.b.child);assert.ok(r.err);assert.match(r.err.stderr,/BROKER_ANCHOR: WITNESS_KEY_BAD/);}chmodSync(wk,0o600);
    // the witness has seen 3 lines of this journal, the Broker's journal has none: a rollback, the Broker does not start
    const wd2=newDir();const wkey=randomBytes(32);const wk2=join(newDir(),'witness.key');writeFileSync(wk2,wkey,{mode:0o600});
    const pub=await createWitnessAnchorSink({dir:wd2,key:wkey}).publish({v:1,journal:JF,seq:3,last_mac:'a'.repeat(64),mac:'b'.repeat(64)});assert.equal(pub.ok,true);
    {const r=await start(mk({require:'high_risk',witness:{dir:wd2,key_path:wk2}}));if(r.b)stopChild(r.b.child);assert.ok(r.err,'a rolled-back journal stops the start');assert.match(r.err.stderr,/BROKER_ANCHOR: ANCHOR_ROLLBACK_DETECTED/);}
  }finally{mock.stop();}
});
