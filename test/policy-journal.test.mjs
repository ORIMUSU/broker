// Policy changes in the Broker journal: every change of the delegations file is journaled (before / after sha256, the delegations added
// and removed, file owner uid and the program) before any request is decided on it; a restart diffs against the last journaled state;
// Broker settings at start are journaled as one sha256 per setting; a failed journal write refuses the request. guard journal policy
// renders these lines with local-offset times.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,renameSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHmac,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {createDelegationStore} from '../src/delegation-store.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {checkJournalChain} from '../src/actuate-record-verify.mjs';
import {lines as renderLines} from '../src/cli/guard-journal-cli.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const FB=mkdtempSync(join(ROOT,'.tmp-run','pol-'));chmodSync(FB,0o700);test.after(()=>rmSync(FB,{recursive:true,force:true}));
const EXP=new Date(Date.now()+3600000).toISOString();
const D=(id,approval='card')=>({v:1,delegator:'owner:t',agent:'agent:a1',op_kind:'slack.post',target:{kind:'slack_channel',id},conditions:[],expires_at:EXP,approval});
const fake={meta:Object.freeze({op_kind:'slack.post',tool:'slack_post',target_kind:'slack_channel',exit:'EXIT-SEND-PARTNER',target_ns:Object.freeze(['slack:']),reversible:false,widens_authority:false}),
  resolveTarget(){return {ok:false,code:'FAKE_RESOLVED'};},execute(){throw Error('never');},verify(){return {ok:false};}};
function setup(){const dir=mkdtempSync(join(FB,'b-'));chmodSync(dir,0o700);const dd=join(dir,'d');writeFileSync(join(dir,'.k'),'');
  rmSync(join(dir,'.k'));const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const dpath=join(dir,'delegations.json');
  const put=(arr)=>{const tmp=dpath+'.new';writeFileSync(tmp,JSON.stringify(arr),{mode:0o600});chmodSync(tmp,0o600);renameSync(tmp,dpath);};
  const hmac=(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex');
  const engine=(o={})=>createActuatorEngine({actuators:new Map([['slack.post',fake]]),ctxFor:()=>({config:{}}),journalFile:file,hmac:o.hmac??hmac,
    delegations:createDelegationStore(dpath),agents:new Map([['agent:a1',new Set([3200])]]),approvalMode:'test',selfUid:4242,verifier:async()=>false,...(o.settings?{policySettings:o.settings}:{})});
  const rows=()=>readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));
  const pol=()=>rows().filter((r)=>r.type==='policy-change');
  return {dir,put,engine,rows,pol,hmac,file,dd};}
const ask=(e,d)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'slack.post',delegation_sha:delegationSha(d),args:{channel:'trial',text:'x'}},{uid:3200});
test('delegations file: journaled at start, again only when it changes (added / removed with records), and across a restart as a diff against the journal',async()=>{
  const S=setup();const a=D('slack:a'),b=D('slack:b'),c=D('slack:c','pre');
  S.put([a,b]);let E=S.engine({settings:{'broker.agents':'1'.repeat(64)}});
  let P=S.pol();assert.equal(P.length,2,'settings + delegations at start');
  const ds=P.find((r)=>r.what==='delegations');assert.equal(ds.before_sha256,null);assert.match(ds.after_sha256,/^[0-9a-f]{64}$/);
  assert.deepEqual(ds.added.map((x)=>x.delegation_sha).sort(),[delegationSha(a),delegationSha(b)].sort());assert.deepEqual(ds.removed,[]);
  assert.equal(ds.actor.uid,process.getuid());assert.equal(ds.actor.cli,'delegations file edit');assert.equal(ds.file.uid,process.getuid());
  await ask(E,a);assert.equal(S.pol().length,2,'unchanged file: no new line');
  await new Promise((r)=>setTimeout(r,15));S.put([a,c]);
  const r=await ask(E,c);assert.notEqual(r.reason,'POLICY_JOURNAL_FAILED');
  P=S.pol();assert.equal(P.length,3);const ch=P[2];assert.equal(ch.before_sha256,ds.after_sha256,'chained to the last journaled state');
  assert.deepEqual(ch.added.map((x)=>x.delegation_sha),[delegationSha(c)]);assert.deepEqual(ch.removed.map((x)=>x.delegation_sha),[delegationSha(b)]);
  assert.equal(ch.added[0].record.approval,'pre','the record itself is in the line');
  const seqBefore=ch.seq;
  // the policy line comes before anything decided on the new file
  assert.ok(S.rows().filter((x)=>x.seq>seqBefore).every((x)=>x.type!=='policy-change'));
  // restart with an edit made while the Broker was down: the diff is against the journal, not lost
  await new Promise((r)=>setTimeout(r,15));S.put([c]);
  E=S.engine({settings:{'broker.agents':'2'.repeat(64)}});P=S.pol();assert.equal(P.length,5,'settings changed + delegations changed');
  const st=P.find((x)=>x.seq>seqBefore&&x.what==='broker-settings');assert.deepEqual(st.changed,{'broker.agents':{before:'1'.repeat(64),after:'2'.repeat(64)}});
  const dl=P.find((x)=>x.seq>seqBefore&&x.what==='delegations');assert.deepEqual(dl.removed.map((x)=>x.delegation_sha),[delegationSha(a)]);assert.deepEqual(dl.added,[]);
  E=S.engine({settings:{'broker.agents':'2'.repeat(64)}});assert.equal(S.pol().length,5,'same settings and file after another restart: no line');
  // a missing / unusable file is journaled too (after_sha256 null), and so is its return
  rmSync(join(S.dir,'delegations.json'));await ask(E,c);P=S.pol();assert.equal(P.at(-1).after_sha256,null);assert.equal(P.at(-1).status,'DELEGATIONS_MISSING');
  assert.deepEqual(P.at(-1).removed.map((x)=>x.delegation_sha),[delegationSha(c)]);
  // the whole journal is one HMAC chain (tampering with a policy line is detected by the usual check)
  assert.equal(checkJournalChain(readFileSync(S.file,'utf8'),S.hmac).ok,true);
  const txt=readFileSync(S.file,'utf8').replace('"approval":"pre"','"approval":"card"');assert.equal(checkJournalChain(txt,S.hmac).ok,false);
});
test('a failed policy-change write refuses the request (POLICY_JOURNAL_FAILED); nothing is decided on an unjournaled delegation set',async()=>{
  const S=setup();const a=D('slack:a');S.put([a]);
  let fail=false;const hmac=(raw,dm)=>{if(fail&&raw.includes('"type":"policy-change"'))throw Object.assign(Error('X'),{code:'ACTUATOR_JOURNAL_WRITE_FAILED'});return S.hmac(raw,dm);};
  const E=S.engine({hmac});await new Promise((r)=>setTimeout(r,15));S.put([a,D('slack:b')]);fail=true;
  const r=await ask(E,a);assert.deepEqual([r.verdict,r.reason],['DENIED','POLICY_JOURNAL_FAILED'],JSON.stringify(r));
});
test('guard journal policy rendering: local-offset times, added / removed delegations, settings changes, grants with the OS user and program',()=>{
  const TSR=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d  seq /;
  const L=renderLines({type:'policy-change',what:'delegations',seq:4,at:'2026-12-14T11:00:00.123Z',before_sha256:'a'.repeat(64),after_sha256:'b'.repeat(64),status:'OK',
    added:[{delegation_sha:'c'.repeat(64),record:D('slack:new','pre')}],removed:[{delegation_sha:'d'.repeat(64),record:D('slack:old')}],actor:{uid:1000,user:'alice',cli:'delegations file edit'},file:{mtime:'2026-12-14T10:59:00.000Z'}});
  assert.match(L[0],TSR);assert.match(L[0],/delegations aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb/);assert.match(L[0],/uid 1000 \(alice\) via delegations file edit/);
  assert.match(L[1],/^    \+ cccccccccccccccc  slack\.post  agent:a1  slack:new  approval pre/);assert.match(L[2],/^    - dddddddddddddddd  slack\.post/);
  const G=renderLines({type:'grant',seq:5,at:'2026-12-14T11:00:01.000Z',grant_id:'e'.repeat(32),op_kind:'slack.post',target_pattern:'slack:*',agent:'agent:a1',max_uses:3,expires_at:'x',actor:{uid:1000,user:'alice',cli:'guard grant issue'}});
  assert.match(G[0],TSR);assert.match(G[0],/grant issued e{32}  slack\.post on slack:\*  for agent:a1  3 uses/);assert.match(G[0],/via guard grant issue/);
  const C=renderLines({type:'policy-change',what:'broker-settings',seq:1,at:'2026-12-14T11:00:00.000Z',changed:{'broker.agents':{before:null,after:'f'.repeat(64)}},actor:{uid:1000,user:'alice',cli:'guard-broker start'}});
  assert.match(C[1],/~ broker\.agents  none -> ffffffffffffffff/);
  const X=renderLines({type:'grant-revoke',seq:6,at:'2026-12-14T11:00:02.000Z',grant_id:'e'.repeat(32),actor:{uid:1000,user:'alice\u202e',cli:'guard grant revoke'}});
  assert.ok(!X[0].includes('\u202e'),'control characters are not printed');
});
