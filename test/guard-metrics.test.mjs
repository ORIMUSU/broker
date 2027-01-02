// tools/guard-metrics.mjs: approval-fatigue metrics from actuator journals and Guard evidence. Read-only, counts and rates only
// (never a body, preview, token, target or request id), --help / --version rc 0, every usage or input error rc 2 with a next step.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,mkdirSync,chmodSync,readFileSync,statSync,readdirSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHmac,randomBytes,createHash} from 'node:crypto';
import {computeMetrics,parseText,renderTable} from '../tools/guard-metrics.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');const CLI=join(ROOT,'tools','guard-metrics.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gm-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const run=(...a)=>{const r=spawnSync(process.execPath,[CLI,...a],{encoding:'utf8',cwd:base});return {rc:r.status,out:r.stdout,err:r.stderr};};
const TOKEN='ghp_'+'D'.repeat(36),BODY='SECRET BODY do not print',TARGET='discord:secret-target-42',URL='https://hooks.example.invalid/T000/B000/xyz';
const J=(type,at,f={})=>({type,...f,seq:1,prev:'0'.repeat(64),at,mac:'a'.repeat(64)});
const rid=(n)=>n.padEnd(32,'0');
const journal=[
  J('card','2026-12-10T10:00:00.000Z',{request_id:rid('c1'),op_kind:'git.push',deadline:Date.parse('2026-12-10T10:10:00Z'),nonce:'n1',plan_k:TOKEN}),
  J('approve','2026-12-10T10:00:01.500Z',{request_id:rid('c1')}),
  J('begin','2026-12-10T10:00:02.000Z',{attempt_id:rid('c1'),op_kind:'git.push',ref:'c1'}),
  J('card','2026-12-10T11:00:00.000Z',{request_id:rid('c2'),op_kind:'mail.send',deadline:Date.parse('2026-12-10T11:10:00Z'),content:BODY}),
  J('approve','2026-12-10T11:00:30.000Z',{request_id:rid('c2')}),
  J('card','2026-12-10T12:00:00.000Z',{request_id:rid('c3'),op_kind:'slack.post',deadline:Date.parse('2026-12-10T12:10:00Z'),target_id:TARGET}),
  J('reject','2026-12-10T12:00:09.000Z',{request_id:rid('c3')}),
  J('card','2026-12-11T09:00:00.000Z',{request_id:rid('c4'),op_kind:'git.push',deadline:Date.parse('2026-12-11T09:10:00Z')}),
  J('approve','2026-12-11T09:00:05.000Z',{request_id:rid('c4')}),
  J('card','2026-12-11T09:30:00.000Z',{request_id:rid('c5'),op_kind:'http.request',deadline:Date.parse('2026-12-11T09:40:00Z'),url:URL}),
  J('card','2026-12-11T09:45:00.000Z',{request_id:rid('c6'),op_kind:'discord.post',deadline:Date.parse('2099-01-01T00:00:00Z')}),
  J('card','2026-12-11T09:50:00.000Z',{request_id:rid('c7'),op_kind:'Evil Op; '+TOKEN,deadline:Date.parse('2026-12-11T10:00:00Z')}),
  J('burn','2026-12-11T09:50:03.000Z',{request_id:rid('c7')}),
  J('begin','2026-12-11T10:00:00.000Z',{attempt_id:rid('b1'),op_kind:'file.move',ref:'b1'}),
  J('begin','2026-12-11T10:01:00.000Z',{attempt_id:rid('b2'),op_kind:'mail.send',ref:'b2',proof_k:'p'.repeat(64)}),
  J('git-push-logged','2026-12-11T10:02:00.000Z',{phase:'intent',request_id:rid('l1'),op_kind:'git.push',ref:'refs/heads/feature/secret-branch',commit:'c'.repeat(40),path:'notes/private.txt',digest:'d'.repeat(64)}),
  J('begin','2026-12-11T10:02:00.100Z',{attempt_id:rid('l1'),op_kind:'git.push',ref:'l1'}),
  J('git-push-logged','2026-12-11T10:02:01.000Z',{phase:'result',request_id:rid('l1'),op_kind:'git.push',ref:'refs/heads/feature/secret-branch',commit:'e'.repeat(40),outcome:'DELIVERED'}),
];
const E=(type,f)=>({seq:0,type,...f,prev:null,hash:'b'.repeat(64)});
const evidence=[
  E('read-audit',{op:'read_file',target:'secret/path.txt',result:'AUTO'}),E('read-audit',{op:'read_web',result:'AUTO'}),E('read-audit',{op:'read_mail',result:'AUTO'}),
  E('read-audit',{op:'read_task',result:'DENY',code:'LABEL_INVALID'}),
  E('decision',{op:'send_mail',decision:'AUTO',reasons:[]}),E('decision',{op:'http_send',decision:'DENY',reasons:['RECIPIENT_UNREGISTERED'],token:TOKEN}),
  E('decision',{op:'post_board',decision:'DENY',reasons:['DECLASSIFY_REQUIRED']}),E('decision',{op:'send_mail',decision:'APPROVE',reasons:['ABOVE_RECIPIENT_CEILING']}),
  E('decision',{op:'read_file',decision:'AUTO',reasons:[]}),
  E('approval',{nonce:'x',result:'EXPIRED_SWEPT'}),E('approval',{nonce:'y',result:'DENY',reasons:['NO_PENDING']}),
];
const jl=(rows)=>rows.map((r)=>JSON.stringify(r)).join('\n')+'\n';
function fixture(){const d=mkdtempSync(join(base,'in-'));writeFileSync(join(d,'actuator-journal.jsonl'),jl(journal));mkdirSync(join(d,'guard'));writeFileSync(join(d,'guard','evidence.json'),JSON.stringify(evidence));return d;}
const NOW='2026-12-12T00:00:00Z';
const leak=(s)=>[TOKEN,BODY,TARGET,URL,'secret-branch','private.txt','secret/path','Evil',rid('c1'),'d'.repeat(64),'cccccccccc'].filter((x)=>s.includes(x));

test('--json: card counts per day and per operation kind, AUTO / APPROVE / DENY shares with the AUTO breakdown, latency and rates',()=>{
  const d=fixture();const r=run('--json','--now',NOW,d);assert.equal(r.rc,0,r.err);const m=JSON.parse(r.out);
  assert.deepEqual(m.inputs,{rows:29,journal_rows:18,evidence_rows:11,days:['2026-12-10','2026-12-11']});
  assert.equal(m.cards.total,7);assert.deepEqual(m.cards.by_day,{'2026-12-10':3,'2026-12-11':4});assert.equal(m.cards.per_day_mean,3.5);
  assert.deepEqual(m.cards.by_op,{'discord.post':1,'git.push':2,'http.request':1,'mail.send':1,'slack.post':1,unknown:1});
  assert.deepEqual(m.cards.by_day_op['2026-12-10'],{'git.push':1,'mail.send':1,'slack.post':1});
  assert.deepEqual([m.decisions.total,m.decisions.AUTO,m.decisions.APPROVE,m.decisions.DENY],[18,6,9,3]);
  assert.deepEqual(m.decisions.share,{AUTO:0.3333,APPROVE:0.5,DENY:0.1667});
  assert.deepEqual(m.decisions.auto_breakdown,{read_audit:{count:3,share_of_auto:0.5},git_push_logged:{count:1,share_of_auto:0.1667},other:{count:2,share_of_auto:0.3333}});
  assert.deepEqual(m.response_time_ms,{count:3,median:5000,p95:30000,min:1500,max:30000,under_2s:{count:1,rate:0.3333}});
  assert.deepEqual(m.outcomes,{approved:3,rejected:1,bad_signature:1,expired:1,pending:1,deny_rate:0.1429,expiry_rate:0.1429});
  assert.deepEqual(m.guard_approvals,{rows:2,denied:1,expired:1});
  assert.deepEqual(leak(r.out),[],'no secret, body, target, path or request id in the JSON');assert.equal(r.err,'');
});
test('human summary table: the same figures, no secret or body',()=>{
  const d=fixture();const r=run('--now',NOW,d);assert.equal(r.rc,0,r.err);
  for(const s of ['Owner cards','2026-12-10','git.push 1','Decisions','read-audit','git-push-logged','APPROVE','DENY','median','5.00 s','p95','30.0 s','under 2 s (rubber-stamp)','33.3%','deny rate','14.3%','expiry rate'])assert.ok(r.out.includes(s),s);
  assert.deepEqual(leak(r.out),[]);
});
test('a still-pending card counts as expired only once --now is past its deadline',()=>{
  const d=fixture();const a=JSON.parse(run('--json','--now','2026-12-11T09:35:00Z',d).out).outcomes;assert.deepEqual([a.expired,a.pending],[0,2]);
  const b=JSON.parse(run('--json','--now','2100-01-01T00:00:00Z',d).out).outcomes;assert.deepEqual([b.expired,b.pending],[2,0]);
});
test('single files, JSON Lines and JSON arrays are all accepted; a directory is scanned; the inputs are not modified',()=>{
  const d=fixture();const f=join(d,'actuator-journal.jsonl');const before=readFileSync(f);const mt=statSync(f).mtimeMs;const names=readdirSync(d).sort();
  const one=JSON.parse(run('--json','--now',NOW,f).out);assert.equal(one.cards.total,7);assert.equal(one.inputs.evidence_rows,0);
  const ev=JSON.parse(run('--json',join(d,'guard','evidence.json')).out);assert.equal(ev.decisions.auto_breakdown.read_audit.count,3);assert.equal(ev.cards.total,0);
  assert.deepEqual(readFileSync(f),before);assert.equal(statSync(f).mtimeMs,mt);assert.deepEqual(readdirSync(d).sort(),names,'nothing created');
});
test('real actuator journal from the engine: a card, an approval, a pre-approved run; metrics read it',async()=>{
  const dir=mkdtempSync(join(base,'eng-'));chmodSync(dir,0o700);const key=randomBytes(32);const sha=(s)=>createHash('sha256').update(s).digest('hex');
  const mk=(kind,rev)=>({meta:{op_kind:kind,tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],reversible:rev,widens_authority:false,target_ns:['x:']},
    resolveTarget:(req)=>({ok:true,plan:{target_kind:'counter',target_id:req.args.to,facts:{chars:req.args.text.length},body:{content:req.args.text},body_digest:sha(req.args.text)}}),
    async execute(plan,k){return {outcome:'DELIVERED',record_ref:k,claims:{}};},async verify(){return {reachable:true,found:true,observed:{}};}});
  const dl=(kind)=>({v:1,delegator:'owner:t',agent:'agent:a1',op_kind:kind,target:{kind:'counter',id_pattern:'x:*'},conditions:[],expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'});
  const D1=dl('http.request'),D2=dl('mail.send');
  const e=createActuatorEngine({actuators:new Map([['http.request',mk('http.request',true)],['mail.send',mk('mail.send',false)]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),
    hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),delegations:{get:(s)=>s===delegationSha(D1)?D1:s===delegationSha(D2)?D2:null},
    agents:new Map([['agent:a1',new Set([1000])]]),approvalMode:'test',guardHostUids:[2000],guardUidEnabled:true,selfUid:4242,verifier:async()=>true});
  const ask=(kind,D,id)=>e.request({request_id:id,agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(D),args:{to:'x:t',text:BODY}},{uid:2000});
  assert.equal((await ask('http.request',D1,randomBytes(16).toString('hex'))).outcome,'DELIVERED');
  const id=randomBytes(16).toString('hex');assert.equal((await ask('mail.send',D2,id)).reason,'CARD_PENDING');
  assert.equal((await e.approve({request_id:id,sig:'s'})).approved,true);
  const r=run('--json',dir);assert.equal(r.rc,0,r.err);const m=JSON.parse(r.out);
  assert.equal(m.cards.total,1);assert.deepEqual(m.cards.by_op,{'mail.send':1});assert.equal(m.outcomes.approved,1);assert.equal(m.response_time_ms.count,1);
  assert.equal(m.decisions.auto_breakdown.other.count,1);assert.equal(m.decisions.APPROVE,1);assert.deepEqual(leak(r.out),[]);
});
test('--help / -h and --version / -v exit 0',()=>{
  for(const a of ['--help','-h']){const r=run(a);assert.equal(r.rc,0);assert.match(r.out,/^usage: guard-metrics /);assert.match(r.out,/--json/);}
  for(const a of ['--version','-v']){const r=run(a);assert.equal(r.rc,0);assert.match(r.out,/^guard-metrics \d+\.\d+\.\d+/);}
});
test('usage and input errors exit 2 with the cause and a next step, and never echo a line\'s content',()=>{
  const d=mkdtempSync(join(base,'bad-'));
  writeFileSync(join(d,'torn.jsonl'),JSON.stringify(journal[0])+'\n{"type":"card","content":"'+BODY+'"\n');
  writeFileSync(join(d,'notrow.jsonl'),JSON.stringify({hello:TOKEN})+'\n');
  writeFileSync(join(d,'array.json'),'['+JSON.stringify({x:TOKEN}));
  mkdirSync(join(d,'empty'));
  const cases=[[[]],[['--bogus',d]],[['--now','yesterday',d]],[['--now']],[[join(d,'missing.jsonl')]],[[join(d,'torn.jsonl')],'line 2'],[[join(d,'notrow.jsonl')],'line 1'],[[join(d,'array.json')]],[[join(d,'empty')]]];
  for(const [a,where] of cases){const r=run(...a);assert.equal(r.rc,2,JSON.stringify(a)+' '+r.err);assert.match(r.err,/^guard-metrics: /);assert.match(r.err,/Next step: /);assert.equal(r.out,'');
    if(where)assert.ok(r.err.includes(where),where);assert.deepEqual(leak(r.err),[],JSON.stringify(a));}
});
test('pure functions: parseText refuses a row without a type; renderTable prints counts only',()=>{
  assert.throws(()=>parseText('{"x":1}\n','f'));
  const m=computeMetrics(parseText(jl(journal),'j'),{now:Date.parse(NOW)});const t=renderTable(m);assert.deepEqual(leak(t),[]);assert.match(t,/Owner cards/);
});
test('op_kind keys: only the known Broker operation kinds; any other op_kind string in a log is aggregated as "unknown" (no spoofed keys)',async()=>{
  const GM=await import('../tools/guard-metrics.mjs');const {AXES}=await import('../src/actuators/index.mjs');
  assert.deepEqual([...GM.KNOWN_OPS].sort(),Object.keys(AXES).sort(),'the metrics list matches the Broker operation registry');
  const at=(s)=>'2026-12-11T09:00:0'+s+'.000Z';
  const rows=['git.push','Git.Push','git.push ','evil.op','total','__proto__','constructor','a.b.c',7,null,'slack.post'].map((op,i)=>({src:'journal',
    row:{type:'card',at:at(i%10),mac:'m'.repeat(64),request_id:'r'+i,op_kind:op,deadline:Date.parse('2099-01-01T00:00:00Z')}}));
  const m=GM.computeMetrics(rows,{now:Date.parse('2026-12-11T10:00:00Z')});
  assert.deepEqual(m.cards.by_op,{'git.push':1,'slack.post':1,unknown:9});
  assert.equal(GM.opName('__proto__'),'unknown');assert.equal(GM.opName('mail.send'),'mail.send');
  const day=Object.values(m.cards.by_day_op??{})[0];if(day)assert.deepEqual(Object.keys(day).sort(),['git.push','slack.post','unknown']);
});
test('receiver journal: an approve_intent line is neither a card nor an outcome (no double counting)',()=>{
  const row=(type,at,f={})=>({src:'journal',row:{type,at,request_id:'q'.repeat(32),chain:'c'.repeat(64),...f}});
  const m=computeMetrics([row('card','2026-12-11T09:00:00.000Z',{op_kind:'http.request',deadline:Date.parse('2026-12-11T09:10:00Z')}),
    row('approve_intent','2026-12-11T09:00:03.000Z'),row('approve','2026-12-11T09:00:04.000Z')],{now:Date.parse('2026-12-11T10:00:00Z')});
  assert.equal(m.cards.total,1);assert.equal(m.outcomes.approved,1);assert.equal(m.response_time_ms.count,1);assert.equal(m.response_time_ms.median,4000);
  assert.equal(m.decisions.APPROVE,1);assert.equal(m.decisions.AUTO,0);
  const t=parseText(['card','approve_intent','approve'].map((ty,i)=>JSON.stringify({type:ty,at:'2026-12-11T09:00:0'+i+'.000Z',request_id:'r'.repeat(32),chain:'c'.repeat(64),...(ty==='card'?{op_kind:'git.push'}:{})})).join('\n'),'j.jsonl');
  assert.deepEqual(t.map((x)=>x.src),['journal','journal','journal']);
});
test('Broker journal + approval-receiver journal together: an approval through the receiver is counted once (no double APPROVE)',()=>{
  const B=(type,at,f={})=>({src:'journal',row:{type,...f,seq:1,prev:'0'.repeat(64),at,mac:'a'.repeat(64)}});
  const Q=(type,at,f={})=>({src:'journal',row:{type,at,chain:'c'.repeat(64),...f}});
  const now=Date.parse('2026-12-11T12:00:00Z');
  const recv=[Q('card','2026-12-11T09:00:00.000Z',{request_id:'a'.repeat(32),op_kind:'slack.post',deadline:Date.parse('2026-12-11T09:10:00Z')}),
    Q('approve_intent','2026-12-11T09:00:06.000Z',{request_id:'a'.repeat(32)}),Q('approve','2026-12-11T09:00:07.000Z',{request_id:'a'.repeat(32)})];
  const brokerRun=B('begin','2026-12-11T09:00:06.500Z',{attempt_id:'r1'.padEnd(32,'0'),op_kind:'slack.post',ref:'r1',proof_k:'p'.repeat(64)});
  const alone=computeMetrics(recv,{now}),broker=computeMetrics([brokerRun],{now}),both=computeMetrics([...recv,brokerRun],{now});
  assert.equal(alone.decisions.APPROVE,1,'receiver journal alone');assert.equal(broker.decisions.APPROVE,1,'Broker journal alone');
  assert.equal(both.decisions.APPROVE,1,'both journals: still one approval');assert.equal(both.decisions.total,1);
  assert.equal(both.cards.total,1);assert.equal(both.outcomes.approved,1);assert.equal(both.response_time_ms.count,1);assert.equal(both.response_time_ms.median,7000);
  // an owner-signed run that did NOT come through the receiver is still counted
  const other=B('begin','2026-12-11T10:00:00.000Z',{attempt_id:'r2'.padEnd(32,'0'),op_kind:'mail.send',ref:'r2',proof_k:'q'.repeat(64)});
  assert.equal(computeMetrics([...recv,brokerRun,other],{now}).decisions.APPROVE,2);
  // a receiver card that was refused (burned) never ran, so it does not absorb a Broker run
  const burned=[Q('card','2026-12-11T11:00:00.000Z',{request_id:'b'.repeat(32),op_kind:'http.request',deadline:Date.parse('2026-12-11T11:10:00Z')}),Q('burn','2026-12-11T11:00:01.000Z',{request_id:'b'.repeat(32)})];
  assert.equal(computeMetrics([...recv,...burned,brokerRun,other],{now}).decisions.APPROVE,3);
  // the same through the CLI with the two journal files side by side
  const d=join(base,'two-journals');mkdirSync(d,{recursive:true});
  writeFileSync(join(d,'actuator-journal.jsonl'),[brokerRun.row].map((x)=>JSON.stringify(x)).join('\n')+'\n');
  writeFileSync(join(d,'approval-journal.jsonl'),recv.map((x)=>JSON.stringify(x.row)).join('\n')+'\n');
  const r=run('--json','--now','2026-12-11T12:00:00Z',d);assert.equal(r.rc,0,r.err);const j=JSON.parse(r.out);
  assert.equal(j.decisions.APPROVE,1);assert.equal(j.cards.total,1);assert.equal(j.inputs.journal_rows,4);
});

test('--prometheus and --otlp print the same figures and leak none of the rows',()=>{
  const d=fixture();const m=JSON.parse(run('--json','--now',NOW,d).out);
  const p=run('--prometheus','--now',NOW,d);assert.equal(p.rc,0,p.err);assert.deepEqual(leak(p.out),[]);
  const got=new Map();for(const l of p.out.trim().split('\n')){if(l.startsWith('# ')){assert.match(l,/^# (HELP|TYPE) orimusu_broker_\w+ .+$/);continue;}
    const x=/^(orimusu_broker_\w+)(?:\{([a-z]+="[^"]*")\})? (-?[0-9.e+-]+)$/.exec(l);assert.ok(x,l);got.set(x[1]+(x[2]?':'+x[2].split('"')[1]:''),Number(x[3]));}
  assert.equal(got.get('orimusu_broker_cards'),m.cards.total);assert.equal(got.get('orimusu_broker_cards_by_op:unknown'),1);
  assert.equal(got.get('orimusu_broker_decisions:DENY'),m.decisions.DENY);assert.equal(got.get('orimusu_broker_approval_latency_ms:p95'),m.approval_latency_ms.p95);
  const o=run('--otlp','--now',NOW,d);assert.equal(o.rc,0,o.err);assert.deepEqual(leak(o.out),[]);
  const pts=new Map();for(const s of JSON.parse(o.out).resourceMetrics[0].scopeMetrics[0].metrics)for(const q of s.gauge.dataPoints){assert.equal(q.timeUnixNano,String(Date.parse(NOW))+'000000');
    pts.set(s.name+(q.attributes.length?':'+q.attributes[0].value.stringValue:''),Number(q.asInt??q.asDouble));}
  assert.deepEqual(pts,got);
  const two=run('--json','--otlp',d);assert.equal(two.rc,2);assert.match(two.err,/Next step/);
  const e=join(base,'none.jsonl');writeFileSync(e,'');const r0=run('--prometheus',e);assert.equal(r0.rc,0,r0.err);assert.ok(!/null|NaN/.test(r0.out));
});
