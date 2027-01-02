// The circuit breaker in the execution engine: closed until failures pile up, refusing before anything is spent.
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
import {buildGrantStatement} from '../src/grant.mjs';
import {CumulativeBudgetTracker} from '../src/security/velocity-budget.mjs';
import {CIRCUIT_FAILURES,CIRCUIT_OPEN_MS} from '../src/security/circuit-breaker.mjs';
import {createConnection} from 'node:net';
import {startMock,brokerDir,startBroker,enableActuate} from './rig.mjs';
import {guardStatement} from './conformance/harness.mjs';
import {sockDir} from './helpers/sock-dir.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'acb-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-14T01:00:00Z');
const FP='SHA256:'+'A'.repeat(43);
const peer={uid:1000};
const BIND={amount:1};
const D={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:'2026-12-20T00:00:00Z',approval:'pre'};
const DC={...D,approval:'card'};
const ds=delegationSha(D);
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeSig=(bytes)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(bytes))}`;
const grantVerifier=Object.assign(async(bytes,sig)=>sig==='GRANT:'+sha(bytes),{fingerprints:new Set([FP])});
function proofFor(text='hello',to='counter:c1',bind){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:to},purpose:{text:'p'},reasons:[],issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},
    ...(bind?{bind_sha256:bindSha256(bind)}:{})}).bytes.toString('utf8');
  return {statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
}
const RID=()=>randomBytes(16).toString('hex');
let seq=0;const txt=()=>'t'+(++seq);
const args=(text)=>({to:'counter:team-1',text});
const q=(text,o={})=>({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:ds,args:args(text),proof:proofFor(text,'counter:team-1',BIND),...o});

function setup(meta={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);
  const clock={t:T0};
  const act={mode:'ok',calls:0,resolves:0,resolveDown:false,meta:{op_kind:'http.request',tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],target_ns:['counter:'],...meta},
    resolveTarget(req){act.resolves++;if(act.resolveDown)return {ok:false,code:'GIT_REMOTE_FAILED'};const t=req.args.text;
      return {ok:true,plan:{target_kind:'counter',target_id:req.args.to,facts:{chars:t.length,bytes:t.length},body:{content:t},body_digest:sha(t),deny_key:sha(t),bind:BIND}};},
    async execute(){act.calls++;
      if(act.mode==='down')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'TOY_5XX'};
      if(act.mode==='refuse')return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'TOY_REFUSED',detail:{http_status:422}};
      return {outcome:'DELIVERED',record_ref:null,claims:{}};},
    async verify(){return {reachable:true,found:false,observed:{}};}};
  const budget=new CumulativeBudgetTracker({enabled:true,max_cumulative:1000,window_s:3600});
  const store=new Map([[ds,D],[delegationSha(DC),DC]]);
  const file=join(dir,'actuator-journal.jsonl');
  const e=createActuatorEngine({actuators:new Map([['http.request',act]]),ctxFor:()=>({}),journalFile:file,hmac,budgetTracker:budget,
    delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([1000])]]),now:()=>clock.t,cardTtlMs:600000,execTimeoutMs:500,
    approvalMode:'test',verifier,grantVerifier,selfUid:4242});
  const spent=()=>budget.checkAndRecord({principal:'uid:1000',scope:'http.request',field:'amount',amount:0,nowMs:clock.t,record:false}).current_total;
  const journal=()=>readFileSync(file,'utf8');
  const trip=async()=>{act.mode='down';const ids=[];for(let i=0;i<CIRCUIT_FAILURES;i++){const r=q(txt());const a=await e.request(r,peer);assert.equal(a.outcome,'UNKNOWN',JSON.stringify(a));ids.push(r);}act.mode='ok';return ids;};
  return {e,act,clock,spent,journal,trip};
}

test('an open breaker refuses before spending a statement, the budget or a grant, and UNKNOWN handling stays',async()=>{
  const s=setup();
  s.act.mode='refuse';
  for(let i=0;i<CIRCUIT_FAILURES+2;i++)assert.equal((await s.e.request(q(txt()),peer)).outcome,'NOT_SENT');
  const g={grant_id:RID(),agent:'agent:a1',op_kind:'http.request',target_kind:'counter',target_pattern:'counter:team-*',max_uses:5,issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+7200000).toISOString(),issuer_fingerprint:FP};
  const gs=buildGrantStatement(g).toString('utf8');
  assert.equal((await s.e.grantAdd({statement:gs,sig:'GRANT:'+sha(Buffer.from(gs))})).registered,true);
  const card=q('card',{delegation_sha:delegationSha(DC)});
  assert.equal((await s.e.request(card,peer)).reason,'CARD_PENDING');
  const c=s.e.pending().cards.find((x)=>x.request_id===card.request_id);
  assert.deepEqual(await s.e.approve({request_id:card.request_id,sig:fakeSig(c.statement)}),{approved:true});

  const down=await s.trip();
  const before=[s.journal(),s.spent(),s.act.calls];
  const r=q('later');
  const no=await s.e.request(r,peer);
  assert.deepEqual([no.verdict,no.outcome,no.reason,no.not_sent],['DENIED','NOT_EXECUTED','CIRCUIT_BREAKER_OPEN',true]);
  assert.equal(no.retry_after_ms,CIRCUIT_OPEN_MS);
  const {proof,...bare}=q('granted');
  assert.equal((await s.e.request({...bare,grant_id:g.grant_id},peer)).reason,'CIRCUIT_BREAKER_OPEN');
  assert.equal((await s.e.request(card,peer)).reason,'CIRCUIT_BREAKER_OPEN');
  assert.equal((await s.e.prepare({...bare,request_id:RID()},peer)).reason,'CIRCUIT_BREAKER_OPEN');
  assert.deepEqual([s.journal(),s.spent(),s.act.calls],before,'nothing journaled, charged or executed');
  assert.equal(s.e.grantList().grants[0].uses,0);

  const again=await s.e.request(down[0],peer);
  assert.deepEqual([again.outcome,again.duplicate],['UNKNOWN',true],'a repeat is answered from the journal');
  const same=await s.e.request(q(down[0].args.text),peer);
  assert.deepEqual([same.outcome,same.code],['NOT_SENT','UNKNOWN_PRIOR_SAME_BODY']);
  assert.equal((await s.e.verify({attempt_id:down[0].request_id})).result,'NOT_FOUND','read-back still works');

  s.clock.t+=CIRCUIT_OPEN_MS;
  assert.equal((await s.e.request(r,peer)).outcome,'DELIVERED','the same request and statement run once the breaker closes');
  assert.equal((await s.e.request({...bare,grant_id:g.grant_id},peer)).outcome,'DELIVERED');
  assert.equal((await s.e.request(card,peer)).outcome,'DELIVERED','the approved card is still usable');
});

test('a service that fails during network resolution opens the breaker and leaves statements unspent',async()=>{
  const s=setup({resolve_network:true,target_from:{arg:'to',prefix:'',content_arg:'text'}});
  s.act.resolveDown=true;
  for(let i=0;i<CIRCUIT_FAILURES;i++)assert.equal((await s.e.request(q(txt()),peer)).verdict,'UNRESOLVED');
  s.act.resolveDown=false;
  const n=s.act.resolves,j=s.journal();const r=q('net');
  assert.equal((await s.e.request(r,peer)).reason,'CIRCUIT_BREAKER_OPEN');
  assert.deepEqual([s.act.resolves,s.journal()],[n,j]);
  s.clock.t+=CIRCUIT_OPEN_MS;
  assert.equal((await s.e.request(r,peer)).outcome,'DELIVERED');
});

test('the Broker socket opens the breaker after repeated failures of the counterparty',{timeout:90000},async()=>{
  const dir=sockDir('cb-',12);let m,b,c;
  try{
    m=await startMock(dir,[{status:500,created:true}]);
    const d=brokerDir(dir,{port:m.port});const e=enableActuate(d,{base:dir});
    const sock=join(dir,'b.sock');b=await startBroker(dir,d,sock,join(dir,'b.ready'));
    c=createConnection(sock);c.setEncoding('utf8');await new Promise((r,x)=>{c.once('connect',r);c.once('error',x);});
    let buf='',id=0;const waits=new Map();
    c.on('data',(x)=>{buf+=x;let i;while((i=buf.indexOf('\n'))>=0){const j=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);waits.get(j.id)?.(j);waits.delete(j.id);}});
    const call=(o)=>new Promise((r)=>{const k=++id;waits.set(k,r);c.write(JSON.stringify({id:k,...o})+'\n');});
    const ask=(content,op='actuate')=>{const q={op,request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',delegation_sha:e.sha,args:{dest_id:'discord:trial',content}};
      if(op==='actuate'){const st=guardStatement('discord:trial',content);q.proof={statement:st,sig:e.ap.sign(Buffer.from(st))};}return call(q);};
    for(let i=0;i<CIRCUIT_FAILURES;i++){const r=await ask('Failing post '+i);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','UNKNOWN'],JSON.stringify(r));}
    const sent=m.lines().length;assert.equal(sent,CIRCUIT_FAILURES);
    const r=await ask('Refused post');
    assert.deepEqual([r.verdict,r.outcome,r.reason],['DENIED','NOT_EXECUTED','CIRCUIT_BREAKER_OPEN'],JSON.stringify(r));
    assert.ok(r.retry_after_ms>0&&r.retry_after_ms<=CIRCUIT_OPEN_MS);
    const p=await ask('Prepared post','actuate_prepare');
    assert.equal(p.reason,'CIRCUIT_BREAKER_OPEN',JSON.stringify(p));
    assert.equal(m.lines().length,sent);
  }finally{
    c?.destroy();if(b){b.child.kill('SIGKILL');await b.exited;}m?.stop();rmSync(dir,{recursive:true,force:true});
  }
});
