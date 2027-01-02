// actuate charges the cumulative budget and grants once per executed call and gives them back when nothing was dispatched.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {buildGrantStatement} from '../src/grant.mjs';
import {CumulativeBudgetTracker} from '../src/security/velocity-budget.mjs';
import {CIRCUIT_FAILURES} from '../src/security/circuit-breaker.mjs';
import * as httpAct from '../src/actuators/http-request.mjs';
import {spawnSync} from 'node:child_process';
import {IfcStore,ifcIdentity,signRelease} from '../src/security/ifc-taint.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'abr-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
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

function setup(o={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);
  const act={next:null,calls:0,gate:null,meta:{op_kind:'http.request',tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],target_ns:['counter:']},
    resolveTarget(req){const t=req.args.text;return {ok:true,plan:{target_kind:'counter',target_id:req.args.to,facts:{chars:t.length,bytes:t.length},body:{content:t},body_digest:sha(t),deny_key:sha(t),bind:BIND}};},
    async execute(){act.calls++;if(act.gate)await act.gate;return act.next??{outcome:'DELIVERED',record_ref:null,claims:{}};},
    async verify(){return {reachable:true,found:false,observed:{}};}};
  const statePath=join(dir,'budget.json');
  const tracker=()=>new CumulativeBudgetTracker({enabled:true,max_cumulative:o.max??1000,window_s:3600,statePath,strictState:true});
  const store=new Map([[ds,D]]);
  const file=join(dir,'actuator-journal.jsonl');
  const s={dir,act,store,publish:null};
  const anchorPolicy={startup:async()=>({ok:true}),classify:()=>'high',needsPublish:()=>true,noteLogged:()=>{},publish:async()=>s.publish?s.publish():{ok:true,receipts:[{sink:'t'}]}};
  if(o.store){s.key=join(dir,'owner');assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-f',s.key]).status,0);
    const pub=readFileSync(s.key+'.pub','utf8').trim().split(' ').slice(0,2).join(' ');s.ifc=new IfcStore(join(dir,'ifc'),{},{owner:()=>pub});}
  const open=()=>{s.budget=tracker();s.e=createActuatorEngine({actuators:new Map([['http.request',act]]),ctxFor:()=>({}),journalFile:file,hmac,budgetTracker:s.budget,anchorPolicy,...(o.ifc?{ifc:{enabled:true}}:{}),...(s.ifc?{ifcStore:s.ifc}:{}),...(o.dlp?{dlp:o.dlp}:{}),
    delegations:{get:(x)=>store.get(x)??null},agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:600000,execTimeoutMs:2000,
    approvalMode:'test',verifier,grantVerifier,selfUid:4242});};
  open();
  const grant=async(x={})=>{const g={grant_id:RID(),agent:'agent:a1',op_kind:'http.request',target_kind:'counter',target_pattern:'counter:team-*',max_uses:5,issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+7200000).toISOString(),issuer_fingerprint:FP,...x};
    const gs=buildGrantStatement(g).toString('utf8');assert.equal((await s.e.grantAdd({statement:gs,sig:'GRANT:'+sha(Buffer.from(gs))})).registered,true);return g.grant_id;};
  const gq=(gid)=>{const x=q(txt(),{grant_id:gid});delete x.proof;return x;};
  const spent=()=>s.budget.checkAndRecord({principal:'uid:1000',scope:'http.request',field:'amount',amount:0,nowMs:T0,record:false}).current_total;
  const uses=(gid)=>s.e.grantList().grants.find((g)=>g.grant_id===gid).uses;
  const lines=()=>readFileSync(file,'utf8').trim().split('\n').map((l)=>JSON.parse(l));
  return Object.assign(s,{open,grant,gq,spent,uses,lines});
}

test('an executed call is charged once; calls refused before dispatch give budget and v1 grant use back',async()=>{
  const s=setup();const gid=await s.grant({per_window:{max:2,window_s:3600}});
  const r0=s.gq(gid);
  assert.equal((await s.e.request(r0,peer)).outcome,'DELIVERED');
  assert.equal((await s.e.request(r0,peer)).duplicate,true);
  assert.deepEqual([s.spent(),s.uses(gid)],[1,1]);

  s.publish=()=>({ok:false,code:'ANCHOR_EXTERNAL_UNAVAILABLE'});
  let r=await s.e.request(s.gq(gid),peer);assert.equal(r.outcome,'NOT_SENT',JSON.stringify(r));
  s.publish=()=>{s.store.delete(ds);return {ok:true,receipts:[{sink:'t'}]};};
  r=await s.e.request(s.gq(gid),peer);assert.deepEqual([r.outcome,r.code],['NOT_SENT','DELEGATION_MISSING'],JSON.stringify(r));
  s.store.set(ds,D);s.publish=null;
  assert.deepEqual([s.spent(),s.uses(gid)],[1,1]);
  const L=s.lines();
  assert.equal(L.filter((l)=>l.type==='budget-release').length,2);
  assert.equal(L.filter((l)=>l.type==='grant-release'&&l.v1===true).length,2);
  s.open();
  assert.deepEqual([s.spent(),s.uses(gid)],[1,1],'the releases survive a restart');
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'DELIVERED','the window use came back too');
  assert.deepEqual([s.spent(),s.uses(gid)],[2,2]);
});

test('UNKNOWN and any NOT_SENT from a non-built-in actuator keep their charges',async()=>{
  const s=setup();const gid=await s.grant();
  s.act.next={outcome:'UNKNOWN',record_ref:null,claims:{},code:'TOY_5XX'};
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'UNKNOWN');
  s.act.next={outcome:'NOT_SENT',record_ref:null,claims:{},code:'HTTP_REFUSED',detail:{http_status:422}};
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'NOT_SENT');
  s.act.next={outcome:'NOT_SENT',record_ref:null,claims:{},code:'HTTP_NOT_READY'};
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'NOT_SENT');
  s.act.next=await httpAct.execute({},RID(),{});
  assert.equal(s.act.next.code,'HTTP_NOT_READY');
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'NOT_SENT','a borrowed built-in result is not trusted');
  assert.deepEqual([s.spent(),s.uses(gid)],[4,4]);
  assert.equal(s.lines().some((l)=>l.type==='budget-release'||l.type==='grant-release'),false);
});

test('concurrent calls cannot overspend, and concurrency, breaker and IFC refusals charge nothing',async()=>{
  const s=setup({max:2});const gid=await s.grant();
  let go;s.act.gate=new Promise((r)=>{go=r;});
  const a=s.gq(gid),b=s.gq(gid);
  const pa=s.e.request(a,peer),pb=s.e.request(b,peer);
  while(s.act.calls<2)await new Promise((r)=>setTimeout(r,5));
  const dup=await s.e.request(a,peer);assert.deepEqual([dup.outcome,dup.duplicate],['UNKNOWN',true],JSON.stringify(dup));
  assert.equal((await s.e.request(s.gq(gid),peer)).reason,'BUDGET_CUMULATIVE_EXCEEDED');
  go();s.act.gate=null;
  assert.deepEqual([(await pa).outcome,(await pb).outcome],['DELIVERED','DELIVERED']);
  assert.deepEqual([s.spent(),s.uses(gid)],[2,2]);

  const c=setup();const g2=await c.grant({max_uses:50});
  c.act.next={outcome:'UNKNOWN',record_ref:null,claims:{},code:'TOY_5XX'};
  for(let i=0;i<CIRCUIT_FAILURES;i++)await c.e.request(c.gq(g2),peer);
  assert.equal((await c.e.request(c.gq(g2),peer)).reason,'CIRCUIT_BREAKER_OPEN');
  assert.deepEqual([c.spent(),c.uses(g2)],[CIRCUIT_FAILURES,CIRCUIT_FAILURES]);

  const f=setup({ifc:true});const g3=await f.grant();
  await f.e.request({...f.gq(g3),args:{to:'counter:team-1',text:'ghp_'+'A1b2C3d4E5f6G7h8I9j0K1l2'}},peer);
  assert.equal((await f.e.request(f.gq(g3),peer)).reason,'IFC_TAINT_EGRESS_BLOCKED');
  assert.deepEqual([f.spent(),f.uses(g3)],[0,0]);
});

test('a built-in actuator releases only when it refused before sending',async()=>{
  let hits=0;
  const srv=createServer((req,res)=>{req.resume();req.on('end',()=>{hits++;res.writeHead(422,{'content-type':'application/json'});res.end('{}');});});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
  try{
    const dir=mkdtempSync(join(base,'h-'));chmodSync(dir,0o700);
    const token_path=join(dir,'tok');writeFileSync(token_path,'t0k\n',{mode:0o600});
    const ctx={config:{endpoints:{e1:'http://127.0.0.1:'+srv.address().port+'/x'},token_path}};
    // the real http.request execute; resolveTarget only adds an amount so the budget is metered
    const act={...httpAct,resolveTarget(req,c){const r=httpAct.resolveTarget(req,c);if(r.ok)r.plan.bind={...r.plan.bind,amount:1};return r;}};
    const d={...D,target:{kind:'http_endpoint',id_pattern:'http:*'}};const dsh=delegationSha(d);
    let ready=true;
    const anchorPolicy={startup:async()=>({ok:true}),classify:()=>'high',needsPublish:()=>true,noteLogged:()=>{},publish:async()=>{ready=!s.drop;return {ok:true,receipts:[{sink:'t'}]};}};
    const budget=new CumulativeBudgetTracker({enabled:true,max_cumulative:1000,window_s:3600,statePath:join(dir,'budget.json'),strictState:true});
    const s={drop:false};
    const e=createActuatorEngine({actuators:new Map([['http.request',act]]),ctxFor:()=>ready?ctx:{},journalFile:join(dir,'j.jsonl'),hmac,budgetTracker:budget,anchorPolicy,
      delegations:{get:(x)=>x===dsh?d:null},agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:600000,execTimeoutMs:5000,approvalMode:'test',verifier,grantVerifier,selfUid:4242});
    const g={grant_id:RID(),agent:'agent:a1',op_kind:'http.request',target_kind:'http_endpoint',target_pattern:'http:*',max_uses:5,issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+7200000).toISOString(),issuer_fingerprint:FP};
    const gs=buildGrantStatement(g).toString('utf8');assert.equal((await e.grantAdd({statement:gs,sig:'GRANT:'+sha(Buffer.from(gs))})).registered,true);
    const run=()=>{ready=true;return e.request({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:dsh,args:{endpoint:'e1',text:txt()},grant_id:g.grant_id},peer);};
    const state=()=>[budget.checkAndRecord({principal:'uid:1000',scope:'http.request',field:'amount',amount:0,nowMs:T0,record:false}).current_total,e.grantList().grants.find((x)=>x.grant_id===g.grant_id).uses];
    s.drop=true;
    const pre=await run();assert.deepEqual([pre.outcome,pre.code,hits],['NOT_SENT','HTTP_NOT_READY',0],JSON.stringify(pre));
    assert.deepEqual(state(),[0,0]);
    s.drop=false;
    const post=await run();assert.deepEqual([post.outcome,post.code,hits],['NOT_SENT','HTTP_REFUSED',1],JSON.stringify(post));
    assert.deepEqual(state(),[1,1]);
  }finally{srv.closeAllConnections();await new Promise((r)=>srv.close(r));}
});

test('a label recorded during the anchor wait stops actuate and gives the charges back; a release this call used still holds',async()=>{
  const s=setup({store:true});const gid=await s.grant({max_uses:20});
  const who={id:ifcIdentity(undefined,'agent:a1'),peer:'uid:1000'};
  const during=(fn)=>{s.publish=()=>{s.publish=null;fn();return {ok:true,receipts:[{sink:'t'}]};};};
  const release=(x={})=>{const id=RID();signRelease(s.ifc.dir,s.key,{release_id:id,identity:who.id,scope:'http.request',labels:['SECRET'],issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+600000).toISOString(),...x});return id;};
  assert.equal((await s.e.request(s.gq(gid),peer)).outcome,'DELIVERED');
  during(()=>s.ifc.observe(who,['SECRET'],'other',T0));
  let r=await s.e.request(s.gq(gid),peer);
  assert.deepEqual([r.verdict,r.outcome,r.code],['DENIED','NOT_SENT','IFC_TAINT_EGRESS_BLOCKED'],JSON.stringify(r));
  assert.equal(s.act.calls,1);
  assert.deepEqual([s.spent(),s.uses(gid)],[1,1]);

  const one=release();
  r=await s.e.request({...s.gq(gid),declass_grant_id:one},peer);assert.equal(r.outcome,'DELIVERED',JSON.stringify(r));
  assert.equal((await s.e.request({...s.gq(gid),declass_grant_id:one},peer)).reason,'IFC_RELEASE_USED');
  const two=release({max_uses:2});
  assert.equal((await s.e.request({...s.gq(gid),declass_grant_id:two},peer)).outcome,'DELIVERED');
  assert.equal(s.ifc.load().releases[two].uses,1,'one use per call');
  release({kind:'ifc-auto-release'});
  r=await s.e.request(s.gq(gid),peer);assert.equal(r.outcome,'DELIVERED',JSON.stringify(r));
  assert.deepEqual([s.spent(),s.uses(gid)],[4,4]);

  // a label that arrives during the wait and that the used release does not cover
  const three=release();
  during(()=>s.ifc.observe(who,['PII'],'other',T0));
  r=await s.e.request({...s.gq(gid),declass_grant_id:three},peer);
  assert.deepEqual([r.outcome,r.code],['NOT_SENT','IFC_RELEASE_SCOPE_MISMATCH'],JSON.stringify(r));
  assert.deepEqual([s.spent(),s.uses(gid)],[4,4]);
});

test('the pass of a sanitized call survives the final check of that call',async()=>{
  const s=setup({store:true,dlp:{mode:'sanitize'}});
  const text='token ghp_'+'A1b2C3d4E5f6G7h8I9j0K1l2';
  const gid=await s.grant();
  const r=await s.e.request({...s.gq(gid),args:args(text)},peer);
  assert.equal(r.outcome,'DELIVERED',JSON.stringify(r));
  assert.equal((await s.e.request(s.gq(gid),peer)).reason,'IFC_TAINT_EGRESS_BLOCKED');
});
