// S2 common conformance suite. Runs for EVERY registered actuator (src/actuators/index.mjs), each with its
// fixture test/actuator-fixtures/<op_kind>.mjs. Adding an operation = actuator file + registry line + fixture; this file and the
// common layer do not change. $CONFORMANCE_REGISTRY / $CONFORMANCE_FIXTURE_DIR point it at another registry (suite self-test).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,statSync,existsSync} from 'node:fs';
import {sshApprover} from '../ssh-approver.mjs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {createConnection} from 'node:net';
import {pathToFileURL} from 'node:url';
import {REGISTRY as REAL} from '../../src/actuators/index.mjs';
import {loadActuators} from '../../src/actuators/load.mjs';
import {checkActuator} from '../../src/actuator-types.mjs';
import {delegationSha} from '../../src/delegation.mjs';
import {startBroker} from '../rig.mjs';
import {HERE,UID,RID,loadFixture,delegationSet,MATRIX_EXPECTED,life,newDir,journalLines,guardStatement,fakeSign,proofFields,proofFieldsA} from './harness.mjs';
import {declaredBind,bindSha256} from '../../src/actuate-approval.mjs';
const REGISTRY=process.env.CONFORMANCE_REGISTRY?(await import(pathToFileURL(process.env.CONFORMANCE_REGISTRY).href)).REGISTRY:REAL;
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'cf-'));const kids=[];
{const sock=join(base,'r-XXXXXX','b.sock'),n=Buffer.byteLength(sock);
  assert.ok(n<=107,'TMPDIR too deep: '+n+' bytes (limit 107)');}
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const EXP=new Date(Date.now()+3600000).toISOString();
const acts=await loadActuators(REGISTRY);

for(const [kind] of REGISTRY){
  const act=acts.get(kind);const fx=await loadFixture(kind);const T=(n)=>`[${kind}] ${n}`;
  const SELFTEST=!!process.env.CONFORMANCE_REGISTRY;
  test(T('fixture present'),()=>{assert.ok(fx,'test/actuator-fixtures/'+kind+'.mjs is required for every registered operation');if(!SELFTEST)assert.equal(typeof fx.brokerCounterparty,'function','a Broker counterparty is required for a registered operation');});
  if(!fx)continue;
  const dels=delegationSet(kind,fx,EXP);const key=randomBytes(32);
  const start=async(behaviours=['ok'],o={})=>{const cp=await fx.counterparty(base,behaviours);kids.push(cp.stop);const dir=o.dir??newDir(base);
    return {cp,dir,L:life({kind,act,fx,cp,dir,key,dels,...o})};};
  const restart=(cp,dir,o={})=>life({kind,act,fx,cp,dir,key,dels,...o});

  // ---- item 6: three parts + one registry line ----
  test(T('item 6: the module is meta + resolveTarget + execute + verify, one registry line'),()=>{
    assert.deepEqual(checkActuator(act),{ok:true});
    assert.deepEqual(Object.keys(act).filter((k)=>typeof act[k]==='function').sort(),['execute','resolveTarget','verify']);
    assert.equal(act.meta.op_kind,kind);assert.equal(REGISTRY.filter(([k])=>k===kind).length,1);
  });
  // ---- item 5: the same delegation set gives the same verdict row for every operation ----
  test(T('item 5: delegation matrix (valid / expired / agent / scope / violated / unevaluable / missing / card)'),async()=>{
    const {cp,L}=await start(['ok']);const row=[];
    for(const [n,d] of Object.entries({...dels,missing:null})){const r=await L.ask(d,'matrix '+n);row.push(`${n}:${r.verdict}:${r.reason}`);}
    row.sort((a,b)=>MATRIX_EXPECTED.findIndex((x)=>x.startsWith(a.split(':')[0]+':'))-MATRIX_EXPECTED.findIndex((x)=>x.startsWith(b.split(':')[0]+':')));
    assert.deepEqual(row,MATRIX_EXPECTED);assert.equal(cp.records(),1,'only the valid one ran');
    const big=await L.ask(dels.valid,'x'.repeat(fx.fact.limit+1));assert.equal(big.reason,'DELEGATION_CONDITION_VIOLATED');
    if(fx.argsOtherTarget){const o=await L.ask(dels.valid,'other',{args:fx.argsOtherTarget('other')});assert.notEqual(o.verdict,'ADMITTED');}
    assert.equal(cp.records(),1);
  });
  // ---- IFC: an agent calling actuate directly (not a Guard uid, no owner-signed Guard statement) ----
  test(T('IFC: actuate called directly by the agent is DENIED; a signed Guard statement admits exactly its body once'),async()=>{
    const {cp,L}=await start(['ok'],{proofs:false});
    assert.deepEqual([(await L.ask(dels.valid,'direct')).reason],['IFC_PROOF_REQUIRED']);
    const bindOf=async(text)=>{try{const rt=await act.resolveTarget({request_id:RID(),op_kind:kind,agent:'agent:c1',args:fx.args(text)},cp.ctxFor());return declaredBind(rt&&rt.ok?rt.plan:null);}catch{return null;}};
    const stmt=async(text)=>{const b=await bindOf(text);return guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(b,{kind,fx,text}));};
    const st=await stmt('signed body');
    assert.equal((await L.ask(dels.valid,'other body',{extra:{proof:{statement:st,sig:fakeSign(st)}}})).reason,'IFC_PROOF_MISMATCH');
    assert.equal((await L.ask(dels.valid,'signed body',{extra:{proof:{statement:st,sig:'FAKE:forged'}}})).reason,'IFC_PROOF_BAD_SIGNATURE');
    assert.equal(cp.records(),0);
    assert.equal((await L.ask(dels.valid,'signed body',{extra:{proof:{statement:st,sig:fakeSign(st)}}})).verdict,'ADMITTED');
    assert.equal((await L.ask(dels.valid,'signed body',{extra:{proof:{statement:st,sig:fakeSign(st)}}})).reason,'IFC_PROOF_REUSED');
    assert.equal(cp.records(),1);
  });
  // ---- S3: bound operations need bind_sha256 on the guard-card (fail closed if the statement omits it)
  test(T('S3: a guard-card for a bound operation without bind_sha256 is IFC_PROOF_INCOMPLETE; with it, the body is admitted once'),async()=>{
    const {cp,L}=await start(['ok'],{proofs:false});const text='bind me';
    let bind=null;try{const rt=await act.resolveTarget({request_id:RID(),op_kind:kind,agent:'agent:c1',args:fx.args(text)},cp.ctxFor());bind=declaredBind(rt&&rt.ok?rt.plan:null);}catch{}
    const st=guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(null,{kind,fx,text}));
    const r=await L.ask(dels.valid,text,{extra:{proof:{statement:st,sig:fakeSign(st)}}});
    if(!bind){assert.equal(r.verdict,'ADMITTED','no declared bind: a statement naming target and body is enough');assert.equal(cp.records(),1);return;}
    assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_INCOMPLETE']);assert.equal(cp.records(),0);
    const stOk=guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(bind,{kind,fx,text}));
    const ok=await L.ask(dels.valid,text,{extra:{proof:{statement:stOk,sig:fakeSign(stOk)}}});
    assert.equal(ok.verdict,'ADMITTED');assert.equal(cp.records(),1);
  });
  // ---- item 2: what a human refused never runs, also after a restart, same or reworded body ----
  test(T('item 2: a refused request stays refused after a restart (same body'+(fx.variant?', reworded body':'')+', new request ids)'),async()=>{
    const {cp,dir,L}=await start(['ok']);const body='Quote 482913, 40 units.';
    const rid=RID();await L.e.request(await L.withProof({request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.card),args:fx.args(body)},body),{uid:UID});
    await L.e.reject({request_id:rid});L.kill();
    const L2=restart(cp,dir);
    for(const t of [body,...(fx.variant?[fx.variant(body)]:[])]){const r=await L2.ask(dels.card,t);assert.deepEqual([r.verdict,r.reasons],['DENIED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']]);
      const p=await L2.ask(dels.valid,t);assert.equal(p.verdict,'DENIED','also under a pre-approved delegation');}
    assert.equal(cp.records(),0);
  });
  // ---- item 3: approved, then the Broker dies at three points: exactly one record or a visible UNKNOWN, never two, never silent ----
  for(const point of ['before_begin','after_begin_before_send','after_send_before_end']){
    test(T(`item 3: kill ${point} -> restart: no loss, no duplicate, nothing re-run silently`),async()=>{
      const {cp,dir,L}=await start(['ok']);const rid=RID();const req=await L.withProof({request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args('kill '+point)},'kill '+point);
      let first=null;
      if(point==='before_begin'){L.kill();await L.e.request(req,{uid:UID}).catch(()=>null);}   // the dead instance's answer does not matter
      else{L.wrap.mode=point==='after_begin_before_send'?'kill_before_send':'kill_after_send';first=L.e.request(req,{uid:UID}).catch(()=>null);
        // wait until the kill point is reached (an actuator that resolves asynchronously can take longer than a fixed delay)
        for(const t=Date.now();!L.state.killed&&Date.now()-t<10000;)await new Promise((r)=>setTimeout(r,10));
        await new Promise((r)=>setTimeout(r,point==='after_send_before_end'?400:50));}
      const L2=restart(cp,dir);const listed=L2.e.pending().attempts.filter((a)=>a.attempt_id===rid);
      if(point==='before_begin'){assert.equal(listed.length,0);assert.equal(cp.records(),0);
        const r=await L2.e.request(req,{uid:UID});assert.equal(r.outcome,'DELIVERED','the agent asking again runs it once');assert.equal(cp.records(),1);}
      else{assert.deepEqual(listed.map((a)=>[a.state,a.why]),[['UNKNOWN','BROKER_RESTART_MID_SEND']],'visible to the owner');
        const again=await L2.e.request(req,{uid:UID});assert.deepEqual([again.outcome,again.duplicate],['UNKNOWN',true],'never re-run');
        const same=await L2.ask(dels.valid,'kill '+point);assert.equal(same.code,'UNKNOWN_PRIOR_SAME_BODY','the same body is held');
        assert.equal(cp.records(),point==='after_send_before_end'?1:0);}
      assert.ok(cp.records()<=1);if(first)await first.catch(()=>null);
    });
  }
  // ---- fault injection ----
  test(T('faults: execute timeout and exception -> ADMITTED+UNKNOWN, listed, same body held, never re-run'),async()=>{
    const {cp,L}=await start(['ok']);
    for(const mode of ['hang','throw']){L.wrap.mode=mode;const r=await L.ask(dels.valid,'fault '+mode);
      assert.deepEqual([r.verdict,r.outcome,r.code],['ADMITTED','UNKNOWN',mode==='hang'?'ACTUATOR_TIMEOUT':'ACTUATOR_EXECUTE_THREW']);
      assert.ok(L.e.pending().attempts.some((a)=>a.attempt_id===r.request_id&&a.state==='UNKNOWN'));
      L.wrap.mode=null;assert.equal((await L.ask(dels.valid,'fault '+mode)).code,'UNKNOWN_PRIOR_SAME_BODY');}
    assert.equal(cp.records(),0);
  });
  test(T('faults: partial failure (record made, error answered) -> UNKNOWN listed, kept across a restart, never re-sent'),async()=>{
    const {cp,dir,L}=await start(['error_created','ok']);const r=await L.ask(dels.valid,'partial');
    assert.deepEqual([r.verdict,r.outcome],['ADMITTED','UNKNOWN']);assert.equal(cp.records(),1);
    L.kill();const L2=restart(cp,dir);assert.ok(L2.e.pending().attempts.some((a)=>a.attempt_id===r.request_id&&a.state==='UNKNOWN'));
    assert.equal((await L2.e.request(await L2.withProof({request_id:r.request_id,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args:fx.args('partial')},'partial'),{uid:UID})).duplicate,true);
    assert.equal((await L2.ask(dels.valid,'partial')).code,'UNKNOWN_PRIOR_SAME_BODY');assert.equal(cp.records(),1);
  });
  test(T('faults: journal write failure (begin) -> nothing sent; (end) -> UNKNOWN after a restart, not re-run'),async()=>{
    const {cp,dir,L}=await start(['ok']);L.state.failType='begin';const r=await L.ask(dels.valid,'jfail begin');
    assert.deepEqual([r.verdict,r.outcome],['ADMITTED','NOT_SENT']);assert.equal(cp.records(),0);
    L.state.failType='end';const r2=await L.ask(dels.valid,'jfail end');assert.equal(cp.records(),1);L.kill();
    const L2=restart(cp,dir);assert.ok(L2.e.pending().attempts.some((a)=>a.attempt_id===r2.request_id&&a.state==='UNKNOWN'));
    assert.equal((await L2.ask(dels.valid,'jfail end')).code,'UNKNOWN_PRIOR_SAME_BODY');assert.equal(cp.records(),1);
  });
  // ---- item 4 (+ verify failure): every journaled delivery is read back and matches; an unreadable counterparty is visible ----
  test(T('item 4: every DELIVERED journal row has a verify MATCH; verify failure leaves it listed as UNVERIFIED'),async()=>{
    const {cp,dir,L}=await start(['ok']);const ids=[];for(let i=0;i<3;i++){const r=await L.ask(dels.valid,'delivery '+i);assert.equal(r.outcome,'DELIVERED');ids.push(r.request_id);}
    const J=journalLines(dir);const ends=J.filter((x)=>x.type==='end'&&x.outcome==='DELIVERED');assert.equal(ends.length,3);
    for(const e of ends)assert.ok(J.some((v)=>v.type==='verify'&&v.attempt_id===e.attempt_id&&v.result==='MATCH'&&v.seq>e.seq&&v.record_ref===e.record_ref),'read back and matched');
    cp.stop();const v=await L.e.verify({attempt_id:ids[0]});assert.equal(v.result,'UNREACHABLE');
    assert.ok(L.e.pending().attempts.some((a)=>a.attempt_id===ids[0]&&a.state==='UNVERIFIED'&&a.verify==='UNREACHABLE'));
  });
  // ---- S3: verify really reads the counterparty: change what it holds -> MISMATCH, listed for the owner ----
  test(T('verify reads the counterparty: a record changed there after delivery is MISMATCH and listed as UNVERIFIED'),async()=>{
    const {cp,L}=await start(['ok']);assert.equal(typeof cp.tamper,'function','the fixture must be able to change a record at the counterparty');
    const r=await L.ask(dels.valid,'tamper me');assert.deepEqual([r.outcome,r.verify],['DELIVERED','MATCH']);
    assert.equal(await cp.tamper(r.record_ref),true);const v=await L.e.verify({attempt_id:r.request_id});assert.equal(v.result,'MISMATCH');
    assert.ok(L.e.pending().attempts.some((a)=>a.attempt_id===r.request_id&&a.state==='UNVERIFIED'&&a.verify==='MISMATCH'));
  });
  // ---- S3: a delegation that expired while the Broker was down is DENIED after the restart (exactly at expires_at too) ----
  test(T('restart: a delegation that has expired by then is DENIED (DELEGATION_EXPIRED), at and after expires_at'),async()=>{
    const clock={t:Date.now()};const short={...dels.valid,expires_at:new Date(clock.t+5000).toISOString(),conditions:[{fact:fx.fact.name,cmp:'le',value:fx.fact.limit}]};
    const all={...dels,short};const cp=await fx.counterparty(base,['ok','ok']);kids.push(cp.stop);const dir=newDir(base);
    const L=life({kind,act,fx,cp,dir,key,dels:all,clock});assert.equal((await L.ask(short,'before expiry')).verdict,'ADMITTED');L.kill();
    for(const dt of [5000,5001,3600000]){const c2={t:clock.t+dt};const L2=life({kind,act,fx,cp,dir,key,dels:all,clock:c2});
      const x=await L2.ask(short,'after expiry '+dt);assert.deepEqual([x.verdict,x.reason],['DENIED','DELEGATION_EXPIRED'],'dt='+dt);L2.kill();}
    assert.equal(cp.records(),1);
  });
  // ---- through the real Broker process: real SIGKILL mid-send, owner list after restart, IFC, denial, secrets (item 1) ----
  test(T('Broker: real SIGKILL mid-send and after; UNKNOWN + pending card listed after restart; denial holds; no secret in answers / stdout / stderr / env; secret files <= 0600'),{skip:SELFTEST&&!fx.brokerCounterparty?'self-test operation is not in the Broker registry':false},async()=>{
    const bc=await fx.brokerCounterparty(base,['error_created','hang_created','ok']);kids.push(bc.stop);const d=bc.dir;const ap=sshApprover(base);
    const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[kind]:{}},guard_uids:[],approval:ap.cfg});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
    const seen=[],lives=[],envs=[];const boot=async()=>{const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));lives.push(b);
      const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();seen.push(buf.slice(0,i));res(JSON.parse(buf.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
      return {b,call};};
    const tree=(pid)=>{const out=[pid];let kids2='';try{kids2=readFileSync(`/proc/${pid}/task/${pid}/children`,'utf8');}catch{}for(const k of kids2.trim().split(/\s+/).filter(Boolean))out.push(...tree(Number(k)));return out;};
    const snapEnv=(B)=>{for(const p of tree(B.b.child.pid)){try{envs.push(readFileSync(`/proc/${p}/environ`,'utf8'));}catch{}}};
    const bindFor=async(text)=>{const f=join(d,'actuator-config',kind+'.json');if(!existsSync(f))return null;
      try{const rt=await act.resolveTarget({request_id:RID(),op_kind:kind,agent:'agent:c1',args:fx.args(text)},{config:JSON.parse(readFileSync(f,'utf8'))});return declaredBind(rt&&rt.ok?rt.plan:null);}catch{return null;}};
    const sign=async(text)=>{const b=await bindFor(text);const st=guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(b,{kind,fx,text}));return {statement:st,sig:ap.sign(Buffer.from(st))};};
    let B=await boot();snapEnv(B);
    const ask=async(d2,text,extra={},rid=RID())=>B.call({op:'actuate',request_id:rid,agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(d2),args:fx.args(text),proof:await sign(text),...extra});
    assert.equal((await ask(dels.valid,'direct from the agent',{proof:undefined})).reason,'IFC_PROOF_REQUIRED');
    {const st=guardStatement(fx.target.id,'forged');assert.equal((await ask(dels.valid,'forged',{proof:{statement:st,sig:fakeSign(st)}})).reason,'IFC_PROOF_BAD_SIGNATURE');}
    assert.equal(bc.records(),0);
    const u=await ask(dels.valid,'unknown at the counterparty');assert.deepEqual([u.verdict,u.outcome],['ADMITTED','UNKNOWN']);
    // real SIGKILL while the counterparty holds the record and has not answered
    const hr=RID();ask(dels.valid,'killed mid-send',{},hr).catch(()=>null);
    for(let t=Date.now();bc.records()<2&&Date.now()-t<8000;)await new Promise((r)=>setTimeout(r,20));
    assert.equal(bc.records(),2,'the in-flight record exists at the counterparty');snapEnv(B);
    B.b.child.kill('SIGKILL');assert.equal((await B.b.exited).signal,'SIGKILL');B=await boot();
    const p1=await B.call({op:'actuate_pending'});
    assert.deepEqual(p1.attempts.filter((a)=>a.attempt_id===hr).map((a)=>[a.state,a.why]),[['UNKNOWN','BROKER_RESTART_MID_SEND']],'killed mid-send: UNKNOWN for the owner');
    const again=await ask(dels.valid,'killed mid-send',{},hr);assert.deepEqual([again.outcome,again.duplicate],['UNKNOWN',true],'never re-run');
    assert.equal((await ask(dels.valid,'killed mid-send')).code,'UNKNOWN_PRIOR_SAME_BODY');
    const cardRid=RID();assert.equal((await ask(dels.card,'waiting for the owner',{},cardRid)).reason,'CARD_PENDING');
    const rj=RID();await ask(dels.card,'refused text',{},rj);await B.call({op:'actuate_reject',request_id:rj});
    B.b.child.kill('SIGKILL');await B.b.exited;B=await boot();snapEnv(B);
    const p=await B.call({op:'actuate_pending'});
    assert.ok(p.attempts.some((a)=>a.attempt_id===u.request_id&&a.state==='UNKNOWN'),'UNKNOWN listed after the restart');
    assert.ok(p.cards.some((c)=>c.request_id===cardRid),'pending card listed after the restart');
    assert.equal((await ask(dels.valid,'refused text')).reason,'DENY_NON_OVERRIDABLE');assert.equal(bc.records(),2);
    B.b.child.kill('SIGTERM');await B.b.exited;
    // secrets: the canary is nowhere the agent or a log reader can see it
    for(const line of seen)assert.ok(!line.includes(bc.canary),'no answer to the caller carries the secret');
    for(const b of lives){assert.ok(!b.stdout().includes(bc.canary),'not in stdout');assert.ok(!b.stderr().includes(bc.canary),'not in stderr');}
    // the Broker is non-dumpable (its own /proc/<pid>/environ is not readable even to its uid): what it was STARTED with is the test's
    // env (spawn inherits it), checked here; every readable descendant env is checked too.
    envs.push(Object.entries(process.env).map(([k,v])=>k+'='+v).join('\0'));for(const e of envs)assert.ok(!e.includes(bc.canary),'not in the env of the Broker or its children');
    // secret files (journals, keys, delegation store, config) are 0600 or tighter
    const walk=(x)=>readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]);
    const files=walk(d);for(const n of ['actuator-journal.jsonl','delegations.json','guard-broker.json','evidence-hmac.key'])assert.ok(files.includes(join(d,n)),n+' exists');
    for(const f of files){const m=statSync(f).mode&0o777;assert.equal(m&0o177,0,`${f.slice(d.length+1)} mode ${m.toString(8)} must be 0600 or tighter`);}
  });
}
