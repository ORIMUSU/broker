// Trusted production approval receiver (src/mcp/approval-receiver.mjs + tools/guard-approve-mcp.mjs), end to end over the real launcher core,
// a REAL s4 Guard (test mode), a REAL throwaway Broker and a loopback mock counterparty (nothing leaves 127.0.0.1).
// The MCP client can only ask and read pending state. Every attack below is refused and runs NOTHING at the counterparty: approval through
// MCP, a signature from a key that is not the owner's, a malformed signature, a tampered statement, a cross-operation and a cross-target
// signature, a cross-request signature, an expired card. The owner's approval through the receiver (owner CLI, real child process) runs
// the operation exactly once; replaying it is refused. guard-metrics then reads the Broker journal. No nonce, signature, counterparty
// secret or message body appears in MCP answers, the Guard's pending store, the Broker journal, the metrics output or stderr.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,existsSync,readFileSync,chmodSync,symlinkSync,statSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync,spawn} from 'node:child_process';
import {connect} from 'node:net';
import {runShellProcess} from '../../src/mcp/launcher-core.mjs';
import {computeListSha256} from '../../src/mcp/tool-table.mjs';
import {createApprovalReceiver,checkSocketPath,RECEIVER_CODES as RC} from '../../src/mcp/approval-receiver.mjs';
import {ROOT,withU9Fx,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
import {seamWiredEnv} from './helpers/u11-fx.mjs';
import {startKindBroker,kindWiring,khostMod} from './helpers/kinds-fx.mjs';
import {sockDir} from '../helpers/sock-dir.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const MAGIC='IMMUNE-APPROVAL-v1\n';
const CLI=join(ROOT,'tools','guard-approve-mcp.mjs');
const FBASE=sockDir('m8-',40);   // its sockets need a short base (107-byte limit), also under a long checkout path
test.after(()=>{rmSync(FBASE,{recursive:true,force:true});});
const opt={timeout:180000};
const ask=(sock,msg)=>new Promise((resolve,reject)=>{const s=connect(sock);let b='';s.on('error',reject);s.on('connect',()=>s.write(JSON.stringify(msg)+'\n'));
  s.on('data',(d)=>{b+=d;const i=b.indexOf('\n');if(i>=0){s.destroy();resolve(JSON.parse(b.slice(0,i)));}});});
const cli=(args)=>new Promise((resolve)=>{const c=spawn(process.execPath,[CLI,...args],{stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??''}});
  let out='',err='';c.stdout.on('data',(d)=>out+=d);c.stderr.on('data',(d)=>err+=d);c.on('close',(rc)=>resolve({rc,out,err}));});
const edit=(st,f)=>{const j=JSON.parse(st.slice(MAGIC.length));f(j);return MAGIC+JSON.stringify(j);};
test('receiver: malformed requests are refused before anything is looked up or run',async()=>{
  const calls=[];const card={nonce:'N'.repeat(32),pending_id:'p_'+'a'.repeat(32),statement:MAGIC+JSON.stringify({op_kind:'http.request',recipient:{id:'http:x'},expires_at:'2099-01-01T00:00:00Z'})};
  const r=createApprovalReceiver({cards:()=>[card],approve:async(...a)=>{calls.push(a);return {ok:true,status:'executed'};},withdraw:()=>true,refused:()=>{}});
  const sig='-----BEGIN SSH SIGNATURE-----\n'+'A'.repeat(64)+'\n-----END SSH SIGNATURE-----\n';
  const good={v:1,op:'approve',pending_id:card.pending_id,op_kind:'http.request',target:'http:x',statement_sha256:sha(card.statement),sig};
  for(const bad of [null,[],'x',{},{v:2,op:'list'},{v:1,op:'list',x:1},{v:1,op:'nope'},{...good,extra:1},{...good,sig:'not a signature'},{...good,sig:7},
    {...good,pending_id:'p_x'},{...good,statement_sha256:'A'.repeat(64)},{...good,nonce:card.nonce},{v:1,op:'deny',pending_id:'nope'}]){
    const a=await r.handle(bad);assert.deepEqual(a,{ok:false,code:RC.BAD},JSON.stringify(bad));}
  assert.equal(calls.length,0,'nothing reached the Guard');
  const l=await r.handle({v:1,op:'list'});assert.equal(l.ok,true);assert.ok(!JSON.stringify(l).includes(card.nonce),'list never carries the nonce');
  r.close();assert.deepEqual(await r.handle({v:1,op:'list'}),{ok:false,code:RC.DEAD});
});
test('receiver socket: the directory must be this uid only (0700, no symlink); relative or over-long paths are refused',()=>{
  const d=mkdtempSync(join(FBASE,'s-'));chmodSync(d,0o700);assert.equal(checkSocketPath(join(d,'a.sock')),null);
  chmodSync(d,0o750);assert.equal(checkSocketPath(join(d,'a.sock')),RC.SOCKET);chmodSync(d,0o700);
  const l=join(FBASE,'lnk-'+process.pid);symlinkSync(d,l);assert.equal(checkSocketPath(join(l,'a.sock')),RC.SOCKET);
  assert.equal(checkSocketPath('rel/a.sock'),RC.SOCKET);assert.equal(checkSocketPath('/'+'x'.repeat(120)+'/a.sock'),RC.SOCKET);
  assert.equal(checkSocketPath(d+'/../'+d.split('/').pop()+'/a.sock'),RC.SOCKET,'not normalised');
});
test('owner CLI: --help / -h and --version / -v exit 0; bad arguments exit 2 with a next step; nothing secret is printed',()=>{
  for(const a of [['--help'],['-h']]){const r=spawnSync(process.execPath,[CLI,...a],{encoding:'utf8'});assert.equal(r.status,0);assert.match(r.stdout,/^usage: guard-approve-mcp/);}
  for(const a of [['--version'],['-v']]){const r=spawnSync(process.execPath,[CLI,...a],{encoding:'utf8'});assert.equal(r.status,0);assert.match(r.stdout,/^guard-approve-mcp \d+\.\d+\.\d+/);}
  for(const a of [[],['frobnicate','--socket','/x'],['list'],['list','--socket','rel'],['approve','--socket','/x','--pending-id','p_1'],
    ['approve','--socket','/x','--pending-id','p_'+'a'.repeat(32)],['approve','--socket','/x','--pending-id','p_'+'a'.repeat(32),'--key','/k'],['list','--socket','/x','--bogus']]){
    const r=spawnSync(process.execPath,[CLI,...a],{encoding:'utf8'});assert.equal(r.status,2,JSON.stringify(a));assert.match(r.stderr,/\nNext step: /,JSON.stringify(a));assert.equal(r.stdout,'');}
});
test('M8 end to end: MCP client cannot approve; forgery, tampering, cross-op / cross-target / cross-request replay and expiry are refused with 0 runs; the owner approval runs once; replay refused; metrics aggregate; 0 leaks',opt,async()=>{await withU9Fx(async(fx)=>{
  const base=mkdtempSync(join(FBASE,'k-'));const br=await startKindBroker(base,'http.request',['ok'],{prepare_rate:{window_ms:60000,max:40}});const tool='http_request';   // more cards than the default 10 per minute
  const rdir=sockDir('a-');const sock=join(rdir,'a.sock');assert.ok(Buffer.byteLength(sock)<=107,'socket path length');
  let io=null;
  try{
    fx.writeCfg((c)=>{c.expose=[tool];c.tool_table_pin=computeListSha256([tool]);c.guard_wiring=kindWiring(br);c.approval_receiver={socket_path:sock,journal_path:join(rdir,'receiver-journal.jsonl')};});
    const {handles}=await khostMod();const n0=handles.length;
    let clock=null;io=mkIo();const {env}=seamWiredEnv();env.receiverNow=()=>clock??Date.now();
    const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));const h=handles[n0];assert.ok(h&&h.guard.mode==='test');
    assert.ok(existsSync(sock),'the receiver socket is listening');
    const seenOut=[];const rep=async(n)=>{const x=await io.reply(n);seenOut.push(JSON.stringify(x));return x;};
    for(const m of INIT)io.send(m);await rep(1);
    io.send({jsonrpc:'2.0',id:2,method:'tools/list',params:{}});const tl=await rep(2);
    assert.deepEqual(tl.result.tools.map((t)=>t.name),[tool,'guard_status'],'no approval tool is offered to the MCP client');
    let id=10;const texts=[];
    const askCard=async(i)=>{const A=await br.args(`M8 request ${i}.`);texts.push(A.text??A.body??'');io.send(callMsg(++id,A,tool));const c=sc(await rep(id));
      assert.equal(c.status,'pending_approval',JSON.stringify(c));const l=await ask(sock,{v:1,op:'list'});const card=l.cards.find((x)=>x.pending_id===c.pending_id);
      assert.ok(card,'the receiver lists the card under the same pending_id');assert.equal(card.op_kind,'http.request');assert.equal(sha(Buffer.from(card.statement)),card.statement_sha256);return {c,card,A};};
    const env8=(card,sig,o={})=>({v:1,op:'approve',pending_id:card.pending_id,op_kind:card.op_kind,target:card.target,statement_sha256:card.statement_sha256,sig,...o});
    const status=async(pid)=>{io.send(callMsg(++id,{pending_id:pid},'guard_status'));return sc(await rep(id)).status;};
    const runs=async()=>await br.records();
    // 1. self-approval through MCP: there is no approval method or tool; guard_status takes no signature
    const k1=await askCard(1);
    io.send(callMsg(++id,{pending_id:k1.c.pending_id,sig:'x'},'guard_approve'));const s1=await rep(id);assert.ok(s1.error||sc(s1).status!=='executed',JSON.stringify(s1));
    io.send(callMsg(++id,{pending_id:k1.c.pending_id,sig:br.ap.sign(Buffer.from(k1.card.statement))},'guard_status'));const s2=await rep(id);assert.ok(s2.error||sc(s2).status!=='executed');
    io.send({jsonrpc:'2.0',id:++id,method:'approve',params:{pending_id:k1.c.pending_id}});const s3=await rep(id);assert.ok(s3.error,'an approve method does not exist');
    assert.equal(await status(k1.c.pending_id),'pending_approval');assert.equal(await runs(),0);
    // 2. a signature from a key that is not the owner's (the agent's own key) -> the Guard refuses; a malformed signature never reaches it
    const agentKey=join(base,'agent-key');assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','agent','-f',agentKey]).status,0);
    const agentSig=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',agentKey,'-n','immune-guard-test-v1','-q'],{input:Buffer.from(k1.card.statement)}).stdout.toString();
    assert.deepEqual(await ask(sock,env8(k1.card,'-----BEGIN SSH SIGNATURE-----\nnot base64 !!\n-----END SSH SIGNATURE-----\n')),{ok:false,code:RC.BAD});
    const f1=await ask(sock,env8(k1.card,agentSig));assert.equal(f1.ok,true);assert.equal(f1.status,'refused','a non-owner key is refused');
    assert.equal(await status(k1.c.pending_id),'refused');assert.equal(await runs(),0);
    // 3. tampering after the card was issued: a signature over a changed statement
    const k2=await askCard(2);const t2=edit(k2.card.statement,(j)=>{j.preview.text+=' (changed)';});
    assert.deepEqual(await ask(sock,env8(k2.card,br.ap.sign(Buffer.from(t2)),{statement_sha256:sha(Buffer.from(t2))})),{ok:false,code:RC.MISMATCH});
    const k3=await askCard(3);const t3=edit(k3.card.statement,(j)=>{j.preview.text+=' (changed)';});
    const f3=await ask(sock,env8(k3.card,br.ap.sign(Buffer.from(t3))));assert.equal(f3.status,'refused');assert.equal(await runs(),0);
    // 4. cross-operation: the owner's signature over the same card re-labelled as another operation
    const k4=await askCard(4);const x4=edit(k4.card.statement,(j)=>{j.op_kind='slack.post';j.recipient.id='slack:trial-alerts';});
    assert.deepEqual(await ask(sock,env8(k4.card,br.ap.sign(Buffer.from(x4)),{op_kind:'slack.post',target:'slack:trial-alerts',statement_sha256:sha(Buffer.from(x4))})),{ok:false,code:RC.MISMATCH});
    const k5=await askCard(5);const x5=edit(k5.card.statement,(j)=>{j.op_kind='slack.post';});
    assert.equal((await ask(sock,env8(k5.card,br.ap.sign(Buffer.from(x5))))).status,'refused','a cross-op signature is refused by the Guard');
    // 5. cross-target: the owner's signature over the card with another target
    const k6=await askCard(6);const x6=edit(k6.card.statement,(j)=>{j.recipient.id+='-elsewhere';});
    assert.deepEqual(await ask(sock,env8(k6.card,br.ap.sign(Buffer.from(x6)),{target:k6.card.target+'-elsewhere'})),{ok:false,code:RC.MISMATCH});
    const k6b=await askCard('6b');const x6b=edit(k6b.card.statement,(j)=>{j.recipient.id+='-elsewhere';});
    assert.equal((await ask(sock,env8(k6b.card,br.ap.sign(Buffer.from(x6b))))).status,'refused');assert.equal(await runs(),0);
    // 6. cross-request: card 7's real owner signature presented for card 8
    const k7=await askCard(7);const k8=await askCard(8);const sig7=br.ap.sign(Buffer.from(k7.card.statement));
    const f8=await ask(sock,env8(k8.card,sig7));assert.equal(f8.status,'refused','a signature for another request is refused');
    const f7=await ask(sock,env8(k7.card,sig7));assert.equal(f7.ok,false,'the redirected signature is burned for its own card too: '+JSON.stringify(f7));
    assert.ok([RC.REPLAY,RC.NO_PENDING].includes(f7.code));assert.equal(await runs(),0);
    // 7. expiry: the statement's signed expires_at has passed (receiver clock), even with the owner's real signature
    const k9=await askCard(9);clock=Date.parse(JSON.parse(k9.card.statement.slice(MAGIC.length)).expires_at)+1000;
    assert.deepEqual(await ask(sock,env8(k9.card,br.ap.sign(Buffer.from(k9.card.statement)))),{ok:false,code:RC.EXPIRED});clock=null;
    assert.equal(await status(k9.c.pending_id),'refused');assert.equal(await runs(),0,'0 runs after every attack');
    // 8. the owner approves through the receiver with the owner CLI (separate process, owner key) -> exactly one run
    const k10=await askCard(10);
    const wrong=await cli(['approve','--socket',sock,'--pending-id',k10.c.pending_id,'--key',br.ap.key,'--ns','immune-guard-test-v1','--confirm',k10.card.target+'x']);
    assert.equal(wrong.rc,1,'a --confirm that does not match signs nothing');assert.equal(await runs(),0);
    const listed=await cli(['list','--socket',sock,'--json']);assert.equal(listed.rc,0);const lj=JSON.parse(listed.out);
    assert.ok(lj.cards.some((c)=>c.pending_id===k10.c.pending_id&&c.target===k10.card.target),'the owner sees the card');
    const t0=Date.now();
    const okr=await cli(['approve','--socket',sock,'--pending-id',k10.c.pending_id,'--key',br.ap.key,'--ns','immune-guard-test-v1','--confirm',k10.card.target]);
    assert.equal(okr.rc,0,okr.err);assert.match(okr.out,/^executed\nExecuted \(attempt [0-9a-f]{12}\): read-back MATCH\.\n$/);assert.ok(Date.now()-t0<30000);
    assert.equal(await runs(),1,'exactly one run at the counterparty');assert.equal(await status(k10.c.pending_id),'executed');
    // 9. replay of the used approval: the CLI again, the same signature raw, and the same signature for a fresh card
    const again=await cli(['approve','--socket',sock,'--pending-id',k10.c.pending_id,'--key',br.ap.key,'--ns','immune-guard-test-v1','--confirm',k10.card.target]);
    assert.equal(again.rc,1);
    const sig10=br.ap.sign(Buffer.from(k10.card.statement));
    assert.deepEqual(await ask(sock,env8(k10.card,sig10)),{ok:false,code:RC.REPLAY});
    const k11=await askCard(11);assert.deepEqual(await ask(sock,env8(k11.card,sig10)),{ok:false,code:RC.REPLAY},'a used signature cannot approve another card');
    assert.equal(await runs(),1,'still exactly one run');
    // 10. deny: the owner withdraws a card; nothing runs
    const k12=await askCard(12);const dn=await cli(['deny','--socket',sock,'--pending-id',k12.c.pending_id]);assert.equal(dn.rc,0);assert.equal(dn.out,'withdrawn: human rejection recorded; identical retries are now blocked\n');
    assert.notEqual(await status(k12.c.pending_id),'executed');assert.equal(await runs(),1);
    // 11. metrics over the Broker journal and the receiver journal: owner cards, outcomes and response time
    const jf=join(br.dir,'actuator-journal.jsonl');const rj=join(rdir,'receiver-journal.jsonl');assert.ok(existsSync(jf));assert.ok(existsSync(rj));
    assert.equal(statSync(rj).mode&0o777,0o600,'the receiver journal is 0600');
    const gm=spawnSync(process.execPath,[join(ROOT,'tools','guard-metrics.mjs'),'--json',jf,rj],{encoding:'utf8'});assert.equal(gm.status,0,gm.stderr);const M=JSON.parse(gm.stdout);
    const journal=readFileSync(jf,'utf8')+readFileSync(rj,'utf8');const rrows=readFileSync(rj,'utf8').trim().split('\n').map((l)=>JSON.parse(l));
    let prev='0'.repeat(64);for(const x of rrows){const {chain,...rest}=x;assert.equal(chain,sha(Buffer.from(prev+'\n'+JSON.stringify(rest))),'the receiver journal chain verifies');prev=chain;
      assert.deepEqual(Object.keys(rest).filter((k)=>!['type','at','request_id','op_kind','deadline'].includes(k)),[],'receiver journal lines carry no other field');}
    const nShown=rrows.filter((x)=>x.type==='card').length;const dbg=JSON.stringify(M);
    assert.equal(nShown,13,'13 cards were shown to the owner (k1..k11, k6b, k12)');
    assert.equal(M.cards.total,13,dbg);assert.deepEqual(M.cards.by_op,{'http.request':13},dbg);
    assert.equal(M.outcomes.approved,1,'exactly one approval: '+dbg);assert.equal(M.outcomes.rejected,1,'one owner denial: '+dbg);
    assert.equal(M.outcomes.bad_signature,11,'every refused card is burned: '+dbg);assert.equal(M.outcomes.pending,0,dbg);
    assert.equal(M.response_time_ms.count,1,dbg);assert.ok(M.response_time_ms.median>=0&&M.response_time_ms.median<60000,dbg);
    assert.ok(M.decisions.APPROVE>=1,dbg);assert.equal(M.decisions.AUTO,0,'nothing ran without the owner: '+dbg);
    const gmTable=spawnSync(process.execPath,[join(ROOT,'tools','guard-metrics.mjs'),jf,rj],{encoding:'utf8'});assert.equal(gmTable.status,0);
    // 12. 0 leaks: nonces, signatures, counterparty secrets, message bodies
    const nonces=h.guard.pendingList().map((p)=>p.nonce);
    const sigs=[sig7,sig10,agentSig].map((s)=>s.split('\n')[1]);
    const secrets=await br.secrets();
    const bodyHay=[...seenOut,journal,gm.stdout,gmTable.stdout,io.errs.join('\n'),okr.err,again.err,okr.out,listed.err].join('\n');
    const allHay=bodyHay+JSON.stringify(h.guard.pendingList().map((p)=>({...p,statement:undefined})))+listed.out;
    for(const x of secrets)assert.ok(!allHay.includes(x),'a counterparty secret leaked');
    for(const s of sigs)assert.ok(!bodyHay.includes(s)&&!listed.out.includes(s),'a signature leaked');
    for(const n of nonces)assert.ok(!seenOut.join('\n').includes(n),'a nonce reached the MCP client');
    for(const t of texts.filter((x)=>x.length>=8))assert.ok(!bodyHay.includes(t),'a message body leaked into MCP answers / journal / metrics / stderr: '+t);
    io.io.input.end();await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),0);
    assert.equal(existsSync(sock),false,'the receiver socket is removed when the shell stops');
  }finally{try{io&&io.io.input.end();}catch{}await br.stop();}
});});
test('example config: parses, carries approval_receiver, passes the wiring shape check; a bad approval_receiver is refused at config load',async()=>{
  const {checkWiringShape}=await import('../../src/mcp/guard-wiring.mjs');
  const ex=JSON.parse(readFileSync(join(ROOT,'examples','guard-mcp.config.json.example'),'utf8'));
  assert.deepEqual(Object.keys(ex.approval_receiver),['socket_path','journal_path']);
  const shape=checkWiringShape(ex.guard_wiring);assert.ok(shape&&shape.s4_dir===ex.guard_wiring.s4_dir&&shape.ok!==false,JSON.stringify(shape));
  const {startupCore}=await import('../../src/mcp/config-core.mjs');
  const refuse=async(edit,code)=>{await withU9Fx(async(fx)=>{fx.writeCfg((c)=>{edit(c);});
    const r=startupCore(fx.cfgPath,{ownerUid:process.getuid(),fileOwnerUid:process.getuid(),ancestorUids:[process.getuid(),0],afterLstat:null,rootUid:process.getuid()});
    assert.equal(r.ok,false);assert.match(r.stderr,new RegExp('^'+code),JSON.stringify(r));});};
  await refuse((c)=>{c.approval_receiver={};},'STARTUP_CONFIG_MISSING_FIELD');
  await refuse((c)=>{c.approval_receiver={socket_path:'rel.sock'};},'STARTUP_CONFIG_PATH_NOT_ABSOLUTE');
  await refuse((c)=>{c.approval_receiver={socket_path:'/x/a.sock',extra:1};},'STARTUP_CONFIG_UNKNOWN_KEY');
  await refuse((c)=>{c.approval_receiver='x';},'STARTUP_CONFIG_BAD_TYPE');
});
const FAKE_STMT=MAGIC+JSON.stringify({op_kind:'http.request',recipient:{id:'http:x'},expires_at:'2099-01-01T00:00:00Z'});
const FAKE_SIG='-----BEGIN SSH SIGNATURE-----\n'+'A'.repeat(64)+'\n-----END SSH SIGNATURE-----\n';
const fakeCard=()=>({nonce:'N'.repeat(32),pending_id:'p_'+'b'.repeat(32),statement:FAKE_STMT});
const goodEnv=(c,o={})=>({v:1,op:'approve',pending_id:c.pending_id,op_kind:'http.request',target:'http:x',statement_sha256:sha(Buffer.from(c.statement)),sig:FAKE_SIG,...o});
test('receiver: a card with a detected mismatch can never be approved later, even when its withdrawal fails (returns false or throws)',async()=>{
  for(const wd of [()=>false,()=>{throw new Error('withdraw failed');}]){
    const card=fakeCard();const calls=[];let withdrawals=0;
    const r=createApprovalReceiver({cards:()=>[card],approve:async(...a)=>{calls.push(a);return {ok:true,status:'executed'};},withdraw:()=>{withdrawals++;return wd();},refused:()=>{}});
    assert.deepEqual(await r.handle(goodEnv(card,{target:'http:elsewhere'})),{ok:false,code:RC.MISMATCH});
    assert.ok(withdrawals>=1);assert.equal((await r.handle({v:1,op:'list'})).cards.length,1,'the card is still listed (the withdrawal failed)');
    assert.deepEqual(await r.handle(goodEnv(card,{sig:FAKE_SIG.replace('AAAA','BBBB')})),{ok:false,code:RC.REPLAY},'a later valid-looking approval is refused');
    assert.deepEqual(await r.handle({v:1,op:'deny',pending_id:card.pending_id}),{ok:false,code:RC.REPLAY});
    assert.equal(calls.length,0,'the Guard was never asked to approve');}
  for(const bad of [{statement_sha256:'0'.repeat(64)},{op_kind:'slack.post'}]){
    const card=fakeCard();const calls=[];
    const r=createApprovalReceiver({cards:()=>[card],approve:async(...a)=>{calls.push(a);return {ok:true,status:'executed'};},withdraw:()=>false,refused:()=>{}});
    assert.equal((await r.handle(goodEnv(card,bad))).code,RC.MISMATCH);assert.equal((await r.handle(goodEnv(card))).code,RC.REPLAY);assert.equal(calls.length,0);}
  {const card={...fakeCard(),statement:MAGIC+JSON.stringify({op_kind:'http.request',recipient:{id:'http:x'},expires_at:'2000-01-01T00:00:00Z'})};const calls=[];
   const r=createApprovalReceiver({cards:()=>[card],approve:async(...a)=>{calls.push(a);return {ok:true,status:'executed'};},withdraw:()=>false,refused:()=>{}});
   assert.equal((await r.handle(goodEnv(card))).code,RC.EXPIRED);assert.equal((await r.handle(goodEnv(card,{sig:FAKE_SIG.replace('AAAA','CCCC')}))).code,RC.REPLAY);assert.equal(calls.length,0);}
});
test('receiver: the approve_intent journal line is written before the operation; if it cannot be written nothing runs (M8_RECEIVER_JOURNAL_FAILED)',async()=>{
  const card=fakeCard();const calls=[];const rows=[];let fail=true;
  const journal={append:(row)=>{if(fail&&row.type==='approve_intent')throw new Error('EACCES');rows.push(row);}};
  const r=createApprovalReceiver({cards:()=>[card],approve:async(...a)=>{calls.push(a);rows.push({type:'(run)'});return {ok:true,status:'executed'};},withdraw:()=>true,refused:()=>{},journal});
  assert.deepEqual(await r.handle(goodEnv(card)),{ok:false,code:RC.JOURNAL});assert.equal(calls.length,0,'nothing ran');
  fail=false;assert.deepEqual(await r.handle(goodEnv(card)),{ok:true,status:'executed'},'the card was not consumed by the failed attempt');
  assert.deepEqual(rows.map((x)=>x.type),['approve_intent','(run)','approve'],'intent first, then the run, then the result');
});
test('receiver socket: a symlink anywhere above the socket directory is refused',()=>{
  const real=mkdtempSync(join(FBASE,'r-'));const sub=join(real,'sub');mkdirSync(sub,{mode:0o700});chmodSync(sub,0o700);
  assert.equal(checkSocketPath(join(sub,'a.sock')),null);
  const l=join(FBASE,'anc-'+process.pid);symlinkSync(real,l);assert.equal(checkSocketPath(join(l,'sub','a.sock')),RC.SOCKET,'an ancestor symlink');
});
async function withShell(f){await withU9Fx(async(fx)=>{
  const base=mkdtempSync(join(FBASE,'k-'));const br=await startKindBroker(base,'http.request',['ok'],{prepare_rate:{window_ms:60000,max:40}});const tool='http_request';
  const rdir=sockDir('a-');const sock=join(rdir,'a.sock');const jpath=join(rdir,'receiver-journal.jsonl');let io=null;
  try{fx.writeCfg((c)=>{c.expose=[tool];c.tool_table_pin=computeListSha256([tool]);c.guard_wiring=kindWiring(br);c.approval_receiver={socket_path:sock,journal_path:jpath};});
    const {handles}=await khostMod();const n0=handles.length;io=mkIo();const {env}=seamWiredEnv();
    const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));const h=handles[n0];
    for(const m of INIT)io.send(m);await io.reply(1);let id=10;
    const askCard=async(i)=>{const A=await br.args(`Journal check ${i}.`);io.send(callMsg(++id,A,tool));const c=sc(await io.reply(id));assert.equal(c.status,'pending_approval');
      const p=h.guard.pendingList().at(-1);return {pending_id:c.pending_id,op_kind:'http.request',target:JSON.parse(p.statement.slice(MAGIC.length)).recipient.id,statement:p.statement,statement_sha256:sha(Buffer.from(p.statement))};};
    await f({br,sock,jpath,rdir,askCard,h});
    io.io.input.end();await io.waitFor(()=>io.rc()!==null);
  }finally{try{io&&io.io.input.end();}catch{}try{chmodSync(rdir,0o700);}catch{}await br.stop();}
});}
const env8b=(c,sig)=>({v:1,op:'approve',pending_id:c.pending_id,op_kind:c.op_kind,target:c.target,statement_sha256:c.statement_sha256,sig});
test('M8 journal fail-closed (a): after a successful list, a read-only (0444) journal refuses the owner approval with M8_RECEIVER_JOURNAL_FAILED and 0 runs',opt,async()=>{await withShell(async({br,sock,jpath,askCard})=>{
  const c=await askCard('a');const l=await ask(sock,{v:1,op:'list'});assert.equal(l.ok,true);assert.ok(l.cards.some((x)=>x.pending_id===c.pending_id));
  assert.ok(existsSync(jpath),'the card line was written');chmodSync(jpath,0o444);
  const before=readFileSync(jpath,'utf8');
  assert.deepEqual(await ask(sock,env8b(c,br.ap.sign(Buffer.from(c.statement)))),{ok:false,code:RC.JOURNAL});
  assert.equal(await br.records(),0,'0 counterparty runs');assert.equal(readFileSync(jpath,'utf8'),before,'the journal is unchanged');
  chmodSync(jpath,0o600);
  const {attempt_ref,...ran}=await ask(sock,env8b(c,br.ap.sign(Buffer.from(c.statement))));
  assert.match(attempt_ref,/^[0-9a-f]{12}$/);assert.deepEqual(ran,{ok:true,status:'executed',verification:'MATCH'},'with the journal writable again the same card runs once');
  assert.equal(await br.records(),1);
  const types=readFileSync(jpath,'utf8').trim().split('\n').map((x)=>JSON.parse(x).type);assert.deepEqual(types,['card','approve_intent','approve']);
  const gm=spawnSync(process.execPath,[join(ROOT,'tools','guard-metrics.mjs'),'--json',jpath],{encoding:'utf8'});assert.equal(gm.status,0,gm.stderr);const M=JSON.parse(gm.stdout);
  assert.equal(M.cards.total,1);assert.equal(M.outcomes.approved,1);assert.equal(M.response_time_ms.count,1,'approve_intent is not counted twice');assert.equal(M.outcomes.pending,0);
});});
test('M8 journal fail-closed (b): without any list, an unwritable journal path (a directory) refuses a direct approval with M8_RECEIVER_JOURNAL_FAILED and 0 runs',opt,async()=>{await withShell(async({br,sock,jpath,askCard})=>{
  mkdirSync(jpath,{mode:0o700});
  const c=await askCard('b');
  assert.deepEqual(await ask(sock,env8b(c,br.ap.sign(Buffer.from(c.statement)))),{ok:false,code:RC.JOURNAL});
  assert.equal(await br.records(),0,'0 counterparty runs');
  const c2=await askCard('b2');assert.deepEqual(await ask(sock,env8b(c2,br.ap.sign(Buffer.from(c2.statement)))),{ok:false,code:RC.JOURNAL});
  assert.equal(await br.records(),0,'still 0 runs');rmSync(jpath,{recursive:true,force:true});
});});
