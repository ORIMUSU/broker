// Tier 2 anchors for real: the witness daemon (tools/guard-anchor-witness.mjs, its own process, here under the same OS user: the
// mechanics, not the separation) over its Unix socket, and the anchor repository (a local bare repository and a loopback HTTPS git
// server; never an external host). Checked: a normal append returns a receipt {seq, last_mac, witness_mac} that verifies offline and a
// tampered one does not; an unreachable witness or repository, a wrong key id or a refused peer runs nothing; a rolled-back or deleted
// witness state refuses the start; a fork (another body at a seq the witness holds, a deleted or diverged local journal) is refused;
// the repository's branch moved back, replaced or deleted, and a lower seq, are refused; tools/verify-actuate-record.mjs checks the
// Tier 2 records of a verified record and refuses tampered ones.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,copyFileSync,existsSync,unlinkSync,renameSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawn,spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {createAnchorPolicy} from '../src/anchor/policy.mjs';
import {createWitnessSocketSink} from '../src/anchor/witness-client.mjs';
import {createGitAnchorSink} from '../src/anchor/git-sink.mjs';
import {checkWitnessReceipt,readWitnessKey} from '../src/anchor/witness-server.mjs';
import {readWitnessLog} from '../src/anchor/witness.mjs';
import {buildTier2Sinks} from '../src/anchor/config.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
import {ROOT} from './rig.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'t2-'));chmodSync(base,0o700);
const kids=new Set(),fakes=[];
test.after(async()=>{for(const k of kids)try{k.kill('SIGKILL');}catch{}for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const JF='actuator-journal.jsonl';const UIDA=1000;const EXP=new Date(Date.now()+3600000).toISOString();
const D={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:EXP,approval:'pre'};
const fakeVerifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
function statementFor(text){const now=Date.now();
  return buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:'counter:c1'},purpose:{text:'p'},reasons:[],
    issued_at:new Date(now-1000).toISOString(),expires_at:new Date(now+300000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');}
const fakeProof=(text)=>{const st=statementFor(text);return {statement:st,sig:'FAKE:immune-guard-test-v1:test-approver@orimusu:'+sha(Buffer.from(st))};};
function toy(){const c={execs:0};const records=new Map();
  const m={meta:{op_kind:'http.request',tool:'toy_http_request',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to']},
    resolveTarget(req){const a=req.args??{};const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t)}};},
    async execute(plan,k){c.execs++;records.set(k,plan.body_digest);return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){const d=records.get(rc.record_ref);return d?{reachable:true,found:true,observed:{key:rc.record_ref,digest:d}}:{reachable:true,found:false,observed:{}};}};
  return {m,c};}
let n=0;const newDir=(p='d')=>{const d=join(base,p+(++n));mkdirSync(d,{mode:0o700});chmodSync(d,0o700);return d;};
function keyFile(dir){const p=join(dir,'evidence.key');writeFileSync(p,randomBytes(32),{mode:0o600});return p;}
function life(dir,keyPath,{policy,T=toy(),verifier=fakeVerifier,proof=fakeProof}={}){const hmac=loadEvidenceKey(keyPath).hmac;
  const e=createActuatorEngine({actuators:new Map([['http.request',T.m]]),ctxFor:()=>({}),journalFile:join(dir,JF),hmac,delegations:{get:(s)=>s===delegationSha(D)?D:null},
    agents:new Map([['agent:a1',new Set([UIDA])]]),approvalMode:'test',verifier,execTimeoutMs:5000,selfUid:4242,...(policy?{anchorPolicy:policy}:{})});
  const ask=(text='hello',p)=>{const rid=randomBytes(16).toString('hex');const pr=p??proof(text);
    return e.request({request_id:rid,agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D),args:{to:'counter:c1',text},proof:pr},{uid:UIDA}).then((r)=>({...r,rid,proof:pr}));};
  return {e,ask,T,hmac};}
const jlines=(dir)=>existsSync(join(dir,JF))?readFileSync(join(dir,JF),'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];
const denied=(r,code)=>{assert.deepEqual([r.verdict,r.reasons?.[0]],['DENIED',code],JSON.stringify(r));assert.notEqual(r.outcome,'DELIVERED');};
// ---------------------------------------------------------------- the witness daemon as its own process
const W=join(ROOT,'tools','guard-anchor-witness.mjs');
const wcli=(args)=>{const r=spawnSync(process.execPath,[W,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'}});let o=null;try{o=JSON.parse(r.stdout.trim().split('\n').at(-1));}catch{}return {status:r.status,out:o};};
function witnessInit(){const dir=newDir('w');const r=wcli(['init','--dir',dir]);assert.equal(r.status,0,JSON.stringify(r));return {dir,keyId:r.out.key_id,sock:join(dir,'w.sock')};}
async function serve(w,extra=[]){const ready=join(base,'rdy-'+randomBytes(4).toString('hex'));
  const c=spawn(process.execPath,[W,'serve','--dir',w.dir,'--socket',w.sock,'--ready-file',ready,...extra],{stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin'}});kids.add(c);
  let out='';c.stdout.on('data',(d)=>{out+=d;});c.stderr.on('data',(d)=>{out+=d;});
  const exited=new Promise((r)=>c.on('exit',(code)=>{kids.delete(c);r(code);}));
  const t=Date.now();while(!existsSync(ready)){if(c.exitCode!==null||Date.now()-t>10000){const code=await Promise.race([exited,new Promise((r)=>setTimeout(()=>r(null),500))]);return {started:false,code,out};}await new Promise((r)=>setTimeout(r,20));}
  const info=JSON.parse(readFileSync(ready,'utf8'));
  return {started:true,child:c,info,stop:async()=>{c.kill('SIGTERM');await exited;}};}
const sinkFor=(w,o={})=>createWitnessSocketSink({socket:w.sock,keyId:o.keyId??w.keyId,timeoutMs:o.timeoutMs??3000});
const policyOf=(sinks,o={})=>createAnchorPolicy({sinks,config:{require:'all',timeout_ms:o.timeout_ms??30000}});
const anchorTool=(args)=>{const r=spawnSync(process.execPath,[join(ROOT,'tools/guard-anchor.mjs'),'verify','--json',...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'}});
  let o=null;try{o=JSON.parse(r.stdout.trim());}catch{}return {status:r.status,out:o};};

test('witness daemon: a normal append confirms the journal state before the operation runs; the receipt {seq, last_mac, witness_mac} verifies offline, a tampered one does not',async()=>{
  const w=witnessInit();assert.match(w.keyId,/^[0-9a-f]{32}$/);const S=await serve(w);assert.ok(S.started,S.out);
  assert.equal(S.info.key_id,w.keyId);
  const dir=newDir();const kp=keyFile(dir);const sink=sinkFor(w);const L=life(dir,kp,{policy:policyOf([sink])});
  for(const t of ['one','two']){const r=await L.ask(t);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));}
  assert.equal(L.T.c.execs,2);
  const J=jlines(dir);const rc=J.filter((l)=>l.type==='anchor-receipt');assert.equal(rc.length,2);assert.deepEqual(rc[0].sinks,['witness']);
  const lt=await sink.latest(JF);assert.equal(lt.ok,true);assert.equal(lt.body.seq,rc[1].anchored_seq);assert.equal(lt.body.last_mac,J[rc[1].anchored_seq-1].mac);
  const rcp=lt.receipt;for(const k of ['seq','last_mac','witness_mac','witness_key_id','wseq','ts'])assert.ok(k in rcp,k);
  assert.equal(rcp.witness_key_id,w.keyId);assert.match(rcp.witness_mac,/^[0-9a-f]{64}$/);
  // offline: the witness key confirms the receipt; any change does not
  S.stop&&await S.stop();
  const key=readWitnessKey(w.dir);const log=readWitnessLog({dir:w.dir,key});assert.equal(log.ok,true);assert.equal(log.rows.length,2);
  assert.equal(checkWitnessReceipt(key,rcp,log.rows),true);
  for(const [k,v] of [['witness_mac','0'.repeat(64)],['seq',rcp.seq+1],['last_mac','f'.repeat(64)],['wseq',1]])assert.equal(checkWitnessReceipt(key,{...rcp,[k]:v},log.rows),false,k);
  const rf=join(dir,'receipt.json');writeFileSync(rf,JSON.stringify(rcp),{mode:0o600});
  const ok=anchorTool(['--journal',join(dir,JF),'--key',kp,'--witness-dir',w.dir,'--witness-key',join(w.dir,'witness.key'),'--witness-receipt',rf]);
  assert.equal(ok.status,0,JSON.stringify(ok));assert.equal(ok.out.witness.receipt,'valid');assert.equal(ok.out.witness.claims,2);assert.equal(ok.out.witness.records,2);
  writeFileSync(rf,JSON.stringify({...rcp,witness_mac:'1'.repeat(64)}),{mode:0o600});
  const bad=anchorTool(['--journal',join(dir,JF),'--key',kp,'--witness-dir',w.dir,'--witness-key',join(w.dir,'witness.key'),'--witness-receipt',rf]);
  assert.deepEqual([bad.status,bad.out.code],[1,'ANCHOR_RECEIPT_INVALID']);
  // the journal claims a confirmation the witness has no record of (an anchor-receipt line forged by the journal's owner is caught
  // because the witness log does not have it): simulated by verifying against a witness that never saw this journal
  const w2=witnessInit();const miss=anchorTool(['--journal',join(dir,JF),'--key',kp,'--witness-dir',w2.dir,'--witness-key',join(w2.dir,'witness.key')]);
  assert.deepEqual([miss.status,miss.out.code],[1,'ANCHOR_RECEIPT_MISSING']);
});
test('witness daemon unreachable, a wrong pinned key id, or a witness that refuses the peer: DENIED, nothing runs',async()=>{
  const w=witnessInit();const dir=newDir();const kp=keyFile(dir);
  // never started: the socket does not exist
  {const L=life(newDir(),kp,{policy:policyOf([sinkFor(w)])});const r=await L.ask('x');denied(r,'ANCHOR_EXTERNAL_UNAVAILABLE');assert.equal(L.T.c.execs,0);}
  const S=await serve(w);assert.ok(S.started);
  {const L=life(dir,kp,{policy:policyOf([sinkFor(w)])});assert.equal((await L.ask('up')).outcome,'DELIVERED');
   await S.stop();const r=await L.ask('down');denied(r,'ANCHOR_EXTERNAL_UNAVAILABLE');assert.equal(L.T.c.execs,1,'stopped witness: nothing more runs');}
  const S2=await serve(w);assert.ok(S2.started);
  {const L=life(newDir(),kp,{policy:policyOf([sinkFor(w,{keyId:'0'.repeat(32)})])});const r=await L.ask('wrong key id');assert.equal(r.verdict,'DENIED');
   assert.ok(['ANCHOR_RECEIPT_INVALID','ANCHOR_EXTERNAL_UNAVAILABLE'].includes(r.reasons?.[0]),JSON.stringify(r.reasons));assert.equal(L.T.c.execs,0);
   const lt=await sinkFor(w).latest(JF);assert.equal(lt.ok,true);assert.equal((await sinkFor(w,{keyId:'0'.repeat(32)}).publish(lt.body)).code,'ANCHOR_RECEIPT_INVALID','a receipt under another key id');}
  await S2.stop();
  // only uid 1 may ask: this process is refused through SO_PEERCRED
  const bin=newDir('b');const pc=join(bin,'broker-peercred');const cc=spawnSync('cc',['-O2','-o',pc,join(ROOT,'src','broker-peercred.c')],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',TMPDIR:bin}});
  if(cc.status===0){const S3=await serve(w,['--allowed-uid','1','--peercred-helper',pc]);assert.ok(S3.started,S3.out);
    const L=life(newDir(),kp,{policy:policyOf([sinkFor(w)])});const r=await L.ask('peer');denied(r,'ANCHOR_EXTERNAL_UNAVAILABLE');assert.equal(L.T.c.execs,0);await S3.stop();
    const S4=await serve(w,['--allowed-uid',String(process.getuid()),'--peercred-helper',pc]);assert.ok(S4.started,S4.out);
    const L2=life(dir,kp,{policy:policyOf([sinkFor(w)])});assert.equal((await L2.ask('peer ok')).outcome,'DELIVERED');await S4.stop();}
});
test('witness daemon start-up refuses a rolled-back, inconsistent or deleted state (the log and the state deleted together included)',async()=>{
  const w=witnessInit();const dir=newDir();const kp=keyFile(dir);const f=(x)=>join(w.dir,x);const save=newDir('s');
  let S=await serve(w);const L=life(dir,kp,{policy:policyOf([sinkFor(w)])});assert.equal((await L.ask('a')).outcome,'DELIVERED');await S.stop();
  copyFileSync(f('witness.jsonl'),join(save,'log1'));copyFileSync(f('witness.state'),join(save,'state1'));
  S=await serve(w);const L2=life(dir,kp,{policy:policyOf([sinkFor(w)])});for(const t of ['b','c']){assert.equal((await L2.ask(t)).outcome,'DELIVERED');}copyFileSync(f('witness.state'),join(save,'state3'));
  assert.equal((await L2.ask('d')).outcome,'DELIVERED');await S.stop();
  copyFileSync(f('witness.jsonl'),join(save,'log4'));copyFileSync(f('witness.state'),join(save,'state4'));
  const put=(from,to)=>{copyFileSync(join(save,from),f(to));chmodSync(f(to),0o600);};
  const refused=async(code,why)=>{const c=wcli(['check','--dir',w.dir]);assert.deepEqual([c.status,c.out?.code],[1,code],why+' check '+JSON.stringify(c));
    const s=await serve(w);assert.equal(s.started,false,why+': started');assert.equal(s.code,2,why);assert.match(s.out,new RegExp(code),why);};
  put('log1','witness.jsonl');await refused('WITNESS_ROLLBACK_DETECTED','log rolled back, state current');
  put('log4','witness.jsonl');put('state1','witness.state');await refused('WITNESS_STATE_BAD','state rolled back three records');
  put('state4','witness.state');unlinkSync(f('witness.jsonl'));await refused('WITNESS_LOG_MISSING','log deleted');
  unlinkSync(f('witness.state'));await refused('WITNESS_STATE_MISSING','log and state deleted together');
  put('log4','witness.jsonl');await refused('WITNESS_STATE_MISSING','state deleted');
  // a state edited by hand (its MAC no longer holds)
  const st=JSON.parse(readFileSync(join(save,'state4'),'utf8'));writeFileSync(f('witness.state'),JSON.stringify({...st,wseq:st.wseq+5})+'\n',{mode:0o600});await refused('WITNESS_STATE_BAD','state edited');
  // the crash window: the log one record ahead of the state is accepted and the state rewritten
  put('log4','witness.jsonl');put('state3','witness.state');
  const ok=wcli(['check','--dir',w.dir]);assert.equal(ok.status,0,JSON.stringify(ok));assert.equal(ok.out.wseq,4);
  assert.equal(JSON.parse(readFileSync(f('witness.state'),'utf8')).wseq,4,'the state was rewritten to the log');
  // everything deleted: not initialised (a new witness needs an explicit init; init never overwrites)
  for(const x of ['witness.jsonl','witness.state','witness.init'])unlinkSync(f(x));await refused('WITNESS_NOT_INITIALIZED','all but the key deleted');
  assert.equal(wcli(['init','--dir',w.dir]).out.code,'WITNESS_ALREADY_INITIALIZED','init refuses while the key is still there');
});
test('witness fork: another body at a seq the witness holds is refused; a local journal deleted or diverged is caught at the next start and nothing runs',async()=>{
  const w=witnessInit();const S=await serve(w);const kp=keyFile(newDir());const sink=sinkFor(w);
  const dir=newDir();const L=life(dir,kp,{policy:policyOf([sink])});for(const t of ['a','b'])assert.equal((await L.ask(t)).outcome,'DELIVERED');
  const lt=await sink.latest(JF);
  assert.equal((await sink.publish({...lt.body,last_mac:'e'.repeat(64)})).code,'ANCHOR_FORK','same seq, another last_mac');
  assert.equal((await sink.publish({...lt.body,seq:lt.body.seq-1})).code,'ANCHOR_SEQ_REGRESSION','a lower seq');
  assert.equal((await sink.publish(lt.body)).ok,true,'the same body again is idempotent');
  // the journal and its local anchor deleted together: the fresh journal is shorter than the witness's record
  for(const x of [JF,JF+'.anchor'])unlinkSync(join(dir,x));
  const L2=life(dir,kp,{policy:policyOf([sinkFor(w)])});const r=await L2.ask('after deletion');denied(r,'ANCHOR_ROLLBACK_DETECTED');assert.equal(L2.T.c.execs,0);
  // a different journal of the same name and the same length (a fork of the history): diverged
  const d3=newDir();const L3=life(d3,kp);const want=lt.body.seq;while(jlines(d3).length<want)await L3.ask('other '+jlines(d3).length);
  const L4=life(d3,kp,{policy:policyOf([sinkFor(w)])});denied(await L4.ask('fork'),'ANCHOR_ROLLBACK_DETECTED');assert.equal(L4.T.c.execs,0);
  await S.stop();
});
test('witness daemon with the non-dumpable preload: started through ps-visible arguments, /proc/<pid>/cwd unreadable, served normally',async(t)=>{
  const bin=newDir('nd');const so=join(bin,'libset-nondumpable.so');
  const cc=spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src','set-nondumpable.c')],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',TMPDIR:bin}});
  if(cc.status!==0){t.skip('no C compiler');return;}
  const w=witnessInit();const S=await serve(w,['--preload',so]);assert.ok(S.started,S.out);assert.equal(S.info.nondumpable,true);
  const ps=spawnSync('ps',['-o','args=','-p',String(S.info.pid)],{encoding:'utf8'});assert.match(ps.stdout,/guard-anchor-witness\.mjs serve --dir /);
  let cwdReadable=true;try{readFileSync('/proc/'+S.info.pid+'/environ');}catch{cwdReadable=false;}assert.equal(cwdReadable,false,'non-dumpable: /proc/<pid>/environ is not readable');
  const L=life(newDir(),keyFile(newDir()),{policy:policyOf([sinkFor(w)])});assert.equal((await L.ask('nd')).outcome,'DELIVERED');await S.stop();
});
// ---------------------------------------------------------------- the anchor repository
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',LC_ALL:'C',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args.join(' ')+': '+r.stderr);return r.stdout.trim();};
const BR='refs/heads/anchors';
function bareRepo(at){spawnSync('/usr/bin/git',['init','-q','--bare',at],{env:GENV});g(at,['config','receive.denyNonFastForwards','true']);g(at,['config','receive.denyDeletes','true']);return at;}
async function gitChecks(mk,label){
  const R=mk();const kp=keyFile(newDir());const dir=newDir();const sink=R.sink();
  const L=life(dir,kp,{policy:policyOf([sink])});
  for(const t of ['one','two']){const r=await L.ask(t);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],label+' '+JSON.stringify(r));}
  const J=jlines(dir);const rc=J.filter((l)=>l.type==='anchor-receipt');assert.deepEqual(rc.map((x)=>x.sinks),[['git-anchor'],['git-anchor']]);
  const c2=g(R.bare,['rev-parse',BR]);const c1=g(R.bare,['rev-parse',BR+'~1']);
  const file=g(R.bare,['cat-file','blob',c2+':'+JF+'.jsonl']).split('\n');assert.equal(file.length,2,label);
  const last=JSON.parse(file[1]);assert.equal(last.seq,rc[1].anchored_seq);assert.equal(last.last_mac,J[last.seq-1].mac);
  const again=await sink.publish(last.body);assert.equal(again.ok,true);assert.equal(again.receipt.commit,c2,'idempotent: read back the same commit');
  assert.equal(sink.checkReceipt(again.receipt),true);
  const rf=join(dir,'git-receipt.json');writeFileSync(rf,JSON.stringify(again.receipt),{mode:0o600});
  const v=anchorTool(['--journal',join(dir,JF),'--key',kp,'--git-dir',R.bare,'--git-receipt',rf]);assert.equal(v.status,0,label+' '+JSON.stringify(v));
  assert.deepEqual([v.out.git.records,v.out.git.claims,v.out.git.receipt],[2,2,'valid']);
  writeFileSync(rf,JSON.stringify({...again.receipt,last_mac:'0'.repeat(64)}),{mode:0o600});
  assert.equal(anchorTool(['--journal',join(dir,JF),'--key',kp,'--git-dir',R.bare,'--git-receipt',rf]).out.code,'ANCHOR_RECEIPT_INVALID');
  assert.equal((await sink.publish({...last.body,seq:last.seq-1})).code,'ANCHOR_SEQ_REGRESSION',label);
  assert.equal((await sink.publish({...last.body,last_mac:'d'.repeat(64)})).code,'ANCHOR_FORK',label);
  // the branch moved back (a rollback on the remote): refused, nothing runs
  g(R.bare,['update-ref',BR,c1]);{const r=await L.ask('after rollback');denied(r,'ANCHOR_ROLLBACK_DETECTED');}
  // the branch replaced by an unrelated history (a fork)
  const blob=g(R.bare,['hash-object','-w','--stdin'],'{}\n');const tree=g(R.bare,['mktree'],'100644 blob '+blob+'\tother.jsonl\n');const other=g(R.bare,['commit-tree',tree,'-m','x']);
  g(R.bare,['update-ref',BR,other]);{const r=await L.ask('after fork');denied(r,'ANCHOR_ROLLBACK_DETECTED');}
  // the branch deleted
  g(R.bare,['update-ref','-d',BR]);{const r=await L.ask('after deletion');denied(r,'ANCHOR_ROLLBACK_DETECTED');}
  assert.equal(L.T.c.execs,2,label+': nothing ran after the remote changed');
  // restored: the history holds again and the next operation runs
  g(R.bare,['update-ref',BR,c2]);assert.equal((await L.ask('restored')).outcome,'DELIVERED',label);
  // a fresh local journal of the same name (both local files deleted): caught at the start
  const L2=life(newDir(),kp,{policy:policyOf([R.sink({work:join(newDir('wk'),'w.git')})])});denied(await L2.ask('fresh'),'ANCHOR_ROLLBACK_DETECTED');assert.equal(L2.T.c.execs,0);
  // unreachable remote: nothing runs
  R.cut();const r=await L.ask('unreachable');denied(r,'ANCHOR_EXTERNAL_UNAVAILABLE');assert.equal(L.T.c.execs,3,label);
  return {dir,kp,R};}
test('anchor repository (local bare): append + read-back, verify, regression / fork / rollback / deletion refused, unreachable refused',async()=>{
  const mk=()=>{const d=newDir('g');const bare=bareRepo(join(d,'anchor.git'));const work=join(d,'work.git');
    return {bare,sink:(o={})=>createGitAnchorSink({work:o.work??work,bare}),cut:()=>renameSync(bare,bare+'.gone')};};
  await gitChecks(mk,'local');
  assert.throws(()=>createGitAnchorSink({work:'/x/w.git',bare:'/x/a.git',branch:'refs/tags/x'}),/ANCHOR_SINK_BAD/);
  assert.throws(()=>buildTier2Sinks({git:{work:'/x/w.git',bare:'/x/a.git',force:true}}),/ANCHOR_CONFIG_BAD/);
  assert.equal(buildTier2Sinks({witness_socket:{path:'/x/w.sock',key_id:'a'.repeat(32)},git:{work:'/x/w.git',bare:'/x/a.git'}}).length,2);
});
test('anchor repository over HTTPS (loopback fake): append + read-back, verify, rollback refused, unreachable refused; the token stays out of argv and answers',async()=>{
  const cert=makeCert(join(newDir('c'),'cert'));
  const d=newDir('h');const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});const bare=bareRepo(join(root,'own','anchor.git'));g(bare,['config','http.receivepack','true']);
  const token='tkcanary'+randomBytes(20).toString('hex');const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token});fakes.push(fake);
  const cfg=(o={})=>({work:o.work??join(d,'work.git'),remote:'https://'+fake.host+'/own/anchor.git',allow_host:fake.host,allow_repo:'own/anchor.git',token_path:tf,test_only:true,test_ca_file:cert.caFile});
  const mk=()=>({bare,sink:(o)=>createGitAnchorSink(cfg(o)),cut:()=>{fake.stop();}});
  const {dir}=await gitChecks(mk,'https');
  for(const f of [join(dir,JF),join(d,'work.git','config')])if(existsSync(f))assert.equal(readFileSync(f,'utf8').includes(token),false,f);
  assert.throws(()=>createGitAnchorSink({...cfg(),remote:'https://user:'+token+'@'+fake.host+'/own/anchor.git'}),/GIT_TOKEN_IN_URL|GIT_REMOTE_NOT_ALLOWED/);
});
// ---------------------------------------------------------------- the receiving side
test('tools/verify-actuate-record.mjs with tier2: a verified record and its witness and repository records pass; tampered Tier 2 evidence fails',async()=>{
  const d=newDir('v');const key=join(d,'owner');assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-f',key]).status,0);
  const pub=readFileSync(key+'.pub','utf8').trim().split(/\s+/);const as=join(d,'allowed_signers');
  writeFileSync(as,'test-approver@orimusu namespaces="immune-guard-test-v1" '+pub[0]+' '+pub[1]+'\n',{mode:0o644});const krl=join(d,'krl');spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl]);
  const sigDir=newDir('sg');const verifier=createSshVerifier({mode:'test',allowedSigners:as,krl,sigDir});
  const sshProof=(text)=>{const st=statementFor(text);const s=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n','immune-guard-test-v1','-q'],{input:st});return {statement:st,sig:s.stdout.toString()};};
  const w=witnessInit();const S=await serve(w);const gd=newDir('g');const bare=bareRepo(join(gd,'anchor.git'));
  const dir=newDir();const kp=keyFile(dir);
  const L=life(dir,kp,{verifier,proof:sshProof,policy:policyOf([sinkFor(w),createGitAnchorSink({work:join(gd,'work.git'),bare})])});
  const r=await L.ask('receiver check');assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));await S.stop();
  const put=(n,t)=>{const f=join(d,n);writeFileSync(f,t,{mode:0o600});return f;};
  const wl=await (async()=>{const k=readWitnessKey(w.dir);const lg=readWitnessLog({dir:w.dir,key:k});return {k,lg};})();
  const {receiptOfRow}=await import('../src/anchor/witness-server.mjs');const wr=put('w-receipt.json',JSON.stringify(receiptOfRow(wl.k,'witness',wl.lg.rows.at(-1))));
  const req=(o={})=>({journal_path:join(dir,JF),anchor_path:join(dir,JF+'.anchor'),key_path:kp,statement_path:put('st.txt',r.proof.statement),sig_path:put('st.sig',r.proof.sig),
    delegation_path:put('del.json',JSON.stringify(D)),approval:{mode:'test',allowed_signers:as,krl,sig_dir:sigDir},
    expect:{attempt_id:r.rid,op_kind:'http.request',target_kind:'counter',target_id:'counter:c1',content:'receiver check',bind:null,body_digest:sha('receiver check'),record_ref:r.record_ref,delegation_sha:delegationSha(D)},
    tier2:{witness:{dir:w.dir,key_path:join(w.dir,'witness.key'),receipt_path:wr},git:{git_dir:bare}},...o});
  const cli=(q)=>{const x=spawnSync(process.execPath,[join(ROOT,'tools/verify-actuate-record.mjs')],{input:JSON.stringify(q),env:{PATH:'/usr/bin:/bin'},encoding:'utf8'});let j=null;try{j=JSON.parse(x.stdout.trim());}catch{}return {status:x.status,out:j};};
  const ok=cli(req());assert.equal(ok.status,0,JSON.stringify(ok));assert.equal(ok.out.ok,true);
  assert.deepEqual([ok.out.tier2.witness.records,ok.out.tier2.witness.claims,ok.out.tier2.witness.receipt,ok.out.tier2.git.records,ok.out.tier2.git.claims],[1,1,'valid',1,1]);
  // without tier2: the answer is exactly the record check
  const plain=cli({...req(),tier2:undefined});assert.equal(plain.status,0);assert.equal(plain.out.tier2,undefined);
  // tampered witness receipt
  const bad=put('w-bad.json',JSON.stringify({...JSON.parse(readFileSync(wr,'utf8')),witness_mac:'2'.repeat(64)}));
  assert.deepEqual([cli(req({tier2:{witness:{dir:w.dir,key_path:join(w.dir,'witness.key'),receipt_path:bad}}})).out.code],['ANCHOR_RECEIPT_INVALID']);
  // a witness log edited by hand: its chain no longer holds
  const lf=join(w.dir,'witness.jsonl');const orig=readFileSync(lf,'utf8');writeFileSync(lf,orig.replace(/"seq":(\d+)/,(m,x)=>'"seq":'+(Number(x)+1)),{mode:0o600});
  assert.equal(cli(req({tier2:{witness:{dir:w.dir,key_path:join(w.dir,'witness.key')}}})).out.ok,false);writeFileSync(lf,orig,{mode:0o600});
  // the anchor repository's line edited (a new commit that rewrites it): the line chain or the coverage fails
  const tip=g(bare,['rev-parse',BR]);const line=g(bare,['cat-file','blob',tip+':'+JF+'.jsonl']);const o=JSON.parse(line);
  const forged=JSON.stringify({...o,last_mac:'c'.repeat(64),body:{...o.body,last_mac:'c'.repeat(64)}})+'\n';
  const b2=g(bare,['hash-object','-w','--stdin'],forged);const t2=g(bare,['mktree'],'100644 blob '+b2+'\t'+JF+'.jsonl\n');const c2=g(bare,['commit-tree',t2,'-p',tip,'-m','x']);g(bare,['update-ref',BR,c2]);
  const gx=cli(req({tier2:{git:{git_dir:bare}}}));assert.equal(gx.status,1);assert.match(gx.out.code,/^ANCHOR_(BODY_BAD|ROLLBACK_DETECTED)$/);
  // the record itself tampered: Tier 2 is never reached
  assert.equal(cli(req({expect:{...req().expect,content:'other'}})).out.ok,false);
});

test('witness key rotation is opt-in, keeps the earlier records and needs the new key id',async()=>{
  const w=witnessInit();
  assert.deepEqual(wcli(['check','--dir',w.dir]).out,{ok:true,key_id:w.keyId,wseq:0});
  let S=await serve(w);assert.ok(S.started,S.out);
  const dir=newDir();const kp=keyFile(dir);
  assert.equal((await life(dir,kp,{policy:policyOf([sinkFor(w)])}).ask('before')).outcome,'DELIVERED');
  const old=(await sinkFor(w).latest(JF)).receipt;
  assert.equal(wcli(['rotate-key','--dir',w.dir]).out.code,'WITNESS_BUSY');
  await S.stop();
  const r=wcli(['rotate-key','--dir',w.dir,'--reason','monthly']);assert.equal(r.status,0,JSON.stringify(r));
  assert.equal(r.out.previous_key_id,w.keyId);assert.equal(r.out.epoch,2);assert.notEqual(r.out.key_id,w.keyId);
  const r3=wcli(['rotate-key','--dir',w.dir]);assert.equal(r3.out.epoch,3);
  assert.deepEqual(wcli(['check','--dir',w.dir]).out,{ok:true,key_id:r3.out.key_id,wseq:1,epoch:3});
  S=await serve(w);assert.ok(S.started,S.out);assert.equal(S.info.key_id,r3.out.key_id);
  assert.equal((await sinkFor(w).latest(JF)).ok,false);
  const sink=sinkFor(w,{keyId:r3.out.key_id});
  assert.equal((await life(dir,kp,{policy:policyOf([sink])}).ask('after')).outcome,'DELIVERED');
  const now=(await sink.latest(JF)).receipt;assert.equal(now.witness_key_id,r3.out.key_id);
  await S.stop();
  const logf=join(w.dir,'witness.jsonl');const text=readFileSync(logf,'utf8');
  assert.deepEqual(text.trim().split('\n').map((l)=>JSON.parse(l).epoch??1),[1,3]);
  const rf=join(dir,'receipt.json');
  for(const x of [old,now]){writeFileSync(rf,JSON.stringify(x),{mode:0o600});
    const v=anchorTool(['--journal',join(dir,JF),'--key',kp,'--witness-dir',w.dir,'--witness-key',join(w.dir,'witness.key'),'--witness-receipt',rf]);assert.equal(v.status,0,JSON.stringify(v));}
  const kr=join(w.dir,'witness.keyring'),rot=kr+'.rotations.jsonl';
  const kb=readFileSync(kr),rb=readFileSync(rot);
  const k=JSON.parse(kb.toString());k.keys[2].key_hex='ab'.repeat(32);writeFileSync(kr,JSON.stringify(k));
  assert.equal(wcli(['check','--dir',w.dir]).out.code,'WITNESS_KEYRING_BAD');
  writeFileSync(kr,kb);
  unlinkSync(kr);unlinkSync(rot);
  assert.notEqual(wcli(['check','--dir',w.dir]).status,0);
  writeFileSync(kr,kb,{mode:0o600});writeFileSync(rot,rb,{mode:0o600});
  assert.equal(wcli(['check','--dir',w.dir]).status,0);
});
