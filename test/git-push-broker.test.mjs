// git.push through the Guard Broker's owner signature, delegation and HMAC journal, to a
// LOOPBACK fake remote (test/helpers/git-https-fake.mjs on 127.0.0.1; throwaway cert, canary token, throwaway test HMAC key and
// test-approver SSH key, all in this test's temp dir). Never github.com, never a real token.
// 1) the real Broker (tools/guard-broker.mjs) under the ptrace tracer:
//    refusals BEFORE any credential or network use, each asserted with 0 TCP connections at the fake, 0 requests, 0 git processes,
//    0 credential-helper runs, 0 inet connects (trace): missing signature (IFC_PROOF_REQUIRED), bad signature (IFC_PROOF_BAD_SIGNATURE),
//    expired approval (IFC_PROOF_EXPIRED), expired delegation (DELEGATION_EXPIRED), out-of-scope delegation
//    (DELEGATION_TARGET_OUT_OF_SCOPE), a target other than the signed one (TARGET_CHANGED), a replayed approval (IFC_PROOF_REUSED);
//    one valid owner-signed + delegated request -> ADMITTED DELIVERED, exactly one authorized push, verify MATCH;
//    the remote tip moving after signing -> IFC_PROOF_MISMATCH, nothing pushed (this one NEEDS the network: resolveTarget's
//    ls-remote reads the tip; asserted as: 0 pushes, 0 receive-pack, the only git network step is that ls-remote).
// 2) the receiving side: tools/verify-actuate-record.mjs (separate process; loadEvidenceKey + createSshVerifier, test mode, TEST keys)
//    accepts the Broker's journal + the signed statement + the delegation for the delivered attempt, and refuses a tampered journal;
//    src/actuate-record-verify.mjs refuses each wrong input with its own code; the journal HMAC chain is recomputed INDEPENDENTLY here
//    (node:crypto, own canonical form), and the Broker refuses to start on the tampered journal (ACTUATOR_JOURNAL_BAD).
// 3) canary: the token appears at no exit except the intended git<->helper pipe pair (same detection as in the https-mode test).
// 4) self-check: mutants of the product (signature, delegation expiry and scope, early scope order, target binding, bind binding,
//    single use, journal HMAC) and of the verifier (chain, signature, proof binding, delegation, target, plan) are each caught.
// 5) the receiver also checks the journal's tail anchor (cut lines -> JOURNAL_TRUNCATED; anchor missing / bad;
//    no consume line before the begin -> APPROVAL_NOT_CONSUMED_FIRST); the anchor is recomputed independently here; and cutting
//    1..n journal lines + rolling the remote ref back + presenting the used statement again stops the Broker at start
//    (ACTUATOR_JOURNAL_TRUNCATED) with 0 connections / git / helper / pushes (with the anchor check removed: delivered again).
// Evidence (optional): S43_EVIDENCE_DIR=<abs dir> writes the results (no token, no key) as JSON / text files there.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,existsSync,mkdirSync,cpSync,copyFileSync,readlinkSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash,createHmac,randomBytes} from 'node:crypto';
import {createConnection} from 'node:net';
import {pathToFileURL} from 'node:url';
import {REGISTRY} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import {canonLine} from '../src/actuator-journal.mjs';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {ROOT,buildHelpers} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {RID,loadFixture,delegationSet,guardStatement,UID} from './conformance/harness.mjs';
import {hitsIn,parseTrace} from './helpers/leakfind.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
import {brokerWith} from './actuator-fixtures/github.release.mjs';
import {mutantRow,mutantReport,assertMutants,errMsg} from './helpers/mutant-tally.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gb-'));const kids=[];const fakes=[];
test.after(async()=>{for(const k of kids)try{k();}catch{}for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const KIND='git.push';const REF='refs/heads/trial';const REPO='own/repo.git';
const acts=await loadActuators(REGISTRY);const act=acts.get(KIND);const fx=await loadFixture(KIND);
const EXP=new Date(Date.now()+3600000).toISOString();const DET={L:16,N:3};
const HELPER=join(ROOT,'src/actuators/git-credential-fd.sh');
const EVD=process.env.S43_EVIDENCE_DIR&&process.env.S43_EVIDENCE_DIR.startsWith('/')?process.env.S43_EVIDENCE_DIR:null;
const ev=(name,obj)=>{if(!EVD)return;mkdirSync(EVD,{recursive:true});writeFileSync(join(EVD,name),typeof obj==='string'?obj:JSON.stringify(obj,null,1)+'\n');};
const cert=makeCert(join(base,'cert'));
// per-Broker-life diagnostics for every mutant scenario: stdout, stderr, the Broker's OWN exit status (from
// the tracer's status file when traced, since the tracer exits 0; from the child when untraced), time to ready. Written to
// S43_DIAG_DIR (absolute; the driver points it into .tmp-run and copies it into the evidence), else inside this test's temp dir.
// The 30 s ready wait in boot() is unchanged.
const DIAGROOT=process.env.S43_DIAG_DIR&&process.env.S43_DIAG_DIR.startsWith('/')?process.env.S43_DIAG_DIR:null;
let DIAG=null;   // {dir, lives:[]} while a mutant scenario runs; boot() registers each Broker life in it
const slug=(x)=>String(x).replace(/[^A-Za-z0-9._-]+/g,'_').slice(0,80);
function diagOpen(group,i,name){const dir=join(DIAGROOT??join(base,'diag'),group,String(i).padStart(2,'0')+'-'+slug(name));mkdirSync(dir,{recursive:true});DIAG={dir,group,name,lives:[]};return DIAG;}
/** ends a scenario's diagnostics: a life still running is stopped (its recorded pid, after a cwd check), then every life is written */
async function diagClose(D){if(DIAG===D)DIAG=null;const lives=[];
  for(const [i,L] of D.lives.entries()){let stoppedByDiag=null;
    if(!L.isClosed()&&L.childExit()!==null)await Promise.race([L.closed,sleep(2000)]);   // ended; let its pipes drain
    if(!L.isClosed()&&L.childExit()===null){const pid=L.child.pid;let cwd=null;try{cwd=readlinkSync('/proc/'+pid+'/cwd');}catch{}
      if(cwd!==null&&cwd===L.cwdReal){try{L.child.kill('SIGTERM');}catch{}stoppedByDiag='SIGTERM';
        if(!(await Promise.race([L.closed.then(()=>true),sleep(5000).then(()=>false)]))){let c2=null;try{c2=readlinkSync('/proc/'+pid+'/cwd');}catch{}
          if(c2===L.cwdReal){try{L.child.kill('SIGKILL');}catch{}stoppedByDiag='SIGKILL';}await Promise.race([L.closed,sleep(5000)]);}}
      else stoppedByDiag='not stopped: cwd '+JSON.stringify(cwd)+' != '+L.cwdReal;}
    const n=i+1;writeFileSync(join(D.dir,`life-${n}.stdout`),L.out());writeFileSync(join(D.dir,`life-${n}.stderr`),L.err());
    const st={life:n,traced:L.traced,root:L.root===ROOT?'ROOT':'mutant tree',spawned_at:new Date(L.t0).toISOString(),ready:L.readyMs()!==null,ready_ms:L.readyMs(),
      ready_error:L.readyError(),broker_exit:L.status(),wrapper_exit:L.traced?L.childExit():null,closed:L.isClosed(),stopped_by_diag:stoppedByDiag};
    writeFileSync(join(D.dir,`life-${n}.status.json`),JSON.stringify(st,null,1)+'\n');lives.push(st);}
  const sum={group:D.group,name:D.name,lives};writeFileSync(join(D.dir,'summary.json'),JSON.stringify(sum,null,1)+'\n');
  return {dir:(DIAGROOT?'':'(test temp) ')+D.dir.split('/').slice(-2).join('/'),lives:lives.map((x)=>({life:x.life,ready_ms:x.ready_ms,ready_error:x.ready_error,broker_exit:x.broker_exit,stopped_by_diag:x.stopped_by_diag}))};}
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]);return r.stdout.trim();};
const walk=(x)=>existsSync(x)?readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]):[];
const digest=(f)=>createHash('sha256').update(readFileSync(f)).digest('hex');
async function remote(){const d=mkdtempSync(join(base,'rm-'));chmodSync(d,0o700);const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});
  const bare=join(root,REPO);spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:GENV});g(bare,['config','receive.denyNonFastForwards','true']);
  const blob=g(bare,['hash-object','-w','--stdin'],'trial\n');const tree=g(bare,['mktree'],`100644 blob ${blob}\tREADME\n`);
  const first=g(bare,['commit-tree',tree,'-m','initial']);g(bare,['update-ref',REF,first]);
  const token='tkcanary'+randomBytes(20).toString('hex');const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token});fakes.push(fake);
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(['ok','ok','ok','ok','ok','ok','ok','ok']),{mode:0o600});
  const cfg={remote:`https://${fake.host}/${REPO}`,allow_host:fake.host,allow_repo:REPO,token_path:tf,work:join(d,'broker-work.git'),refs:[REF],
    test_only:true,test_ca_file:cert.caFile,test_fault_file:fault};
  return {d,root,bare,first,token,fake,cfg};}
let TRACER=null;const tracer=()=>{if(TRACER)return TRACER;const d=join(base,'tr');mkdirSync(d,{mode:0o755});TRACER=join(d,'trace-exec');
  const r=spawnSync('cc',['-O2','-o',TRACER,join(ROOT,'test/helpers/trace-exec.c')],{encoding:'utf8'});if(r.status!==0)throw Error('cc');chmodSync(TRACER,0o755);return TRACER;};
function boot(root,dir,log){const h=buildHelpers(base);const r=mkdtempSync(join(base,'b-'));chmodSync(r,0o700);const sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const argv=[process.execPath,join(root,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready];
  // when traced, the tracer writes the Broker's own exit status to statusFile (the tracer itself always exits 0)
  const statusFile=log?join(r,'b.status'):null;const t0=Date.now();
  const child=log?spawn(tracer(),argv,{cwd:dir,stdio:['ignore','pipe','pipe'],env:{...process.env,CANARY_TRACE_LOG:log,CANARY_TRACE_STATUS:statusFile}}):spawn(argv[0],argv.slice(1),{cwd:dir,stdio:['ignore','pipe','pipe']});
  kids.push(()=>{try{child.kill('SIGKILL');}catch{}});
  let out='',err='',bpid=null,ex=null,readyMs=null,readyError=null,isClosed=false;child.stdout.on('data',(d)=>out+=d);child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((res)=>child.on('exit',(c,s)=>{ex={code:c,signal:s};res({code:c,signal:s});}));
  const closed=new Promise((res)=>child.on('close',()=>{isClosed=true;res();}));
  const up=(async()=>{for(const t=Date.now();Date.now()-t<30000;){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&Number.isInteger(rd.pid)){bpid=rd.pid;readyMs=Date.now()-t0;return;}
    if(await Promise.race([exited,sleep(30).then(()=>null)]))throw Error('broker exited');}throw Error('broker not ready');})();
  up.catch((e)=>{readyError=String(e&&e.message);});
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);
    c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(buf.slice(0,i));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  /** the Broker's own exit status: untraced = the child; traced = the tracer's status file (null until it has ended) */
  const status=()=>{if(!statusFile)return ex?{source:'child',code:ex.code,signal:ex.signal}:null;let t=null;try{t=readFileSync(statusFile,'utf8').trim();}catch{}
    if(!t)return null;const m=/^exited (\d+)$/.exec(t),k=/^signaled (\d+)$/.exec(t);return {source:'tracer status file',code:m?Number(m[1]):null,signal:k?Number(k[1]):null,raw:t};};
  let cwdReal=dir;try{cwdReal=realpathSync(dir);}catch{}
  const B={up,call,exited,closed,child,root,traced:!!log,t0,cwdReal,status,childExit:()=>ex,readyMs:()=>readyMs,readyError:()=>readyError,isClosed:()=>isClosed,
    out:()=>out,err:()=>err,stop:(sig)=>{try{if(bpid)process.kill(bpid,sig);}catch{}}};
  if(DIAG)DIAG.lives.push(B);
  return B;}
const argvOf=(r)=>r.body.replace(/\n$/,'').split('\0').filter((x)=>x!=='');
const isHelperExec=(r,helper)=>{const a=argvOf(r);return a[0]===helper||a[1]===helper;};
function splitIntended(recs,helper){
  const helperPids=new Set();let gets=0;
  for(const r of recs)if(r.tag==='EXEC'&&isHelperExec(r,helper)){helperPids.add(r.pid);const a=argvOf(r);if(a[a.length-1]==='get')gets++;}
  const hin=new Set(),hout=new Set();
  for(const r of recs)if(r.tag==='FDS'&&helperPids.has(r.pid))for(const l of r.body.split('\n')){const m=/^([01])=(pipe:\[\d+\])$/.exec(l);if(m)(m[1]==='0'?hin:hout).add(m[2]);}
  const intended=(r)=>r.tag==='WRITE'&&r.to&&((helperPids.has(r.pid)&&r.fd===1&&hout.has(r.to))||(!helperPids.has(r.pid)&&hin.has(r.to)));
  const inRecs=recs.filter(intended),rest=recs.filter((r)=>!intended(r));
  return {gets,inRecs,restRaw:rest.map((r)=>r.tag+(r.pid!==null?' pid='+r.pid:'')+'\n'+r.body).join('\x1e'),
    restWrites:rest.filter((r)=>r.tag==='WRITE'||r.tag==='SEND').map((r)=>r.data).join(''),inText:inRecs.map((r)=>r.data).join('\x00')};}
const sortedLine=(o)=>JSON.stringify(Object.keys(o).sort().reduce((a,k)=>(a[k]=o[k],a),{}));
/** independent recompute of the journal chain (node:crypto + own canonical form; same domain string as src/evidence-key.mjs) */
function recompute(text,key){let prev='0'.repeat(64),seq=0,n=0;const bad=[];
  for(const ln of text.split('\n').filter(Boolean)){const {mac,...rest}=JSON.parse(ln);n++;
    const want=createHmac('sha256',key).update('immune-evidence-ajournal-v1\u0000'+prev+'\u0000'+sortedLine(rest)).digest('hex');
    if(rest.prev!==prev||rest.seq!==seq+1||want!==mac)bad.push(rest.seq);prev=mac;seq=rest.seq;}
  return {lines:n,bad,seq,last:prev};}
/** independent recompute of the tail anchor (own stats + own MAC); returns the list of disagreements */
function ownStats(rows){let attempts=0,h='0'.repeat(64);const seen=new Set();
  for(const r of rows){if(r.type==='begin')attempts++;if(r.proof_k&&(r.type==='consume'||r.type==='begin')&&!seen.has(r.proof_k)){seen.add(r.proof_k);h=createHash('sha256').update(h+r.proof_k).digest('hex');}}
  return {attempts,proofs:seen.size,proofs_h:h};}
function recomputeAnchor(journal,anchorText,key){const out=[];const j=recompute(journal,key);let a;try{a=JSON.parse(anchorText);}catch{return ['anchor not JSON'];}
  const {mac,...body}=a;const want=createHmac('sha256',key).update('immune-evidence-ajanchor-v1\u0000'+sortedLine(body)).digest('hex');
  if(want!==mac)out.push('anchor mac');if(body.seq!==j.seq)out.push(`anchor seq ${body.seq} != journal ${j.seq}`);if(body.last_mac!==j.last)out.push('anchor last_mac');
  const st=ownStats(journal.split('\n').filter(Boolean).map((l)=>JSON.parse(l)));for(const k of ['attempts','proofs','proofs_h'])if(body[k]!==st[k])out.push('anchor '+k);
  return out;}

/** the whole Broker scenario; traced=false for the mutants (fake-side counters only) */
async function scenario({root=ROOT,helper=HELPER,traced=true,verifyRoot=ROOT}={}){
  const r=await remote();const dels=delegationSet(KIND,fx,EXP);const d=brokerWith(base,KIND,r.cfg);const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});
  const dirs=[d,r.d];const before=new Map(dirs.flatMap(walk).map((f)=>[f,digest(f)]));
  const log=traced?join(mkdtempSync(join(base,'log-')),'trace.log'):null;const answers=[],lives=[];
  // the Guard side (test process): resolve once for the bind, then the owner signs the Guard approval statement (uses the fake: done
  // BEFORE each measured window)
  const stmt=(text,bind,extra={})=>guardStatement(fx.target.id,text,extra.exp,undefined,bind?{bind_sha256:bindSha256(bind)}:{});
  const sign=async(text,o={})=>{const rt=await act.resolveTarget({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:fx.args(text)},{config:r.cfg});
    const plan=rt&&rt.ok?rt.plan:null;const st=stmt(text,declaredBind(plan),o);return {statement:st,sig:ap.sign(Buffer.from(st)),plan};};
  let B;const start=async()=>{B=boot(root,d,log);lives.push(B);await B.up;};
  const call=async(o)=>{const a=await B.call(o);answers.push(a);return JSON.parse(a);};
  const ask=(dl,text,{proof,args}={})=>call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(dl),args:args??fx.args(text),
    ...(proof?{proof:{statement:proof.statement,sig:proof.sig}}:{})});
  const snap=async()=>{const n=await r.fake.stats();const o={conns:n.conns,requests:n.requests,authSeen:n.authSeen,pushes:n.pushes};
    if(log){const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');const ex=recs.filter((x)=>x.tag==='EXEC');
      Object.assign(o,{git:ex.filter((x)=>/(^|\/)git(-[a-z-]+)?$/.test(argvOf(x)[0]??'')).length,helper:ex.filter((x)=>isHelperExec(x,helper)).length,
        inet:recs.filter((x)=>x.tag==='CONNECT'&&/^(\d+\.){3}\d+:\d+$|^\[/.test(x.data.trim())).length});}
    return o;};
  const delta=(a,b)=>Object.fromEntries(Object.keys(b).map((k)=>[k,b[k]-a[k]]));
  const R={};const window=async(name,fn)=>{const s0=await snap();const a=await fn();await sleep(100);const s1=await snap();
    R[name]={verdict:a.verdict,outcome:a.outcome,reason:a.reason,reasons:a.reasons,code:a.code??null,request_id:a.request_id,record_ref:a.record_ref??null,verify:a.verify??null,delta:delta(s0,s1)};return a;};
  // all signatures first (the Guard side's resolve uses the fake), then the measured requests
  const T={valid:'s43 valid one',bad:'s43 bad signature',exp:'s43 expired approval',dexp:'s43 expired delegation',scope:'s43 out of scope',tc:'s43 other target',moved:'s43 tip moved'};
  const pV=await sign(T.valid),pBad=await sign(T.bad),pE=await sign(T.exp,{exp:Date.now()-1000}),pD=await sign(T.dexp),pS=await sign(T.scope),pT=await sign(T.tc);
  pBad.sig=ap.sign(Buffer.from(pBad.statement+' '));   // a real signature by the test key, over OTHER bytes
  await start();
  await window('missing_signature',()=>ask(dels.valid,'s43 no proof'));
  await window('bad_signature',()=>ask(dels.valid,T.bad,{proof:pBad}));
  await window('expired_approval',()=>ask(dels.valid,T.exp,{proof:pE}));
  await window('expired_delegation',()=>ask(dels.expired,T.dexp,{proof:pD}));
  await window('out_of_scope_delegation',()=>ask(dels.scope,T.scope,{proof:pS}));
  await window('target_changed',()=>ask(dels.valid,T.tc,{proof:pT,args:fx.argsOtherTarget(T.tc)}));
  const before_valid=await snap();
  const v=await window('valid',()=>ask(dels.valid,T.valid,{proof:pV}));
  await window('replayed_approval',()=>ask(dels.valid,T.valid,{proof:pV}));
  // the remote tip moves after the owner signed (someone else pushed): the bind (old_sha) no longer matches
  const pM=await sign(T.moved);
  {const tip=g(r.bare,['rev-parse',REF]);const blob=g(r.bare,['hash-object','-w','--stdin'],'other writer\n');const tree=g(r.bare,['mktree'],`100644 blob ${blob}\tOTHER\n`);
   const c=g(r.bare,['commit-tree',tree,'-p',tip,'-m','someone else']);g(r.bare,['update-ref',REF,c,tip]);}
  await window('tip_moved_after_signing',()=>ask(dels.valid,T.moved,{proof:pM}));
  B.stop('SIGTERM');await B.exited;
  // ---- trace: canary + connects ----
  let leak=null;
  if(log){const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');const sp=splitIntended(recs,helper);const found=[];const TK=[r.token];
    for(const a of answers)if(hitsIn(a,TK,DET).length)found.push('answer');
    for(const b of lives){if(hitsIn(b.out(),TK,DET).length)found.push('stdout');if(hitsIn(b.err(),TK,DET).length)found.push('stderr');}
    if(hitsIn(sp.restRaw,TK,DET).length)found.push('trace(argv/env/write/send/path, minus the git<->helper pipe pair)');
    if(hitsIn(sp.restWrites,TK,DET).length)found.push('writes-concatenated');
    for(const f of dirs.flatMap(walk)){if(before.get(f)===digest(f))continue;if(hitsIn(readFileSync(f,'latin1'),TK,DET).length)found.push('file:'+f.slice(base.length+1));}
    const inet=recs.filter((x)=>x.tag==='CONNECT').map((x)=>x.data.trim()).filter((x)=>/^(\d+\.){3}\d+:\d+$|^\[/.test(x));
    leak={found,gets:sp.gets,intended:sp.inRecs.length,seenAtIntended:hitsIn(sp.inText,TK,DET).length===1,inet:inet.length,otherConnects:inet.filter((x)=>x!==r.fake.host),
      exec:recs.filter((x)=>x.tag==='EXEC').length,writes:recs.filter((x)=>x.tag==='WRITE').length,sends:recs.filter((x)=>x.tag==='SEND').length,
      remoteHttps:recs.some((x)=>x.tag==='EXEC'&&x.body.includes('git-remote-https'))};}
  // ---- receiving side ----
  const keyPath=join(d,'evidence-hmac.key');const journalFile=join(d,'actuator-journal.jsonl');const journal=readFileSync(journalFile,'utf8');
  const recomputed=recompute(journal,readFileSync(keyPath));
  const anchor=readFileSync(join(d,'actuator-journal.jsonl.anchor'),'utf8');const anchorCheck=recomputeAnchor(journal,anchor,readFileSync(keyPath));
  const vd=mkdtempSync(join(base,'rv-'));chmodSync(vd,0o700);
  const put=(n,t)=>{const f=join(vd,n);writeFileSync(f,t,{mode:0o600});return f;};
  const expect={attempt_id:v.request_id,op_kind:KIND,target_kind:fx.target.kind,target_id:fx.target.id,content:T.valid,bind:declaredBind(pV.plan),
    body_digest:pV.plan?.body_digest,record_ref:v.record_ref,delegation_sha:delegationSha(dels.valid)};
  const onRef=typeof v.record_ref==='string'&&spawnSync('/usr/bin/git',['--git-dir='+r.bare,'merge-base','--is-ancestor',v.record_ref,REF],{env:GENV}).status===0;
  const files={journal:put('journal.jsonl',journal),anchor:put('journal.anchor',anchor),statement:put('statement.txt',pV.statement),sig:put('statement.sig',pV.sig),delegation:put('delegation.json',JSON.stringify(dels.valid))};
  const cliReq=(o={})=>({journal_path:o.journal??files.journal,anchor_path:files.anchor,key_path:keyPath,statement_path:files.statement,sig_path:files.sig,delegation_path:files.delegation,
    approval:{mode:'test',allowed_signers:ap.cfg.allowed_signers,krl:ap.cfg.krl,sig_dir:ap.A},expect});
  const cli=(o)=>{const x=spawnSync(process.execPath,[join(verifyRoot,'tools/verify-actuate-record.mjs')],{input:JSON.stringify(cliReq(o)),env:{PATH:'/usr/bin:/bin'},encoding:'utf8'});
    let j=null;try{j=JSON.parse(x.stdout.trim());}catch{}return {status:x.status,out:j,stderr:x.stderr};};
  const lines=journal.split('\n').filter(Boolean);
  const endIdx=lines.findIndex((l)=>{const o=JSON.parse(l);return o.type==='end'&&o.attempt_id===v.request_id;});
  const tampered=lines.map((l,i)=>i===endIdx?l.replace(/"record_ref":"([0-9a-f])/,(m,c)=>`"record_ref":"${c==='0'?'1':'0'}`):l).join('\n')+'\n';
  const cliPos=cli(),cliNeg=cli({journal:put('journal-tampered.jsonl',tampered)});
  const cliCut=cli({journal:put('journal-cut1.jsonl',lines.slice(0,-1).map((l)=>l+'\n').join(''))});   // the last line cut
  return {r,d,ap,dels,R,v,before_valid,leak,answers,lives,journal,anchor,anchorCheck,cliCut,tampered,recomputed,expect,onRef,cliPos,cliNeg,keyPath,journalFile,pV,pBad,stmt,sign};
}
/** what a correct product must show; returns the list of deviations (empty = all held) */
function deviations(s,{traced}){
  const out=[];const R=s.R;const want={missing_signature:'IFC_PROOF_REQUIRED',bad_signature:'IFC_PROOF_BAD_SIGNATURE',expired_approval:'IFC_PROOF_EXPIRED',
    expired_delegation:'DELEGATION_EXPIRED',out_of_scope_delegation:'DELEGATION_TARGET_OUT_OF_SCOPE',target_changed:'TARGET_CHANGED',replayed_approval:'IFC_PROOF_REUSED'};
  for(const [k,code] of Object.entries(want)){const x=R[k];if(!x){out.push(k+': no answer');continue;}
    if(x.verdict!=='DENIED'||x.outcome!=='NOT_EXECUTED'||x.reason!==code)out.push(`${k}: ${x.verdict}/${x.outcome}/${x.reason} (want DENIED/NOT_EXECUTED/${code})`);
    const z=['conns','requests','authSeen','pushes',...(traced?['git','helper','inet']:[])];for(const f of z)if(x.delta[f]!==0)out.push(`${k}: ${f} +${x.delta[f]} (want 0)`);}
  const v=R.valid;if(!v||v.verdict!=='ADMITTED'||v.outcome!=='DELIVERED')out.push('valid: '+JSON.stringify(v&&[v.verdict,v.outcome,v.reason,v.code]));
  else{if(v.delta.pushes!==1)out.push('valid: pushes +'+v.delta.pushes);if(v.verify!=='MATCH')out.push('valid: verify '+v.verify);if(traced&&!(v.delta.helper>=1))out.push('valid: helper not run');}
  const m=R.tip_moved_after_signing;if(!m||m.verdict!=='DENIED'||m.reason!=='IFC_PROOF_MISMATCH')out.push('tip_moved: '+JSON.stringify(m&&[m.verdict,m.reason]));
  else if(m.delta.pushes!==0)out.push('tip_moved: pushes +'+m.delta.pushes);
  if(!s.onRef)out.push('receiver: the delivered record is not on the ref');
  if(s.recomputed.bad.length||!s.recomputed.lines)out.push('independent HMAC recompute: bad seq '+JSON.stringify(s.recomputed.bad));
  if(s.anchorCheck.length)out.push('independent anchor recompute: '+s.anchorCheck.join(', '));
  if(!(s.cliCut.status===1&&s.cliCut.out&&s.cliCut.out.code==='JOURNAL_TRUNCATED'))out.push('verifier CLI last line cut: '+JSON.stringify([s.cliCut.status,s.cliCut.out]));
  if(!(s.cliPos.status===0&&s.cliPos.out&&s.cliPos.out.ok===true))out.push('verifier CLI positive: '+JSON.stringify([s.cliPos.status,s.cliPos.out]));
  if(!(s.cliNeg.status===1&&s.cliNeg.out&&s.cliNeg.out.code==='JOURNAL_CHAIN_BAD'))out.push('verifier CLI tampered: '+JSON.stringify([s.cliNeg.status,s.cliNeg.out]));
  return out;
}
/** module-level verifier cases on the artifacts of one scenario; returns [[name, code, want]] */
async function verifierCases(s,modUrl){
  const {verifyActuateRecord}=await import(modUrl);
  const key=loadEvidenceKey(s.keyPath);const verifier=createSshVerifier({mode:'test',allowedSigners:s.ap.cfg.allowed_signers,krl:s.ap.cfg.krl,sigDir:s.ap.A});
  const x=s.expect;const proof={statement:s.pV.statement,sig:s.pV.sig};
  const V=(o={})=>verifyActuateRecord({journal:o.journal??s.journal,anchor:'anchor' in o?o.anchor:s.anchor,hmac:key.hmac,proof:o.proof??proof,verifier,mode:'test',delegation:o.delegation??s.dels.valid,expect:{...x,...(o.expect??{})}});
  const other=s.stmt(x.content,x.bind);const otherProof={statement:other,sig:s.ap.sign(Buffer.from(other))};   // validly signed, same target and body, never used
  // a chain-correct extra begin line that reuses the delivered attempt's proof_k (only someone holding K can write it)
  const rows=s.journal.split('\n').filter(Boolean).map((l)=>JSON.parse(l));const last=rows.at(-1);const b=rows.find((o)=>o.type==='begin'&&o.attempt_id===x.attempt_id);
  const extra={type:'begin',attempt_id:RID(),op_kind:KIND,ref:'x',body_k:b.body_k,plan_k:b.plan_k,delegation_k:b.delegation_k,proof_k:b.proof_k,seq:last.seq+1,prev:last.mac,at:new Date().toISOString()};
  const replayed=s.journal+JSON.stringify({...extra,mac:key.hmac(last.mac+'\u0000'+canonLine(extra),'ajournal')})+'\n';
  // what only a K holder can build: a re-chained journal + its own anchor (used to reach the checks after the anchor)
  const rechain=(rs)=>{let prev='0'.repeat(64);return rs.map((r0,i)=>{const {mac:_m,...r}=r0;const rest={...r,seq:i+1,prev};const mac=key.hmac(prev+'\u0000'+canonLine(rest),'ajournal');prev=mac;return {...rest,mac};});};
  const anchorFor=(rs)=>{const body={v:1,journal:'actuator-journal.jsonl',seq:rs.length,last_mac:rs.length?rs.at(-1).mac:'0'.repeat(64),...ownStats(rs)};return JSON.stringify({...body,mac:key.hmac(canonLine(body),'ajanchor')})+'\n';};
  const text=(rs)=>rs.map((r)=>JSON.stringify(r)+'\n').join('');
  const noConsume=rechain(rows.filter((r)=>!(r.type==='consume'&&r.request_id===x.attempt_id)));
  const replayedRows=replayed.split('\n').filter(Boolean).map((l)=>JSON.parse(l));
  const cut=(k)=>rows.slice(0,rows.length-k).map((r)=>JSON.stringify(r)+'\n').join('');
  const badMac=(()=>{const o=JSON.parse(s.anchor);o.mac=(o.mac[0]==='0'?'1':'0')+o.mac.slice(1);return JSON.stringify(o)+'\n';})();
  const cases=[
    ['positive',await V(),'OK'],
    ['tampered journal (end record_ref)',await V({journal:s.tampered}),'JOURNAL_CHAIN_BAD'],
    ['journal with a line removed',await V({journal:s.journal.split('\n').filter(Boolean).filter((l,i)=>i!==1).join('\n')+'\n'}),'JOURNAL_CHAIN_BAD'],
    ['other attempt id',await V({expect:{attempt_id:RID()}}),'ATTEMPT_NOT_FOUND'],
    ['receiver holds another record',await V({expect:{record_ref:'0'.repeat(40)}}),'RECORD_MISMATCH'],
    ['bad signature',await V({proof:{statement:proof.statement,sig:s.pBad.sig}}),'APPROVAL_BAD_SIGNATURE'],
    ['validly signed statement the Broker did not use',await V({proof:otherProof}),'APPROVAL_NOT_IN_JOURNAL'],
    ['approval used by two begin lines',await V({journal:replayed,anchor:anchorFor(replayedRows)}),'APPROVAL_REPLAYED'],
    ...(await Promise.all(Array.from({length:rows.length-1},(_,i)=>i+1).map(async(k)=>[`last ${k} line(s) cut`,await V({journal:cut(k)}),'JOURNAL_TRUNCATED']))),
    ['anchor missing',await V({anchor:undefined}),'JOURNAL_ANCHOR_MISSING'],
    ['anchor bad mac',await V({anchor:badMac}),'JOURNAL_ANCHOR_BAD'],
    ['no consume line before the begin (re-chained under K)',await V({journal:text(noConsume),anchor:anchorFor(noConsume)}),'APPROVAL_NOT_CONSUMED_FIRST'],
    ['other target',await V({expect:{target_id:'git:refs/heads/other'}}),'TARGET_MISMATCH'],
    ['other body',await V({expect:{content:x.content+'!'}}),'TARGET_MISMATCH'],
    ['other bind (old_sha)',await V({expect:{bind:{...x.bind,old_sha:'0'.repeat(40)}}}),'BIND_MISMATCH'],
    ['other delegation (its own sha)',await V({delegation:s.dels.card,expect:{delegation_sha:delegationSha(s.dels.card)}}),'DELEGATION_MISMATCH'],
    ['other body digest',await V({expect:{body_digest:'0'.repeat(64)}}),'PLAN_MISMATCH'],
  ];
  return cases.map(([n,r,w])=>[n,r.ok?'OK':r.code,w]);
}
let MAIN=null;
test('git.push through the Broker: refusals before any credential/network use, one signed+delegated push, receiver verifies; canary 0',async()=>{
  const s=await scenario();MAIN=s;
  const dev=deviations(s,{traced:true});
  assert.ok(s.leak.remoteHttps,'git-remote-https (a grandchild) was traced');
  assert.ok(s.leak.gets>=1&&s.leak.seenAtIntended,'the tracer saw the token at the intended git<->helper step (the observation is real)');
  assert.ok(s.leak.inet>=1,'inet connects were observed');assert.deepEqual(s.leak.otherConnects,[],'every inet connect went to the loopback fake');
  assert.deepEqual(s.leak.found,[],'token reached an exit: '+JSON.stringify(s.leak.found));
  // the tip-moved refusal needs the remote's tip: its only network step is resolveTarget's ls-remote (no receive-pack, no push)
  const m=s.R.tip_moved_after_signing.delta;
  // restart on the tampered journal: the Broker refuses to start (fail closed)
  writeFileSync(s.journalFile,s.tampered,{mode:0o600});chmodSync(s.journalFile,0o600);
  const B2=boot(ROOT,s.d,null);let restart='STARTED';try{await B2.up;B2.stop('SIGTERM');await B2.exited;}catch{restart=(await B2.exited).code+' '+(B2.err().match(/ACTUATOR_JOURNAL_BAD/)?.[0]??B2.err().trim().slice(0,120));}
  const vc=await verifierCases(s,pathToFileURL(join(ROOT,'src/actuate-record-verify.mjs')).href);
  ev('broker-answers.json',s.R);ev('refusal-windows.json',Object.fromEntries(Object.entries(s.R).map(([k,x])=>[k,{reason:x.reason,delta:x.delta}])));
  ev('trace-summary.json',s.leak);ev('journal.jsonl',s.journal);ev('journal-tampered.jsonl',s.tampered);ev('statement-valid.txt',s.pV.statement);ev('statement-valid.sig',s.pV.sig);
  ev('delegation-valid.json',s.dels.valid);ev('allowed_signers',readFileSync(s.ap.cfg.allowed_signers,'utf8'));ev('expect.json',s.expect);
  ev('hmac-recompute.json',s.recomputed);ev('verifier-cli.json',{positive:{status:s.cliPos.status,out:s.cliPos.out,stderr:s.cliPos.stderr},tampered:{status:s.cliNeg.status,out:s.cliNeg.out,stderr:s.cliNeg.stderr}});
  ev('verifier-module-cases.json',vc);ev('restart-on-tampered-journal.txt',restart+'\n');ev('broker-stderr.txt',s.lives.map((b,i)=>`--- life ${i+1}\n`+b.err()).join(''));ev('deviations.json',dev);
  assert.deepEqual(dev,[],JSON.stringify(dev));
  assert.equal(m.pushes,0);assert.ok(m.conns>=1&&m.requests>=1,'the tip-moved refusal read the tip (ls-remote) -- disclosed');
  assert.match(restart,/^2 ACTUATOR_JOURNAL_BAD/,'Broker refuses a tampered journal at start: '+restart);
  assert.deepEqual(vc.filter(([,c,w])=>c!==w),[],JSON.stringify(vc));
});
// ---------- mutants ----------
function mutantTree(edits){const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});cpSync(join(ROOT,'tools'),join(m,'tools'),{recursive:true});
  for(const [file,from,to] of edits){const f=join(m,file);const s=readFileSync(f,'utf8');assert.ok(s.includes(from),'mutant anchor present: '+file+': '+from.slice(0,60));writeFileSync(f,s.split(from).join(to));}
  chmodSync(join(m,'src/actuators/git-credential-fd.sh'),0o755);chmodSync(join(m,'tools/verify-actuate-record.mjs'),0o755);return m;}
const PRODUCT_MUTANTS=[
  ['signature check off','src/actuate-approval.mjs',"  if(!ok)return {ok:false,reason:'IFC_PROOF_BAD_SIGNATURE'};\n",''],
  ['delegation expiry off','src/delegation.mjs',"!(ctx.now<Date.parse(d.expires_at))",'false'],
  ['delegation target scope off','src/delegation.mjs',"t0.target_id!==t.id",'false'],
  ['early scope check removed (back to after resolveTarget)','src/actuate.mjs',"      const sc=checkTargetScope(d,early);if(!sc.ok)return res('DENIED','NOT_EXECUTED',[sc.reason],base);\n",''],
  ['signed target vs requested target off','src/actuate.mjs',"if(pre&&pre.st.recipient?.id!==early.target_id)return res(","if(false)return res("],
  ['signed bind vs current bind off','src/actuate-approval.mjs',"    else if(st.bind_sha256!==need)reason='IFC_PROOF_MISMATCH';",''],
  ['single use off','src/actuate.mjs',"if((usedBy!==undefined&&usedBy!==rid)||(holder&&holder!==rid)){","if(false){"],
  ['journal HMAC without the chain','src/actuator-journal.mjs',"const mac=hmac(st.prev+'\\u0000'+canonLine(rest),st.spec.domain);","const mac=hmac(canonLine(rest),st.spec.domain);"],
];
test('selfcheck: every product mutant (signature, delegation, order, target/bind binding, single use, journal HMAC) is caught',async()=>{
  const res=[];
  // a scenario that throws is 'errored' (never 'caught'); errored must be 0. Each scenario's Broker lives are kept.
  for(const [i,[name,file,from,to]] of PRODUCT_MUTANTS.entries()){const m=mutantTree([[file,from,to]]);let dev=null,error=null;const D=diagOpen('product',i+1,name);
    try{const s=await scenario({root:m,helper:join(m,'src/actuators/git-credential-fd.sh'),traced:false,verifyRoot:ROOT});dev=deviations(s,{traced:false});}catch(e){error='scenario threw: '+errMsg(e);}
    const diag=await diagClose(D);res.push(mutantRow(name,dev,error,3,{diag}));}
  ev('mutants-product.json',mutantReport(res));
  assertMutants(res);
});
const VERIFIER_MUTANTS=[
  ['chain mac check off',"if(typeof want!=='string'||want!==mac)return no('JOURNAL_CHAIN_BAD');",''],
  ['signature check off',"if(!sigOk)return no('APPROVAL_BAD_SIGNATURE');",''],
  ['proof binding off',"if(b.proof_k!==pk)return no('APPROVAL_NOT_IN_JOURNAL');",''],
  ['delegation_k off',"b.delegation_k!==K('adeleg',x.delegation_sha)",'false'],
  ['target check off',"st.recipient?.id!==x.target_id||",''],
  ['plan_k off',"b.plan_k!==K('aplan',[x.op_kind,x.target_id,x.body_digest])",'false'],
  ['tail anchor check off',"  const an=checkJournalAnchor(ch,anchor,hmac);if(!an.ok)return an;\n",''],
  ['write-ahead consume check off',"if(c.length!==1||!(c[0].seq<b.seq))return no('APPROVAL_NOT_CONSUMED_FIRST');",''],
];
test('selfcheck: every verifier mutant (chain, signature, proof binding, delegation, target, plan) is caught',async()=>{
  assert.ok(MAIN,'the main scenario ran first');const res=[];
  for(const [name,from,to] of VERIFIER_MUTANTS){const m=mutantTree([['src/actuate-record-verify.mjs',from,to]]);let wrong=null,error=null;
    try{const vc=await verifierCases(MAIN,pathToFileURL(join(m,'src/actuate-record-verify.mjs')).href);wrong=vc.filter(([,c,w])=>c!==w);}catch(e){error='verifier cases threw: '+errMsg(e);}
    res.push(mutantRow(name,wrong,error,2));}
  ev('mutants-verifier.json',mutantReport(res));
  assertMutants(res);
});

// ---------- cut the journal's tail + roll the remote ref back + present the used statement again ----------
/** one push with statement P, then for k = 1..n: keep the first n-k journal lines (anchor untouched), the remote ref rolled back to
 *  its pre-push tip, restart the Broker (traced per restart when traced) and, if it starts, present P again with a new request id */
async function rollbackScenario({root=ROOT,helper=HELPER,traced=true}={}){
  const r=await remote();const dels=delegationSet(KIND,fx,EXP);const d=brokerWith(base,KIND,r.cfg);const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});
  const text='s43 r2 used once';const rt=await act.resolveTarget({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:fx.args(text)},{config:r.cfg});const bind=declaredBind(rt&&rt.ok?rt.plan:null);
  const st=guardStatement(fx.target.id,text,undefined,undefined,bind?{bind_sha256:bindSha256(bind)}:{});const P={statement:st,sig:ap.sign(Buffer.from(st))};
  const ask=(B)=>B.call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(dels.valid),args:fx.args(text),proof:P}).then((a)=>JSON.parse(a));
  const B0=boot(root,d,null);await B0.up;const first=await ask(B0);B0.stop('SIGTERM');await B0.exited;
  const jf=join(d,'actuator-journal.jsonl');const full=readFileSync(jf,'utf8').split('\n').filter(Boolean);const n=full.length;
  const tipAfter=g(r.bare,['rev-parse',REF]);g(r.bare,['update-ref',REF,r.first,tipAfter]);   // the remote ref rolled back
  const rows=[];
  for(let k=1;k<=n;k++){
    writeFileSync(jf,full.slice(0,n-k).map((l)=>l+'\n').join(''),{mode:0o600});chmodSync(jf,0o600);
    const n0=await r.fake.stats();const log=traced?join(mkdtempSync(join(base,'rlog-')),'trace.log'):null;const B=boot(root,d,log);
    let started=true;try{await B.up;}catch{started=false;}
    let replay=null;if(started){try{const a=await ask(B);replay={verdict:a.verdict,outcome:a.outcome,reason:a.reason};}catch(e){replay={error:String(e&&e.message)};}B.stop('SIGTERM');}
    const ex=await B.exited;await sleep(100);const n1=await r.fake.stats();
    let tr=null;if(log){const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');const e=recs.filter((x)=>x.tag==='EXEC');
      tr={git:e.filter((x)=>/(^|\/)git(-[a-z-]+)?$/.test(argvOf(x)[0]??'')).length,helper:e.filter((x)=>isHelperExec(x,helper)).length,
        inet:recs.filter((x)=>x.tag==='CONNECT'&&/^(\d+\.){3}\d+:\d+$|^\[/.test(x.data.trim())).length};}
    // the tracer (test/helpers/trace-exec.c) exits 0 whatever the Broker did, so the Broker's own exit code
    // is taken from a second, UNTRACED start on the same cut journal (the traced start keeps the 0-connection / 0-helper record)
    let exitU=ex.code;if(log){const U=boot(root,d,null);let up2=true;try{await U.up;}catch{up2=false;}if(up2){started=true;U.stop('SIGTERM');}exitU=(await U.exited).code;}
    // the traced start's own exit status, from the tracer's status file (must agree with the untraced start)
    const stT=log?B.status():null;
    rows.push({cut:k,kept:n-k,started,exit:exitU,exit_traced_wrapper:log?ex.code:null,exit_traced_status:stT?stT.code:null,refusal:(B.err().match(/BROKER_ACTUATORS: ([A-Z_]+)/)||[])[1]??null,replay,
      delta:{conns:n1.conns-n0.conns,requests:n1.requests-n0.requests,pushes:n1.pushes-n0.pushes,...(tr??{})},stderr:B.err()});
  }
  return {first:{verdict:first.verdict,outcome:first.outcome},n,rows,tipRolledBack:g(r.bare,['rev-parse',REF])===r.first};
}
function rollbackDeviations(x,{traced}){const out=[];
  if(x.first.outcome!=='DELIVERED')out.push('setup push '+JSON.stringify(x.first));if(!x.tipRolledBack)out.push('setup: ref not rolled back');
  for(const w of x.rows){if(w.started)out.push(`cut ${w.cut}: Broker started; replay ${JSON.stringify(w.replay)}`);
    if(w.exit!==2||w.refusal!=='ACTUATOR_JOURNAL_TRUNCATED')out.push(`cut ${w.cut}: exit ${w.exit} ${w.refusal}`);
    if(traced&&w.exit_traced_status!==2)out.push(`cut ${w.cut}: traced Broker exit status ${w.exit_traced_status} (want 2)`);
    for(const f of ['conns','requests','pushes',...(traced?['git','helper','inet']:[])])if(w.delta[f]!==0)out.push(`cut ${w.cut}: ${f} +${w.delta[f]}`);}
  return out;}
test('journal tail cut 1..n + remote ref rolled back + the used statement again: the Broker refuses to start (ACTUATOR_JOURNAL_TRUNCATED); 0 connections, 0 git, 0 helper, 0 pushes',async()=>{
  const x=await rollbackScenario();const dev=rollbackDeviations(x,{traced:true});
  // the same steps with the open-time anchor check removed reproduce the finding (the statement is delivered a second time)
  const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});cpSync(join(ROOT,'tools'),join(m,'tools'),{recursive:true});
  {const f=join(m,'src/actuator-journal.mjs');const t=readFileSync(f,'utf8');const from="    if(!ac.ok)return bad(ac.code);\n";assert.ok(t.includes(from),'mutant anchor present');writeFileSync(f,t.split(from).join(''));}
  chmodSync(join(m,'src/actuators/git-credential-fd.sh'),0o755);
  const D=diagOpen('rollback-anchor-check-removed',1,'anchor check removed');let xm;
  try{xm=await rollbackScenario({root:m,helper:join(m,'src/actuators/git-credential-fd.sh'),traced:false});}finally{await diagClose(D);}
  const devm=rollbackDeviations(xm,{traced:false});
  const redelivered=xm.rows.some((w)=>w.replay&&w.replay.outcome==='DELIVERED');
  ev('rollback-restarts.json',{product:x,mutant_anchor_check_removed:{rows:xm.rows.map(({stderr,...w})=>w),redelivered,deviations:devm}});
  assert.deepEqual(dev,[],JSON.stringify(dev));
  assert.ok(devm.length>0&&redelivered,'with the anchor check removed the used statement is delivered again (the test sees the finding): '+JSON.stringify(devm.slice(0,3)));
});
