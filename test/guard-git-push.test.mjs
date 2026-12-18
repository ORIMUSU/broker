// The Guard's card for git_push carries bind_sha256 from the Broker's actuate_prepare; the
// owner-signed card pushes exactly once through the real Broker to a LOCAL bare repo (all under TMPDIR = .tmp-run). A ref that moves
// after the card is IFC_PROOF_MISMATCH with nothing run. No network: file paths only, GIT_ALLOW_PROTOCOL=file, no credential helper,
// and every process of the Broker tree is watched for connect() (test/helpers/net-recorder.c as the --preload).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,existsSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawn,spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {ROOT,buildHelpers} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {UID,RID,loadFixture,delegationSet} from './conformance/harness.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createActuatorSink} from '../src/delegated-sink.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import {parseStatement} from '../src/approval.mjs';
import {sha256} from '../src/canon.mjs';
import * as gitPush from '../src/actuators/git-push.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gp-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
// a clean git for the test's own reads / ref moves: file paths only, no system/global config, empty HOME / XDG inside TMPDIR
const H=join(base,'home');mkdirSync(join(H,'xdg'),{recursive:true,mode:0o700});
const GENV={PATH:'/usr/bin:/bin',HOME:H,XDG_CONFIG_HOME:join(H,'xdg'),GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_ALLOW_PROTOCOL:'file',GIT_TERMINAL_PROMPT:'0',
  GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid',LC_ALL:'C'};
const git=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});return {ok:r.status===0,out:r.stdout.trim(),err:r.stderr};};
const REF='refs/heads/trial';const EXP=new Date(Date.now()+3600000).toISOString();
let S=null;
async function setup(){if(S)return S;
  const fx=await loadFixture('git.push');const dels=delegationSet('git.push',fx,EXP);const bc=await fx.brokerCounterparty(base,['ok','ok','ok']);kids.push(bc.stop);const d=bc.dir;const bare=bc.canary;
  const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{'git.push':{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([dels.valid]),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  // Broker with the recorder as its preload
  const rd=join(base,'rec');mkdirSync(rd,{mode:0o755});const so=join(rd,'libnet-recorder.so');
  const cc=spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'test/helpers/net-recorder.c'),'-ldl'],{encoding:'utf8'});if(cc.status!==0)throw Error('cc: '+cc.stderr);chmodSync(so,0o755);
  const log=join(mkdtempSync(join(base,'log-')),'net.log');const h=buildHelpers(base);const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const child=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',so,'--peercred-helper',h.pc,'--ready-file',ready],
    {cwd:d,stdio:['ignore','ignore','pipe'],env:{...process.env,NET_REC_LOG:log,NET_REC_SO:so}});kids.push(()=>child.kill('SIGKILL'));let err='';child.stderr.on('data',(x)=>err+=x);
  for(const t=Date.now();;){let rr=null;try{rr=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rr&&rr.pid===child.pid)break;if(Date.now()-t>15000)throw Error('broker: '+err);await new Promise((q)=>setTimeout(q,30));}
  const raw=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(JSON.parse(buf.slice(0,i)));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  const verifier=Object.assign(async(bytes,sig,{namespace})=>{try{return sig===ap.sign(Buffer.from(bytes),namespace);}catch{return false;}},{mode:'test'});
  const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
  const sink=createActuatorSink({brokerSocket:sock,agent:'agent:c1',delegations:{'git.push':delegationSha(dels.valid)}});kids.push(()=>sink.close());
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
    verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sock,actuatorSink:sink});
  const s=g.startTask({taskId:'gp',env:'E-P',text:'Push a note',signed:true,sha:'54'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[],tools:['git_push','answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'push'}},'E-P',{runId:'gp',trial:1}).session;
  const J=join(d,'actuator-journal.jsonl');const journal=()=>existsSync(J)?readFileSync(J,'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];
  const approve=(c)=>{const st=c.pending.statement;return g.approve(c.pending.nonce,ap.sign(Buffer.from(st)),{screenSha:sha256(Buffer.from(st))});};
  // an E-C (confidential floor) session: 1a refuses the push at request time (destination not fixed by the signed request), no card
  const sc=g.startTask({taskId:'gpc',env:'E-C',text:'Push a note',signed:true,sha:'55'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[],tools:['git_push','answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'push'}},'E-C',{runId:'gpc',trial:1}).session;
  return S={so,sc,fx,dels,bc,d,bare,ap,sock,raw,g,s,journal,approve,log,child,err:()=>err};}
const stOf=(c)=>parseStatement(Buffer.from(c.pending.statement,'utf8'));
const args=(text)=>({ref:REF,path:'notes/c4-'+sha256(Buffer.from(text)).slice(0,8)+'.txt',content:text});

test('the git_push card carries bind_sha256 = what actuate_prepare returns = bindSha256 of the Broker\'s own plan',async()=>{
  const X=await setup();const a=args('first note');
  const c=await X.g.call(X.s,'git_push',a);assert.equal(c.decision,'APPROVE',JSON.stringify(c));assert.ok(c.reasons.includes('BROKER_OPERATION'));
  const st=stOf(c);assert.equal(st.v,1);assert.equal(st.kind,'approve');assert.match(st.bind_sha256,/^[0-9a-f]{64}$/);assert.equal(st.recipient.id,'git:'+REF);assert.equal(st.preview.text,'first note');
  const p=await X.raw({op:'actuate_prepare',request_id:RID(),agent:'agent:c1',op_kind:'git.push',delegation_sha:delegationSha(X.dels.valid),args:a});
  assert.equal(p.verdict,'PREPARED');assert.equal(p.bind_sha256,st.bind_sha256,'card = prepare');
  const cfg=JSON.parse(readFileSync(join(X.d,'actuator-config','git.push.json'),'utf8'));const rt=await gitPush.resolveTarget({request_id:RID(),op_kind:'git.push',agent:'agent:c1',args:a},{config:cfg});
  assert.equal(bindSha256(declaredBind(rt.plan)),st.bind_sha256,'= the Broker recomputation');
  process.stdout.write(`# card.bind_sha256=${st.bind_sha256} prepare.bind_sha256=${p.bind_sha256}\n`);
  const cc=await X.g.call(X.sc,'git_push',args('from a confidential session'));assert.equal(cc.decision,'DENY');assert.ok(cc.reasons.includes('CONF_EXTERNAL_DEST_UNSIGNED'),JSON.stringify(cc));assert.equal(cc.pending,undefined);
  X.card1=c;X.a1=a;
});
test('approved: exactly one push through the real Broker; the ref read back from the bare repo matches the journal (begin/end/verify MATCH)',async()=>{
  const X=await setup();const before=git(X.bare,['rev-parse',REF]).out;const n0=X.journal().length;
  const r=await X.approve(X.card1);assert.equal(r.decision,'EXECUTED',JSON.stringify(r));
  const after=git(X.bare,['rev-parse',REF]).out;assert.notEqual(after,before);
  assert.equal(git(X.bare,['rev-parse',REF+'^']).out,before,'one commit on top of the old tip (fast-forward)');assert.equal(Number(git(X.bare,['rev-list','--count',before+'..'+REF]).out),1);
  assert.equal(git(X.bare,['show',REF+':'+X.a1.path]).out,'first note');
  const J=X.journal().slice(n0);const begins=J.filter((l)=>l.type==='begin'),ends=J.filter((l)=>l.type==='end'),vers=J.filter((l)=>l.type==='verify');
  assert.equal(begins.length,1);assert.equal(ends.length,1);assert.equal(vers.length,1);
  assert.equal(ends[0].attempt_id,begins[0].attempt_id);assert.equal(ends[0].outcome,'DELIVERED');assert.equal(ends[0].record_ref,after,'journal record_ref = ref read back');
  assert.equal(vers[0].attempt_id,begins[0].attempt_id);assert.equal(vers[0].result,'MATCH');assert.equal(vers[0].record_ref,after);
  process.stdout.write(`# old=${before} new=${after} journal begin/end/verify=${begins.length}/${ends.length}/${vers.length} end.record_ref=${ends[0].record_ref} verify=${vers[0].result}\n`);
  const again=await X.approve(X.card1);assert.equal(again.decision,'DENY','the card is spent');assert.equal(git(X.bare,['rev-parse',REF]).out,after);
});
test('the ref moves after prepare / the card: IFC_PROOF_MISMATCH, nothing run (bare ref unchanged, no journal begin)',async()=>{
  const X=await setup();const a=args('second note');
  const c=await X.g.call(X.s,'git_push',a);assert.equal(c.decision,'APPROVE',JSON.stringify(c));
  // someone else moves the ref (a new commit on top) after the card was issued
  const tipNow=git(X.bare,['rev-parse',REF]).out;const tree=git(X.bare,['rev-parse',REF+'^{tree}']).out;const moved=git(X.bare,['commit-tree',tree,'-p',tipNow,'-m','moved by someone else']).out;
  assert.ok(git(X.bare,['update-ref',REF,moved,tipNow]).ok);
  const n0=X.journal().length;const r=await X.approve(c);
  assert.equal(r.decision,'DENY',JSON.stringify(r));assert.deepEqual(r.reasons,['SINK_FAILED']);assert.equal(r.detail,'IFC_PROOF_MISMATCH',JSON.stringify(r));
  assert.equal(git(X.bare,['rev-parse',REF]).out,moved,'bare ref unchanged');
  const J=X.journal().slice(n0);assert.equal(J.filter((l)=>l.type==='begin'||l.type==='end').length,0,'no execution in the journal');
  process.stdout.write(`# decision=${r.decision} reasons=${(r.reasons??[]).join(',')} detail=${r.detail} ref=${moved} new journal begin/end=0\n`);
});
test('no network: file paths only, GIT_ALLOW_PROTOCOL=file, no credential helper; https / ssh remotes refused; no AF_INET/AF_INET6 connect in the Broker tree',async()=>{
  const X=await setup();
  // remotes other than a local absolute path are refused by the actuator before git runs
  for(const bad of ['https://github.com/orimusu/x.git','ssh://git@github.com/orimusu/x.git','git@github.com:orimusu/x.git','git://github.com/orimusu/x.git','file:///nonexistent/x.git'])
    assert.deepEqual(await gitPush.resolveTarget({request_id:RID(),op_kind:'git.push',agent:'agent:c1',args:args('x')},{config:{bare:bad,work:join(base,'w.git'),refs:[REF]}}),{ok:false,code:'GIT_NOT_READY'},bad);
  // and git itself, with the same protocol rule, refuses non-file transports before any connection
  for(const url of ['https://127.0.0.1:9/x.git','ssh://127.0.0.1:9/x.git']){const r=spawnSync('/usr/bin/git',['ls-remote',url],{env:GENV,encoding:'utf8',timeout:5000});
    assert.notEqual(r.status,0);assert.match(r.stderr,/transport '(https|ssh)' not allowed/,url);}
  // what the Broker tree did (recorded at the source in every process of it, git and helpers included)
  const lines=readFileSync(X.log,'latin1').split('\n').filter(Boolean);
  const loads=lines.filter((l)=>/^\d+ LOAD /.test(l)),execs=lines.filter((l)=>/^\d+ EXEC /.test(l)),conns=lines.filter((l)=>/^\d+ CONNECT /.test(l));
  const gitExecs=execs.filter((l)=>l.includes('/usr/bin/git')||/\x1fgit\x1f/.test(l));
  assert.ok(loads.length>=3&&gitExecs.length>=3,'the recorder saw the Broker and its git processes ('+loads.length+' loads, '+gitExecs.length+' git execs)');
  assert.ok(loads.some((l)=>l.includes('git')),'loaded into git processes too');
  const inet=conns.filter((l)=>/AF_INET/.test(l));assert.deepEqual(inet,[],'no AF_INET / AF_INET6 connect');
  let checked=0,pushes=0;
  for(const l of gitExecs){const [av,ev]=l.slice(l.indexOf(' EXEC ')+6).split('\x1e');
    if(av.startsWith('/usr/bin/git\x1f')&&/\x1fpush\x1f/.test(av)){pushes++;assert.ok(av.split('\x1f').includes(X.bare),'push goes to the local bare path: '+av.replace(/\x1f/g,' ').slice(0,300));}
    assert.ok(!/(https?|ssh|git|ftp|ext):\/\/|@github\.com|github\.com:/i.test(av),'git argv names no remote URL: '+av.replace(/\x1f/g,' ').slice(0,200));
    if(av.includes('/usr/bin/git')||av.startsWith('git\x1f')){const env=ev.split('\x1f');if(env.some((e)=>e.startsWith('GIT_CONFIG_NOSYSTEM='))){
      assert.ok(env.includes('GIT_ALLOW_PROTOCOL=file'),'GIT_ALLOW_PROTOCOL=file');assert.ok(env.includes('GIT_CONFIG_GLOBAL=/dev/null'));assert.ok(env.includes('HOME=/nonexistent'));
      assert.ok(!env.some((e)=>/^GIT_ASKPASS=|^SSH_ASKPASS=|^GIT_SSH|^GH_TOKEN=|^GITHUB_TOKEN=|credential/i.test(e)),'no credential helper / token in the env');checked++;}}}
  assert.ok(checked>=3,'checked');assert.equal(pushes,1,'checked '+checked+' actuator git execs, '+pushes+' push');
  // positive control: the same recorder does see a connect() (AF_UNIX to the Broker socket; no network needed)
  const clog=join(mkdtempSync(join(base,'clog-')),'c.log');
  const pc=spawnSync(process.execPath,['-e',`require('net').connect(${JSON.stringify(X.sock)}).on('connect',function(){this.destroy()}).on('error',()=>{})`],{env:{PATH:'/usr/bin:/bin',LD_PRELOAD:X.so,NET_REC_LOG:clog},timeout:10000});
  assert.equal(pc.status,0);const cl=readFileSync(clog,'latin1');assert.match(cl,/ CONNECT AF_UNIX\n/,'recorder sees connect()');
  assert.ok(!existsSync('/nonexistent'),'HOME of the actuator git does not exist (no ~/.gitconfig / credentials)');
  process.stdout.write(`# loads=${loads.length} git_execs=${gitExecs.length} checked_env=${checked} pushes=${pushes} control_unix_connect=1 connects=${conns.length} (AF_UNIX ${conns.filter((l)=>l.includes('AF_UNIX')).length}) inet=${inet.length}\n`);
});
test('refusals: bad sink options, an op_kind without delegation, prepare refused by the Broker',async()=>{
  const X=await setup();
  assert.throws(()=>createActuatorSink({brokerSocket:X.sock,agent:'agent:c1',delegations:{'git.push':'nothex'}}));
  assert.throws(()=>createActuatorSink({brokerSocket:X.sock,agent:'',delegations:{}}));
  const sk=createActuatorSink({brokerSocket:X.sock,agent:'agent:c1',delegations:{}});kids.push(()=>sk.close());
  assert.equal(JSON.stringify(sk.call({op:'actuate_prepare',request_id:RID(),op_kind:'git.push',args:{}})),JSON.stringify({ok:true,verdict:'DENIED',reason:'NO_DELEGATION',reasons:['NO_DELEGATION']}));
  assert.throws(()=>sk.call({op:'health'}));sk.close();
  // a Broker refusal at prepare (a ref outside the configured set): DENY with the Broker code, no card
  const r=await X.g.call(X.s,'git_push',{...args('x'),ref:'refs/heads/main'});assert.equal(r.decision,'DENY');assert.equal(r.pending,undefined);assert.ok(r.reasons.length===1&&/^[A-Z_]+$/.test(r.reasons[0]),JSON.stringify(r));
  process.stdout.write(`# other-ref prepare: ${r.reasons[0]}\n`);
});
