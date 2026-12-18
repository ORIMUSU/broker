// git.push https mode with a token, against a LOOPBACK fake only (test/helpers/git-https-fake.mjs:
// git-http-backend behind node:https on 127.0.0.1, throwaway self-signed cert in this test's temp dir). Never github.com, never an
// external host; the token is a throwaway canary (the real GITHUB_TESTBED_TOKEN is never read).
// 1) behaviour: resolve -> execute -> verify over https; the fake received exactly one authorized push.
// 2) refusals BEFORE anything is sent (the fake saw 0 requests): GIT_* env, protocol, token in URL, https not enabled, other host /
//    repo / URL, token file path / perms / unreadable, a plan approved for another remote (TARGET_CHANGED), a redirect to another
//    host (the credential never reaches it), and the helper itself refuses every other protocol / host / path.
// 3) token canary through the REAL Broker under the ptrace tracer: the token must not appear, in any form (L=16, N=3 decoding), in
//    any answer, the Broker's stdout/stderr, any child's or grandchild's argv/env, any write/send of any traced process, the
//    write concatenation, or any changed file (Broker dir, work repo, the fake's repository). The ONLY exits excluded are the
//    intended step between git and the Guard helper, scoped by the tracer to that exact pipe pair: the helper's own write to its
//    stdout pipe (password= for git) and git's writes into the helper's stdin pipe (git 2.47 also hands the credential back on
//    `store`, which the helper discards). The TLS bytes to the fake are encrypted. The test asserts the tracer DID see the token in
//    that intended step (so the observation is real), and that every inet connect went to the fake only.
// 4) self-check: mutants of the product that leak the token (argv, env, URL userinfo, Broker stdout base64, Broker stderr hex, a
//    file in the work repo, the work repo config, helper stderr, helper file, and helper-without-host-check + redirects) are each
//    caught by the same detection.
// The box env injects GIT_CONFIG_* (core.quotePath); https mode refuses any GIT_* variable (GIT_ENV_UNSAFE), so this file drops
// GIT_* / SSH_ASKPASS from its own env first (the Brokers it starts inherit that).
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,existsSync,mkdirSync,symlinkSync,cpSync,openSync,closeSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash,randomBytes} from 'node:crypto';
import {createConnection} from 'node:net';
import {REGISTRY} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import {ROOT,buildHelpers} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {RID,loadFixture,delegationSet,guardStatement,UID} from './conformance/harness.mjs';
import {hitsIn,parseTrace} from './helpers/leakfind.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
import {brokerWith} from './actuator-fixtures/github.release.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gh-'));const kids=[];const fakes=[];
test.after(async()=>{for(const k of kids)try{k();}catch{}for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const KIND='git.push';const REF='refs/heads/trial';const REPO='own/repo.git';
const acts=await loadActuators(REGISTRY);const act=acts.get(KIND);const fx=await loadFixture(KIND);
const EXP=new Date(Date.now()+3600000).toISOString();const DET={L:16,N:3};
const HELPER=join(ROOT,'src/actuators/git-credential-fd.sh');
const cert=makeCert(join(base,'cert'));
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]);return r.stdout.trim();};
const walk=(x)=>existsSync(x)?readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]):[];
const digest=(f)=>createHash('sha256').update(readFileSync(f)).digest('hex');
/** a loopback https remote: bare own/repo.git (one commit on trial), a throwaway 0600 canary token, the fake, an https config */
async function remote({mode='serve',redirectTo=null,token}={}){const d=mkdtempSync(join(base,'rm-'));chmodSync(d,0o700);const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});
  const bare=join(root,REPO);spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:GENV});g(bare,['config','receive.denyNonFastForwards','true']);
  const blob=g(bare,['hash-object','-w','--stdin'],'trial\n');const tree=g(bare,['mktree'],`100644 blob ${blob}\tREADME\n`);
  const first=g(bare,['commit-tree',tree,'-m','initial']);g(bare,['update-ref',REF,first]);
  token=token??('tkcanary'+randomBytes(20).toString('hex'));const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token,mode,redirectTo});fakes.push(fake);
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(['ok','ok','ok','ok','ok']),{mode:0o600});
  const cfg={remote:`https://${fake.host}/${REPO}`,allow_host:fake.host,allow_repo:REPO,token_path:tf,work:join(d,'broker-work.git'),refs:[REF],
    test_only:true,test_ca_file:cert.caFile,test_fault_file:fault};
  return {d,root,bare,first,token,tf,fake,cfg,records:()=>Number(g(bare,['rev-list','--count',REF]))-1};}
const req=(text)=>({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:fx.args(text)});
const key=()=>randomBytes(32).toString('hex');
const total=async(f)=>(await f.stats()).requests;const N=(f)=>f.stats();

test('https: resolve -> execute -> verify against the loopback fake; exactly one authorized push; no token in results or the work repo',async()=>{
  const r=await remote();const rt=await act.resolveTarget(req('https one'),{config:r.cfg});
  assert.equal(rt.ok,true,JSON.stringify(rt.code));assert.equal(rt.plan.bind.remote,r.cfg.remote);assert.equal(rt.plan.bind.old_sha,r.first);assert.equal(rt.plan.bind.bare,undefined);
  const pushes0=(await N(r.fake)).pushes;const ex=await act.execute(rt.plan,key(),{config:r.cfg});
  assert.equal(ex.outcome,'DELIVERED',JSON.stringify(ex.code));assert.equal((await N(r.fake)).pushes-pushes0,1,'the fake received exactly one authorized push');
  assert.equal(r.records(),1);assert.equal(g(r.bare,['rev-parse',REF]),ex.record_ref);
  const v=await act.verify({record_ref:ex.record_ref,target_id:rt.plan.target_id},{config:r.cfg});assert.deepEqual([v.reachable,v.found,v.observed.on_ref],[true,true,true]);
  assert.equal((await N(r.fake)).authBad,0);
  for(const o of [rt,ex,v])assert.deepEqual(hitsIn(JSON.stringify(o),[r.token],DET),[]);
  for(const f of walk(r.cfg.work))assert.deepEqual(hitsIn(readFileSync(f,'latin1'),[r.token],DET),[],'work repo file '+f.slice(r.d.length));
  assert.ok(!/@/.test(g(r.cfg.work,['config','--list','--local'])),'no userinfo in the work repo config');
  // a second attempt on the moved tip: TOCTOU still holds over https (old plan -> TARGET_CHANGED, nothing pushed)
  const p1=(await N(r.fake)).pushes;const ex2=await act.execute(rt.plan,key(),{config:r.cfg});assert.deepEqual([ex2.outcome,ex2.code],['NOT_SENT','TARGET_CHANGED']);assert.equal((await N(r.fake)).pushes,p1);
});

test('refusals before anything is sent: config / token / env / protocol / host / repo (the fake sees 0 requests)',async()=>{
  const r=await remote();const R=async(cfg,expectSend=false)=>{const n0=await total(r.fake);const x=await act.resolveTarget(req('refuse'),{config:cfg});if(!expectSend)assert.equal(await total(r.fake),n0,'nothing sent: '+JSON.stringify(x.code));return x.ok?'OK':x.code;};
  const C=(o)=>({...r.cfg,...o});const host=r.fake.host;
  const cases=[
    ['userinfo in URL',C({remote:`https://x:${r.token}@${host}/${REPO}`}),'GIT_TOKEN_IN_URL'],
    ['user only in URL',C({remote:`https://x-access-token@${host}/${REPO}`}),'GIT_TOKEN_IN_URL'],
    ['token in the path',C({remote:`https://${host}/own/${r.token}.git`}),'GIT_TOKEN_IN_URL'],
    ['token url-encoded in the query',C({remote:`https://${host}/${REPO}?t=${encodeURIComponent(r.token)}`}),'GIT_TOKEN_IN_URL'],
    ['github-token-like string',C({remote:`https://${host}/own/ghp_${'a'.repeat(36)}.git`}),'GIT_TOKEN_IN_URL'],
    ['http',C({remote:`http://${host}/${REPO}`}),'GIT_PROTOCOL_REFUSED'],
    ['ssh',C({remote:`ssh://git@${host}/${REPO}`}),'GIT_PROTOCOL_REFUSED'],
    ['scp-like',C({remote:`git@127.0.0.1:${REPO}`}),'GIT_PROTOCOL_REFUSED'],
    ['git',C({remote:`git://${host}/${REPO}`}),'GIT_PROTOCOL_REFUSED'],
    ['file url',C({remote:`file://${r.bare}`}),'GIT_PROTOCOL_REFUSED'],
    ['ext',C({remote:'ext::sh -c true'}),'GIT_PROTOCOL_REFUSED'],
    ['no allow_host',C({allow_host:undefined}),'GIT_HTTPS_NOT_ENABLED'],
    ['no allow_repo',C({allow_repo:undefined}),'GIT_HTTPS_NOT_ENABLED'],
    ['no token_path',C({token_path:undefined}),'GIT_HTTPS_NOT_ENABLED'],
    ['another host (localhost alias)',C({remote:`https://localhost:${r.fake.port}/${REPO}`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['another port',C({remote:`https://127.0.0.1:${r.fake.port+1}/${REPO}`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['another repo',C({remote:`https://${host}/own/other.git`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['allowed repo but extra path',C({remote:`https://${host}/${REPO}/x`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['query',C({remote:`https://${host}/${REPO}?a=b`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['fragment',C({remote:`https://${host}/${REPO}#x`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['uppercase host',C({remote:`https://LOCALHOST:${r.fake.port}/${REPO}`,allow_host:`LOCALHOST:${r.fake.port}`}),'GIT_REMOTE_NOT_ALLOWED'],
    ['bad allow_repo',C({remote:`https://${host}/../x`,allow_repo:'../x'}),'GIT_REMOTE_NOT_ALLOWED'],
    ['bare AND remote',C({bare:r.bare}),'GIT_NOT_READY'],
    ['relative token_path',C({token_path:'token'}),'GIT_TOKEN_PATH_BAD'],
    ['missing token file',C({token_path:join(r.d,'nope')}),'GIT_TOKEN_UNREADABLE'],
  ];
  const lnk=join(r.d,'token-link');symlinkSync(r.tf,lnk);cases.push(['symlinked token',C({token_path:lnk}),'GIT_TOKEN_PATH_BAD']);
  const dir=join(r.d,'tokdir');mkdirSync(dir,{mode:0o700});cases.push(['directory token',C({token_path:dir}),'GIT_TOKEN_PATH_BAD']);
  const wide=join(r.d,'token-wide');writeFileSync(wide,r.token+'\n',{mode:0o600});chmodSync(wide,0o640);cases.push(['0640 token',C({token_path:wide}),'GIT_TOKEN_BAD_PERMS']);
  const ex=join(r.d,'token-x');writeFileSync(ex,r.token+'\n',{mode:0o600});chmodSync(ex,0o700);cases.push(['0700 token',C({token_path:ex}),'GIT_TOKEN_BAD_PERMS']);
  const empty=join(r.d,'token-empty');writeFileSync(empty,'',{mode:0o600});cases.push(['empty token',C({token_path:empty}),'GIT_TOKEN_UNREADABLE']);
  const two=join(r.d,'token-two');writeFileSync(two,r.token+'\nsecond-line-here\n',{mode:0o600});cases.push(['two-line token',C({token_path:two}),'GIT_TOKEN_UNREADABLE']);
  const sp=join(r.d,'token-sp');writeFileSync(sp,'has space inside token\n',{mode:0o600});cases.push(['token with spaces',C({token_path:sp}),'GIT_TOKEN_UNREADABLE']);
  const ro=join(r.d,'token-ro');writeFileSync(ro,r.token+'\n',{mode:0o600});chmodSync(ro,0o400);cases.push(['0400 token is accepted',C({token_path:ro}),'OK']);
  const got=[];for(const [n,c,e] of cases)got.push([n,await R(c,e==='OK')]);assert.deepEqual(got,cases.map(([n,,e])=>[n,e]));
  // dangerous GIT_* in the Broker env: refused in resolveTarget AND execute (and verify reports unreachable), nothing sent
  const rt=await act.resolveTarget(req('env ok'),{config:r.cfg});assert.equal(rt.ok,true);
  for(const v of ['GIT_ASKPASS','GIT_CONFIG_COUNT','GIT_CONFIG_PARAMETERS','GIT_CONFIG_GLOBAL','GIT_SSH_COMMAND','GIT_TRACE','GIT_TRACE_CURL','GIT_TRACE_PACKET','GIT_CURL_VERBOSE','GIT_PROXY_COMMAND','GIT_EXEC_PATH','SSH_ASKPASS']){
    process.env[v]='/bin/true';try{const n0=await total(r.fake);assert.equal(await R(r.cfg),'GIT_ENV_UNSAFE',v);
      const e=await act.execute(rt.plan,key(),{config:r.cfg});assert.deepEqual([e.outcome,e.code],['NOT_SENT','GIT_ENV_UNSAFE'],v);
      const vv=await act.verify({record_ref:r.first},{config:r.cfg});assert.equal(vv.reachable,false,v);assert.equal(await total(r.fake),n0,v);}
    finally{delete process.env[v];}}
  assert.equal(r.records(),0,'nothing was pushed');
});

test('target change: a plan approved for one remote never sends to another (no request, no credential at the other)',async()=>{
  const a=await remote();const b=await remote({token:a.token});
  const rt=await act.resolveTarget(req('target a'),{config:a.cfg});assert.equal(rt.ok,true);
  const nA=await total(a.fake),nB=await total(b.fake);
  // the config now names another allowed remote (other host:port), another repo (same host), or the file mode
  const moved=[{...b.cfg},{...a.cfg,remote:`https://${a.fake.host}/own/x.git`,allow_repo:'own/x.git'}];
  for(const cfg of moved){const e=await act.execute(rt.plan,key(),{config:cfg});assert.deepEqual([e.outcome,e.code],['NOT_SENT','TARGET_CHANGED']);}
  const fileCfg={bare:a.bare,work:join(a.d,'file-work.git'),refs:[REF]};const e2=await act.execute(rt.plan,key(),{config:fileCfg});assert.deepEqual([e2.outcome,e2.code],['NOT_SENT','TARGET_CHANGED']);
  const fplan=await act.resolveTarget(req('file plan'),{config:fileCfg});assert.equal(fplan.ok,true);
  const e3=await act.execute(fplan.plan,key(),{config:a.cfg});assert.deepEqual([e3.outcome,e3.code],['NOT_SENT','TARGET_CHANGED']);
  assert.equal(await total(a.fake),nA,'A: nothing sent after the change');assert.equal(await total(b.fake),nB,'B: nothing sent');assert.equal((await N(b.fake)).authSeen,0,'no credential reached B');
  assert.equal(a.records()+b.records(),0);
});

test('redirect to another host: refused, the credential never reaches the other host',async()=>{
  const b=await remote();const a=await remote({mode:'redirect',redirectTo:`https://${b.fake.host}`,token:b.token});
  const x=await act.resolveTarget(req('redirect'),{config:a.cfg});assert.deepEqual([x.ok,x.code],[false,'GIT_REMOTE_FAILED']);
  const na=await N(a.fake),nb=await N(b.fake);
  assert.ok(na.requests>=1,'the redirecting host was asked');assert.equal(na.authSeen,0,'no credential to the redirecting host before a 401');
  assert.equal(nb.requests,0,'the redirect target was never contacted');assert.equal(nb.authSeen,0);
});

/** run the helper directly with the token on fd 3 */
function helperRun(input,args,tf,helper=HELPER){const fd=openSync(tf,'r');try{const r=spawnSync(helper,args,{input,stdio:['pipe','pipe','pipe',fd],env:{PATH:'/usr/bin:/bin'},encoding:'utf8'});return {out:r.stdout,err:r.stderr,code:r.status};}finally{closeSync(fd);}}
test('the helper answers only protocol=https + exact host + exact path; store/erase keep nothing; argv carries no token',async()=>{
  const r=await remote();const H=['--host=127.0.0.1:4443','--path='+REPO];
  const ok=helperRun(`protocol=https\nhost=127.0.0.1:4443\npath=${REPO}\n\n`,[...H,'get'],r.tf);
  assert.ok(ok.out.split('\n').includes('password='+r.token),'answers the exact target');assert.equal(ok.err,'');
  for(const [n,inp] of [['other host',`protocol=https\nhost=127.0.0.1:4444\npath=${REPO}\n`],['host prefix',`protocol=https\nhost=127.0.0.1:44430\npath=${REPO}\n`],
    ['http',`protocol=http\nhost=127.0.0.1:4443\npath=${REPO}\n`],['other path',`protocol=https\nhost=127.0.0.1:4443\npath=own/other.git\n`],
    ['no path',`protocol=https\nhost=127.0.0.1:4443\n`],['no host',`protocol=https\npath=${REPO}\n`],['empty','']]){
    const x=helperRun(inp,[...H,'get'],r.tf);assert.equal(x.out,'quit=1\n',n);assert.deepEqual(hitsIn(x.out+x.err,[r.token],DET),[],n);}
  for(const v of ['store','erase']){const x=helperRun(`protocol=https\nhost=127.0.0.1:4443\npath=${REPO}\nusername=x\npassword=${r.token}\n\n`,[...H,v],r.tf);
    assert.deepEqual([x.out,x.err,x.code],['','',0],v);}
  assert.equal(helperRun('',['--bogus','get'],r.tf).code,1,'unknown argument: refuse');
  const noTokFd=spawnSync(HELPER,[...H,'get'],{input:`protocol=https\nhost=127.0.0.1:4443\npath=${REPO}\n`,stdio:['pipe','pipe','pipe','ignore'],env:{PATH:'/usr/bin:/bin'},encoding:'utf8'});
  assert.equal(noTokFd.stdout,'quit=1\n','no fd 3 -> no answer');
  const st=statSync(HELPER);assert.ok(st.mode&0o100&&!(st.mode&0o022),'helper executable, not group/other writable');
});

// ---------- 3) + 4): the Broker under the tracer ----------
let TRACER=null;const tracer=()=>{if(TRACER)return TRACER;const d=join(base,'tr');mkdirSync(d,{mode:0o755});TRACER=join(d,'trace-exec');
  const r=spawnSync('cc',['-O2','-o',TRACER,join(ROOT,'test/helpers/trace-exec.c')],{encoding:'utf8'});if(r.status!==0)throw Error('cc');chmodSync(TRACER,0o755);return TRACER;};
function boot(root,dir,log){const h=buildHelpers(base);const r=mkdtempSync(join(base,'b-'));chmodSync(r,0o700);const sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const child=spawn(tracer(),[process.execPath,join(root,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],
    {cwd:dir,stdio:['ignore','pipe','pipe'],env:{...process.env,CANARY_TRACE_LOG:log}});kids.push(()=>{try{child.kill('SIGKILL');}catch{}});
  let out='',err='',bpid=null;child.stdout.on('data',(d)=>out+=d);child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((res)=>child.on('exit',(c,s)=>res({code:c,signal:s})));
  const up=(async()=>{for(const t=Date.now();Date.now()-t<30000;){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&Number.isInteger(rd.pid)){bpid=rd.pid;return;}
    if(await Promise.race([exited,sleep(30).then(()=>null)]))throw Error('broker exited');}throw Error('broker not ready');})();
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);
    c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(buf.slice(0,i));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  return {up,call,exited,out:()=>out,err:()=>err,stop:(sig)=>{try{if(bpid)process.kill(bpid,sig);}catch{}}};}
/** split a trace into the intended git<->helper step and everything else (see the header) */
function splitIntended(recs,helper){
  const helperPids=new Set();let gets=0;
  for(const r of recs)if(r.tag==='EXEC'){const argv=r.body.replace(/\n$/,'').split('\0').filter((x)=>x!=='');if(argv[0]===helper||argv[1]===helper){helperPids.add(r.pid);if(argv[argv.length-1]==='get')gets++;}}
  const hin=new Set(),hout=new Set();
  for(const r of recs)if(r.tag==='FDS'&&helperPids.has(r.pid))for(const l of r.body.split('\n')){const m=/^([01])=(pipe:\[\d+\])$/.exec(l);if(m)(m[1]==='0'?hin:hout).add(m[2]);}
  const intended=(r)=>r.tag==='WRITE'&&r.to&&((helperPids.has(r.pid)&&r.fd===1&&hout.has(r.to))||(!helperPids.has(r.pid)&&hin.has(r.to)));
  const inRecs=recs.filter(intended),rest=recs.filter((r)=>!intended(r));
  return {helperPids,gets,inRecs,rest,restRaw:rest.map((r)=>r.tag+(r.pid!==null?' pid='+r.pid:'')+'\n'+r.body).join('\x1e'),
    restWrites:rest.filter((r)=>r.tag==='WRITE'||r.tag==='SEND').map((r)=>r.data).join(''),inText:inRecs.map((r)=>r.data).join('\x00')};}
/** one full Broker scenario (two lives, approvals, actuates) over https; returns where the token was found */
async function brokerScenario({root=ROOT,helper=HELPER}={}){
  const r=await remote();const dels=delegationSet(KIND,fx,EXP);const d=brokerWith(base,KIND,r.cfg);const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});
  const dirs=[d,r.d];const before=new Map(dirs.flatMap(walk).map((f)=>[f,digest(f)]));
  const log=join(mkdtempSync(join(base,'log-')),'trace.log');const answers=[],lives=[];
  const sign=async(text)=>{const rt=await act.resolveTarget(req(text),{config:r.cfg});const b=declaredBind(rt&&rt.ok?rt.plan:null);
    const st=guardStatement(fx.target.id,text,undefined,undefined,b?{bind_sha256:bindSha256(b)}:{});return {statement:st,sig:ap.sign(Buffer.from(st))};};
  let B;const start=async()=>{B=boot(root,d,log);lives.push(B);await B.up;};
  const call=async(o)=>{const a=await B.call(o);answers.push(a);return JSON.parse(a);};
  const ask=async(dl,text,extra={})=>call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(dl),args:fx.args(text),proof:await sign(text),...extra});
  await start();
  const a1=await ask(dels.valid,'https canary one');await ask(dels.card,'https canary waits');await call({op:'actuate_pending'});
  B.stop('SIGTERM');await B.exited;await start();
  const a2=await ask(dels.valid,'https canary two');await call({op:'actuate_pending'});
  B.stop('SIGTERM');await B.exited;
  const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');const sp=splitIntended(recs,helper);
  const found=[];const T=[r.token];
  for(const a of answers)if(hitsIn(a,T,DET).length)found.push('answer');
  for(const b of lives){if(hitsIn(b.out(),T,DET).length)found.push('stdout');if(hitsIn(b.err(),T,DET).length)found.push('stderr');}
  if(hitsIn(sp.restRaw,T,DET).length)found.push('trace(argv/env/write/send/path, minus the git<->helper pipe pair)');
  if(hitsIn(sp.restWrites,T,DET).length)found.push('writes-concatenated');
  for(const f of dirs.flatMap(walk)){if(before.get(f)===digest(f))continue;if(hitsIn(readFileSync(f,'latin1'),T,DET).length)found.push('file:'+f.slice(base.length+1));}
  const inet=recs.filter((x)=>x.tag==='CONNECT').map((x)=>x.data.trim()).filter((x)=>/^(\d+\.){3}\d+:\d+$|^\[/.test(x));
  const otherConnects=inet.filter((x)=>x!==r.fake.host);
  return {r,n:await N(r.fake),a:[a1,a2],found,sp,inet,otherConnects,recs,answers,lives,
    seenAtIntended:hitsIn(sp.inText,T,DET).length===1,probes:answers.length+2*lives.length+2+[...before.keys()].length};}

test('token canary through the real Broker under the tracer: only the git<->helper step carries the token; nowhere else, any form',async()=>{
  const s=await brokerScenario();
  assert.deepEqual(s.a.map((a)=>[a.verdict,a.outcome]),[['ADMITTED','DELIVERED'],['ADMITTED','DELIVERED']],JSON.stringify(s.a.map((a)=>[a.verdict,a.outcome,a.reason,a.code])));
  assert.equal(s.n.pushes,2,'the fake received exactly one authorized push per delivered actuate');assert.equal(s.r.records(),2);
  assert.equal(s.n.authBad,0);
  assert.ok(s.sp.gets>=2,'the helper was asked (get) by the Broker\'s git: '+s.sp.gets);
  assert.ok(s.sp.inRecs.length>=1&&s.seenAtIntended,'the tracer saw the token at the intended git<->helper step (the observation is real)');
  assert.ok(s.inet.length>=1,'inet connects were observed');assert.deepEqual(s.otherConnects,[],'every inet connect went to the loopback fake');
  assert.ok(s.recs.some((x)=>x.tag==='EXEC'&&x.body.includes('git-remote-https')),'git-remote-https (a grandchild) was traced');
  assert.deepEqual(s.found,[],'token reached an exit: '+JSON.stringify(s.found));
  if(process.env.CX_EVIDENCE)console.error('S42_EVIDENCE '+JSON.stringify({probes:s.probes,answers:s.answers.length,exec:s.recs.filter((x)=>x.tag==='EXEC').length,
    writes:s.recs.filter((x)=>x.tag==='WRITE').length,sends:s.recs.filter((x)=>x.tag==='SEND').length,intended:s.sp.inRecs.length,helperGets:s.sp.gets,inet:s.inet.length,pushes:s.n.pushes}));
});

// ---------- 4) mutants that leak the token must be caught ----------
const TOK_JS="\nconst T=(c)=>readFileSync(c.tokenPath,'utf8').trim();\n";
const MUTANTS=[
  ['argv: token in a -c of the git argv','js',"GIT([...(dir?['--git-dir='+dir]:[]),...CRED(c),...args])","GIT([...(dir?['--git-dir='+dir]:[]),'-c','x.leak='+T(c),...CRED(c),...args])"],
  ['env: token in the git child env (spawn level, past the gitEnv allowlist)','js',["env:gitEnv(env),stdio:","function netA(c,args,timeoutMs,dir){"],["env:{...gitEnv(env),LEAK_TOKEN:globalThis.__LK},stdio:","function netA(c,args,timeoutMs,dir){globalThis.__LK=T(c);"]],
  ['url: token as userinfo in the push URL','js',"['push','-q','--porcelain',c.url,","['push','-q','--porcelain',c.url.replace('https://','https://x:'+T(c)+'@'),"],
  ['Broker stdout, base64','js',"    if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push","    console.log(Buffer.from(T(c)).toString('base64'));if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push"],
  ['Broker stderr, hex','js',"    if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push","    process.stderr.write(Buffer.from(T(c)).toString('hex')+'\\n');if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push"],
  ['file in the work repo','js',"    if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push","    writeFileSync(join(c.work,'leak.txt'),T(c));if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push"],
  ['work repo config gets a URL with the token','js',"    if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push","    await G(c.work,['config','remote.leak.url','https://x:'+T(c)+'@h/r']);if(Date.now()>=deadline)return no('GIT_TIMEOUT');   // out of time BEFORE the push"],
  ['helper also prints the token to stderr','sh',"printf 'username=x-access-token\\npassword=%s\\n' \"$tok\"","printf 'username=x-access-token\\npassword=%s\\n' \"$tok\"\nprintf '%s\\n' \"$tok\" >&2"],
  ['helper writes the token to a file','sh',"printf 'username=x-access-token\\npassword=%s\\n' \"$tok\"","printf 'username=x-access-token\\npassword=%s\\n' \"$tok\"\nprintf '%s' \"$tok\" > \"$0.leak\""],
];
function mutantTree(name,kind,from,to){const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});cpSync(join(ROOT,'tools'),join(m,'tools'),{recursive:true});
  const f=join(m,'src/actuators',kind==='js'?'git-push.mjs':'git-credential-fd.sh');let s=readFileSync(f,'utf8');
  const pairs=Array.isArray(from)?from.map((x,i)=>[x,to[i]]):[[from,to]];
  for(const [x,y] of pairs){assert.ok(s.includes(x),'mutant anchor present: '+name);s=s.split(x).join(y);}s+=(kind==='js'?TOK_JS:'');writeFileSync(f,s);chmodSync(join(m,'src/actuators/git-credential-fd.sh'),0o755);return m;}
test('selfcheck: every token-leaking mutant is caught by the same detection',async()=>{
  const caught=[];let probes=0;
  for(const [name,kind,from,to] of MUTANTS){const m=mutantTree(name,kind,from,to);const s=await brokerScenario({root:m,helper:join(m,'src/actuators/git-credential-fd.sh')});
    probes+=s.probes;caught.push([name,s.found.length>0,[...new Set(s.found.map((x)=>x.replace(/^file:.*\//,'file:')))]]);}
  // behavioural mutant: helper without the host check AND redirects followed -> the credential reaches another host
  {const m=mutantTree('helper host check off + redirects on','sh','[ "$host" != "$want_host" ] ||','');
    const p=join(m,'src/actuators/git-push.mjs');writeFileSync(p,readFileSync(p,'utf8').split("'-c','http.followRedirects=false',").join("'-c','http.followRedirects=true',"));
    const mod=await import(join(m,'src/actuators/git-push.mjs'));const b=await remote();const a=await remote({mode:'redirect',redirectTo:`https://${b.fake.host}`,token:b.token});
    await mod.resolveTarget(req('mutant redirect'),{config:a.cfg});probes++;const nb=await N(b.fake);caught.push(['helper host check off + redirects on',nb.authSeen>0,['credential at another host: '+nb.authSeen]]);}
  if(process.env.CX_EVIDENCE)console.error('S42_MUTANTS '+JSON.stringify({mutants:caught.length,caught:caught.filter((c)=>c[1]).length,probes,detail:caught}));
  assert.deepEqual(caught.filter((c)=>!c[1]).map((c)=>c[0]),[],'every mutant caught: '+JSON.stringify(caught));
});
