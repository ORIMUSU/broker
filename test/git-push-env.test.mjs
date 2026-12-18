// the env of every git child is an ALLOWLIST in BOTH modes (src/actuators/git-env.mjs). Nothing of the Broker's
// own env (GIT_*, GIT_CONFIG_*, SSH_*, proxy, SSL_*, XDG_*) reaches a git child or its descendants, and it has no effect.
// Evidence = the exec-time /proc environ of every git process the Broker starts (tracer ENV records, per pid), the marker files a
// hook / ssh command / GIT_TRACE would write, the target repository, and a positive control that proves the injected env WOULD fire
// if it were inherited. https mode: GIT_* in the Broker env is refused up front (GIT_ENV_UNSAFE, no git is even started); the
// allowlist there is shown with variables the refusal does NOT cover (proxy, SSL_*, SSH_AUTH_SOCK, XDG_*, GCM_*), through the real
// Broker + loopback fake, and the builder itself is tested directly with every GIT_* var in process.env (the only way to reach it
// past the refusal without a test seam in the product). Mutants that inherit the env are caught.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,existsSync,mkdirSync,cpSync} from 'node:fs';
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
import {parseTrace} from './helpers/leakfind.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
import {brokerWith} from './actuator-fixtures/github.release.mjs';
import {gitEnv,ALLOWED_KEYS} from '../src/actuators/git-env.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];   // the box injects GIT_CONFIG_*
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ge-'));const kids=[];const fakes=[];
test.after(async()=>{for(const k of kids)try{k();}catch{}for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const KIND='git.push';const REF='refs/heads/trial';const REPO='own/repo.git';
const acts=await loadActuators(REGISTRY);const act=acts.get(KIND);const fx=await loadFixture(KIND);
const EXP=new Date(Date.now()+3600000).toISOString();const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
const cert=makeCert(join(base,'cert'));
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input,env=GENV)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]);return r.stdout.trim();};
const walk=(x)=>existsSync(x)?readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]):[];
const treeDigest=(d)=>createHash('sha256').update(walk(d).sort().map((f)=>f+':'+createHash('sha256').update(readFileSync(f)).digest('hex')).join('\n')).digest('hex');
const LITERAL_KEYS=['GIT_ALLOW_PROTOCOL','GIT_AUTHOR_DATE','GIT_AUTHOR_EMAIL','GIT_AUTHOR_NAME','GIT_COMMITTER_DATE','GIT_COMMITTER_EMAIL','GIT_COMMITTER_NAME','GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_NOSYSTEM','GIT_INDEX_FILE','GIT_TERMINAL_PROMPT','HOME','LC_ALL','PATH','XDG_CONFIG_HOME'];

// ---- the builder itself ----
test('env: gitEnv(): allowlist only; every polluting variable in process.env is ignored; a foreign key is refused',()=>{
  const dirty={GIT_CONFIG_COUNT:'1',GIT_CONFIG_KEY_0:'core.hooksPath',GIT_CONFIG_VALUE_0:'/x',GIT_CONFIG_PARAMETERS:"'a=b'",GIT_DIR:'/x',GIT_WORK_TREE:'/x',GIT_SSH_COMMAND:'/x',GIT_SSH:'/x',
    GIT_ASKPASS:'/x',SSH_ASKPASS:'/x',GIT_TRACE:'/x',GIT_TRACE_CURL:'/x',GIT_CURL_VERBOSE:'1',GIT_EXEC_PATH:'/x',GIT_PROXY_COMMAND:'/x',SSH_AUTH_SOCK:'/x',HTTPS_PROXY:'http://x',ALL_PROXY:'x',
    SSL_CERT_FILE:'/x',CURL_CA_BUNDLE:'/x',XDG_CONFIG_HOME:'/x',HOME:'/home/x',PATH:'/x/bin',LD_PRELOAD:'/x.so',LANG:'x',GCM_CREDENTIAL_STORE:'x'};
  const saved={};for(const [k,v] of Object.entries(dirty)){saved[k]=process.env[k];process.env[k]=v;}
  try{for(const extra of [undefined,{},{GIT_ALLOW_PROTOCOL:'https'},{GIT_INDEX_FILE:'/w/index-1'},{GIT_AUTHOR_DATE:'1 +0000',GIT_COMMITTER_DATE:'1 +0000'}]){
      const e=gitEnv(extra);assert.deepEqual(Object.keys(e).filter((k)=>!LITERAL_KEYS.includes(k)),[],'only allowlisted keys');
      for(const [k,v] of Object.entries(dirty))if(k in e)assert.notEqual(e[k],v,k+' not taken from process.env');
      assert.equal(e.PATH,'/usr/bin:/bin');assert.equal(e.HOME,'/nonexistent');assert.equal(e.GIT_CONFIG_GLOBAL,'/dev/null');assert.equal(e.GIT_CONFIG_NOSYSTEM,'1');assert.equal(e.GIT_TERMINAL_PROMPT,'0');
      assert.equal(e.GIT_ALLOW_PROTOCOL,extra&&extra.GIT_ALLOW_PROTOCOL?extra.GIT_ALLOW_PROTOCOL:'file');assert.equal(e.XDG_CONFIG_HOME,'/nonexistent');}
    assert.deepEqual([...ALLOWED_KEYS],LITERAL_KEYS);
    for(const bad of ['GIT_DIR','GIT_CONFIG_COUNT','GIT_SSH_COMMAND','HTTPS_PROXY','PATH','HOME','GIT_CONFIG_GLOBAL','GIT_TERMINAL_PROMPT'])assert.throws(()=>gitEnv({[bad]:'x'}),/GIT_ENV_KEY_NOT_ALLOWED/,bad);
    assert.throws(()=>gitEnv({GIT_ALLOW_PROTOCOL:'a\0b'}),/GIT_ENV_KEY_NOT_ALLOWED/);}
  finally{for(const [k,v] of Object.entries(saved)){if(v===undefined)delete process.env[k];else process.env[k]=v;}}
});
test('env: structural: every spawn in git-push.mjs takes its env from gitEnv(); nothing reads process.env except the https refusal check',()=>{
  const src=readFileSync(join(ROOT,'src/actuators/git-push.mjs'),'utf8');
  const sp=[...src.matchAll(/\bspawn(?:Sync)?\(([^\n]*)/g)].map((m)=>m[0]);assert.equal(sp.length,1,'one spawn site (the async runner): '+sp.length);
  for(const s of sp)assert.ok(/env:gitEnv\(/.test(s),'spawn site without gitEnv: '+s.slice(0,80));
  const pe=src.split('\n').filter((l)=>/process\.env/.test(l)&&!/^\s*\/\//.test(l));assert.equal(pe.length,1,'process.env used once: '+pe.length);assert.ok(/ENV_UNSAFE/.test(pe[0]));
  assert.ok(!/\.\.\.process\.env/.test(src));
});

// ---- the real Broker under the tracer ----
let TRACER=null;const tracer=()=>{if(TRACER)return TRACER;const d=join(base,'tr');mkdirSync(d,{mode:0o755});TRACER=join(d,'trace-exec');
  const r=spawnSync('cc',['-O2','-o',TRACER,join(ROOT,'test/helpers/trace-exec.c')],{encoding:'utf8'});if(r.status!==0)throw Error('cc');chmodSync(TRACER,0o755);return TRACER;};
function boot(root,dir,log,env){const h=buildHelpers(base);const r=mkdtempSync(join(base,'b-'));chmodSync(r,0o700);const sock=join(r,'b.sock'),ready=join(r,'b.ready');
  const child=spawn(tracer(),[process.execPath,join(root,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],
    {cwd:dir,stdio:['ignore','pipe','pipe'],env:{...process.env,...env,CANARY_TRACE_LOG:log}});kids.push(()=>{try{child.kill('SIGKILL');}catch{}});
  let bpid=null;child.stdout.on('data',()=>{});child.stderr.on('data',()=>{});
  const exited=new Promise((res)=>child.on('exit',(c,s)=>res({code:c,signal:s})));
  const up=(async()=>{for(const t=Date.now();Date.now()-t<30000;){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&Number.isInteger(rd.pid)){bpid=rd.pid;return;}
    if(await Promise.race([exited,sleep(30).then(()=>null)]))throw Error('broker exited');}throw Error('broker not ready');})();
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);
    c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(buf.slice(0,i));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  return {up,call,exited,pid:()=>bpid,stop:(sig)=>{try{if(bpid)process.kill(bpid,sig);}catch{}}};}
/** throwaway repo with one commit on trial behind the https fake, or the file fixture */
async function target(mode){
  if(mode==='file'){const bc=await fx.brokerCounterparty(base,['ok','ok','ok','ok']);kids.push(bc.stop);return {dir:bc.dir,records:bc.records,cfg:JSON.parse(readFileSync(join(bc.dir,'actuator-config','git.push.json'),'utf8')),n:async()=>({requests:0})};}
  const d=mkdtempSync(join(base,'rm-'));chmodSync(d,0o700);const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});const bare=join(root,REPO);
  spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:GENV});const blob=g(bare,['hash-object','-w','--stdin'],'trial\n');const tree=g(bare,['mktree'],`100644 blob ${blob}\tREADME\n`);
  g(bare,['update-ref',REF,g(bare,['commit-tree',tree,'-m','initial'])]);
  const token='tkcanary'+randomBytes(20).toString('hex');const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token,mode:'serve'});fakes.push(fake);
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(['ok','ok','ok','ok']),{mode:0o600});
  const cfg={remote:`https://${fake.host}/${REPO}`,allow_host:fake.host,allow_repo:REPO,token_path:tf,work:join(d,'broker-work.git'),refs:[REF],test_only:true,test_ca_file:cert.caFile,test_fault_file:fault};
  return {dir:brokerWith(base,KIND,cfg),records:()=>Number(g(bare,['rev-list','--count',REF]))-1,cfg,fake,n:()=>fake.stats(),host:fake.host};}
/** the polluted Broker env (unique INJ tag in every value) + the files a leak would touch */
function pollution(tag,{gitVars}){const hooks=join(base,'hooks-'+tag),marker=join(base,'marker-'+tag),ssh=join(base,'ssh-'+tag+'.sh'),trace=join(base,'trace-'+tag+'.txt');mkdirSync(hooks,{mode:0o755});
  for(const h of ['pre-push','reference-transaction','pre-receive','update','post-receive','post-update','post-commit','pre-commit','post-checkout'])writeFileSync(join(hooks,h),`#!/bin/sh\necho "$0 $*" >> ${marker}\nexit 0\n`,{mode:0o755});
  writeFileSync(ssh,`#!/bin/sh\necho "ssh $*" >> ${marker}\nexit 1\n`,{mode:0o755});
  const decoy=join(base,'decoy-'+tag+'.git');spawnSync('/usr/bin/git',['init','-q','--bare',decoy],{env:GENV});
  const git={GIT_CONFIG_COUNT:'2',GIT_CONFIG_KEY_0:'core.hooksPath',GIT_CONFIG_VALUE_0:hooks,GIT_CONFIG_KEY_1:'core.sshCommand',GIT_CONFIG_VALUE_1:ssh,GIT_DIR:decoy,GIT_WORK_TREE:join(base,'wt-'+tag),
    GIT_SSH_COMMAND:ssh,GIT_TRACE:trace,GIT_ASKPASS:ssh,SSH_ASKPASS:ssh,GIT_INDEX_FILE:join(base,'idx-'+tag)};
  const other={HTTPS_PROXY:'http://127.0.0.1:1/INJ'+tag,https_proxy:'http://127.0.0.1:1/INJ'+tag,ALL_PROXY:'http://127.0.0.1:1/INJ'+tag,SSL_CERT_FILE:join(base,'INJ'+tag+'-ca'),CURL_CA_BUNDLE:join(base,'INJ'+tag+'-ca'),
    SSH_AUTH_SOCK:join(base,'INJ'+tag+'-agent'),XDG_CONFIG_HOME:join(base,'INJ'+tag+'-xdg'),GCM_CREDENTIAL_STORE:'INJ'+tag};
  return {env:{...(gitVars?git:{}),...other},injectedKeys:Object.keys({...(gitVars?git:{}),...other}),tag,hooks,marker,ssh,trace,decoy,decoyDigest:treeDigest(decoy)};}
/** positive control: the same polluted env DOES fire hooks / ssh command / GIT_TRACE when a git inherits it */
function control(p){const ctl=mkdtempSync(join(base,'ctl-'));const a=join(ctl,'a.git'),b=join(ctl,'b.git');for(const x of [a,b])spawnSync('/usr/bin/git',['init','-q','--bare',x],{env:GENV});
  const blob=g(a,['hash-object','-w','--stdin'],'c\n');const tree=g(a,['mktree'],`100644 blob ${blob}\tF\n`);const c=g(a,['commit-tree',tree,'-m','c']);
  const E={PATH:'/usr/bin:/bin',HOME:'/nonexistent',...p.env};delete E.GIT_DIR;delete E.GIT_INDEX_FILE;delete E.GIT_WORK_TREE;
  spawnSync('/usr/bin/git',['--git-dir='+a,'push','-q',b,`${c}:refs/heads/x`],{env:E});spawnSync('/usr/bin/git',['--git-dir='+a,'ls-remote','ssh://localhost/x'],{env:{...E,GIT_ALLOW_PROTOCOL:'ssh'},timeout:5000});
  const m=existsSync(p.marker)?readFileSync(p.marker,'utf8'):'';const out={hook:/pre-push|reference-transaction|pre-receive|update/.test(m),ssh:/^ssh /m.test(m),trace:existsSync(p.trace)};
  rmSync(p.marker,{force:true});rmSync(p.trace,{force:true});return out;}
const argvOf=(b)=>b.replace(/\n$/,'').split('\0').filter((x)=>x!=='');
async function scenario({mode,gitVars,root=ROOT}){
  const t=await target(mode);const tag=randomBytes(5).toString('hex');const p=pollution(tag,{gitVars});const ctl=gitVars?control(p):null;
  const dels=delegationSet(KIND,fx,EXP);const d=t.dir;const ap=sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[KIND]:{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});
  const log=join(mkdtempSync(join(base,'log-')),'trace.log');const sign=async(text)=>{const rt=await act.resolveTarget({request_id:RID(),op_kind:KIND,agent:'agent:c1',args:fx.args(text)},{config:t.cfg});
    const b=declaredBind(rt&&rt.ok?rt.plan:null);const st=guardStatement(fx.target.id,text,undefined,undefined,b?{bind_sha256:bindSha256(b)}:{});return {statement:st,sig:ap.sign(Buffer.from(st))};};
  const B=boot(root,d,log,p.env);await B.up;const answers=[];
  for(const text of ['env one','env two']){const a=JSON.parse(await B.call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:KIND,delegation_sha:delegationSha(dels.valid),args:fx.args(text),proof:await sign(text)}));answers.push(a);}
  const bpid=B.pid();B.stop('SIGTERM');await B.exited;
  const {recs}=parseTrace(existsSync(log)?readFileSync(log,'latin1'):'');
  const execs=[];const cur=new Map();for(const r of recs){if(r.tag==='EXEC'){cur.set(r.pid,{pid:r.pid,argv:argvOf(r.body)});}
    else if(r.tag==='ENV'&&cur.has(r.pid)){const e=cur.get(r.pid);execs.push({...e,keys:argvOf(r.body).map((x)=>x.split('=')[0]),env:argvOf(r.body)});}}
  const pc=buildHelpers(base).pc;const peer=execs.filter((e)=>e.pid!==bpid&&e.argv[0]===pc);   // the Broker's SO_PEERCRED helper (not git)
  const sub=execs.filter((e)=>e.pid!==bpid&&e.argv[0]!==pc);
  const isWrap=(e)=>e.argv[0]==='/bin/sh'&&e.argv[1]==='-c'&&/exec \/usr\/bin\/git/.test(e.argv[2]||'');
  const directPids=new Set(sub.filter(isWrap).map((e)=>e.pid));   // processes the Broker started itself: sh wrapper, then its exec of git (same pid)
  const direct=sub.filter((e)=>directPids.has(e.pid));
  const desc=sub.filter((e)=>!directPids.has(e.pid)&&e.argv.some((a)=>/(^|\/)git(-[a-z-]+)?$/.test(a)));
  const injStr=sub.filter((e)=>e.env.some((x)=>x.includes('INJ'+tag)||x.includes(p.hooks)||x.includes(p.decoy)||x.includes(p.ssh)||x.includes('idx-'+tag)||x.includes('wt-'+tag)||x.includes(p.trace)));
  const bad=['GIT_CONFIG_COUNT','GIT_CONFIG_KEY_0','GIT_CONFIG_VALUE_0','GIT_CONFIG_KEY_1','GIT_SSH_COMMAND','GIT_TRACE','GIT_ASKPASS','GIT_WORK_TREE','SSH_ASKPASS','SSH_AUTH_SOCK','HTTPS_PROXY','https_proxy','ALL_PROXY','SSL_CERT_FILE','CURL_CA_BUNDLE','GCM_CREDENTIAL_STORE'];
  const badKeys=sub.filter((e)=>e.keys.some((k)=>bad.includes(k)));
  const SHELL_SET=['PWD','OLDPWD','_'];   // exported by /bin/sh itself (dash exports PWD), not inherited from the Broker
  const directOff=direct.filter((e)=>e.keys.some((k)=>!LITERAL_KEYS.includes(k)&&!SHELL_SET.includes(k)));
  const m=existsSync(p.marker)?readFileSync(p.marker,'utf8'):'';
  const gitSeen=new Set(sub.filter((e)=>direct.includes(e)||desc.includes(e)).flatMap((e)=>e.keys));
  const stats=await t.n();
  return {t,p,ctl,answers,recs,execs,sub,peer,direct,desc,injStr,badKeys,directOff,marker:m,traceFile:existsSync(p.trace),decoyUnchanged:treeDigest(p.decoy)===p.decoyDigest,gitSeen:[...gitSeen].sort(),stats,
    inet:recs.filter((x)=>x.tag==='CONNECT').map((x)=>x.data.trim()).filter((x)=>/^(\d+\.){3}\d+:\d+$/.test(x))};}
const summary=(s)=>({answers:s.answers.map((a)=>[a.verdict,a.outcome,a.reason??a.code??null]),execs:s.execs.length,sub:s.sub.length,peercredHelperExecs:s.peer.length,peercredHelperEnvHasInjected:s.peer.some((e)=>e.env.some((x)=>x.includes('INJ'+s.p.tag))),gitDirect:s.direct.length,gitDescendants:s.desc.length,injectedKeys:s.p.injectedKeys,
  gitEnvironKeysSeen:s.gitSeen,directKeysSeen:[...new Set(s.direct.flatMap((e)=>e.keys))].sort(),injStrExecs:s.injStr.length,badKeyExecs:s.badKeys.length,marker:s.marker.length,traceFile:s.traceFile,decoyUnchanged:s.decoyUnchanged,control:s.ctl,records:s.t.records(),inet:s.inet});
const emit=(n,s)=>{if(process.env.CX_EVIDENCE)console.error('S42ENV_'+n+' '+JSON.stringify(summary(s)));};

test('env: FILE mode: GIT_CONFIG_*(hooksPath, sshCommand), GIT_DIR, GIT_SSH_COMMAND, GIT_TRACE ... in the Broker env never reach a git child; no hook / ssh / trace; push lands in the right repo',async()=>{
  const s=await scenario({mode:'file',gitVars:true});emit('file',s);
  assert.deepEqual(s.ctl,{hook:true,ssh:true,trace:true},'positive control: the injected env WOULD fire hooks / ssh / GIT_TRACE if inherited');
  assert.deepEqual(s.answers.map((a)=>[a.verdict,a.outcome]),[['ADMITTED','DELIVERED'],['ADMITTED','DELIVERED']],JSON.stringify(s.answers));
  assert.equal(s.t.records(),2,'both pushes landed in the configured repo');assert.ok(s.decoyUnchanged,'the GIT_DIR decoy repo is untouched');
  assert.ok(s.direct.length>=10&&s.desc.length>=2,`git processes seen at exec time: direct ${s.direct.length}, descendants ${s.desc.length}`);
  assert.deepEqual(s.directOff.map((e)=>e.keys.filter((k)=>!LITERAL_KEYS.includes(k))),[],'every git child (sh wrapper / git): only allowlisted keys (+ PWD set by sh)');
  assert.deepEqual(s.badKeys.map((e)=>e.argv[0]),[],'no injected key in any non-Broker child (git, descendants, helpers)');
  assert.deepEqual(s.injStr.map((e)=>e.argv[0]),[],'no injected value in any non-Broker child environ');
  assert.equal(s.marker,'','no hook / ssh command ran');assert.equal(s.traceFile,false,'GIT_TRACE file not created');
  for(const k of ['GIT_CONFIG_NOSYSTEM','GIT_CONFIG_GLOBAL','GIT_ALLOW_PROTOCOL','PATH','HOME'])assert.ok(s.gitSeen.includes(k),k+' present in git env');
  assert.ok(s.direct.every((e)=>e.env.includes('GIT_ALLOW_PROTOCOL=file')),'file mode: GIT_ALLOW_PROTOCOL=file in every git child');
  assert.ok(s.peer.length>=1,'peercred helper ran');assert.equal(s.peer.every((e)=>!e.env.some((x)=>x.includes('INJ'+s.p.tag)||s.p.injectedKeys.includes(x.split('=')[0]))),true,'peercred helper environ has no injected key or value (file mode)');
});
test('env: HTTPS mode, non-GIT pollution the refusal does not cover (proxy, SSL_*, SSH_AUTH_SOCK, XDG_*, GCM_*): not inherited; the push still goes straight to the fake',async()=>{
  const s=await scenario({mode:'https',gitVars:false});emit('https',s);
  assert.deepEqual(s.answers.map((a)=>[a.verdict,a.outcome]),[['ADMITTED','DELIVERED'],['ADMITTED','DELIVERED']],JSON.stringify(s.answers));
  assert.equal(s.t.records(),2);assert.equal(s.stats.pushes,2);assert.ok(s.direct.length>=10&&s.desc.length>=2);
  assert.ok(s.desc.some((e)=>e.argv.some((a)=>/git-remote-http/.test(a))),'git-remote-https traced');
  assert.deepEqual(s.directOff.map((e)=>e.keys.filter((k)=>!LITERAL_KEYS.includes(k))),[]);assert.deepEqual(s.badKeys.map((e)=>e.argv[0]),[]);assert.deepEqual(s.injStr.map((e)=>e.argv[0]),[]);
  assert.ok(s.direct.filter((e)=>e.argv[0]==='/usr/bin/git').some((e)=>e.env.includes('GIT_ALLOW_PROTOCOL=https')),'network calls: GIT_ALLOW_PROTOCOL=https');
  assert.ok(s.direct.some((e)=>e.env.includes('GIT_ALLOW_PROTOCOL=file')),'local calls keep GIT_ALLOW_PROTOCOL=file');
  assert.ok(s.inet.length>=1&&s.inet.every((x)=>x===s.t.host),'every inet connect went to the fake, none to the proxy: '+JSON.stringify([...new Set(s.inet)]));
  assert.ok(s.peer.length>=1,'peercred helper ran');assert.equal(s.peer.every((e)=>!e.env.some((x)=>x.includes('INJ'+s.p.tag)||s.p.injectedKeys.includes(x.split('=')[0]))),true,'peercred helper environ has no injected key or value (https mode)');
});
test('env: HTTPS mode, GIT_* in the Broker env: refused up front (GIT_ENV_UNSAFE) before any git process or request; no hook / marker',async()=>{
  const s=await scenario({mode:'https',gitVars:true});emit('https_refused',s);
  assert.deepEqual(s.ctl,{hook:true,ssh:true,trace:true});
  assert.ok(s.answers.every((a)=>a.outcome!=='DELIVERED'&&a.verdict!=='ADMITTED'||a.outcome==='NOT_SENT'),JSON.stringify(s.answers));
  assert.ok(s.answers.every((a)=>JSON.stringify(a).includes('GIT_ENV_UNSAFE')||a.outcome==='NOT_SENT'||a.verdict==='DENIED'),JSON.stringify(s.answers));
  assert.equal(s.direct.length+s.desc.length,0,'no git process was started at all');assert.deepEqual(s.inet,[],'the Broker tree made no inet connection (so no credential went anywhere)');
  assert.equal(s.t.records(),0);assert.equal(s.marker,'');assert.equal(s.traceFile,false);assert.ok(s.decoyUnchanged);assert.deepEqual(s.injStr.map((e)=>e.argv[0]),[]);
  assert.ok(s.peer.length>=1,'peercred helper ran (the connection is still identified)');assert.equal(s.peer.every((e)=>!e.env.some((x)=>x.includes('INJ'+s.p.tag)||s.p.injectedKeys.includes(x.split('=')[0]))),true,'peercred helper environ has no injected key or value (https refused)');
});

// ---- mutants that inherit the Broker env are caught ----
function mutant(from,to){const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});cpSync(join(ROOT,'tools'),join(m,'tools'),{recursive:true});
  const f=join(m,'src/actuators/git-env.mjs');let s=readFileSync(f,'utf8');assert.ok(s.includes(from));writeFileSync(f,s.split(from).join(to));return m;}
test('env selfcheck: a git-env that inherits process.env is caught (file mode: marker / keys; https mode: proxy reaches git)',async()=>{
  const inherit=mutant('export function gitEnv(extra){const e={...BASE};','export function gitEnv(extra){const e={...process.env,...BASE};');
  const f=await scenario({mode:'file',gitVars:true,root:inherit});
  const fileCaught=[f.badKeys.length>0,f.injStr.length>0,f.marker.length>0,f.traceFile,f.answers.some((a)=>a.outcome!=='DELIVERED')];
  assert.ok(fileCaught[0]&&fileCaught[1]&&(fileCaught[2]||fileCaught[4]),'file mode mutant caught by keys, values and (marker or a failed push): '+JSON.stringify(fileCaught));
  const h=await scenario({mode:'https',gitVars:false,root:inherit});
  const httpsCaught=[h.badKeys.length>0,h.injStr.length>0,h.answers.some((a)=>a.outcome!=='DELIVERED')];
  assert.ok(httpsCaught.every(Boolean),'https mode mutant caught (proxy used -> push fails; keys; values): '+JSON.stringify(httpsCaught));
  const partial=mutant("GIT_TERMINAL_PROMPT:'0',","GIT_TERMINAL_PROMPT:'0',...Object.fromEntries(Object.entries(process.env).filter(([k])=>k==='GIT_CONFIG_COUNT'||k==='GIT_CONFIG_KEY_0'||k==='GIT_CONFIG_VALUE_0')),");
  const p=await scenario({mode:'file',gitVars:true,root:partial});
  assert.ok(p.badKeys.length>0&&p.injStr.length>0,'a mutant leaking only GIT_CONFIG_COUNT/KEY_0/VALUE_0 is caught (keys + values in git environ)');
  if(process.env.CX_EVIDENCE)console.error('S42ENV_MUTANTS '+JSON.stringify({inheritFile:fileCaught,inheritHttps:httpsCaught,partialConfig:[p.badKeys.length,p.injStr.length,p.marker.length>0]}));
});
