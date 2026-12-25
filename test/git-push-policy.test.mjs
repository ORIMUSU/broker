// Branch-scoped git.push policy (src/actuators/git-ref-policy.mjs, src/actuators/git-push.mjs, src/actuate.mjs): opt-in logged_refs
// may skip the owner card ONLY for a non-protected, fast-forward push under a pre-approving delegation from a Guard-host caller (or, for git.push only, a uid listed in the Broker's logged_push_uids, such as the MCP shell), and
// such a push always leaves a tamper-evident git-push-logged line in the HMAC-chained actuator journal. Default (no logged_refs):
// every push takes the owner card, exactly as before. Hard-protected refs (main, master, release/*, tags/*) can never be logged.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import * as A from '../src/actuators/git-push.mjs';
import {parseRefPolicy,loggedRefMatch,isProtectedRef,refNameOk,HARD_PROTECTED} from '../src/actuators/git-ref-policy.mjs';
import {createActuatorEngine,LOGGED_OPS} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {startMock,brokerDir,startBroker} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gpp-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const ENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,...a)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...a],{env:ENV,encoding:'utf8'});if(r.status!==0)throw Error('git '+a[0]+' '+r.stderr);return r.stdout.trim();};
const FEATURE='refs/heads/feature/docs',MAIN='refs/heads/main',REL='refs/heads/release/v1',OTHER='refs/heads/topic';
const DECOY='DECOY-CONTENT-MARKER-'+'A'.repeat(36); // Wave 2: content marker only; a credential-shaped value in push content is now refused by outbound DLP (see test/wave2-adoption.test.mjs)
function repo(){const d=mkdtempSync(join(base,'r-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:ENV});g(bare,'config','receive.denyNonFastForwards','true');
  const blob=spawnSync('/usr/bin/git',['--git-dir='+bare,'hash-object','-w','--stdin'],{env:ENV,input:'x\n',encoding:'utf8'}).stdout.trim();
  const tree=spawnSync('/usr/bin/git',['--git-dir='+bare,'mktree'],{env:ENV,input:`100644 blob ${blob}\tREADME\n`,encoding:'utf8'}).stdout.trim();
  const first=g(bare,'commit-tree',tree,'-m','initial');for(const r of [FEATURE,MAIN,REL,OTHER])g(bare,'update-ref',r,first);
  return {d,bare,first,cfg:{bare,work:join(d,'broker-work.git'),refs:[FEATURE,MAIN,REL,OTHER],test_only:true}};}
const count=(bare,ref,first)=>Number(g(bare,'rev-list','--count',ref))-Number(g(bare,'rev-list','--count',first));
const HOST=2000,AGENT=1000;
function engine(cfg,{approval='pre',pat='git:refs/heads/*',failLog=false,act=A}={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:'git.push',target:{kind:'git_ref',id_pattern:pat},conditions:[{fact:'chars',cmp:'le',value:1000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval};
  const hmac=(raw,dm)=>{if(failLog&&raw.includes('"type":"git-push-logged"'))throw Object.assign(Error('ACTUATOR_JOURNAL_WRITE_FAILED'),{code:'ACTUATOR_JOURNAL_WRITE_FAILED'});
    return createHmac('sha256',key).update(dm+'\0'+raw).digest('hex');};
  const mk=()=>createActuatorEngine({actuators:new Map([['git.push',act]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac,
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([AGENT])]]),approvalMode:'test',guardHostUids:[HOST],guardUidEnabled:true,selfUid:4242,
    verifier:async()=>false});
  const e=mk();
  const ask=(args,uid=HOST)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push',delegation_sha:delegationSha(d),args},{uid});
  const lines=()=>{try{return readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));}catch{return [];}};
  return {e,ask,lines,file,dsha:delegationSha(d),raw:()=>{try{return readFileSync(file,'utf8');}catch{return '';}},reopen:mk};
}
const args=(ref,text='docs update '+randomBytes(4).toString('hex'))=>({ref,path:'notes/a.txt',content:text});

test('policy parser: default is empty (fail closed); feature/* and exact refs below refs/heads/ are accepted',()=>{
  assert.deepEqual(parseRefPolicy({}),{ok:true,logged:[],protected:[]});
  assert.deepEqual(parseRefPolicy({logged_refs:[],protected_refs:[]}),{ok:true,logged:[],protected:[]});
  const p=parseRefPolicy({logged_refs:['refs/heads/feature/*','refs/heads/bot/sync'],protected_refs:['refs/heads/staging']});assert.equal(p.ok,true);assert.equal(p.logged.length,2);
  assert.deepEqual([...HARD_PROTECTED],['refs/heads/main','refs/heads/master','refs/heads/release/*','refs/tags/*']);
  assert.deepEqual([...LOGGED_OPS].sort(),['git.push','git.push_commits','slack.post'],'only the two git push kinds and slack.post (logged_channels) may take the logged path');
});
test('hard-protected refs, wildcards that cover them and case variants are refused at config validation: PROTECTED_REF_IN_LOGGED_REFS',()=>{
  const bad=['refs/heads/main','refs/heads/master','refs/heads/release/*','refs/heads/release/v1','refs/heads/release','refs/tags/*','refs/tags/v1','refs/heads/*','refs/*','*',
    'refs/heads/MAIN','refs/heads/Main','REFS/HEADS/main','refs/heads/MASTER','refs/heads/Release/v1','REFS/TAGS/v1','refs/heads/ma*','refs/heads/m*','refs/heads/rel*','refs/heads/release/v1/*'];
  for(const l of bad){const r=parseRefPolicy({logged_refs:['refs/heads/feature/*',l]});assert.deepEqual([r.ok,r.code,r.index],[false,'PROTECTED_REF_IN_LOGGED_REFS',1],l);}
  for(const [l,p] of [['refs/heads/feature/*','refs/heads/feature/frozen'],['refs/heads/feature/x','refs/heads/feature/*'],['refs/heads/ops','refs/heads/OPS'],['refs/heads/feature/*','refs/heads/*']]){
    const r=parseRefPolicy({logged_refs:[l],protected_refs:[p]});assert.equal(r.code,'PROTECTED_REF_IN_LOGGED_REFS',l+' vs '+p);}
});
test('malformed entries and anti-bypass shapes are refused at config validation: GIT_REF_POLICY_BAD',()=>{
  const bad=['refs/heads/feature/../main','refs/heads//x','refs/heads/x/','refs/heads/x.lock','refs/heads/x@{1}','refs/heads/a\\b','refs/heads/a b','refs/heads/a\tb','refs/heads/a\u0000b','refs/heads/a\u007fb',
    'refs/heads/.hidden','refs/heads/x.','refs/remotes/origin/x','refs/notes/x','heads/x','refs/heads/fe*ture','refs/heads/f?','refs/heads/[ab]','+refs/heads/x','refs/heads/x:refs/heads/main','refs/heads/\u00e9',7,null,{}];
  for(const l of bad){const r=parseRefPolicy({logged_refs:[l]});assert.equal(r.ok,false,JSON.stringify(l));assert.ok(['GIT_REF_POLICY_BAD','PROTECTED_REF_IN_LOGGED_REFS'].includes(r.code),JSON.stringify(l));}
  for(const c of [{logged_refs:'refs/heads/x'},{logged_refs:{}},{protected_refs:'x'},{protected_refs:['refs/heads/..']},{logged_refs:Array(65).fill('refs/heads/x')}])assert.equal(parseRefPolicy(c).code,'GIT_REF_POLICY_BAD',JSON.stringify(c).slice(0,60));
});
test('run-time match: exact-case logged match only; traversal, empty components, control characters, force form never match; protected wins over logged',()=>{
  const p=parseRefPolicy({logged_refs:['refs/heads/feature/*']});
  assert.deepEqual(loggedRefMatch('refs/heads/feature/a',p),{ok:true,pattern:'refs/heads/feature/*'});
  assert.equal(loggedRefMatch('refs/heads/feature/a/b',p).ok,true);
  for(const r of ['refs/heads/Feature/a','refs/heads/feature','refs/heads/feature/','refs/heads/feature/../main','refs/heads/feature//a','refs/heads/feature/a.lock','refs/heads/feature/a\u0001',
    '+refs/heads/feature/a','refs/heads/feature/a:refs/heads/main','refs/heads/main','refs/tags/v1',' refs/heads/feature/a',null])assert.equal(loggedRefMatch(r,p).ok,false,String(r));
  // precedence: a protected entry wins at run time even if a policy object were built around the validator
  const forced={...p,protected:[{prefix:'refs/heads/feature/frozen/'}]};
  assert.deepEqual(loggedRefMatch('refs/heads/feature/frozen/x',forced),{ok:false,code:'REF_PROTECTED'});
  assert.deepEqual(loggedRefMatch('refs/heads/FEATURE/FROZEN/x',{...forced,logged:[{prefix:'refs/heads/FEATURE/'}]}),{ok:false,code:'REF_PROTECTED'},'case variant of a protected ref');
  for(const r of ['refs/heads/main','refs/heads/MAIN','refs/heads/master','refs/heads/release/x','refs/tags/v1','refs/heads/../x'])assert.equal(isProtectedRef(r,p),true,r);
  assert.equal(isProtectedRef('refs/heads/feature/a',p),false);assert.equal(refNameOk('refs/heads/a..b'),false);
  assert.deepEqual(loggedRefMatch('refs/heads/feature/a',parseRefPolicy({})),{ok:false,code:'NOT_LOGGED'},'default: nothing is logged');
});
test('default (no logged_refs): a pre-approving delegation from a Guard-host caller still gets the owner card (UNRESOLVED CARD_PENDING); nothing is pushed',async()=>{
  const R=repo();const E=engine(R.cfg);
  for(const ref of [FEATURE,OTHER,MAIN]){const r=await E.ask(args(ref));assert.deepEqual([r.verdict,r.outcome,r.reason],['UNRESOLVED','NOT_EXECUTED','CARD_PENDING'],ref+' '+JSON.stringify(r));}
  for(const ref of [FEATURE,OTHER,MAIN])assert.equal(count(R.bare,ref,R.first),0);
  assert.equal(E.lines().filter((l)=>l.type==='git-push-logged').length,0);assert.equal(E.lines().filter((l)=>l.type==='card').length,3);
});
test('logged_refs feature/* + pre delegation + Guard-host caller + fast-forward: runs without a card and writes git-push-logged (ref, commit, path, digest; no content, no secret) on the HMAC chain',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];const E=engine(R.cfg);
  const a=args(FEATURE,'release notes '+DECOY);const r=await E.ask(a);
  assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));assert.equal(count(R.bare,FEATURE,R.first),1);
  const tip=g(R.bare,'rev-parse',FEATURE);assert.equal(g(R.bare,'rev-parse',tip+'^'),R.first,'one commit on top of the old tip (fast-forward)');
  const L=E.lines();assert.equal(L.filter((l)=>l.type==='card').length,0,'no owner card');
  const intent=L.find((l)=>l.type==='git-push-logged'&&l.phase==='intent'),result=L.find((l)=>l.type==='git-push-logged'&&l.phase==='result'),begin=L.find((l)=>l.type==='begin');
  assert.ok(intent&&result&&begin);assert.ok(intent.seq<begin.seq,'audit line is written BEFORE the begin line');
  assert.deepEqual([intent.ref,intent.commit,intent.path,intent.op_kind,intent.pattern],[FEATURE,R.first,'notes/a.txt','git.push','refs/heads/feature/*']);
  assert.match(intent.digest,/^[0-9a-f]{64}$/);assert.match(intent.content_sha256,/^[0-9a-f]{64}$/);assert.equal(intent.request_id,r.request_id);
  assert.deepEqual([result.commit,result.base_commit,result.outcome,result.digest],[tip,R.first,'DELIVERED',intent.digest]);
  for(const l of L)assert.match(l.mac,/^[0-9a-f]{64}$/);
  for(const k of ['content','body','text','preview'])assert.ok(!(k in intent)&&!(k in result),k);
  assert.ok(!E.raw().includes(DECOY)&&!E.raw().includes('release notes'),'no content and no secret in the journal');
  assert.equal(E.reopen().ok(),true,'the chain (and its tail anchor) still verifies after the logged lines');
  assert.equal(E.reopen().ok(),true,'reopened twice: still fine');
});
test('tampered or deleted logged line: the HMAC chain refuses to open, so a rewritten or hidden logged push is detected',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];
  for(const how of ['rewrite','delete']){const E=engine(R.cfg);assert.equal((await E.ask(args(FEATURE))).outcome,'DELIVERED');
    const lines=E.raw().split('\n').filter(Boolean);const i=lines.findIndex((l)=>l.includes('"type":"git-push-logged"'));assert.ok(i>=0);
    if(how==='rewrite')lines[i]=lines[i].replace('"path":"notes/a.txt"','"path":"notes/b.txt"');else lines.splice(i,1);
    writeFileSync(E.file,lines.join('\n')+'\n',{mode:0o600});
    const again=E.reopen();assert.equal(again.ok(),false,how);assert.match(again.code(),/^ACTUATOR_JOURNAL_/,how);
    const r=await again.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push',delegation_sha:E.dsha,args:args(FEATURE)},{uid:HOST});
    assert.equal(r.verdict,'DENIED',how+': a broken journal admits nothing');}
});
test('protected refs are never logged: main / release are in refs but not in logged_refs -> owner card; protected_refs carve-out overlaps -> refused at validation; nothing pushed',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];const E=engine(R.cfg);
  for(const ref of [MAIN,REL,OTHER]){const r=await E.ask(args(ref));assert.deepEqual([r.verdict,r.reason],['UNRESOLVED','CARD_PENDING'],ref);assert.equal(count(R.bare,ref,R.first),0);}
  for(const bad of [['refs/heads/main'],['refs/heads/*'],['refs/heads/MAIN'],['refs/heads/release/*'],['refs/tags/*'],['*']]){
    const R2=repo();R2.cfg.logged_refs=bad;const E2=engine(R2.cfg);
    for(const ref of [MAIN,FEATURE]){const r=await E2.ask(args(ref));assert.deepEqual([r.verdict,r.reason,r.code],['UNRESOLVED','TARGET_UNRESOLVED','PROTECTED_REF_IN_LOGGED_REFS'],bad+' '+ref);}
    for(const ref of [MAIN,FEATURE,REL])assert.equal(count(R2.bare,ref,R2.first),0);
    assert.deepEqual(A.policy.checkConfig({config:R2.cfg}),{ok:false,code:'PROTECTED_REF_IN_LOGGED_REFS'});}
  const R3=repo();R3.cfg.logged_refs=['refs/heads/feature/*'];R3.cfg.protected_refs=['refs/heads/feature/docs'];const E3=engine(R3.cfg);
  const r3=await E3.ask(args(FEATURE));assert.equal(r3.code,'PROTECTED_REF_IN_LOGGED_REFS');assert.equal(count(R3.bare,FEATURE,R3.first),0);
  assert.deepEqual(A.policy.checkConfig({config:{...R3.cfg,logged_refs:['refs/heads/x/../y']}}),{ok:false,code:'GIT_REF_POLICY_BAD'});
  assert.deepEqual(A.policy.checkConfig({config:R.cfg}),{ok:true});assert.deepEqual(A.policy.checkConfig({config:null}),{ok:true},'no config: nothing to check');
});
test('every other condition is required: card delegation, non-host caller, force flag, "+" refspec, unconfigured ref -> no logged push',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];
  {const E=engine(R.cfg,{approval:'card'});const r=await E.ask(args(FEATURE));assert.deepEqual([r.verdict,r.reason],['UNRESOLVED','CARD_PENDING'],'card delegation keeps the card');}
  {const E=engine(R.cfg);const r=await E.ask(args(FEATURE),AGENT);assert.deepEqual([r.verdict,r.reason],['DENIED','IFC_PROOF_REQUIRED'],'an agent uid without a signed statement is refused');}
  {const E=engine(R.cfg);for(const f of [true,1,'yes','--force']){const r=await E.ask({...args(FEATURE),force:f});assert.deepEqual([r.verdict,r.code],['UNRESOLVED','GIT_FORCE_REFUSED'],String(f)+' '+JSON.stringify(r));}
   for(const f of [true,'+'])assert.equal((await A.resolveTarget({args:{...args(f==='+'?'+'+FEATURE:FEATURE),...(f===true?{force:true}:{})}},{config:R.cfg})).code,'GIT_FORCE_REFUSED');
   {const r=await E.ask(args('+'+FEATURE));assert.notEqual(r.verdict,'ADMITTED');}
   assert.equal((await E.ask(args('refs/heads/feature/unlisted'))).code,'GIT_UNKNOWN_REF','logged_refs does not widen the configured refs');
   assert.equal(E.lines().filter((l)=>l.type==='git-push-logged').length,0);}
  assert.equal(count(R.bare,FEATURE,R.first),0);
});
test('non-fast-forward is never possible: the tip moved after resolve -> NOT_SENT TARGET_CHANGED (logged path too), the ref untouched',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];
  const plan=(await A.resolveTarget({args:args(FEATURE)},{config:R.cfg})).plan;assert.equal(A.policy.loggedPush(plan,{config:R.cfg}).ok,true);
  const other=(await A.resolveTarget({args:args(FEATURE,'someone else')},{config:R.cfg})).plan;assert.equal((await A.execute(other,'a'.repeat(32),{config:R.cfg})).outcome,'DELIVERED');
  const before=g(R.bare,'rev-parse',FEATURE);const x=await A.execute(plan,'b'.repeat(32),{config:R.cfg});
  assert.deepEqual([x.outcome,x.code],['NOT_SENT','TARGET_CHANGED']);assert.equal(g(R.bare,'rev-parse',FEATURE),before);
  assert.equal(A.policy.loggedPush({...plan,bind:{...plan.bind,old_sha:'zz'}},{config:R.cfg}).code,'GIT_PLAN_BAD');
  assert.equal(A.policy.loggedPush({...plan,target_id:'git:'+MAIN},{config:R.cfg}).code,'GIT_PLAN_BAD');
  assert.equal(A.policy.loggedPush({...plan,bind:{...plan.bind,ref:MAIN},target_id:'git:'+MAIN},{config:R.cfg}).code,'REF_PROTECTED');
});
test('audit write fails -> the logged push is refused (fail closed): DENIED, nothing pushed, no begin line',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];const E=engine(R.cfg,{failLog:true});
  const r=await E.ask(args(FEATURE));assert.deepEqual([r.verdict,r.outcome],['DENIED','NOT_EXECUTED'],JSON.stringify(r));assert.ok(r.reasons.includes('GIT_PUSH_LOG_FAILED'));
  assert.equal(count(R.bare,FEATURE,R.first),0);assert.equal(E.lines().filter((l)=>l.type==='begin').length,0);
});
test('policy changed between the decision and the send (logged_refs removed) -> no send (GIT_PUSH_LOGGED_CHANGED)',async()=>{
  const R=repo();R.cfg.logged_refs=['refs/heads/feature/*'];let n=0;
  const act={...A,policy:{...A.policy,loggedPush:(p,c)=>{n++;return n>1?{ok:false,code:'NOT_LOGGED'}:A.policy.loggedPush(p,c);}}};
  const E=engine(R.cfg,{act});const r=await E.ask(args(FEATURE));
  assert.deepEqual([r.verdict,r.reason],['DENIED','GIT_PUSH_LOGGED_CHANGED'],JSON.stringify(r));assert.equal(count(R.bare,FEATURE,R.first),0);
});
test('the Broker refuses to start on a git.push policy that logs a hard-protected ref (PROTECTED_REF_IN_LOGGED_REFS, exit 2); a valid policy starts',async()=>{
  const m=await startMock(base);kids.push(m.stop);
  async function boot(policy){const R=repo();const d=brokerDir(base,{port:m.port});const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[process.getuid()]},actuators:{'discord.post':{},'git.push':{...R.cfg,...policy}}});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),'[]',{mode:0o600});
    const r=mkdtempSync(join(base,'s-'));chmodSync(r,0o700);return {d,sock:join(r,'b.sock'),ready:join(r,'b.ready')};}
  for(const p of [{logged_refs:['refs/heads/main']},{logged_refs:['refs/heads/*']},{logged_refs:['refs/tags/v1']},{logged_refs:['refs/heads/feature/*'],protected_refs:['refs/heads/feature/x']}]){
    const {d,sock,ready}=await boot(p);await assert.rejects(()=>startBroker(base,d,sock,ready),(e)=>/git\.push PROTECTED_REF_IN_LOGGED_REFS/.test(e.message)&&e.code===2,JSON.stringify(p));}
  {const {d,sock,ready}=await boot({logged_refs:['refs/heads/x/../y']});await assert.rejects(()=>startBroker(base,d,sock,ready),(e)=>/git\.push GIT_REF_POLICY_BAD/.test(e.message)&&e.code===2);}
  const {d,sock,ready}=await boot({logged_refs:['refs/heads/feature/*'],protected_refs:['refs/heads/staging']});
  const b=await startBroker(base,d,sock,ready);kids.push(()=>b.child.kill('SIGKILL'));b.child.kill('SIGTERM');await b.exited;
});
test('policy entries: an empty string in logged_refs or protected_refs is GIT_REF_POLICY_BAD (never a TypeError); refs/heads/HEAD in any case is never logged',()=>{
  for(const [c,field] of [[{logged_refs:['']},'logged_refs'],[{protected_refs:['']},'protected_refs'],[{logged_refs:['refs/heads/feature/*'],protected_refs:['']},'protected_refs'],
    [{logged_refs:['refs/heads/feature/*','']},'logged_refs']]){
    let r;assert.doesNotThrow(()=>{r=parseRefPolicy(c);},JSON.stringify(c));
    assert.equal(r.ok,false,JSON.stringify(c));assert.equal(r.code,'GIT_REF_POLICY_BAD',JSON.stringify(c));assert.equal(r.field,field,JSON.stringify(c));}
  for(const ref of ['refs/heads/HEAD','refs/heads/head','REFS/HEADS/Head','refs/heads/hEaD']){
    const r=parseRefPolicy({logged_refs:[ref]});assert.equal(r.ok,false,ref);assert.equal(r.code,'PROTECTED_REF_IN_LOGGED_REFS',ref);}
  assert.equal(isProtectedRef('refs/heads/HEAD',{protected:[]}),true,'a push to refs/heads/HEAD is always protected');
  assert.equal(isProtectedRef('refs/heads/Head',{protected:[]}),true);
  const ok=parseRefPolicy({logged_refs:['refs/heads/feature/*']});assert.equal(ok.ok,true);
  assert.equal(loggedRefMatch('refs/heads/HEAD',ok).ok,false);assert.equal(loggedRefMatch('refs/heads/feature/x',ok).ok,true);
});
