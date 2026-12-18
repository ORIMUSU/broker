// git.push_commits in https mode against a LOOPBACK git smart-HTTP server only (test/helpers/git-https-fake.mjs: git-http-backend behind
// node:https on 127.0.0.1, a throwaway self-signed certificate in this test's temp dir, Basic auth checked against a throwaway canary
// token). Never github.com, never an external host. The token goes from its 0600 file to git only through the Guard credential helper
// on an inherited file descriptor: never in the remote URL, argv, the environment, git config, the card, the journal or an answer.
// Checked: a multi-commit, multi-file push (dotfiles included) to a new feature branch and then a fast-forward on it, each only with the
// owner-signed card that binds the new tip, read back over https; a force push, a "+" ref, a protected or unlisted ref and a tag are
// refused before any request; a protected path is shown on the card and nothing is pushed without the owner's signature; a non
// fast-forward is refused with no push.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,existsSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import * as A from '../src/actuators/git-push-commits.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import {guardStatement,proofFields,fakeSign,verifier} from './conformance/harness.mjs';
import {agentClone} from './actuator-fixtures/git.push_commits.mjs';
import {hitsIn} from './helpers/leakfind.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gph-'));chmodSync(base,0o700);const fakes=[];
test.after(async()=>{for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const K='git.push_commits',MAIN='refs/heads/main',REPO='own/repo.git',HOST=2000,AGENT=1000;const DET={L:16,N:3};
const cert=makeCert(join(base,'cert'));
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]);return r.stdout.trim();};
const tipOf=(bare,ref)=>{try{return g(bare,['rev-parse','--verify','--quiet',ref]);}catch{return null;}};
const walk=(x)=>existsSync(x)?readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]):[];
async function remote(extra={}){const d=mkdtempSync(join(base,'rm-'));chmodSync(d,0o700);const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});
  const bare=join(root,REPO);spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:GENV});g(bare,['config','receive.denyNonFastForwards','true']);g(bare,['config','http.receivepack','true']);
  const blob=g(bare,['hash-object','-w','--stdin'],'x\n');const tree=g(bare,['mktree'],'100644 blob '+blob+'\tREADME\n');
  const first=g(bare,['commit-tree',tree,'-m','initial']);g(bare,['update-ref',MAIN,first]);
  const token='tkcanary'+randomBytes(20).toString('hex');const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token});fakes.push(fake);
  const cfg={remote:'https://'+fake.host+'/'+REPO,allow_host:fake.host,allow_repo:REPO,token_path:tf,work:join(d,'broker-work.git'),refs:[MAIN],
    ref_patterns:['refs/heads/feature/*'],test_only:true,test_ca_file:cert.caFile,...extra};
  const agent=agentClone(bare,join(d,'agent'));
  return {d,root,bare,first,token,tf,fake,cfg,agent};}
function change(R,ref,commits,{onto,create}={}){R.agent.fetch();const tip=onto===undefined?(R.agent.tip(ref)??R.agent.tip(MAIN)):onto;let sha=null;
  commits.forEach((files,i)=>{sha=R.agent.commit(files,'change '+i+' '+randomBytes(3).toString('hex'),{onto:i===0?tip:undefined});});
  return {ref,new_sha:sha,bundle:R.agent.bundle(sha,tip),...(create?{create:true}:{})};}
function engine(cfg){const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:K,target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:100000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([[K,A]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([AGENT])]]),approvalMode:'test',guardHostUids:[HOST],guardUidEnabled:true,selfUid:4242,verifier});
  const ask=(args,proof)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:K,delegation_sha:delegationSha(d),args,...(proof?{proof}:{})},{uid:AGENT});
  return {ask,journal:()=>{try{return readFileSync(file,'utf8');}catch{return '';}}};}
async function sign(cfg,args){const rt=await A.resolveTarget({request_id:'card',op_kind:K,agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true,JSON.stringify(rt));
  const st=guardStatement(rt.plan.target_id,rt.plan.body.content,undefined,undefined,{...proofFields(declaredBind(rt.plan)),op_kind:K});return {statement:st,proof:{statement:st,sig:fakeSign(st)},plan:rt.plan};}
const leaks=(R,what,s)=>assert.deepEqual(hitsIn(String(s),[R.token],DET),[],what+' carries the token');

test('https: a new feature branch with several commits and files, then a fast-forward on it, each only with the signed card; read back; no token anywhere',async()=>{
  const R=await remote();const E=engine(R.cfg);const FEAT='refs/heads/feature/https-docs';
  const a=change(R,FEAT,[{'docs/guide.md':'# Guide\n','.github/ci.yml':'on: push\n'},{'src/app.js':'export const v=1;\n','.env.example':'MODE=dev\n'}],{onto:R.first,create:true});
  const c1=(await sign(R.cfg,a));assert.ok(c1.plan.body.content.includes('Push 2 commits to '+FEAT+' (new branch)'));assert.equal(c1.plan.bind.remote,R.cfg.remote);
  for(const p of ['A .github/ci.yml','A .env.example','A docs/guide.md','A src/app.js'])assert.ok(c1.plan.body.content.includes(p),p);
  const s0=await R.fake.stats();const no=await E.ask(a);assert.deepEqual([no.verdict,no.reason],['DENIED','IFC_PROOF_REQUIRED']);assert.equal((await R.fake.stats()).pushes,s0.pushes,'nothing pushed without the card');
  const r=await E.ask(a,c1.proof);assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.equal(tipOf(R.bare,FEAT),a.new_sha);assert.equal(g(R.bare,['show',FEAT+':.env.example']),'MODE=dev');
  const b=change(R,FEAT,[{'docs/guide.md':'# Guide\n\nMore.\n','docs/.order':'guide\n'}]);const c2=(await sign(R.cfg,b));
  assert.ok(c2.plan.body.content.includes('(fast-forward)'));const r2=await E.ask(b,c2.proof);assert.deepEqual([r2.outcome,r2.verify],['DELIVERED','MATCH']);
  assert.equal(tipOf(R.bare,FEAT),b.new_sha);
  const s=await R.fake.stats();assert.equal(s.pushes-s0.pushes,2,'exactly two authorized pushes');assert.equal(s.authBad,0);assert.ok(s.authOk>0);
  const again=await E.ask(b,c2.proof);assert.notEqual(again.outcome,'DELIVERED','a signed card is used once');assert.equal((await R.fake.stats()).pushes,s.pushes);
  for(const [what,x] of [['answers',JSON.stringify([no,r,r2,again])],['cards',c1.statement+c2.statement],['journal',E.journal()],['remote url',R.cfg.remote]])leaks(R,what,x);
  for(const f of walk(R.cfg.work))leaks(R,'work repo file '+f.slice(R.d.length),readFileSync(f,'latin1'));
  assert.ok(!/@|password|token/i.test(g(R.cfg.work,['config','--list','--local'])),'no credential in the work repo config');
});

test('https refusals: force, a "+" ref, a protected or unlisted ref, a tag, a protected ref as a create pattern: 0 requests; a protected path needs the card; a non fast-forward pushes nothing',async()=>{
  const R=await remote();const rt=(args,cfg=R.cfg)=>A.resolveTarget({request_id:'x',op_kind:K,agent:'agent:a1',args},{config:cfg});
  const a=change(R,'refs/heads/feature/x',[{'a.txt':'a\n'}],{onto:R.first,create:true});const n0=(await R.fake.stats()).requests;
  for(const [args,code,cfg] of [[{...a,force:true},'GIT_FORCE_REFUSED'],[{...a,ref:'+refs/heads/feature/x'},'GIT_FORCE_REFUSED'],[{...a,ref:'refs/heads/release/1'},'GIT_UNKNOWN_REF'],
    [{...a,ref:'refs/tags/v1'},'GIT_UNKNOWN_REF'],[{...a,ref:'refs/heads/other'},'GIT_UNKNOWN_REF'],[{...a,extra:1},'GIT_ARGS_BAD'],
    [a,'GIT_REF_PATTERN_PROTECTED',{...R.cfg,ref_patterns:['refs/heads/main']}],[a,'GIT_REF_PATTERN_PROTECTED',{...R.cfg,ref_patterns:['refs/heads/release/*']}],
    [a,'GIT_TOKEN_IN_URL',{...R.cfg,remote:'https://x:'+R.token+'@'+R.fake.host+'/'+REPO}],[a,'GIT_PROTOCOL_REFUSED',{...R.cfg,remote:'http://'+R.fake.host+'/'+REPO}]])
    assert.equal((await rt(args,cfg)).code,code,code+' '+JSON.stringify(Object.keys(args)));
  assert.equal((await R.fake.stats()).requests,n0,'0 https requests for every refusal above');
  // a protected path is listed on the card and goes nowhere without the owner's signature
  const E=engine(R.cfg);const p=change(R,'refs/heads/feature/wf',[{'.github/workflows/ci.yml':'on: push\n'}],{onto:R.first,create:true});const c=(await sign(R.cfg,p));
  assert.equal(c.plan.facts.protected_paths,1);assert.ok(c.plan.body.content.includes('protected paths touched: .github/workflows/ci.yml'));
  const s0=(await R.fake.stats()).pushes;const no=await E.ask(p);assert.equal(no.verdict,'DENIED');assert.equal((await R.fake.stats()).pushes,s0);assert.equal(tipOf(R.bare,'refs/heads/feature/wf'),null);
  // main moved on the remote: a request built on the old tip is not a fast-forward and pushes nothing
  const m=change(R,MAIN,[{'m.txt':'1\n'}]);const cm=(await sign(R.cfg,m));assert.equal((await E.ask(m,cm.proof)).outcome,'DELIVERED');
  const stale=change(R,MAIN,[{'n.txt':'2\n'}],{onto:R.first});const s1=(await R.fake.stats()).pushes;
  assert.equal((await rt(stale)).code,'GIT_NOT_FAST_FORWARD');assert.equal((await R.fake.stats()).pushes,s1,'no push for a non fast-forward');
  leaks(R,'journal',E.journal());
});
