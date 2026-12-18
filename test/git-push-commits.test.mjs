// git.push_commits (src/actuators/git-push-commits.mjs) end to end against real local bare repositories: an agent-side clone makes
// commits (several files, several commits, dotfiles such as .github/ci.yml), hands them over as a git bundle, and the common layer
// (src/actuate.mjs) pushes them only with an owner-signed statement that binds the new tip, or on the logged path for an opted-in ref.
// Every refusal is checked to have pushed nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import * as A from '../src/actuators/git-push-commits.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import {guardStatement,proofFields,fakeSign,verifier} from './conformance/harness.mjs';
import {git,agentClone} from './actuator-fixtures/git.push_commits.mjs';
import {createToolTable,computeListSha256} from '../src/mcp/tool-table.mjs';
import {validateArgs} from '../src/mcp/validate.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gpc-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const K='git.push_commits',MAIN='refs/heads/main',FEATURE='refs/heads/feature/docs';
const HOST=2000,AGENT=1000;
const g=(dir,...a)=>git(['--git-dir='+dir,...a]);
const tipOf=(bare,ref)=>{try{return g(bare,'rev-parse','--verify','--quiet',ref);}catch{return null;}};
function repo(extra={}){const d=mkdtempSync(join(base,'r-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  git(['init','-q','--bare',bare]);g(bare,'config','receive.denyNonFastForwards','true');
  const blob=git(['--git-dir='+bare,'hash-object','-w','--stdin'],{input:'x\n'});const tree=git(['--git-dir='+bare,'mktree'],{input:'100644 blob '+blob+'\tREADME\n'});
  const first=g(bare,'commit-tree',tree,'-m','initial');for(const r of [MAIN,FEATURE])g(bare,'update-ref',r,first);
  const agent=agentClone(bare,join(d,'agent'));
  return {d,bare,first,agent,cfg:{bare,work:join(d,'broker-work.git'),refs:[MAIN,FEATURE],test_only:true,...extra}};}
/** commits on top of the remote tip of ref (or onto), as one bundle: args for git_push_commits */
function change(R,ref,commits,{onto,create}={}){R.agent.fetch();const tip=onto===undefined?R.agent.tip(ref):onto;let sha=null;
  commits.forEach((files,i)=>{sha=R.agent.commit(files,'change '+i+' '+randomBytes(3).toString('hex'),{onto:i===0?tip:undefined});});
  return {ref,new_sha:sha,bundle:R.agent.bundle(sha,tip),...(create?{create:true}:{})};}
function engine(cfg,{approval='pre',failLog=false}={}){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:K,target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:100000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval};
  const hmac=(raw,dm)=>{if(failLog&&raw.includes('"type":"git-push-logged"'))throw Object.assign(Error('ACTUATOR_JOURNAL_WRITE_FAILED'),{code:'ACTUATOR_JOURNAL_WRITE_FAILED'});
    return createHmac('sha256',key).update(dm+'\0'+raw).digest('hex');};
  const e=createActuatorEngine({actuators:new Map([[K,A]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac,
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([AGENT])]]),approvalMode:'test',guardHostUids:[HOST],guardUidEnabled:true,selfUid:4242,verifier});
  const ask=(args,{uid=AGENT,proof}={})=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:K,delegation_sha:delegationSha(d),args,...(proof?{proof}:{})},{uid});
  const lines=()=>{try{return readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l));}catch{return [];}};
  return {e,ask,lines};
}
/** what the owner signs on the card for args: the Broker's card text, the bind and the operation kind */
async function sign(cfg,args){const rt=await A.resolveTarget({request_id:'card',op_kind:K,agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true,JSON.stringify(rt));
  const st=guardStatement(rt.plan.target_id,rt.plan.body.content,undefined,undefined,{...proofFields(declaredBind(rt.plan)),op_kind:K});return {proof:{statement:st,sig:fakeSign(st)},plan:rt.plan};}

test('several commits and files, dotfiles included, are pushed after the owner signs the card that lists them; nothing without it',async()=>{
  const R=repo();const E=engine(R.cfg);
  const a=change(R,MAIN,[{'src/a.js':'export const a=1;\n','README':'x\nmore\n'},{'.github/ci.yml':'on: push\njobs: {}\n','docs/.hidden':'h\n'},{'src/b/c.txt':'deep\n'}]);
  const {proof,plan}=(await sign(R.cfg,a));
  for(const s of ['Push 3 commits to refs/heads/main (fast-forward)','new_sha: '+a.new_sha,'files: 5 changed','A .github/ci.yml','A docs/.hidden','M README','added lines:','on: push'])
    assert.ok(plan.body.content.includes(s),s);
  assert.deepEqual([plan.facts.commits,plan.facts.files,plan.facts.new_branch,plan.bind.old_sha,plan.bind.new_sha],[3,5,0,R.first,a.new_sha]);
  const no=await E.ask(a);assert.deepEqual([no.verdict,no.reason],['DENIED','IFC_PROOF_REQUIRED']);assert.equal(tipOf(R.bare,MAIN),R.first);
  const r=await E.ask(a,{proof});assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.equal(tipOf(R.bare,MAIN),a.new_sha);assert.equal(g(R.bare,'rev-list','--count',R.first+'..'+MAIN),'3');
  assert.equal(g(R.bare,'show',MAIN+':.github/ci.yml'),'on: push\njobs: {}');assert.equal(g(R.bare,'show',MAIN+':src/b/c.txt'),'deep');
  const again=await E.ask(a,{proof});assert.equal(again.verdict,'DENIED','a signed statement is used once');
  assert.ok(!JSON.stringify(E.lines()).includes(a.bundle.slice(0,64)),'the bundle is not journaled');
});
test('new branch: only for refs matched by ref_patterns, with create:true; existing / missing / protected / tag / HEAD refs are refused',async()=>{
  const R=repo({ref_patterns:['refs/heads/feature/*']});const E=engine(R.cfg);
  const a=change(R,'refs/heads/feature/new',[{'n.txt':'new\n'}],{onto:R.first,create:true});
  const {proof,plan}=(await sign(R.cfg,a));assert.equal(plan.facts.new_branch,1);assert.ok(plan.body.content.includes('(new branch)'));
  const r=await E.ask(a,{proof});assert.equal(r.outcome,'DELIVERED',JSON.stringify(r));assert.equal(tipOf(R.bare,'refs/heads/feature/new'),a.new_sha);
  const rs=(args)=>A.resolveTarget({request_id:'x',op_kind:K,agent:'a',args},{config:R.cfg});
  const b=change(R,MAIN,[{'m.txt':'m\n'}]);
  assert.equal((await rs({...b,ref:'refs/heads/feature/other'})).code,'GIT_REF_MISSING','missing ref without create');
  assert.equal((await rs({...b,ref:FEATURE,create:true})).code,'GIT_REF_EXISTS');
  assert.equal((await rs({...b,ref:'refs/heads/topic',create:true})).code,'GIT_UNKNOWN_REF','not matched by ref_patterns');
  for(const ref of ['refs/heads/HEAD','refs/tags/v1','refs/heads/master','refs/heads/release/v1','refs/heads/feature/../main'])assert.equal((await rs({...b,ref,create:true})).code,'GIT_UNKNOWN_REF',ref);
  {const R2=repo({refs:['refs/heads/main2']});assert.equal((await A.resolveTarget({request_id:'x',op_kind:K,agent:'a',args:{...b,ref:'refs/heads/main2',create:true}},{config:R2.cfg})).code,'GIT_CREATE_REFUSED','an exact ref is pushed, never created');}
  for(const p of ['refs/heads/release/*','refs/heads/*','refs/heads/main','refs/heads/ma*'])assert.equal(A.policy.checkConfig({config:{...R.cfg,ref_patterns:[p]}}).code,'GIT_REF_PATTERN_PROTECTED',p);
  assert.equal(A.policy.checkConfig({config:{...R.cfg,ref_patterns:['refs/heads/feature/*'],protected_refs:['refs/heads/feature/frozen']}}).code,'GIT_REF_PATTERN_PROTECTED');
  assert.equal(A.policy.checkConfig({config:{...R.cfg,refs:['refs/heads/HEAD']}}).code,'GIT_REF_POLICY_BAD');
  assert.equal(A.policy.checkConfig({config:{...R.cfg,protected_paths:['../x']}}).code,'GIT_PATH_POLICY_BAD');
  assert.equal(A.policy.checkConfig({config:R.cfg}).ok,true);
  assert.equal(tipOf(R.bare,MAIN),R.first);assert.equal(tipOf(R.bare,'refs/heads/topic'),null);
});
test('after approval, another new_sha, another bundle or another ref sends nothing (fail closed)',async()=>{
  const R=repo();const E=engine(R.cfg);
  const a=change(R,MAIN,[{'a.txt':'approved\n'}]);const {proof}=(await sign(R.cfg,a));
  const b=change(R,MAIN,[{'a.txt':'swapped\n'}]);
  const r1=await E.ask(b,{proof});assert.deepEqual([r1.verdict,r1.reason],['DENIED','IFC_PROOF_MISMATCH'],'another tip');
  const r2=await E.ask({...a,bundle:b.bundle},{proof});assert.equal(r2.outcome,'NOT_EXECUTED');assert.equal(r2.code,'GIT_BUNDLE_NO_COMMIT','a bundle without the signed tip');
  const r3=await E.ask({...a,ref:FEATURE},{proof});assert.equal(r3.verdict,'DENIED','another ref');
  const r4=await E.ask({...a,bundle:'IyB2MiBnaXQgYnVuZGxlCmdhcmJhZ2U='},{proof});assert.equal(r4.outcome,'NOT_EXECUTED');
  assert.equal(tipOf(R.bare,MAIN),R.first);assert.equal(tipOf(R.bare,FEATURE),R.first);
  // the actuator itself: a plan whose bundle was swapped after resolve does not push
  const {plan}=(await sign(R.cfg,a));const x=await A.execute({...plan,bundle:b.bundle},'k'.repeat(64),{config:R.cfg});assert.deepEqual([x.outcome,x.code],['NOT_SENT','TARGET_CHANGED']);
  assert.equal(tipOf(R.bare,MAIN),R.first);
});
test('force, non-fast-forward and a remote tip that moved (before or after approval) push nothing',async()=>{
  const R=repo();const E=engine(R.cfg);const rs=(args)=>A.resolveTarget({request_id:'x',op_kind:K,agent:'a',args},{config:R.cfg});
  const a=change(R,MAIN,[{'a.txt':'a\n'}]);
  assert.equal((await rs({...a,force:true})).code,'GIT_FORCE_REFUSED');assert.equal((await rs({...a,ref:'+'+MAIN})).code,'GIT_FORCE_REFUSED');
  assert.equal((await rs({...a,extra:1})).code,'GIT_ARGS_BAD');assert.equal((await rs({...a,create:'yes'})).code,'GIT_ARGS_BAD');
  const {proof,plan}=(await sign(R.cfg,a));
  // someone else moves main after the owner signed
  const other=change(R,MAIN,[{'o.txt':'other\n'}]);const r0=await engine(R.cfg).ask(other,{proof:(await sign(R.cfg,other)).proof});assert.equal(r0.outcome,'DELIVERED');
  const r=await E.ask(a,{proof});assert.equal(r.verdict==='ADMITTED'&&r.outcome==='DELIVERED',false,JSON.stringify(r));
  assert.equal((await rs(a)).code,'GIT_NOT_FAST_FORWARD','built on the old tip');
  assert.equal(tipOf(R.bare,MAIN),other.new_sha);
  // the tip moves between resolve and execute (TOCTOU)
  const c=change(R,MAIN,[{'c.txt':'c\n'}]);const pc=(await sign(R.cfg,c)).plan;
  const d2=change(R,MAIN,[{'d.txt':'d\n'}]);assert.equal((await engine(R.cfg).ask(d2,{proof:(await sign(R.cfg,d2)).proof})).outcome,'DELIVERED');
  const x=await A.execute(pc,'k'.repeat(64),{config:R.cfg});assert.equal(x.outcome,'NOT_SENT');assert.equal(tipOf(R.bare,MAIN),d2.new_sha);
  // a tip already on the ref resolves and sends nothing
  const up=(await rs(d2));assert.equal(up.ok,true);assert.equal(up.plan.bind.up_to_date,true);
  assert.equal((await A.execute(up.plan,'k'.repeat(64),{config:R.cfg})).code,'GIT_ALREADY_ON_REF');
});
test('logged path: logged_refs + pre delegation + Guard-host caller pushes without a card and journals the new tip; workflow files never take it; journal failure pushes nothing',async()=>{
  const R=repo({logged_refs:['refs/heads/feature/*']});const E=engine(R.cfg);
  const a=change(R,FEATURE,[{'docs/a.md':'a\n'},{'docs/b.md':'b\n'}]);
  const r=await E.ask(a,{uid:HOST});assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));assert.equal(tipOf(R.bare,FEATURE),a.new_sha);
  const L=E.lines();assert.equal(L.filter((l)=>l.type==='card').length,0);
  const intent=L.find((l)=>l.type==='git-push-logged'&&l.phase==='intent');assert.ok(intent);
  assert.deepEqual([intent.ref,intent.op_kind,intent.new_sha,intent.commits,intent.files,intent.created,intent.pattern],[FEATURE,K,a.new_sha,2,2,false,'refs/heads/feature/*']);
  const w=change(R,FEATURE,[{'.github/workflows/ci.yml':'on: push\n'}]);
  const rw=await E.ask(w,{uid:HOST});assert.notEqual(rw.outcome,'DELIVERED',JSON.stringify(rw));assert.equal(tipOf(R.bare,FEATURE),a.new_sha);
  assert.equal(E.lines().filter((l)=>l.type==='git-push-logged'&&l.phase==='intent').length,1,'no logged line for a workflow change');
  const m=change(R,MAIN,[{'m.txt':'m\n'}]);const rm=await E.ask(m,{uid:HOST});assert.notEqual(rm.outcome,'DELIVERED');assert.equal(tipOf(R.bare,MAIN),R.first,'main is never logged');
  const F=engine(R.cfg,{failLog:true});const f=change(R,FEATURE,[{'docs/c.md':'c\n'}]);const rf=await F.ask(f,{uid:HOST});
  assert.notEqual(rf.outcome,'DELIVERED');assert.equal(tipOf(R.bare,FEATURE),a.new_sha,'journal write failure: nothing pushed');
});
test('size limits: the MCP table accepts a bundle of up to 4 MiB (base64) and the Broker refuses a larger one before any git call',async()=>{
  const all=['git_push_commits'];const t=createToolTable({expose:all,isExternalSend:()=>true,pinnedListSha256:computeListSha256(all)});const e=t.get('git_push_commits');
  const big='A'.repeat(5592404)+'AAAA';const sha='a'.repeat(40);
  assert.equal(validateArgs(e,{ref:MAIN,new_sha:sha,bundle:big,create:false}).ok,true,'4 MiB of bundle bytes pass the MCP checks');
  assert.equal(validateArgs(e,{ref:MAIN,new_sha:sha,bundle:big+'AAAA'}).code,'ARGS_TOO_LONG');
  assert.equal(validateArgs(e,{ref:MAIN,new_sha:sha,bundle:'AAAA'.repeat(5),create:'true'}).code,'ARGS_TYPE');
  const R=repo();assert.equal((await A.resolveTarget({request_id:'x',op_kind:K,agent:'a',args:{ref:MAIN,new_sha:sha,bundle:Buffer.alloc(4*1024*1024+1,35).toString('base64')}},{config:R.cfg})).code,'GIT_BUNDLE_BAD');
});
