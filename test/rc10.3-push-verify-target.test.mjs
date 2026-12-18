// 0.3.0-rc10.3 regression: git.push and git.push_commits verify() confirm the APPROVED target ref only (exact tip match).
// Before rc10.3, on_ref was true when the commit was the tip of ANY branch (push_commits https), contained in ANY allowed branch
// (push_commits https) or in any refs/heads/ (push_commits local), or an ancestor of ANY configured ref (git.push local and https).
// Now the receipt names the resolved target (target_id from the plan) and on_ref is true only when that ref's tip equals the commit.
// For each actuator, in local mode (a bare repository) and in https mode (the LOOPBACK git smart-HTTP fake of
// test/helpers/git-https-fake.mjs, a throwaway canary token; never an external host):
//   the commit only on a non-target branch -> found, on_ref false (MISMATCH);  on the target branch's tip -> on_ref true (MATCH);
//   the target's tip moved past the commit (the commit is only an ancestor) -> on_ref false;  no target_id -> on_ref false;
//   a target the config does not allow -> on_ref false.
// The common layer passes the target: an engine run over a recording wrapper sees target_id = the plan's target_id and MATCH.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,chmodSync,mkdirSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import * as PC from '../src/actuators/git-push-commits.mjs';
import * as P from '../src/actuators/git-push.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import {guardStatement,proofFields,fakeSign,verifier} from './conformance/harness.mjs';
import {agentClone} from './actuator-fixtures/git.push_commits.mjs';
import {startFake,makeCert} from './helpers/git-https-fake.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'pvt-'));chmodSync(base,0o700);const fakes=[];
test.after(async()=>{for(const f of fakes)try{await f.stop();}catch{}rmSync(base,{recursive:true,force:true});});
const MAIN='refs/heads/main',OTHER='refs/heads/feature/other',REPO='own/repo.git';
const cert=makeCert(join(base,'cert'));
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
const g=(dir,args,input)=>{const r=spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,input,encoding:'utf8'});if(r.status!==0)throw Error('git '+args[0]+': '+r.stderr);return r.stdout.trim();};
/** one commit on top of parent that changes exactly one file (the shape git.push's verify expects: "broker attempt <hex>") */
function commitOn(bare,parent,name,text){const blob=g(bare,['hash-object','-w','--stdin'],text);
  const pt=parent?g(bare,['ls-tree',parent]).split('\n').filter(Boolean).filter((l)=>!l.endsWith('\t'+name)).join('\n'):'';
  const tree=g(bare,['mktree'],(pt?pt+'\n':'')+'100644 blob '+blob+'\t'+name+'\n');
  return g(bare,['commit-tree',tree,...(parent?['-p',parent]:[]),'-m','broker attempt '+randomBytes(4).toString('hex')]);}
/** a bare repository with an initial commit on MAIN and OTHER; https:true also starts the loopback fake over it */
async function repo({https=false}={}){const d=mkdtempSync(join(base,'r-'));chmodSync(d,0o700);const root=join(d,'root');mkdirSync(join(root,'own'),{recursive:true});
  const bare=join(root,REPO);spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:GENV});g(bare,['config','receive.denyNonFastForwards','true']);g(bare,['config','http.receivepack','true']);
  const first=commitOn(bare,null,'README','x\n');for(const r of [MAIN,OTHER])g(bare,['update-ref',r,first]);
  if(!https)return {d,bare,first,work:join(d,'broker-work.git')};
  const token='tkcanary'+randomBytes(20).toString('hex');const tf=join(d,'token');writeFileSync(tf,token+'\n',{mode:0o600});
  const fake=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token});fakes.push(fake);
  return {d,bare,first,work:join(d,'broker-work.git'),https:{remote:'https://'+fake.host+'/'+REPO,allow_host:fake.host,allow_repo:REPO,token_path:tf,test_ca_file:cert.caFile}};}
const cfgPC=(R)=>R.https?{...R.https,work:R.work,refs:[MAIN],ref_patterns:['refs/heads/feature/*'],test_only:true}:{bare:R.bare,work:R.work,refs:[MAIN,OTHER],test_only:true};
const cfgP=(R)=>R.https?{...R.https,work:R.work,refs:[MAIN,OTHER],test_only:true}:{bare:R.bare,work:R.work,refs:[MAIN,OTHER],test_only:true};
const on=(v)=>[v.reachable,v.found,v.observed&&v.observed.on_ref];
for(const https of [false,true])for(const [name,act,cfg,pre] of [['git.push_commits',PC,cfgPC,'git-commits:'],['git.push',P,cfgP,'git:']]){
  const mode=https?'https':'local';
  test(name+' '+mode+': the commit only on a non-target branch is MISMATCH (on_ref false); on the target tip it is MATCH',async()=>{
    const R=await repo({https});const ctx={config:cfg(R)};if(act===P&&https)spawnSync('/usr/bin/git',['init','-q','--bare',R.work],{env:GENV});   // git.push https verify reads its existing work repo (made by its first push)
    const s=commitOn(R.bare,R.first,'a.txt','a\n');g(R.bare,['update-ref',OTHER,s]);   // landed on the WRONG branch only
    assert.deepEqual(on(await act.verify({outcome:'DELIVERED',record_ref:s,target_id:pre+MAIN},ctx)),[true,true,false],'non-target branch only -> MISMATCH');
    assert.deepEqual(on(await act.verify({outcome:'DELIVERED',record_ref:s,target_id:pre+OTHER},ctx)),[true,true,true],'the same commit with that branch as the target -> MATCH');
    g(R.bare,['update-ref',MAIN,s]);
    assert.deepEqual(on(await act.verify({outcome:'DELIVERED',record_ref:s,target_id:pre+MAIN},ctx)),[true,true,true],'on the target tip -> MATCH');
  });
  test(name+' '+mode+': ancestor only, no target_id, or a target the config does not allow -> on_ref false (never true)',async()=>{
    const R=await repo({https});const ctx={config:cfg(R)};if(act===P&&https)spawnSync('/usr/bin/git',['init','-q','--bare',R.work],{env:GENV});   // git.push https verify reads its existing work repo (made by its first push)
    const s=commitOn(R.bare,R.first,'a.txt','a\n');const later=commitOn(R.bare,s,'b.txt','b\n');g(R.bare,['update-ref',MAIN,later]);
    assert.deepEqual(on(await act.verify({outcome:'DELIVERED',record_ref:s,target_id:pre+MAIN},ctx)),[true,true,false],'an ancestor of the target tip is not a tip match');
    g(R.bare,['update-ref',MAIN,s]);
    assert.equal((await act.verify({outcome:'DELIVERED',record_ref:s},ctx)).observed.on_ref,false,'no target in the receipt');
    assert.equal((await act.verify({outcome:'DELIVERED',record_ref:s,target_id:pre+'refs/heads/unlisted'},ctx)).observed.on_ref,false,'a ref the config does not allow');
    assert.equal((await act.verify({outcome:'DELIVERED',record_ref:s,target_id:(pre==='git:'?'git-commits:':'git:')+MAIN},ctx)).observed.on_ref,false,'the other actuator\'s target form');
  });
}
test('the common layer hands the plan target to verify right after execute (git.push_commits local, owner-signed card): target_id = plan target, MATCH',async()=>{
  const R=await repo();const cfg=cfgPC(R);const seen=[];
  const W={...PC,verify:async(rc,ctx)=>{seen.push(rc);return PC.verify(rc,ctx);}};
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:'git.push_commits',target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:100000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([['git.push_commits',W]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([1000])]]),approvalMode:'test',guardHostUids:[2000],guardUidEnabled:true,selfUid:4242,verifier});
  const ag=agentClone(R.bare,join(R.d,'agent'));ag.fetch();const tip=ag.tip(MAIN);const s=ag.commit({'n.txt':'n\n'},'change',{onto:tip});
  const args={ref:MAIN,new_sha:s,bundle:ag.bundle(s,tip)};
  const rt=await PC.resolveTarget({request_id:'card',op_kind:'git.push_commits',agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true,JSON.stringify(rt));
  const st=guardStatement(rt.plan.target_id,rt.plan.body.content,undefined,undefined,{...proofFields(declaredBind(rt.plan)),op_kind:'git.push_commits'});
  const r=await e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'git.push_commits',delegation_sha:delegationSha(d),args,proof:{statement:st,sig:fakeSign(st)}},{uid:1000});
  assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.equal(seen.length,1);assert.equal(seen[0].target_id,'git-commits:'+MAIN);assert.equal(seen[0].record_ref,s);
  const v=readFileSync(file,'utf8').split('\n').filter(Boolean).map((l)=>JSON.parse(l)).filter((x)=>x.type==='verify');
  assert.deepEqual(v.map((x)=>x.result),['MATCH']);
});
