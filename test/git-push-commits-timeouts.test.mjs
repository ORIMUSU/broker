// git.push_commits time limits on a real network: defaults sized for a real endpoint (30 s per git call, 90 s per resolve or push),
// bounded config overrides (bad values refused), and a slow or silent remote reported as GIT_TIMEOUT (never as a changed target)
// by resolveTarget and by execute. The silent remote is a loopback TCP port that accepts connections and never answers; nothing leaves this machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import * as A from '../src/actuators/git-push-commits.mjs';
import {git,agentClone} from './actuator-fixtures/git.push_commits.mjs';
for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];   // https mode refuses an inherited git environment (the box injects GIT_CONFIG_*)
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gpt-'));chmodSync(base,0o700);test.after(()=>rmSync(base,{recursive:true,force:true}));
const MAIN='refs/heads/main',FEATURE='refs/heads/feature/slow';
const g=(dir,...a)=>git(['--git-dir='+dir,...a]);
function localRepo(extra={}){const d=mkdtempSync(join(base,'l-'));chmodSync(d,0o700);const bare=join(d,'remote.git');git(['init','-q','--bare',bare]);
  const blob=git(['--git-dir='+bare,'hash-object','-w','--stdin'],{input:'x\n'});const tree=git(['--git-dir='+bare,'mktree'],{input:'100644 blob '+blob+'\tREADME\n'});
  const first=g(bare,'commit-tree',tree,'-m','initial');g(bare,'update-ref',MAIN,first);
  return {d,bare,first,cfg:{bare,work:join(d,'work.git'),refs:[MAIN],ref_patterns:['refs/heads/feature/*'],...extra}};}

test('defaults are sized for a real network: 30 s per git call, 90 s in total',()=>{
  assert.deepEqual(A.TIMEOUTS.step_timeout_ms,[30000,1000,60000]);assert.deepEqual(A.TIMEOUTS.total_timeout_ms,[90000,5000,120000]);
  const R=localRepo();assert.deepEqual(A.policy.timeouts({config:R.cfg}),{step_ms:30000,total_ms:90000});
  assert.deepEqual(A.policy.checkConfig({config:R.cfg}),{ok:true});
  assert.ok(A.meta.exec_timeout_ms>A.TIMEOUTS.total_timeout_ms[2]+A.TIMEOUTS.step_timeout_ms[2],'the common layer waits longer than the actuator itself can take');
});
test('a bounded override is honoured; an out-of-range, fractional, non-numeric or inconsistent value is refused (GIT_TIMEOUT_BAD)',async()=>{
  const R=localRepo();const t=(o)=>A.policy.timeouts({config:{...R.cfg,...o}});
  assert.deepEqual(t({step_timeout_ms:45000,total_timeout_ms:100000}),{step_ms:45000,total_ms:100000});
  assert.deepEqual(t({step_timeout_ms:1000,total_timeout_ms:5000}),{step_ms:1000,total_ms:5000});
  assert.deepEqual(t({step_timeout_ms:60000,total_timeout_ms:120000}),{step_ms:60000,total_ms:120000});
  for(const bad of [{step_timeout_ms:999},{step_timeout_ms:60001},{total_timeout_ms:4999},{total_timeout_ms:120001},{step_timeout_ms:1.5},{step_timeout_ms:'30000'},{total_timeout_ms:null},
    {step_timeout_ms:60000,total_timeout_ms:50000},{step_timeout_ms:Infinity}]){
    assert.deepEqual(t(bad),{err:'GIT_TIMEOUT_BAD'},JSON.stringify(bad));assert.deepEqual(A.policy.checkConfig({config:{...R.cfg,...bad}}),{ok:false,code:'GIT_TIMEOUT_BAD'},JSON.stringify(bad));}
  const r=await A.resolveTarget({request_id:'x',op_kind:'git.push_commits',args:{ref:MAIN,new_sha:'a'.repeat(40),bundle:'x'.repeat(40)}},{config:{...R.cfg,step_timeout_ms:10}});
  assert.deepEqual([r.ok,r.code],[false,'GIT_TIMEOUT_BAD'],'a bad limit stops the operation before any git call');
});
test('the test seams (test_only) still shorten the limits; without test_only they are ignored',()=>{
  const R=localRepo();
  assert.deepEqual(A.policy.timeouts({config:{...R.cfg,test_only:true,test_git_timeout_ms:200,test_total_ms:900}}),{step_ms:200,total_ms:900});
  assert.deepEqual(A.policy.timeouts({config:{...R.cfg,test_git_timeout_ms:200,test_total_ms:900}}),{step_ms:30000,total_ms:90000});
});
/** a loopback port that accepts and never answers, plus an https config for it (the token file is a throwaway 0600 file) */
async function silentRemote(extra={}){
  const socks=new Set();const srv=createServer((s)=>{socks.add(s);s.on('error',()=>{});s.on('close',()=>socks.delete(s));});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));const host='127.0.0.1:'+srv.address().port;
  const d=mkdtempSync(join(base,'s-'));chmodSync(d,0o700);const tok=join(d,'token');writeFileSync(tok,'ghp_'+'a'.repeat(30)+'\n',{mode:0o600});chmodSync(tok,0o600);
  const stop=()=>new Promise((r)=>{for(const s of socks)s.destroy();srv.close(()=>r());});
  return {d,stop,host,cfg:{remote:'https://'+host+'/own/repo.git',allow_host:host,allow_repo:'own/repo.git',token_path:tok,work:join(d,'work.git'),refs:[MAIN],ref_patterns:['refs/heads/feature/*'],
    test_only:true,test_git_timeout_ms:700,test_total_ms:3000,...extra}};}
test('resolveTarget on a silent remote: GIT_TIMEOUT after the step limit (not 5 s, not a changed target), nothing created',async()=>{
  const S=await silentRemote();try{
  const t0=Date.now();const r=await A.resolveTarget({request_id:'rt',op_kind:'git.push_commits',args:{ref:FEATURE,new_sha:'b'.repeat(40),bundle:'x'.repeat(40),create:true}},{config:S.cfg});
  assert.deepEqual([r.ok,r.code],[false,'GIT_BUNDLE_BAD'],'a bundle that cannot be real is refused before the network');
  // a real bundle: the network is reached and times out
  const L=localRepo();const agent=agentClone(L.bare,join(L.d,'agent'));const tip=agent.tip(MAIN);const sha=agent.commit({'a.txt':'a\n'},'c1',{onto:tip});const bundle=agent.bundle(sha,null);
  const t1=Date.now();const r2=await A.resolveTarget({request_id:'rt2',op_kind:'git.push_commits',args:{ref:FEATURE,new_sha:sha,bundle,create:true}},{config:S.cfg});
  const ms=Date.now()-t1;assert.deepEqual([r2.ok,r2.code],[false,'GIT_TIMEOUT']);assert.ok(ms>=600&&ms<2500,'one step limit, took '+ms+' ms');
  assert.ok(Date.now()-t0<5000);
  }finally{await S.stop();}
});
test('execute on a silent remote: GIT_TIMEOUT, never TARGET_CHANGED, and nothing pushed',async()=>{
  const S=await silentRemote();try{
  const L=localRepo();const agent=agentClone(L.bare,join(L.d,'agent'));const tip=agent.tip(MAIN);const sha=agent.commit({'a.txt':'a\n'},'c1',{onto:tip});const bundle=agent.bundle(sha,null);
  const plan={target_kind:'git_ref',target_id:'git-commits:'+FEATURE,bundle,bind:{remote:S.cfg.remote,ref:FEATURE,old_sha:null,base_sha:null,new_sha:sha,commits:1,create:true,up_to_date:false}};
  const t0=Date.now();const x=await A.execute(plan,'k'.repeat(32),{config:S.cfg});
  assert.deepEqual([x.outcome,x.code],['NOT_SENT','GIT_TIMEOUT']);assert.ok(Date.now()-t0<2500,'one step limit');
  assert.equal(g(L.bare,'rev-parse','--verify','--quiet',MAIN),L.first,'the remote is untouched');
  }finally{await S.stop();}
});
