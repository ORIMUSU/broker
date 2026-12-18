// tools/guard-live-e2e.mjs: the local-fake mode end to end (GitHub, Slack; both approval routes; the optional pull request close), the live
// mode's socket protocol against a REAL Broker process (discord.post to the loopback mock receiver, proof route and card route), and the
// credential isolation check (EACCES on an unreadable file). Local loopback only; throwaway keys; nothing leaves this machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,chmodSync,mkdirSync,readFileSync,readdirSync,statSync,existsSync,realpathSync,cpSync,symlinkSync,lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {startMock,brokerDir,startBroker,ROOT} from './rig.mjs';
import {enableActuate} from './rig.mjs';
import {delegationSha} from '../src/delegation.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gle-t-'));chmodSync(base,0o700);const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const TOOL=join(ROOT,'tools/guard-live-e2e.mjs');
const run=(args,o={})=>{const r=spawnSync(process.execPath,[TOOL,...args],{encoding:'utf8',env:{...process.env,...(o.env??{})},timeout:240000});
  let j=null;try{j=JSON.parse(r.stdout);}catch{}return {status:r.status,j,stdout:r.stdout,stderr:r.stderr};};
const ok=(j,id)=>j.results.some((x)=>x.id===id&&x.ok===true);
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'};
/** HEAD of dir when dir itself is the top of a git work tree (dir/.git exists), else null */
function gitHeadOf(dir){if(!existsSync(join(dir,'.git')))return null;
  const top=spawnSync('/usr/bin/git',['-C',dir,'rev-parse','--show-toplevel'],{encoding:'utf8',env:GENV});
  if(top.status!==0||realpathSync(top.stdout.trim())!==realpathSync(dir))return null;
  const h=spawnSync('/usr/bin/git',['-C',dir,'rev-parse','HEAD'],{encoding:'utf8',env:GENV}).stdout.trim();return /^[0-9a-f]{40,64}$/.test(h)?h:null;}
function checkNoGitHead(dir,man,j){
  const ht=readFileSync(join(dir,'head.txt'),'utf8').split('\n');assert.equal(ht[0],'no-git-head');
  assert.equal(man.source.git_head,null);assert.equal(man.source.git_work_tree,false);assert.equal(man.source.git_status_short,null);
  assert.ok(ht.includes('source_tree_sha256 '+man.source.source_tree_sha256),'head.txt names the source tree hash');
  assert.ok(ht.includes('package_version '+(man.source.package_version??'unknown')),'head.txt names the package version');
  assert.equal(j.source.git_head,null);assert.equal(j.source.source_tree_sha256,man.source.source_tree_sha256);}

test('fake mode, all targets: every check passes, both approval routes, no token anywhere, clean exit',()=>{
  const r=run(['--mode','fake','--target','all']);assert.equal(r.status,0,r.stderr.slice(-600));assert.equal(r.j.pass,true);assert.equal(r.j.cleanup,'done');
  for(const id of ['github.push_commits.feature_branch','github.push_commits.read_back','github.push_commits.force_and_protected_refused','github.push_commits.refusals_sent_0_requests',
    'github.pr_create','github.pr_create.read_back','slack.post','slack.post.read_back','slack.post.with_card','no_token_in_answers_cards_journal_output'])assert.ok(ok(r.j,id),id);
  assert.ok(!/ghp_[A-Za-z0-9]{10}|xox[abp]-[A-Za-z0-9]{10}/.test(r.stdout+r.stderr),'no token shape in the tool output');
});
test('fake mode keeps non-secret audit facts of every delivered operation, and no token',()=>{
  const r=run(['--mode','fake','--target','all']);assert.equal(r.status,0,r.stderr.slice(-600));
  const d=(id)=>r.j.results.find((x)=>x.id===id).detail;
  const push=d('github.push_commits.feature_branch'),pr=d('github.pr_create'),sl=d('slack.post');
  assert.match(push.branch,/^feature\/e2e-[a-z0-9]+$/);assert.match(push.head_sha,/^[0-9a-f]{40}$/);assert.equal(push.record_ref,push.head_sha,'the push receipt is the pushed tip');
  assert.ok(Number.isInteger(pr.pr_number)&&pr.pr_number>0);assert.match(pr.record_ref,new RegExp('^pr-'+pr.pr_number+'-'));
  assert.equal(typeof sl.record_ref,'string');assert.ok(sl.record_ref.length>0);
  assert.equal(typeof d('slack.post.with_card').record_ref,'string');
  assert.ok(ok(r.j,'no_token_in_answers_cards_journal_output'),'the token scan stays strict');
  assert.ok(!/ghp_[A-Za-z0-9]{10}|github_pat_|xox[abprs]-[A-Za-z0-9]{10}/.test(JSON.stringify(r.j)),'no token shape in the JSON summary');
});
test('fake mode, github with the card route and --close-pr',()=>{
  const r=run(['--mode','fake','--target','github','--approval','card','--close-pr']);assert.equal(r.status,0,r.stderr.slice(-600));
  assert.ok(ok(r.j,'github.pr_create')&&ok(r.j,'github.pr_close'));
});
test('a bad option or live mode without its settings fails (exit 2 / 1) and never reports PASS',()=>{
  assert.equal(run(['--mode','nope']).status,2);assert.equal(run(['--target','mail']).status,2);
  const r=run(['--mode','live','--target','slack']);assert.equal(r.status,1);assert.equal(r.j.pass,false);assert.deepEqual(r.j.failed,['live.config']);
});
test('isolation check: an unreadable file gives EACCES (pass); a readable one fails; a missing one fails',()=>{
  const f=join(base,'secret');writeFileSync(f,'x\n',{mode:0o000});chmodSync(f,0o000);
  const a=run(['--mode','live','--secret-check-path',f]);const row=a.j.results.find((x)=>x.id==='isolation.secret_file_unreadable');assert.deepEqual([row.ok,row.detail.result],[true,'EACCES']);
  chmodSync(f,0o600);const b=run(['--mode','live','--secret-check-path',f]);assert.equal(b.j.results.find((x)=>x.id==='isolation.secret_file_unreadable').ok,false);
  const c=run(['--mode','live','--secret-check-path',join(base,'missing')]);assert.equal(c.j.results.find((x)=>x.id==='isolation.secret_file_unreadable').detail.result,'ENOENT');
});
test('live mode against a real Broker process: discord.post over the socket, proof route and card route, one message each, owner key signing with ssh-keygen',async()=>{
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const en=enableActuate(d,{base});
  const card={...en.DEL,approval:'card'};writeFileSync(join(d,'delegations.json'),JSON.stringify([en.DEL,card]),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');
  const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));
  const common=['--mode','live','--target','discord','--broker-sock',sock,'--owner-key',en.ap.key,'--namespace','immune-guard-test-v1','--discord-channel','discord:trial'];
  const p=run([...common,'--delegation-sha','discord.post='+delegationSha(en.DEL)]);assert.equal(p.status,0,p.stderr.slice(-600));assert.ok(ok(p.j,'discord.post'));
  const c=run([...common,'--approval','card','--delegation-sha','discord.post='+delegationSha(card)]);assert.equal(c.status,0,c.stderr.slice(-600));assert.ok(ok(c.j,'discord.post'));
  assert.equal(m.lines().length,2,'one message per route');
  const bad=run([...common,'--delegation-sha','discord.post='+'0'.repeat(64)]);assert.equal(bad.status,1);assert.equal(m.lines().length,2,'an unknown delegation sends nothing');
  b.child.kill('SIGTERM');await b.exited;
});

test('--evidence-dir: a non-secret bundle (results, source revision, settings, OS isolation records) that passes the token scan and is never overwritten',()=>{
  const dir=join(base,'evidence-1');const r=run(['--mode','fake','--target','slack','--evidence-dir',dir]);assert.equal(r.status,0,r.stderr.slice(-600));assert.equal(r.j.pass,true);
  const names=['config-snapshot.json','evidence-manifest.json','head.txt','os-isolation.json','results.json'];
  assert.deepEqual(readdirSync(dir).sort(),names);assert.deepEqual(r.j.evidence.files.slice().sort(),names);
  for(const n of names)assert.equal(statSync(join(dir,n)).mode&0o777,0o600,n);
  const all=names.map((n)=>readFileSync(join(dir,n),'utf8')).join('\n');
  assert.ok(!/ghp_[A-Za-z0-9]{10}|gho_|ghs_[A-Za-z0-9]{10}|github_pat_|xox[abprs]-[A-Za-z0-9-]{10}/.test(all),'no token shape in the bundle');
  const man=JSON.parse(readFileSync(join(dir,'evidence-manifest.json'),'utf8'));
  for(const f of man.files)assert.equal(createHash('sha256').update(readFileSync(join(dir,f.name))).digest('hex'),f.sha256,f.name);
  // a git work tree names its HEAD; a copy without .git (a release tarball) names its package version and source tree hash instead
  const head=gitHeadOf(ROOT);assert.match(man.source.source_tree_sha256,/^[0-9a-f]{64}$/);assert.ok(man.source.source_files>50);
  if(head){assert.equal(readFileSync(join(dir,'head.txt'),'utf8').trim(),head);assert.equal(man.source.git_head,head);assert.equal(r.j.source.git_head,head,'the summary names the revision too');}
  else checkNoGitHead(dir,man,r.j);
  const cs=JSON.parse(readFileSync(join(dir,'config-snapshot.json'),'utf8'));assert.equal(cs.mode,'fake');
  for(const k of ['git.push_commits','github.pr_create','slack.post'])assert.equal(cs.actuator_config[k].token_path,'[redacted]',k);
  assert.equal(cs.actuate_call_timeout_ms,300000);
  const iso=JSON.parse(readFileSync(join(dir,'os-isolation.json'),'utf8'));assert.deepEqual([iso.uid,iso.gid],[process.getuid(),process.getgid()]);
  assert.ok(Array.isArray(iso.token_files)&&iso.token_files.every((t)=>t.path==='[redacted]'&&t.mode==='0600'&&t.uid===process.getuid()),'token files: metadata only');
  assert.equal(typeof iso.proc_status?.NoNewPrivs,'string');
  const res=JSON.parse(readFileSync(join(dir,'results.json'),'utf8'));assert.equal(res.pass,true);assert.equal(res.checks,r.j.checks);
  // the same directory again: nothing is overwritten and the run does not pass
  const before=names.map((n)=>readFileSync(join(dir,n),'utf8'));
  const again=run(['--mode','fake','--target','slack','--evidence-dir',dir]);assert.equal(again.status,1);assert.equal(again.j.pass,false);assert.equal(typeof again.j.evidence.error,'string');
  assert.deepEqual(names.map((n)=>readFileSync(join(dir,n),'utf8')),before,'the first bundle is untouched');
});
test('--evidence-dir records the secret-file probe as is (EACCES) in os-isolation.json, also when the run fails',()=>{
  const f=join(base,'secret-ev');writeFileSync(f,'x\n',{mode:0o000});chmodSync(f,0o000);const dir=join(base,'evidence-2');
  const r=run(['--mode','live','--secret-check-path',f,'--evidence-dir',dir]);assert.equal(r.status,1);
  const iso=JSON.parse(readFileSync(join(dir,'os-isolation.json'),'utf8'));assert.deepEqual(iso.secret_check,{path:f,open_result:'EACCES',expected:'EACCES'});
  assert.equal(iso.broker_socket,null,'no socket was given');
  const cs=JSON.parse(readFileSync(join(dir,'config-snapshot.json'),'utf8'));assert.equal(cs.secret_check_path,f);assert.equal(cs.owner_key,null);
});

test('--evidence-dir in a copy without .git (as a release tarball is unpacked): head.txt names the package version and source tree hash, never an enclosing repository',()=>{
  // the copy sits inside this checkout's scratch directory, i.e. inside a git work tree: the tool must still say "no git" for the copy
  const cp=mkdtempSync(join(base,'nogit-'));chmodSync(cp,0o700);
  for(const n of ['bin','src','tools','config','package.json'])cpSync(join(ROOT,n),join(cp,n),{recursive:true});
  mkdirSync(join(cp,'test'),{recursive:true});cpSync(join(ROOT,'test','helpers'),join(cp,'test','helpers'),{recursive:true});cpSync(join(ROOT,'test','ssh-approver.mjs'),join(cp,'test','ssh-approver.mjs'));
  assert.equal(existsSync(join(cp,'.git')),false);
  const dir=join(base,'evidence-nogit');
  const r0=spawnSync(process.execPath,[join(cp,'tools','guard-live-e2e.mjs'),'--mode','fake','--target','slack','--evidence-dir',dir],{encoding:'utf8',env:process.env,timeout:240000});
  let j=null;try{j=JSON.parse(r0.stdout);}catch{}
  assert.equal(r0.status,0,r0.stderr.slice(-600));assert.equal(j.pass,true);
  const man=JSON.parse(readFileSync(join(dir,'evidence-manifest.json'),'utf8'));assert.ok(man.source.source_files>50);
  checkNoGitHead(dir,man,j);
  rmSync(cp,{recursive:true,force:true});
});
test('--evidence-dir refuses a symlink, a group/other-writable directory (0777, 0775) and a non-directory before anything is written',()=>{
  const real=join(base,'ev-real');mkdirSync(real,{mode:0o700});chmodSync(real,0o700);
  const link=join(base,'ev-link');symlinkSync(real,link);
  {const r=run(['--mode','fake','--target','slack','--evidence-dir',link]);assert.equal(r.status,1);assert.equal(r.j.pass,false);assert.equal(r.j.evidence.error,'EVIDENCE_DIR_SYMLINK');
   assert.deepEqual(readdirSync(real),[],'nothing written through the link');assert.ok(lstatSync(link).isSymbolicLink());}
  for(const m of [0o777,0o775,0o757]){const d=join(base,'ev-'+m.toString(8));mkdirSync(d);chmodSync(d,m);
    const r=run(['--mode','fake','--target','slack','--evidence-dir',d]);assert.equal(r.status,1);assert.equal(r.j.pass,false);assert.equal(r.j.evidence.error,'EVIDENCE_DIR_WRITABLE',m.toString(8));
    assert.deepEqual(readdirSync(d),[],'nothing written into a '+m.toString(8)+' directory');assert.equal(r.j.checks,0,'the run does not even start');}
  {const f=join(base,'ev-file');writeFileSync(f,'x');const r=run(['--mode','fake','--target','slack','--evidence-dir',f]);assert.equal(r.status,1);assert.equal(r.j.evidence.error,'EVIDENCE_DIR_BAD');
   assert.equal(readFileSync(f,'utf8'),'x');}
  {const ok0=join(base,'ev-ok');mkdirSync(ok0);chmodSync(ok0,0o700);const r=run(['--mode','fake','--target','slack','--evidence-dir',ok0]);assert.equal(r.status,0,r.stderr.slice(-600));assert.equal(r.j.pass,true);}
});
