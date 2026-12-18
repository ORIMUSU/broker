// Paths a first-time user can get wrong: a directory under /proc or /sys (Node's recursive mkdir would never return there), a
// directory this user cannot write, a symlink followed by "..", the charter and demo directories, the demo's signal handling, a Broker directory given to guard-metrics, and the SSH namespace guard-approve-mcp signs in.
// Every command that could hang runs with a hard timeout, and a timeout fails the test (it is never waited out).
// Everything runs under $TMPDIR (the test runner points it at the repository's .tmp-run); nothing touches the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync,spawn} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,existsSync,symlinkSync,chmodSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {checkMkdirTarget,safeMkdirSync,nearestExistingAncestor} from '../src/safe-mkdir.mjs';
import {approveNamespace} from '../tools/guard-approve-mcp.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ps-'));
test.after(()=>{try{chmodSync(join(base,'ro'),0o700);}catch{}rmSync(base,{recursive:true,force:true});});
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
// a hard timeout on every child: a hang shows up as signal SIGKILL and fails the assertion instead of blocking the suite
const run=(file,args,ms=20000)=>spawnSync(process.execPath,[join(ROOT,file),...args],{encoding:'utf8',env:ENV,cwd:base,timeout:ms,killSignal:'SIGKILL'});
const quick=(r,what)=>{assert.equal(r.signal,null,what+': ended by a timeout (it hung)');assert.equal(r.error,undefined,what+': '+(r.error&&r.error.code));};

test('checkMkdirTarget: /proc and /sys refused (directly, through ".." and through a symlinked ancestor); ordinary paths accepted',()=>{
  for(const p of ['/proc','/proc/x/ws','/proc/self/x','/sys','/sys/kernel/x/y','/proc/../proc/x','//proc/x'])assert.throws(()=>checkMkdirTarget(p),(e)=>e.code==='PATH_PSEUDO_FS',p);
  const link=join(base,'to-proc');symlinkSync('/proc',link);
  assert.throws(()=>checkMkdirTarget(join(link,'x','ws')),(e)=>e.code==='PATH_PSEUDO_FS','symlink into /proc');
  assert.throws(()=>safeMkdirSync(join(link,'x','ws'),{mode:0o700}),(e)=>e.code==='PATH_PSEUDO_FS');
  assert.equal(checkMkdirTarget(join(base,'a','b','c')),join(base,'a','b','c'));
  safeMkdirSync(join(base,'a','b','c'),{mode:0o700});assert.ok(existsSync(join(base,'a','b','c')));
  assert.equal(nearestExistingAncestor(join(base,'a','b','c','d','e')),join(base,'a','b','c'));
  assert.throws(()=>checkMkdirTarget(''),(e)=>e.code==='PATH_BAD');
});

test('guard init / doctor / mcp cards with --dir under /proc or /sys return at once with GUARD_DIR_PSEUDO_FS (no hang)',()=>{
  const link=join(base,'to-sys');symlinkSync('/sys',link);
  for(const [args,what] of [[['init','--dir','/proc/x/ws'],'init /proc'],[['init','--dir','/sys/x/ws'],'init /sys'],[['init','--dir',join(link,'x','ws')],'init via a symlink to /sys'],
      [['doctor','--dir','/proc/x/ws'],'doctor /proc'],[['mcp','cards','--dir','/proc/x/ws'],'mcp cards /proc']]){
    const r=run('bin/guard.mjs',args);quick(r,what);assert.equal(r.status,2,what+': '+r.stderr);assert.match(r.stderr,/GUARD_DIR_PSEUDO_FS/,what);assert.match(r.stderr,/Next step: /,what);}
});

test('guard-live-e2e --evidence-dir under /proc is refused before the run (EVIDENCE_DIR_PSEUDO_FS, no hang)',()=>{
  for(const d of ['/proc/x/ev','/sys/x/ev']){const r=run('tools/guard-live-e2e.mjs',['--mode','fake','--target','slack','--evidence-dir',d],30000);quick(r,d);
    assert.equal(r.status,1,r.stderr);const j=JSON.parse(r.stdout.trim().split('\n').pop());assert.equal(j.pass,false);assert.equal(j.evidence.error,'EVIDENCE_DIR_PSEUDO_FS');}
});

test('guard init into a directory this user cannot write: GUARD_DIR_NOT_WRITABLE with the path and a next step, nothing created',{skip:process.getuid()===0?'root can write anywhere':false},()=>{
  const ro=join(base,'ro');mkdirSync(ro,{mode:0o555});chmodSync(ro,0o555);
  const r=run('bin/guard.mjs',['init','--dir',join(ro,'ws')]);quick(r,'init ro');
  assert.equal(r.status,2);assert.match(r.stderr,/GUARD_DIR_NOT_WRITABLE/);assert.ok(r.stderr.includes(ro),'names the directory');assert.match(r.stderr,/Next step: .*--dir/);
  assert.doesNotMatch(r.stderr,/GUARD_INTERNAL_ERROR/);assert.ok(!existsSync(join(ro,'ws')));
});

test('guard-metrics on a Broker directory: configuration (actuator-config/, a JSON object file) is skipped, the journal is read (rc 0)',()=>{
  const b=join(base,'broker');mkdirSync(join(b,'actuator-config'),{recursive:true});
  writeFileSync(join(b,'actuator-config','git.push_commits.json'),JSON.stringify({bare:'/x',refs:['refs/heads/main'],logged_refs:[]},null,2)+'\n');
  writeFileSync(join(b,'guard-broker.json'),JSON.stringify({evidence_key_path:'/x',actuators:{}},null,2)+'\n');
  writeFileSync(join(b,'actuator-journal.jsonl'),JSON.stringify({type:'card',at:'2026-12-14T00:00:00.000Z',mac:'00',op_kind:'git.push_commits',request_id:'r1'})+'\n');
  const r=run('tools/guard-metrics.mjs',['--json',b]);quick(r,'metrics');assert.equal(r.status,0,r.stderr);const m=JSON.parse(r.stdout);assert.equal(m.inputs.rows,1);
  const bad=run('tools/guard-metrics.mjs',[join(b,'actuator-config','git.push_commits.json')]);assert.equal(bad.status,2,'a config file named directly is still refused');
  assert.match(bad.stderr,/actuator-journal\.jsonl/,'and the next step names the journal');
});

test('guard-approve-mcp signs in the workspace namespace: a light workspace gives its own (no --ns needed); a different --ns is refused before signing',()=>{
  const ws=join(base,'light');mkdirSync(join(ws,'owner'),{recursive:true});mkdirSync(join(ws,'run'));
  writeFileSync(join(ws,'guard.json'),JSON.stringify({format:'immune-guard-workspace-v1',profile:'light'}));
  writeFileSync(join(ws,'owner','allowed_signers'),'test-approver@orimusu namespaces="immune-guard-test-v1" ssh-ed25519 AAAA\n');
  const sock=join(ws,'run','approve.sock');
  assert.deepEqual(approveNamespace({socket:sock}),{ns:'immune-guard-test-v1',source:'workspace '+ws});
  assert.deepEqual(approveNamespace({socket:'/elsewhere/run/approve.sock',dir:ws}),{ns:'immune-guard-test-v1',source:'workspace '+ws});
  assert.deepEqual(approveNamespace({socket:sock,ns:'immune-guard-test-v1'}),{ns:'immune-guard-test-v1',source:'--ns'});
  assert.deepEqual(approveNamespace({socket:sock,ns:'immune-guard-approve-v1'}),{error:'APPROVE_NS_MISMATCH',expected:'immune-guard-test-v1',given:'immune-guard-approve-v1'});
  assert.deepEqual(approveNamespace({socket:join(base,'nowhere','run','approve.sock')}),{ns:'immune-guard-approve-v1',source:'default'});
  writeFileSync(join(ws,'guard.json'),JSON.stringify({format:'immune-guard-workspace-v1',profile:'strict'}));
  assert.deepEqual(approveNamespace({socket:sock}),{ns:'immune-guard-approve-v1',source:'default'},'strict: the production namespace');
  const r=run('tools/guard-approve-mcp.mjs',['approve','--socket',sock,'--pending-id','p_'+'0'.repeat(32),'--key',join(base,'k'),'--confirm','x','--ns','bad ns']);quick(r,'usage');assert.equal(r.status,2);
});

test('checkMkdirTarget follows a symlink before ".." the way the kernel does: LINK/../x with LINK into /proc is refused, and mkdir creates exactly the checked path',()=>{
  const self=join(base,'to-self');symlinkSync('/proc/self',self);
  for(const p of [self+'/../x',self+'/../x/ws',self+'/./../x',self+'/fd/../../x'])assert.throws(()=>checkMkdirTarget(p),(e)=>e.code==='PATH_PSEUDO_FS',p);
  assert.throws(()=>safeMkdirSync(self+'/../x',{mode:0o700}),(e)=>e.code==='PATH_PSEUDO_FS');
  mkdirSync(join(base,'real','sub'),{recursive:true});const l2=join(base,'l2');symlinkSync(join(base,'real','sub'),l2);
  // an ordinary symlink followed by "..": the kernel means the target's parent, path.join the link's parent; refused, nothing created
  assert.throws(()=>checkMkdirTarget(l2+'/../made'),(e)=>e.code==='PATH_AMBIGUOUS');assert.throws(()=>safeMkdirSync(l2+'/../made',{mode:0o700}),(e)=>e.code==='PATH_AMBIGUOUS');
  assert.ok(!existsSync(join(base,'real','made'))&&!existsSync(join(base,'made')),'nothing created');
  assert.equal(checkMkdirTarget(join(base,'real','sub')+'/../made2'),join(base,'real','made2'),'".." without a symlink is fine');
  // ".." inside not-yet-existing parts, and a relative path
  assert.equal(checkMkdirTarget(join(base,'n1')+'/n2/../n3'),join(base,'n1','n3'));
  const r=spawnSync(process.execPath,['-e',"import('"+join(ROOT,'src','safe-mkdir.mjs')+"').then((m)=>{try{m.checkMkdirTarget('to-self/../x');console.log('PASSED');}catch(e){console.log(e.code);}})"],{encoding:'utf8',cwd:base,timeout:20000,killSignal:'SIGKILL'});
  quick(r,'relative');assert.equal(r.stdout.trim(),'PATH_PSEUDO_FS','relative LINK/../x');
  const g=run('bin/guard.mjs',['init','--dir',self+'/../x/ws']);quick(g,'init LINK/../x');assert.equal(g.status,2,g.stderr);assert.match(g.stderr,/GUARD_DIR_PSEUDO_FS/);
});

test('guard-charter init --dir under /proc (also LINK/../x) is refused at once (CHARTER_DIR_PSEUDO_FS, no hang); a normal directory works',()=>{
  const A=['--id','c1','--profile','light','--broker-socket','/x/broker.sock','--agent','a','--tools','answer','--expires-at','2027-01-31T00:00:00Z'];
  for(const d of ['/proc/x/ch','/sys/x/ch',join(base,'to-self2')]){if(d.includes('to-self2'))symlinkSync('/proc/self',d);
    const dir=d.includes('to-self2')?d+'/../x/ch':d;const r=run('tools/guard-charter.mjs',['init','--dir',dir,...A]);quick(r,dir);
    assert.equal(r.status,2,dir+': '+r.stdout+r.stderr);assert.equal(JSON.parse(r.stdout.trim()).code,'CHARTER_DIR_PSEUDO_FS',dir);}
  const ok=run('tools/guard-charter.mjs',['init','--dir',join(base,'ch'),...A]);quick(ok,'charter ok');assert.equal(ok.status,0,ok.stdout+ok.stderr);
  assert.ok(existsSync(join(base,'ch','tasks','c1.json')));
});

test('loopback-demo --workdir under /proc is refused at once (exit 2, no hang)',()=>{
  for(const d of ['/proc/x/d','/sys/x/d']){const r=run('examples/loopback-demo.mjs',['--workdir',d]);quick(r,d);assert.equal(r.status,2,d+': '+r.stderr);assert.match(r.stderr,/\/proc or \/sys/);assert.match(r.stderr,/Next step: /);}
});

test('loopback-demo stops on SIGTERM and on SIGINT: exit 130, working directory removed, no child left (hard 40 s limit)',async()=>{
  for(const sig of ['SIGTERM','SIGINT']){const W=join(base,'dm-'+sig.toLowerCase());
    const ch=spawn(process.execPath,[join(ROOT,'examples','loopback-demo.mjs'),'--workdir',W],{env:ENV,cwd:base,stdio:['ignore','pipe','pipe']});
    let err='';ch.stderr.on('data',(b)=>{err+=b;});ch.stdout.resume();
    const hard=setTimeout(()=>{try{ch.kill('SIGKILL');}catch{}},40000);
    const done=new Promise((res)=>ch.on('exit',(code,signal)=>res({code,signal})));
    for(let t=Date.now();!existsSync(join(W,'broker'))&&ch.exitCode===null&&Date.now()-t<15000;)await new Promise((r)=>setTimeout(r,50));
    assert.ok(existsSync(join(W,'broker')),sig+': the demo started ('+err.slice(0,300)+')');
    const t0=Date.now();ch.kill(sig);const r=await done;clearTimeout(hard);
    assert.equal(r.signal,null,sig+': ended by the hard limit (did not stop)');assert.equal(r.code,130,sig+': '+err.slice(-300));
    assert.ok(Date.now()-t0<12000,sig+': stopped in time');assert.ok(!existsSync(W),sig+': working directory removed');}
});

test('guard-metrics on a workspace fresh from guard init: configuration such as broker/delegations.json is skipped (rc 0, no rows), the journal is read once present',()=>{
  const ws=join(base,'mws');const i=run('bin/guard.mjs',['init','--dir',ws],60000);quick(i,'init');assert.equal(i.status,0,i.stderr);
  const r=run('tools/guard-metrics.mjs',['--json',ws]);quick(r,'metrics fresh');
  assert.doesNotMatch(r.stderr,/not a Guard evidence row/);
  if(existsSync(join(ws,'broker','delegations.json')))assert.match(r.stderr,/skipped .*delegations\.json/);
  assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).inputs.rows,0);
  writeFileSync(join(ws,'broker','actuator-journal.jsonl'),JSON.stringify({type:'card',at:'2026-12-14T00:00:00.000Z',mac:'00',op_kind:'git.push_commits',request_id:'r1'})+'\n',{flag:'a'});
  const r2=run('tools/guard-metrics.mjs',['--json',ws]);quick(r2,'metrics with journal');assert.equal(r2.status,0,r2.stderr);assert.ok(JSON.parse(r2.stdout).inputs.rows>=1);
});

test('strict doctor never passes a Broker user that is root (uid 0) or the user running the check',()=>{
  const me=spawnSync('/usr/bin/id',['-un'],{encoding:'utf8'}).stdout.trim();
  for(const [bu,re] of [['root',/root \(uid 0\)/],[me,/user running this check/],['no-such-user-x9',/does not exist/]]){
    const ws=join(base,'sd-'+bu.replace(/[^a-z0-9]/gi,''));mkdirSync(ws,{recursive:true});
    writeFileSync(join(ws,'guard.json'),JSON.stringify({format:'immune-guard-workspace-v1',profile:'strict',broker_user:bu}));
    const r=run('bin/guard.mjs',['doctor','--profile','strict','--dir',ws,'--json']);quick(r,'doctor '+bu);assert.equal(r.status,1,bu);
    const c=JSON.parse(r.stdout).checks.find((x)=>x.name==='separate OS user');assert.equal(c.st,'FAIL',bu);assert.match(c.msg,re,bu);}
});
