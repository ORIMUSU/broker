// guard harden and guard doctor --profile strict on a workspace made by guard init: the strict Broker config with a required Tier 2
// anchor (the witness daemon as its own process, here under the same OS user, and a local anchor repository), doctor's PASS / FAIL
// cases, and the Broker itself starting with that config (and refusing to start while the witness is down). Everything under TMPDIR
// (= .tmp-run); no network, no sudo.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,existsSync,statSync,chmodSync,mkdirSync,symlinkSync,lstatSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync,spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {ROOT} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'hd-'));chmodSync(base,0o700);
const kids=new Set();let ws=null;
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
test.after(()=>{if(ws)guard('down','--dir',ws);for(const k of kids)try{k.kill('SIGKILL');}catch{}rmSync(base,{recursive:true,force:true});});
const W=join(ROOT,'tools','guard-anchor-witness.mjs');
async function serve(dir,sock){const ready=join(base,'rdy-'+randomBytes(4).toString('hex'));
  const c=spawn(process.execPath,[W,'serve','--dir',dir,'--socket',sock,'--ready-file',ready],{stdio:'ignore',env:{PATH:'/usr/bin:/bin'}});kids.add(c);
  const exited=new Promise((r)=>c.on('exit',()=>{kids.delete(c);r();}));const t=Date.now();
  while(!existsSync(ready)){if(c.exitCode!==null||Date.now()-t>10000)throw Error('witness did not start');await new Promise((r)=>setTimeout(r,20));}
  return {stop:async()=>{c.kill('SIGTERM');await exited;}};}
const doctor=()=>{const r=guard('doctor','--profile','strict','--dir',ws,'--json');let o=null;try{o=JSON.parse(r.out);}catch{}return {rc:r.rc,o,by:o?Object.fromEntries(o.checks.map((c)=>[c.name,c])):{}};};
// this workspace is a light one (one OS user): "separate OS user" always fails there and is checked on its own; the other names are the invariants
const ONE_USER='separate OS user';
const fails=(d)=>d.o.checks.filter((c)=>c.st==='FAIL'&&c.name!==ONE_USER).map((c)=>c.name);
const oneUserFails=(d)=>{assert.equal(d.rc,1,'a light workspace never passes as strict');assert.equal(d.by[ONE_USER].st,'FAIL');assert.match(d.by[ONE_USER].msg,/light profile/);assert.deepEqual(fails(d),[]);};
test('guard harden writes the strict config; guard doctor --profile strict passes, and fails on each broken invariant; the Broker starts with it only while the witness answers',async()=>{
  ws=join(base,'ws');const i=guard('init','--dir',ws);assert.equal(i.rc,0,i.err);
  // the witness and the anchor repository
  const wd=join(base,'wit');mkdirSync(wd,{mode:0o700});chmodSync(wd,0o700);
  const wi=spawnSync(process.execPath,[W,'init','--dir',wd],{encoding:'utf8'});assert.equal(wi.status,0,wi.stdout);const keyId=JSON.parse(wi.stdout).key_id;
  const sock=join(wd,'w.sock');let S=await serve(wd,sock);
  const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  // before harden: no strict config
  {const d=doctor();assert.equal(d.rc,1);assert.deepEqual(fails(d),['strict config']);}
  // usage
  {const r=guard('harden','--dir',ws);assert.equal(r.rc,2);assert.match(r.err,/GUARD_HARDEN_TIER2_REQUIRED/);}
  {const r=guard('harden','--dir',ws,'--witness-socket',sock,'--witness-key-id','xyz');assert.equal(r.rc,2);assert.match(r.err,/GUARD_USAGE/);}
  {const r=guard('harden','--dir',ws,'--git-anchor-remote','https://example.invalid/o/r');assert.equal(r.rc,2);assert.match(r.err,/git-anchor-token/);}
  const h=guard('harden','--dir',ws,'--witness-socket',sock,'--witness-key-id',keyId,'--git-anchor-bare',bare);assert.equal(h.rc,0,h.err);
  const sf=join(ws,'broker','guard-broker.strict.json');assert.equal(statSync(sf).mode&0o777,0o600);
  const strict=JSON.parse(readFileSync(sf,'utf8'));assert.equal(strict.anchor.require,'high_risk');assert.equal(strict.anchor.witness_socket.key_id,keyId);
  assert.equal(strict.anchor.git.bare,bare);assert.equal('logged_push_uids' in strict,false);
  const lightCfg=readFileSync(join(ws,'broker','guard-broker.json'),'utf8');assert.equal(JSON.parse(lightCfg).anchor,undefined,'not applied: the Broker config is unchanged');
  assert.equal(guard('harden','--dir',ws,'--git-anchor-bare',bare).rc,2,'an existing strict config needs --force');
  // not applied yet: doctor checks the ACTIVE guard-broker.json, so it fails even though a valid strict file sits next to it
  {const d=doctor();assert.equal(d.rc,1,JSON.stringify(d.o));assert.deepEqual(fails(d),['strict config']);assert.match(d.by['strict config'].msg,/active guard-broker\.json.*not applied/);
   assert.match(d.by['strict config'].next,/--apply/);}
  // an active config that says anchor.require "off" (with the valid strict file still unapplied) fails the same way
  writeFileSync(join(ws,'broker','guard-broker.json'),JSON.stringify({...JSON.parse(lightCfg),anchor:{require:'off'}}),{mode:0o600});
  {const d=doctor();assert.equal(d.rc,1);assert.deepEqual(fails(d),['strict config']);assert.match(d.by['strict config'].msg,/anchor\.require off/);}
  writeFileSync(join(ws,'broker','guard-broker.json'),lightCfg,{mode:0o600});
  // apply: the Broker config is replaced (the previous one kept), and the Broker starts with the required witness and repository
  const ap=guard('harden','--dir',ws,'--witness-socket',sock,'--witness-key-id',keyId,'--git-anchor-bare',bare,'--apply','--force');assert.equal(ap.rc,0,ap.err);
  assert.equal(readFileSync(join(ws,'broker','guard-broker.light.json'),'utf8'),lightCfg);
  assert.equal(JSON.parse(readFileSync(join(ws,'broker','guard-broker.json'),'utf8')).anchor.require,'high_risk');
  {const t0=Date.now();const d=doctor();const ms=Date.now()-t0;oneUserFails(d);assert.equal(d.by['strict config applied'],undefined);
   for(const n of ['strict config','anchor requirement','Tier 2: witness','Tier 2: git-anchor','logged path','test-only overrides','evidence key','approval signers','grant signers','witness socket'])assert.equal(d.by[n].st,'PASS',n+' '+JSON.stringify(d.by[n]));
   assert.ok(ms<10000,'doctor --profile strict exits as soon as its checks are done (took '+ms+' ms)');}
  {const u=guard('up','--dir',ws);assert.equal(u.rc,0,u.err+u.out);assert.equal(guard('down','--dir',ws).rc,0);}
  // each broken invariant fails
  await S.stop();
  {const d=doctor();assert.equal(d.rc,1);assert.ok(fails(d).includes('Tier 2: witness'),JSON.stringify(fails(d)));assert.ok(fails(d).includes('witness socket'));}
  {const u=guard('up','--dir',ws);assert.equal(u.rc,2,'the Broker refuses to start without its witness');assert.match(readFileSync(join(ws,'run','broker.log'),'utf8'),/BROKER_ANCHOR: ANCHOR_EXTERNAL_UNAVAILABLE/);}
  S=await serve(wd,sock);
  const ac=join(ws,'broker','actuator-config','git.push_commits.json');const acOrig=readFileSync(ac,'utf8');
  writeFileSync(ac,JSON.stringify({...JSON.parse(acOrig),logged_refs:['refs/heads/feature/*']}));{const d=doctor();assert.deepEqual(fails(d),['logged path']);}
  writeFileSync(ac,JSON.stringify({...JSON.parse(acOrig),test_only:true}));{const d=doctor();assert.deepEqual(fails(d),['test-only overrides']);}
  writeFileSync(ac,acOrig);
  const ek=join(ws,'broker','evidence-hmac.key');chmodSync(ek,0o644);{const d=doctor();assert.deepEqual(fails(d),['evidence key']);}chmodSync(ek,0o600);
  chmodSync(join(ws,'run'),0o777);{const d=doctor();assert.deepEqual(fails(d),['socket directory']);}chmodSync(join(ws,'run'),0o700);
  chmodSync(join(ws,'owner','grant_signers'),0o666);{const d=doctor();assert.deepEqual(fails(d),['grant signers']);}chmodSync(join(ws,'owner','grant_signers'),0o644);
  {const d=doctor();oneUserFails(d);}
  await S.stop();
});

test('guard harden never writes through a symlink: planted links at the strict file, its .tmp, and every --apply target fail closed and leave their targets untouched',()=>{
  const w2=join(base,'ws-links');const i=guard('init','--dir',w2);assert.equal(i.rc,0,i.err);const B=join(w2,'broker');
  const bare=join(base,'anchor-links.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  const victim=join(base,'victim.txt');writeFileSync(victim,'VICTIM\n',{mode:0o600});
  const active=readFileSync(join(B,'guard-broker.json'),'utf8');
  const harden=(...x)=>guard('harden','--dir',w2,'--git-anchor-bare',bare,...x);
  const plant=(name)=>{const p=join(B,name);symlinkSync(victim,p);return ()=>unlinkSync(p);};
  const refused=(r,what)=>{assert.notEqual(r.rc,0,what);assert.match(r.err,/GUARD_HARDEN_PATH_UNSAFE/,what+': '+r.err);
    assert.equal(readFileSync(victim,'utf8'),'VICTIM\n',what+': the link target is untouched');
    assert.equal(lstatSync(victim).isSymbolicLink(),false);};
  // before any strict file exists
  for(const n of ['guard-broker.strict.json.tmp','guard-broker.strict.json']){const un=plant(n);refused(harden('--force'),n);assert.ok(lstatSync(join(B,n)).isSymbolicLink(),n+' left as it was');un();}
  assert.equal(readFileSync(join(B,'guard-broker.json'),'utf8'),active,'the active config is untouched');
  // --apply targets
  for(const n of ['guard-broker.light.json','guard-broker.light.json.tmp','guard-broker.json.tmp']){const un=plant(n);refused(harden('--force','--apply'),n);un();
    assert.equal(readFileSync(join(B,'guard-broker.json'),'utf8'),active,n+': the active config is untouched');}
  // the active config itself a symlink: not read, not replaced
  {const real=join(B,'guard-broker.json');const keep=join(base,'active-copy.json');writeFileSync(keep,active,{mode:0o600});unlinkSync(real);symlinkSync(victim,real);
   refused(harden('--force','--apply'),'guard-broker.json');assert.ok(lstatSync(real).isSymbolicLink());unlinkSync(real);writeFileSync(real,active,{mode:0o600});}
  // with the links removed a plain (unapplied) run works again
  {const r=guard('harden','--dir',w2,'--git-anchor-bare',bare,'--force');assert.equal(r.rc,0,r.err);}
  // with every link gone it works, and --apply keeps the previous config
  const ok=harden('--force','--apply');assert.equal(ok.rc,0,ok.err);
  assert.equal(readFileSync(join(B,'guard-broker.light.json'),'utf8'),active);assert.equal(JSON.parse(readFileSync(join(B,'guard-broker.json'),'utf8')).anchor.require,'high_risk');
  for(const n of ['guard-broker.json','guard-broker.strict.json','guard-broker.light.json'])assert.equal(statSync(join(B,n)).mode&0o777,0o600,n);
  for(const n of ['guard-broker.json.tmp','guard-broker.strict.json.tmp','guard-broker.light.json.tmp'])assert.equal(existsSync(join(B,n)),false,n+' not left behind');
  assert.equal(readFileSync(victim,'utf8'),'VICTIM\n');
});
