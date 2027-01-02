// guard doctor --profile strict: the declared Broker user must be the real owner of the Broker's files.
// A workspace made by guard init (light, one OS user) is hardened with a local anchor repository; the strict checks are then run in this
// process with an injected user table and an injected no-follow stat that reports a chosen owner uid for the Broker and socket directories
// and the files in them. No second OS user, no sudo, no network. Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,lstatSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
import {readWorkspace,paths} from '../src/cli/guard-cli.mjs';
import {doctorStrict,brokerUidOf} from '../src/cli/guard-harden-cli.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'bo-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid();
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
const ws=join(base,'ws');
{const i=guard('init','--dir',ws);assert.equal(i.rc,0,i.err);
 const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
 const h=guard('harden','--dir',ws,'--git-anchor-bare',bare,'--apply');assert.equal(h.rc,0,h.err);}
// a user table: name -> uid (an unknown name is "no such user")
const USERS={nobody:65534,daemon:1,guardbroker:54321,otherbroker:54322,root:0,me:me};
const idOf=(n)=>Object.prototype.hasOwnProperty.call(USERS,n)?USERS[n]:null;
// the no-follow stat, with the owner uid of everything under the Broker and socket directories replaced
const ownedBy=(uid)=>(p)=>{const s=lstatSync(p);const inside=[join(ws,'broker'),join(ws,'run')].some((d)=>p===d||p.startsWith(d+'/'));
  return inside?new Proxy(s,{get:(t,k)=>k==='uid'?uid:typeof t[k]==='function'?t[k].bind(t):t[k]}):s;};
async function strict(declared,fileOwner){
  let rows=null;
  const rc=await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace:(d)=>({...readWorkspace(d),profile:'strict',broker_user:declared}),paths,
    report:(r)=>{rows=r;return r.some((x)=>x.st==='FAIL')?1:0;},deps:{idOf,lstat:fileOwner===undefined?lstatSync:ownedBy(fileOwner)}});
  return {rc,rows,by:Object.fromEntries(rows.map((r)=>[r.name,r])),fails:rows.filter((r)=>r.st==='FAIL').map((r)=>r.name)};}
const OWNED=['Broker config owner','Broker directory','socket directory','evidence key'];
// actuator configs are owner-checked too, but only report a row when they fail
const OWNED_FAILS=[...OWNED,'actuator config'];

test('a declared Broker user that does not own the Broker files fails, naming the path, the expected user and the real owner uid (nobody)',async()=>{
  const d=await strict('nobody');   // the files really belong to the user running the test
  assert.equal(d.rc,1);assert.equal(d.by['separate OS user'].st,'PASS','the user exists and differs from this one: that alone proves nothing');
  assert.deepEqual([...d.fails].sort(),[...OWNED_FAILS].sort());
  for(const n of OWNED_FAILS){assert.match(d.by[n].msg,new RegExp('owned by uid '+me+', but the Broker user nobody is uid 65534'),n);assert.ok(d.by[n].msg.startsWith(ws+'/'),n+' names the path');assert.match(d.by[n].next,/chown nobody /,n);}
});
test('a declared Broker user that does not own the Broker files fails (daemon)',async()=>{
  const d=await strict('daemon');assert.equal(d.rc,1);assert.equal(d.by['separate OS user'].st,'PASS');assert.deepEqual([...d.fails].sort(),[...OWNED_FAILS].sort());
  assert.match(d.by['evidence key'].msg,/the Broker user daemon is uid 1/);
});
test('the files belong to the declared separate Broker user: every check passes',async()=>{
  const d=await strict('guardbroker',54321);assert.equal(d.rc,0,JSON.stringify(d.rows.filter((r)=>r.st==='FAIL')));assert.deepEqual(d.fails,[]);
  assert.equal(d.by['separate OS user'].st,'PASS');assert.match(d.by['separate OS user'].msg,/Broker uid 54321/);
  for(const n of OWNED)assert.equal(d.by[n].st,'PASS',n);
});
test('the files belong to another user than the declared one: fails even though both users are real',async()=>{
  const d=await strict('otherbroker',54321);assert.equal(d.rc,1);assert.deepEqual([...d.fails].sort(),[...OWNED_FAILS].sort());
  assert.match(d.by['Broker directory'].msg,/owned by uid 54321, but the Broker user otherbroker is uid 54322/);
});
test('root, the user running the check, and a user that does not exist fail as before',async()=>{
  for(const [bu,re] of [['root',/root \(uid 0\)/],['me',/user running this check/],['no-such-user-x9',/does not exist/],['',/does not exist/]]){
    const d=await strict(bu,undefined);assert.equal(d.rc,1,bu);assert.equal(d.by['separate OS user'].st,'FAIL',bu);assert.match(d.by['separate OS user'].msg,re,bu);}
  // even when the files look right for such a user, the user itself is refused
  const r=await strict('root',0);assert.equal(r.by['separate OS user'].st,'FAIL');
});
test('only a plain account name is looked up: option-like, numeric, spaced or non-string names are no user',()=>{
  for(const n of ['--help','-n','1000','a b','x;y','',null,undefined,42,{},'no-such-user-x9'])assert.equal(brokerUidOf(n),null,String(n));
  const r=spawnSync('/usr/bin/id',['-u','root'],{encoding:'utf8'});if(r.status===0)assert.equal(brokerUidOf('root'),0);
});
test('a light workspace is unchanged: only the separate-user check fails; the files belong to this user',async()=>{
  let rows=null;const rc=await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace,paths,report:(r)=>{rows=r;return r.some((x)=>x.st==='FAIL')?1:0;},deps:{}});
  assert.equal(rc,1);assert.deepEqual(rows.filter((r)=>r.st==='FAIL').map((r)=>r.name),['separate OS user']);
  for(const n of OWNED)assert.equal(rows.find((r)=>r.name===n).st,'PASS',n);
});
test('through the guard command: a real nobody (or daemon) that owns nothing here is refused (the files belong to this user)',()=>{
  const gj=join(ws,'guard.json');const orig=readFileSync(gj,'utf8');
  try{for(const bu of ['nobody','daemon']){
    const u=spawnSync('/usr/bin/id',['-u',bu],{encoding:'utf8'});if(u.status!==0||Number(u.stdout.trim())===me)continue;   // not on this host, or it is this user
    writeFileSync(gj,JSON.stringify({...JSON.parse(orig),profile:'strict',broker_user:bu}),{mode:0o600});
    const r=guard('doctor','--profile','strict','--dir',ws,'--json');const o=JSON.parse(r.out);
    assert.equal(r.rc,1,bu);assert.equal(o.checks.find((c)=>c.name==='separate OS user').st,'PASS',bu);
    for(const n of OWNED_FAILS){const c=o.checks.find((x)=>x.name===n);assert.equal(c.st,'FAIL',bu+' '+n);assert.match(c.msg,new RegExp('the Broker user '+bu+' is uid '+u.stdout.trim()),n);}}}
  finally{writeFileSync(gj,orig,{mode:0o600});}
});
