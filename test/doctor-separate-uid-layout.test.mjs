// guard doctor --profile strict in the recommended separate-user layout: the Broker user owns broker/ and run/ (run/ is 2750, its group
// the agent's), the owner owns the workspace (0710: the Broker user and the agent pass through it by the group, nobody else lists it) and the signer
// folder, and the check runs as the Broker user, as root or as the owner. No second OS user and no sudo: the users come from an injected
// user table and the owner uids from an injected no-follow stat; everything lives under TMPDIR (= .tmp-run). Each unsafe variant of the
// layout (readable or writable workspace, writable socket directory, a symlink, a wrong owner, an unsafe parent folder or signer folder)
// still fails, and so does running as the Broker user when no separate agent user is declared.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,lstatSync,chmodSync,mkdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
import {readWorkspace,paths} from '../src/cli/guard-cli.mjs';
import {doctorStrict} from '../src/cli/guard-harden-cli.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'su-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid();
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
const ws=join(base,'ws');
{const i=guard('init','--dir',ws);assert.equal(i.rc,0,i.err);
 const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
 const h=guard('harden','--dir',ws,'--git-anchor-bare',bare,'--require','all','--apply');assert.equal(h.rc,0,h.err);}
// the recommended modes (real, on disk): workspace and owner folder 0710, socket directory 2750
chmodSync(ws,0o710);chmodSync(join(ws,'owner'),0o710);chmodSync(join(ws,'run'),0o2750);
const BU=54321,AU=54400;
const USERS={guardbroker:BU,agentu:AU,samebroker:BU};
const idOf=(n)=>Object.prototype.hasOwnProperty.call(USERS,n)?USERS[n]:null;
const inBroker=(p)=>[join(ws,'broker'),join(ws,'run')].some((d)=>p===d||p.startsWith(d+'/'));
// over: path -> {uid?,mode?,link?} replaces what lstat reports for that path; the Broker and socket directories belong to BU
const fakeStat=(over={})=>(p)=>{const s=lstatSync(p);const o={...(inBroker(p)?{uid:BU}:{}),...(over[p]??{})};
  if(!Object.keys(o).length)return s;
  return new Proxy(s,{get:(t,k)=>k==='uid'&&o.uid!==undefined?o.uid:k==='mode'&&o.mode!==undefined?o.mode:k==='isSymbolicLink'&&o.link?()=>true:typeof t[k]==='function'?t[k].bind(t):t[k]});};
async function strict({uid=BU,agent='agentu',broker='guardbroker',over={},profile='strict'}={}){let rows=null;
  const rc=await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace:(d)=>{const w={...readWorkspace(d),profile};if(profile==='strict'){w.broker_user=broker;if(agent!==null)w.agent_user=agent;}return w;},paths,
    report:(r)=>{rows=r;return r.some((x)=>x.st==='FAIL')?1:0;},deps:{uid,idOf,lstat:fakeStat(over)}});
  return {rc,rows,by:Object.fromEntries(rows.map((r)=>[r.name,r])),fails:rows.filter((r)=>r.st==='FAIL').map((r)=>r.name)};}
const failsOf=(d)=>JSON.stringify(d.rows.filter((r)=>r.st==='FAIL'));

test('strict doctor: the recommended separate-user layout passes when the check runs as the Broker user, as root or as the owner',async()=>{
  for(const [who,uid] of [['Broker user',BU],['root',0],['owner',me]]){
    const d=await strict({uid});assert.equal(d.rc,0,who+': '+failsOf(d));
    for(const n of ['separate OS user','workspace directory','parent folders','signer folder','Broker directory','socket directory','evidence key','Broker config owner'])assert.equal(d.by[n]?.st,'PASS',who+': '+n);}
  const b=await strict();assert.match(b.by['separate OS user'].msg,/runs as the Broker user/);assert.equal(b.by['workspace directory'].msg,'710');
});
test('strict doctor: running as the Broker user without a declared agent user, with an agent user that is the Broker user, or in a workspace the Broker user owns, fails',async()=>{
  let d=await strict({agent:null});assert.equal(d.rc,1);assert.equal(d.by['separate OS user'].st,'FAIL');assert.match(d.by['separate OS user'].msg,/user running this check/);assert.match(d.by['separate OS user'].next,/--agent-user/);
  d=await strict({agent:'samebroker'});assert.equal(d.by['separate OS user'].st,'FAIL');assert.equal(d.by['agent user'].st,'FAIL');
  d=await strict({agent:'no-such-agent-x9'});assert.equal(d.by['separate OS user'].st,'FAIL');
  d=await strict({over:{[ws]:{uid:BU}}});assert.equal(d.by['separate OS user'].st,'FAIL');
});
test('strict doctor: a workspace folder that group or others can read or write fails; search bits alone pass',async()=>{
  for(const m of [0o755,0o751,0o733,0o717,0o777]){const d=await strict({over:{[ws]:{mode:0o40000|m}}});assert.equal(d.by['workspace directory'].st,'FAIL',m.toString(8));assert.match(d.by['workspace directory'].next,/chmod 0710 /);}
  for(const m of [0o700,0o701,0o710,0o711]){const d=await strict({over:{[ws]:{mode:0o40000|m}}});assert.equal(d.by['workspace directory'].st,'PASS',m.toString(8));}
  // one OS user (light): nobody else needs the workspace, so even search bits fail
  const l=await strict({profile:'light'});assert.equal(l.by['workspace directory'].st,'FAIL');assert.match(l.by['workspace directory'].next,/chmod 700 /);
});
test('strict doctor: a socket directory that is group-writable, a symlink or owned by another user fails',async()=>{
  const run=join(ws,'run');
  let d=await strict({over:{[run]:{mode:0o42770}}});assert.equal(d.by['socket directory'].st,'FAIL');
  d=await strict({over:{[run]:{link:true}}});assert.equal(d.by['socket directory'].st,'FAIL');assert.match(d.by['socket directory'].msg,/symlink/);
  d=await strict({over:{[run]:{uid:me}}});assert.equal(d.by['socket directory'].st,'FAIL');assert.match(d.by['socket directory'].msg,/owned by uid /);
  d=await strict({over:{[join(ws,'broker')]:{mode:0o40750}}});assert.equal(d.by['Broker directory'].st,'FAIL');
});
test('strict doctor: a parent folder that is a symlink, group-writable, world-writable and sticky, or owned by another user fails',async()=>{
  const up=dirname(ws);
  for(const [o,re] of [[{link:true},/symbolic link/],[{mode:0o40770},/writable by group or others/],[{uid:0,mode:0o41777},/writable by group or others/],[{uid:4242},/owned by uid 4242/]]){
    const d=await strict({over:{[up]:o}});assert.equal(d.by['parent folders'].st,'FAIL',JSON.stringify(o));assert.match(d.by['parent folders'].msg,re);assert.ok(d.by['parent folders'].msg.startsWith(up),'names the folder');}
  const ok=await strict({over:{[up]:{uid:0,mode:0o40755}}});assert.equal(ok.by['parent folders'].st,'PASS');
});
test('strict doctor: a signer folder that is group-writable or owned by the Broker user fails',async()=>{
  const own=join(ws,'owner');
  let d=await strict({over:{[own]:{mode:0o40731}}});assert.equal(d.by['signer folder'].st,'FAIL');
  d=await strict({over:{[own]:{uid:BU}}});assert.equal(d.by['signer folder'].st,'FAIL');assert.match(d.by['signer folder'].msg,/never to the Broker user/);
});
test('strict doctor: a Broker config this user cannot read says who can run the check',{skip:me===0?'runs as root':false},async()=>{
  const b=join(ws,'broker');chmodSync(b,0);
  try{const d=await strict({uid:me});assert.equal(d.rc,1);assert.equal(d.by['strict config'].st,'FAIL');assert.match(d.by['strict config'].msg,/cannot be read by this user/);
    assert.match(d.by['strict config'].next,/runuser -u guardbroker -- node bin\/guard.mjs doctor --profile strict/);assert.doesNotMatch(d.by['strict config'].next,/new directory/);}
  finally{chmodSync(b,0o700);}
});
test('guard init --profile strict prints the layout steps: pass-through workspace, the agent group on the socket directory, and the check as the Broker user',()=>{
  const id=(n)=>{const r=spawnSync('/usr/bin/id',['-u','--',n],{encoding:'utf8'});return r.status===0?Number(r.stdout.trim()):null;};
  const bu=['nobody','daemon','bin'].find((n)=>{const u=id(n);return u!==null&&u!==me&&u!==0;});const au=['daemon','bin','sys'].find((n)=>n!==bu&&id(n)!==null&&id(n)!==me&&id(n)!==0);
  assert.ok(bu&&au,'this host has two system users to name');
  const d1=join(base,'s1');const r=guard('init','--dir',d1,'--profile','strict','--broker-user',bu,'--agent-user',au);
  assert.equal(r.rc,0,r.err);
  assert.match(r.out,new RegExp('chmod 0710 '+d1+' '+d1+'/owner'));assert.match(r.out,new RegExp('chgrp "\\$\\(id -gn '+au+'\\)" '+d1+'/run && chmod 2750 '+d1+'/run'));
  assert.match(r.out,/--socket-mode 0660/);assert.match(r.out,new RegExp('runuser -u '+bu+' -- node \\S+ doctor --profile strict --dir '+d1));
  const d2=join(base,'s2');const r2=guard('init','--dir',d2,'--profile','strict','--broker-user',bu);
  if(r2.rc===0){assert.doesNotMatch(r2.out,/chgrp/);assert.doesNotMatch(r2.out,/--socket-mode/);assert.match(r2.out,/chmod 0710 /);}
});
