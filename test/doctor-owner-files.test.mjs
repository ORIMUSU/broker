// guard doctor --profile strict: owner-side files (guard.json, the owner signer files, the workspace directory) must belong to the
// workspace owner or root, never to the Broker user; Broker-side files belong to the Broker user. Owners are faked with an injected
// no-follow stat (no second OS user, no sudo). Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,lstatSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
import {readWorkspace,paths} from '../src/cli/guard-cli.mjs';
import {doctorStrict} from '../src/cli/guard-harden-cli.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'of-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid(),BU=54321;
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
const ws=join(base,'ws');
{const i=guard('init','--dir',ws);assert.equal(i.rc,0,i.err);
 const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
 const h=guard('harden','--dir',ws,'--git-anchor-bare',bare,'--apply');assert.equal(h.rc,0,h.err);}
const idOf=(n)=>({guardbroker:BU})[n]??null;
// Broker-side paths belong to BU; extra = {path: {uid?, mode?}} overrides
const stat=(extra={})=>(p)=>{const s=lstatSync(p);const inside=[join(ws,'broker'),join(ws,'run')].some((d)=>p===d||p.startsWith(d+'/'));
  const o={...(inside?{uid:BU}:{}),...(extra[p]??{})};
  return Object.keys(o).length?new Proxy(s,{get:(t,k)=>Object.hasOwn(o,k)?o[k]:typeof t[k]==='function'?t[k].bind(t):t[k]}):s;};
async function strict(extra,declared='guardbroker'){let rows=null;
  const rc=await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace:(d)=>({...readWorkspace(d),profile:'strict',broker_user:declared}),paths,
    report:(r)=>{rows=r;return r.some((x)=>x.st==='FAIL')?1:0;},deps:{idOf,lstat:stat(extra)}});
  return {rc,by:Object.fromEntries(rows.map((r)=>[r.name,r])),fails:rows.filter((r)=>r.st==='FAIL').map((r)=>r.name).sort()};}
const GJ=join(ws,'guard.json'),AS=join(ws,'owner','allowed_signers'),GS=join(ws,'owner','grant_signers');
test('separate-user layout: owner-side files belong to the owner, Broker-side files to the Broker user: every check passes',async()=>{
  const d=await strict({});assert.deepEqual(d.fails,[]);assert.equal(d.rc,0);
  for(const n of ['workspace owner','workspace file','approval signers'])assert.equal(d.by[n].st,'PASS',n);
});
test('guard.json owned by the Broker user fails (workspace file), naming the path and both uids',async()=>{
  const d=await strict({[GJ]:{uid:BU}});assert.deepEqual(d.fails,['workspace file']);
  assert.ok(d.by['workspace file'].msg.startsWith(GJ));assert.match(d.by['workspace file'].msg,/never to the Broker user guardbroker \(uid 54321\)/);
});
test('guard.json writable by group or others, or owned by an unrelated user, fails',async()=>{
  assert.deepEqual((await strict({[GJ]:{mode:0o100664}})).fails,['workspace file']);
  assert.deepEqual((await strict({[GJ]:{uid:me+4242}})).fails,['workspace file']);
});
test('an owner signer file owned by the Broker user fails; owned by root it passes',async()=>{
  const d=await strict({[AS]:{uid:BU}});assert.deepEqual(d.fails,['approval signers']);assert.match(d.by['approval signers'].msg,/never to the Broker user/);
  const g=await strict({[GS]:{uid:BU}});assert.deepEqual(g.fails,['grant signers']);
  assert.deepEqual((await strict({[AS]:{uid:0},[GS]:{uid:0},[GJ]:{uid:0}})).fails,[]);
});
test('a workspace directory that belongs to the Broker user fails (workspace owner)',async()=>{
  const d=await strict({[ws]:{uid:BU}});assert.ok(d.fails.includes('workspace owner'),JSON.stringify(d.fails));assert.match(d.by['workspace owner'].msg,/belongs to the Broker user/);
});
test('a light workspace is unchanged: guard.json and the signer files belong to this user and pass',async()=>{
  let rows=null;await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace,paths,report:(r)=>{rows=r;return 1;},deps:{}});
  for(const n of ['workspace file','approval signers','grant signers'])assert.equal(rows.find((r)=>r.name===n).st,'PASS',n);
  assert.equal(rows.find((r)=>r.name==='workspace owner'),undefined);
});
