// strict profile: guard init and guard doctor refuse to run as the declared agent user (agent_user in guard.json).
// The running user is declared as the agent user; no second OS user and no sudo. Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,existsSync,chmodSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
import {readWorkspace,paths} from '../src/cli/guard-cli.mjs';
import {doctorStrict} from '../src/cli/guard-harden-cli.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'au-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid(),BU=54321;const meName=String(spawnSync('/usr/bin/id',['-un'],{encoding:'utf8'}).stdout).trim();
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
test('guard init --profile strict refuses to run as the declared agent user and creates nothing',()=>{
  const d=join(base,'refused');const r=guard('init','--dir',d,'--profile','strict','--broker-user','guardbrokerzz','--agent-user',meName);
  assert.notEqual(r.rc,0);assert.match(r.err+r.out,/GUARD_RUNNING_AS_AGENT/);assert.equal(existsSync(d),false);
});
test('guard init --profile strict --agent-user records agent_user in guard.json when run as another user',()=>{
  const d=join(base,'recorded');const r=guard('init','--dir',d,'--profile','strict','--broker-user','guardbrokerzz','--agent-user','agentzz');assert.equal(r.rc,0,r.out+r.err);
  const w=readWorkspace(d);assert.equal(w.agent_user,'agentzz');assert.equal(w.broker_user,'guardbrokerzz');
});
test('--agent-user needs the strict profile and must differ from the Broker user',()=>{
  const a=guard('init','--dir',join(base,'l'),'--agent-user','agentzz');assert.notEqual(a.rc,0);assert.match(a.err+a.out,/GUARD_USAGE/);
  const b=guard('init','--dir',join(base,'s'),'--profile','strict','--broker-user','guardbrokerzz','--agent-user','guardbrokerzz');assert.notEqual(b.rc,0);assert.match(b.err+b.out,/GUARD_USAGE/);
});
const ws=join(base,'ws');
{const i=guard('init','--dir',ws);assert.equal(i.rc,0,i.err);
 const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
 const h=guard('harden','--dir',ws,'--git-anchor-bare',bare,'--apply');assert.equal(h.rc,0,h.err);}
const stat=(p)=>{const s=lstatSync(p);const inside=[join(ws,'broker'),join(ws,'run')].some((d)=>p===d||p.startsWith(d+'/'));
  return inside?new Proxy(s,{get:(t,k)=>k==='uid'?BU:typeof t[k]==='function'?t[k].bind(t):t[k]}):s;};
async function strict(agent){let rows=null;const idOf=(n)=>({guardbroker:BU,agentyy:me+777,[meName]:me})[n]??null;
  await doctorStrict({json:true},{say:()=>{},wsDir:()=>ws,readWorkspace:(d)=>({...readWorkspace(d),profile:'strict',broker_user:'guardbroker',...(agent===undefined?{}:{agent_user:agent})}),paths,
    report:(r)=>{rows=r;return 1;},deps:{idOf,lstat:stat}});return rows.find((r)=>r.name==='agent user');}
test('guard doctor --profile strict fails when it runs as the declared agent user',async()=>{
  const r=await strict(meName);assert.equal(r.st,'FAIL');assert.match(r.msg,/running as the agent user/);
});
test('guard doctor --profile strict: agent user = Broker user fails, another user passes, none declared warns',async()=>{
  assert.equal((await strict('guardbroker')).st,'FAIL');
  assert.equal((await strict('agentyy')).st,'PASS');
  const w=await strict(undefined);assert.equal(w.st,'WARN');assert.match(w.msg,/declares no agent user/);
});
