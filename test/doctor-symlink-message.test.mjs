// guard doctor names a symbolic link as a symbolic link, instead of showing the link's own mode (777). Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,renameSync,symlinkSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'dl-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const guard=(...a)=>{const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});return {rc:r.status,out:r.stdout,err:r.stderr};};
test('a key file replaced by a symbolic link: both doctors say "symbolic link", never "777"',()=>{
  const ws=join(base,'ws');assert.equal(guard('init','--dir',ws).rc,0);
  const bare=join(base,'anchor.git');spawnSync('/usr/bin/git',['init','-q','--bare',bare],{env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  assert.equal(guard('harden','--dir',ws,'--git-anchor-bare',bare,'--apply').rc,0);
  const k=join(ws,'broker','evidence-hmac.key');renameSync(k,k+'.real');symlinkSync(k+'.real',k);
  for(const args of [['doctor','--dir',ws,'--json'],['doctor','--profile','strict','--dir',ws,'--json']]){
    const d=guard(...args);const o=JSON.parse(d.out);
    const rows=o.checks.filter((c)=>c.msg.includes(k));assert.ok(rows.length>0,args.join(' ')+': '+d.out.slice(0,400));
    for(const r of rows){assert.equal(r.st,'FAIL');assert.match(r.msg,/is a symbolic link \(not followed\)/);}
    assert.ok(!o.checks.some((c)=>c.msg==='777'),args.join(' '));}
});
