// safeMkdirSync with trustedUids (the strict profile): a path that passes through a symbolic link is refused before anything is created, and
// the folders above the path as given (not only above its resolved form) must pass the ownership policy. Owners are mocked with the
// injected stat; a real concurrent swap runs in a separate helper process (no hooks). Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,readdirSync,symlinkSync,existsSync,statSync,chmodSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {safeMkdirSync} from '../src/safe-mkdir.mjs';
import {ROOT} from './rig.mjs';
const tmpRoot=process.env.TMPDIR||join(ROOT,'.tmp-run');mkdirSync(tmpRoot,{recursive:true});
const base=mkdtempSync(join(tmpRoot,'mks-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid(),AGENT=me+5555,N=30;
const fails=(fn)=>{try{fn();}catch(e){return e;}return null;};
const tree=(d)=>{const out=[];const walk=(p)=>{for(const e of readdirSync(p,{withFileTypes:true})){const q=join(p,e.name);out.push(q);if(e.isDirectory()&&!e.isSymbolicLink())walk(q);}};walk(d);return out;};
test('a symbolic link planted beforehand in a folder the agent owns: refused, nothing created at the link target or anywhere else ('+N+' times)',()=>{
  let created=0,refused=0;
  for(let i=0;i<N;i++){const A=join(base,'agent'+i),B=join(base,'broker'+i);mkdirSync(A);mkdirSync(B);symlinkSync(B,join(A,'link'));
    const stat=(p)=>p===A?{uid:AGENT}:null;
    const e=fails(()=>safeMkdirSync(join(A,'link','ws','x'),{mode:0o700},{trustedUids:[me],stat}));
    if(e&&e.code==='PATH_UNTRUSTED'&&/nothing was created/.test(e.message))refused++;
    created+=tree(B).length+tree(A).filter((p)=>p!==join(A,'link')).length;}
  assert.equal(refused,N);assert.equal(created,0);
});
test('the link itself is refused even when every folder belongs to a trusted user (strict), and the message names it',()=>{
  for(let i=0;i<N;i++){const A=join(base,'own'+i),B=join(base,'dest'+i);mkdirSync(A);mkdirSync(B);symlinkSync(B,join(A,'link'));
    const e=fails(()=>safeMkdirSync(join(A,'link','ws'),{mode:0o700},{trustedUids:[me]}));
    assert.equal(e&&e.code,'PATH_UNTRUSTED');assert.match(e.detail,/link is a symbolic link/);assert.deepEqual(tree(B),[]);}
});
test('an untrusted folder above the path as given is refused, even when it is not on the resolved path',()=>{
  const A=join(base,'ag'),B=join(base,'br');mkdirSync(A);mkdirSync(B);
  const e=fails(()=>safeMkdirSync(join(A,'..','br','ws'),{mode:0o700},{trustedUids:[me],stat:(p)=>p===B?{uid:AGENT}:null}));
  assert.equal(e&&e.code,'PATH_UNTRUSTED');assert.equal(existsSync(join(B,'ws')),false);
});
test('legitimate paths are unchanged: strict without links creates as before; without trustedUids an existing link is still followed',()=>{
  for(let i=0;i<N;i++){const r=join(base,'plain'+i);assert.equal(safeMkdirSync(join(r,'x','y'),{mode:0o700},{trustedUids:[me]}),r);
    assert.equal(statSync(join(r,'x','y')).mode&0o777,0o700);assert.equal(safeMkdirSync(join(r,'x','y'),{mode:0o700},{trustedUids:[me]}),undefined);}
  const A=join(base,'light'),B=join(base,'lightdest');mkdirSync(A);mkdirSync(B);symlinkSync(B,join(A,'link'));
  assert.equal(safeMkdirSync(join(A,'link','ws'),{mode:0o700}),join(B,'ws'));
});
test('a real concurrent swap, no hooks: a helper process puts the link in and takes it out while 1000 strict calls run; nothing reaches the link target, no call hangs',async(t)=>{
  const X=join(base,'race'),B=join(base,'race-dest'),L=join(X,'link'),ready=join(base,'race-ready');mkdirSync(X);mkdirSync(B);
  const code="const fs=require('node:fs');fs.writeFileSync("+JSON.stringify(ready)+",String(process.pid));for(;;){try{fs.symlinkSync("+JSON.stringify(B)+","+JSON.stringify(L)+");}catch{}try{fs.unlinkSync("+JSON.stringify(L)+");}catch{}}";
  const h=spawn(process.execPath,['-e',code],{stdio:'ignore'});const pid=h.pid;t.diagnostic('swap helper pid '+pid);
  try{const t0=Date.now();while(!existsSync(ready)&&Date.now()-t0<10000)await new Promise((r)=>setTimeout(r,10));assert.ok(existsSync(ready),'helper started');
    const tally={};let maxMs=0,outside=0;
    for(let i=0;i<1000;i++){const s=Date.now();const e=fails(()=>safeMkdirSync(join(L,'ws'),{mode:0o700},{trustedUids:[me]}));maxMs=Math.max(maxMs,Date.now()-s);
      const k=e?String(e.code):'created';tally[k]=(tally[k]??0)+1;
      outside+=tree(B).length;if(!e)rmSync(L,{recursive:true,force:true});}
    t.diagnostic('outcomes '+JSON.stringify(tally)+' max '+maxMs+' ms');
    assert.equal(outside,0,'nothing at the link target');assert.ok(maxMs<5000,'no call hangs');
    assert.deepEqual(readdirSync(X).filter((n)=>n!=='link'),[],'nothing else next to the link');
    assert.ok((tally.PATH_UNTRUSTED??0)+(tally.PATH_CHANGED??0)>0,'the swap was seen');
  }finally{h.kill('SIGKILL');if(h.exitCode===null&&h.signalCode===null)await once(h,'exit');}
  assert.throws(()=>process.kill(pid,0),{code:'ESRCH'},'the helper has exited');
});
test('guard init --profile strict through a symbolic link: GUARD_DIR_UNTRUSTED and nothing created',()=>{
  const B=join(base,'init-dest');mkdirSync(B);symlinkSync(B,join(base,'init-link'));
  const r=spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),'init','--dir',join(base,'init-link','ws'),'--profile','strict','--broker-user','guardbrokerzz'],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{...process.env,TMPDIR:base}});
  assert.equal(r.status,2,r.stdout+r.stderr);assert.match(r.stderr,/GUARD_DIR_UNTRUSTED/);assert.match(r.stderr,/symbolic link/);assert.deepEqual(readdirSync(B),[]);
});
