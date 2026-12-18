// safeMkdirSync: a swap right after mkdir (the directory was made, then moved or replaced before it was opened) is recorded: what can be
// removed is removed, what cannot is reported as left over and written to the journal, and the message says so (never "nothing was created").
// Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,readFileSync,existsSync,renameSync,symlinkSync,readdirSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {safeMkdirSync} from '../src/safe-mkdir.mjs';
import {ROOT} from './rig.mjs';
const tmpRoot=process.env.TMPDIR||join(ROOT,'.tmp-run');mkdirSync(tmpRoot,{recursive:true});
const base=mkdtempSync(join(tmpRoot,'mka-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const N=30;let n=0;
const fails=(fn)=>{try{fn();}catch(e){return e;}return null;};
const journal=join(base,'cleanup.jsonl');const last=()=>readFileSync(journal,'utf8').trim().split('\n').map((l)=>JSON.parse(l)).at(-1);
for(const noProc of [true,false])for(const how of ['moved and replaced by a link','moved and replaced by another directory']){
  test('swap right after mkdir, '+how+(noProc?' (no /proc/self/fd)':'')+': reported as left over and journaled ('+N+' times)',()=>{
    for(let i=0;i<N;i++){const root=join(base,'c'+(n++)),outside=join(root,'outside');mkdirSync(join(root,'w'),{recursive:true});mkdirSync(outside);
      const target=join(root,'w','new');let done=false;
      const e=fails(()=>safeMkdirSync(target,{mode:0o700},{noProc,journal,hook:(ev)=>{if(ev.phase==='after-mkdir'&&ev.name==='new'&&!done){done=true;renameSync(target,target+'.moved');
        if(how.includes('link'))symlinkSync(outside,target);else mkdirSync(target);}}}));
      assert.equal(e&&e.code,'PATH_CHANGED',String(e&&e.message));
      assert.doesNotMatch(e.message,/nothing was created/);assert.match(e.message,/could not remove: /);
      assert.deepEqual(e.leftover,[target]);const rec=last();assert.equal(rec.target,target);assert.deepEqual(rec.leftover,[target]);assert.equal(rec.via,noProc?'path':'fd');
      assert.deepEqual(readdirSync(outside),[],'nothing made outside');assert.ok(existsSync(target+'.moved'));}
  });}
