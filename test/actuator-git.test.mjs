// S3 git.push, operation-specific: fast-forward only (the tip moved after resolve -> NOT_SENT TARGET_CHANGED, the ref untouched),
// paths cannot escape the tree, only configured refs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import * as A from '../src/actuators/git-push.mjs';
import * as F from './actuator-fixtures/git.push.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gp-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const ENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'};
const g=(dir,...a)=>spawnSync('/usr/bin/git',['--git-dir='+dir,...a],{env:ENV,encoding:'utf8'}).stdout.trim();
test('the tip moved between resolve and execute: NOT_SENT TARGET_CHANGED, no non-fast-forward push, ref untouched',async()=>{
  const cp=await F.counterparty(base);const ctx=cp.ctxFor();const r=await A.resolveTarget({args:F.args('first')},ctx);assert.equal(r.ok,true);
  const ok=await A.execute((await A.resolveTarget({args:F.args('someone else')},ctx)).plan,'a'.repeat(32),ctx);assert.equal(ok.outcome,'DELIVERED');
  const bare=ctx.config.bare;const before=g(bare,'rev-parse','refs/heads/trial');
  const x=await A.execute(r.plan,'b'.repeat(32),ctx);assert.deepEqual([x.outcome,x.code],['NOT_SENT','TARGET_CHANGED']);
  assert.equal(g(bare,'rev-parse','refs/heads/trial'),before);assert.equal(cp.records(),1);
});
test('paths and refs: no .., absolute, dot segments; only configured refs',async()=>{
  const cp=await F.counterparty(base);const ctx=cp.ctxFor();
  for(const p of ['../x','/etc/x','.git/config','a/../b','a//b'])assert.equal((await A.resolveTarget({args:{ref:'refs/heads/trial',path:p,content:'x'}},ctx)).code,'GIT_PATH_BAD',p);
  assert.equal((await A.resolveTarget({args:{ref:'refs/heads/main',path:'a',content:'x'}},ctx)).code,'GIT_UNKNOWN_REF');
});
