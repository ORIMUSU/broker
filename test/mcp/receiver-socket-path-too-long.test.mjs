// The approval receiver's socket_path over 107 bytes (the Unix-socket limit on Linux): the config check refuses it before anything starts,
// the receiver refuses it at listen, and the launcher's refusal carries one GUARD_HINT line that names the length and the limit after the
// unchanged code line (STARTUP_CONFIG_BAD_VALUE / M8_RECEIVER_SOCKET_UNSAFE). The hint for the code says the limit too.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {listenApprovalReceiver,createApprovalReceiver,socketPathTooLong,SOCKET_PATH_MAX} from '../../src/mcp/approval-receiver.mjs';
import {startupCore} from '../../src/mcp/config-core.mjs';
import {startShellCore} from '../../src/mcp/launcher-core.mjs';
import {hintFor} from '../../src/mcp/hints.mjs';
import {ROOT,withU9Fx} from './helpers/u9-fx.mjs';
import {sockDir} from '../helpers/sock-dir.mjs';
const FBASE=sockDir('rl-',16);
test.after(()=>{rmSync(FBASE,{recursive:true,force:true});});
const longPath=(n)=>{const p=join(FBASE,'r'.repeat(Math.max(1,n-FBASE.length-6))+'.sock');assert.equal(Buffer.byteLength(p),n);return p;};
const TOO_LONG=(n)=>new RegExp('approval_receiver\\.socket_path is too long: '+n+' bytes \\(the Unix-socket limit is 107 bytes\\); use a shorter path');
const seams=()=>({ownerUid:process.getuid(),fileOwnerUid:process.getuid(),ancestorUids:[process.getuid(),0],afterLstat:null,rootUid:process.getuid()});
const rcv=()=>createApprovalReceiver({cards:()=>[],approve:async()=>({ok:false}),withdraw:()=>false,refused:()=>{}});

test('approval receiver config: a socket_path over 107 bytes is refused at config load with its length and the limit; 107 bytes passes',async()=>{
  assert.equal(SOCKET_PATH_MAX,107);
  await withU9Fx(async(fx)=>{
    const p=longPath(131);fx.writeCfg((c)=>{c.approval_receiver={socket_path:p};});
    const r=startupCore(fx.cfgPath,seams());
    assert.equal(r.ok,false);assert.equal(r.code,'STARTUP_CONFIG_BAD_VALUE');assert.match(r.detail,TOO_LONG(131));
    const lines=r.stderr.split('\n');assert.equal(lines[0],'STARTUP_CONFIG_BAD_VALUE','the code line stays first and unchanged');assert.match(lines[1],/^GUARD_HINT: /);assert.match(lines[1],TOO_LONG(131));
    // the launcher passes the same two lines on
    const s=await startShellCore([fx.cfgPath],{loadConfig:(f)=>startupCore(f,seams()),hostUids:()=>({ok:true}),now:Date.now});
    assert.deepEqual([s.ok,s.rc,s.code],[false,2,'STARTUP_CONFIG_BAD_VALUE']);assert.equal(s.stderr,r.stderr);
    fx.writeCfg((c)=>{c.approval_receiver={socket_path:longPath(107)};});
    const ok=startupCore(fx.cfgPath,seams());assert.equal(ok.ok,true,JSON.stringify(ok));
  });
});
test('approval receiver listen: a socket path over 107 bytes is M8_RECEIVER_SOCKET_UNSAFE with a detail naming the length and the limit; other unsafe paths have no detail',async()=>{
  const r=await listenApprovalReceiver(rcv(),longPath(150));
  assert.deepEqual([r.ok,r.code],[false,'M8_RECEIVER_SOCKET_UNSAFE']);assert.match(r.detail,TOO_LONG(150));
  const o=await listenApprovalReceiver(rcv(),join(FBASE,'missing-dir','a.sock'));assert.deepEqual([o.ok,o.code,o.detail],[false,'M8_RECEIVER_SOCKET_UNSAFE',undefined]);
  assert.equal(socketPathTooLong(longPath(107)),null);assert.match(socketPathTooLong(longPath(108),'approval_receiver.socket_path'),TOO_LONG(108));
});
test('the hint for M8_RECEIVER_SOCKET_UNSAFE names the 107-byte limit',()=>{
  const h=hintFor('M8_RECEIVER_SOCKET_UNSAFE');assert.match(h.next,/at most 107 bytes/);assert.match(h.next,/mode 0700/);
});
