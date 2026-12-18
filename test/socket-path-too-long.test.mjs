// A Unix socket path longer than 107 bytes (the sockaddr_un limit on Linux) is refused with a message that says the path is too long,
// with its length and the limit: guard-anchor-witness serve --socket, the Broker config's anchor.witness_socket.path (at Broker start and
// in guard harden), and the witness client itself. The codes stay as before (WITNESS_SOCKET_BAD, ANCHOR_CONFIG_BAD, ANCHOR_SINK_BAD).
// Nothing listens: each path is refused before a socket is made. Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';
import {createWitnessSocketSink} from '../src/anchor/witness-client.mjs';
import {buildTier2Sinks} from '../src/anchor/config.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'sl-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const longPath=(n)=>{const p=join(base,'s'.repeat(Math.max(1,n-base.length-6))+'.sock');assert.equal(Buffer.byteLength(p),n);return p;};
const TOO_LONG=(n)=>new RegExp('too long: '+n+' bytes \\(the Unix-socket limit is 107 bytes\\)');
const KEY='0'.repeat(32);

test('witness serve --socket: a path over 107 bytes is refused as too long, with its length and the limit (code WITNESS_SOCKET_BAD)',()=>{
  const wd=join(base,'w');mkdirSync(wd,{mode:0o700});
  const W=(...a)=>spawnSync(process.execPath,[join(ROOT,'tools','guard-anchor-witness.mjs'),...a],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',TMPDIR:base}});
  assert.equal(W('init','--dir',wd).status,0);
  const p=longPath(130);const r=W('serve','--dir',wd,'--socket',p);
  assert.equal(r.status,2);const o=JSON.parse(r.stdout.trim().split('\n').pop());
  assert.equal(o.ok,false);assert.equal(o.code,'WITNESS_SOCKET_BAD');assert.match(o.message,TOO_LONG(130));assert.match(o.next,/shorter --socket path/);
  const q=W('serve','--dir',wd,'--socket',longPath(108));assert.equal(q.status,2);assert.match(JSON.parse(q.stdout.trim()).message,TOO_LONG(108));
});
test('witness client and anchor config: a witness socket path over 107 bytes names its length and the limit; 107 bytes is accepted',()=>{
  const p=longPath(140);
  assert.throws(()=>createWitnessSocketSink({socket:p,keyId:KEY}),(e)=>e.code==='ANCHOR_SINK_BAD'&&TOO_LONG(140).test(e.detail));
  assert.throws(()=>buildTier2Sinks({witness_socket:{path:p,key_id:KEY}}),(e)=>e.code==='ANCHOR_CONFIG_BAD'&&/^anchor\.witness_socket\.path: the witness socket path is too long/.test(e.detail)&&TOO_LONG(140).test(e.detail));
  assert.equal(buildTier2Sinks({witness_socket:{path:longPath(107),key_id:KEY}}).length,1);
  // other bad values keep the plain code, without a length message
  assert.throws(()=>buildTier2Sinks({witness_socket:{path:join(base,'a.sock'),key_id:'x'}}),(e)=>e.code==='ANCHOR_CONFIG_BAD'&&e.detail===undefined);
});
test('Broker start: anchor.witness_socket.path over 107 bytes stops the start with BROKER_ANCHOR: ANCHOR_CONFIG_BAD and says the path is too long',async()=>{
  const {brokerDir,enableActuate,startBroker,startMock,stopChild}=await import('./rig.mjs');
  const mock=await startMock(base);
  try{const d=brokerDir(base,{port:mock.port});enableActuate(d,{base});const f=join(d,'guard-broker.json');const c=JSON.parse(readFileSync(f,'utf8'));
    c.anchor={require:'all',witness_socket:{path:longPath(120),key_id:KEY}};writeFileSync(f,JSON.stringify(c),{mode:0o600});chmodSync(f,0o600);
    let err=null,b=null;try{b=await startBroker(base,d,join(d,'b.sock'),join(d,'ready.json'));}catch(e){err=e;}
    if(b)stopChild(b.child);
    assert.ok(err,'the Broker does not start');assert.equal(err.code,2);
    assert.match(err.stderr,/BROKER_ANCHOR: ANCHOR_CONFIG_BAD \(anchor\.witness_socket\.path: the witness socket path is too long: 120 bytes \(the Unix-socket limit is 107 bytes\); use a shorter path\)/);
  }finally{mock.stop();}
});
test('guard harden --witness-socket: a path over 107 bytes is refused as too long, with its length and the limit',()=>{
  const ws=join(base,'ws');const G=(...a)=>spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',env:{...process.env,TMPDIR:base}});
  const i=G('init','--dir',ws);assert.equal(i.status,0,i.stderr);
  const h=G('harden','--dir',ws,'--witness-socket',longPath(125),'--witness-key-id',KEY);
  assert.notEqual(h.status,0);const all=h.stdout+h.stderr;assert.match(all,/GUARD_HARDEN_TIER2_BAD/);assert.match(all,TOO_LONG(125));
});
