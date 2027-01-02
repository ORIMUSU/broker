// Tier 2 anchor sink, Broker side: the witness daemon (src/anchor/witness-server.mjs, tools/guard-anchor-witness.mjs) over its Unix socket.
// The Broker holds no witness key. It pins the witness's public key id and accepts a receipt only when it names this sink, the pinned key
// id, the journal, seq, last_mac and body hash it sent, carries a 64-hex witness_mac and does not go back in the witness's own sequence
// for that journal. A socket that is missing or refuses, a timeout, a bad answer or a refusal is a failed publish: the anchor policy
// (src/anchor/policy.mjs) then runs nothing. The witness_mac itself is checked offline with the witness key (tools/guard-anchor.mjs).
import {createConnection} from 'node:net';
import {lstatSync} from 'node:fs';
import {SINK_CODES,bodyOk,bodySha256} from './sink.mjs';
import {socketPathMax} from '../platform.mjs';
const HEX64=/^[0-9a-f]{64}$/;
const KEYS=['v','sink','witness_key_id','wseq','journal','seq','last_mac','body_sha256','ts','witness_mac'].sort().join(',');
const fail=(code)=>Object.assign(Error(code),{code});
/** @param {{socket:string, keyId:string, id?:string, timeoutMs?:number}} o */
export function createWitnessSocketSink({socket,keyId,id='witness',timeoutMs=5000}){
  // a Unix socket path must fit sockaddr_un.sun_path (107 bytes plus the NUL on Linux); the refusal names the length and the limit
  {const sm=socketPathMax();if(typeof socket==='string'&&Buffer.byteLength(socket)>sm)throw Object.assign(fail(SINK_CODES.BAD),{detail:'the witness socket path is too long: '+Buffer.byteLength(socket)+' bytes (the Unix-socket limit is '+sm+' bytes)'});}
  if(typeof socket!=='string'||!socket.startsWith('/')||Buffer.byteLength(socket)>socketPathMax()||typeof keyId!=='string'||!/^[0-9a-f]{32}$/.test(keyId)||
    typeof id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(id)||!Number.isInteger(timeoutMs)||timeoutMs<100||timeoutMs>60000)throw fail(SINK_CODES.BAD);
  const seen=new Map();   // journal -> highest witness sequence number confirmed so far (this process)
  function call(q){return new Promise((resolve)=>{let buf='',done=false;
    const fin=(v)=>{if(done)return;done=true;clearTimeout(t);try{c.destroy();}catch{}resolve(v);};
    const c=createConnection(socket);c.setEncoding('utf8');
    const t=setTimeout(()=>fin({ok:false,code:SINK_CODES.TIMEOUT}),timeoutMs);
    c.on('connect',()=>{try{c.write(JSON.stringify(q)+'\n');}catch{fin({ok:false,code:SINK_CODES.UNAVAILABLE});}});
    c.on('error',()=>fin({ok:false,code:SINK_CODES.UNAVAILABLE}));
    c.on('data',(d)=>{buf+=d;if(buf.length>1<<20)return fin({ok:false,code:SINK_CODES.UNAVAILABLE});const i=buf.indexOf('\n');if(i<0)return;
      let o;try{o=JSON.parse(buf.slice(0,i));}catch{return fin({ok:false,code:SINK_CODES.UNAVAILABLE});}
      fin(o&&typeof o==='object'&&!Array.isArray(o)?o:{ok:false,code:SINK_CODES.UNAVAILABLE});});
    c.on('end',()=>fin({ok:false,code:SINK_CODES.UNAVAILABLE}));});}
  let noStamp=false;
  const codeOf=(r)=>r&&typeof r.code==='string'&&/^ANCHOR_[A-Z_]{1,40}$/.test(r.code)?r.code:SINK_CODES.UNAVAILABLE;
  /** the static part of the receipt check (shape, sink, key id, journal) */
  function shapeOk(rc,journal){
    if(!rc||typeof rc!=='object'||Array.isArray(rc)||Object.keys(rc).sort().join(',')!==KEYS)return false;
    return rc.v===1&&rc.sink===id&&rc.witness_key_id===keyId&&rc.journal===journal&&Number.isInteger(rc.wseq)&&rc.wseq>=1&&Number.isInteger(rc.seq)&&rc.seq>=0&&
      typeof rc.last_mac==='string'&&HEX64.test(rc.last_mac)&&typeof rc.body_sha256==='string'&&HEX64.test(rc.body_sha256)&&typeof rc.witness_mac==='string'&&HEX64.test(rc.witness_mac)&&
      typeof rc.ts==='string'&&rc.ts.length<=40;}
  return Object.freeze({id,tier:2,kind:'witness-socket',
    async publish(body){
      if(!bodyOk(body))return {ok:false,code:SINK_CODES.BODY};
      const r=await call({v:1,op:'publish',body});
      if(!r||r.ok!==true)return {ok:false,code:codeOf(r)};
      const rc=r.receipt;
      if(!shapeOk(rc,body.journal)||rc.seq!==body.seq||rc.last_mac!==body.last_mac||rc.body_sha256!==bodySha256(body))return {ok:false,code:SINK_CODES.RECEIPT};
      const prev=seen.get(body.journal)??0;if(rc.wseq<prev)return {ok:false,code:SINK_CODES.ROLLBACK};   // the witness's own sequence went back
      seen.set(body.journal,rc.wseq);return {ok:true,receipt:rc};},
    async latest(journal){
      const r=await call({v:1,op:'latest',journal});
      if(!r||r.ok!==true)return {ok:false,code:codeOf(r)};
      if(r.body===null||r.body===undefined)return {ok:true,body:null};
      if(!bodyOk(r.body)||r.body.journal!==journal)return {ok:false,code:SINK_CODES.BODY};
      const rc=r.receipt;if(!shapeOk(rc,journal)||rc.seq!==r.body.seq||rc.last_mac!==r.body.last_mac||rc.body_sha256!==bodySha256(r.body))return {ok:false,code:SINK_CODES.RECEIPT};
      seen.set(journal,Math.max(seen.get(journal)??0,rc.wseq));return {ok:true,body:r.body,receipt:rc};},
    /** a token that changes with the witness log; an older witness does not answer it */
    async stamp(){if(noStamp)return {ok:true,stamp:null};const r=await call({v:1,op:'stamp'});
      if(r&&r.ok===false&&r.code==='WITNESS_REQUEST_BAD'){noStamp=true;return {ok:true,stamp:null};}
      if(!r||r.ok!==true)return {ok:false,code:codeOf(r)};
      if(r.key_id!==keyId||typeof r.stamp!=='string'||!HEX64.test(r.stamp))return {ok:false,code:SINK_CODES.RECEIPT};
      return {ok:true,stamp:r.stamp};},
    async health(){const r=await call({v:1,op:'health'});if(!r||r.ok!==true)return {ok:false,code:codeOf(r)};
      return r.key_id===keyId?{ok:true}:{ok:false,code:SINK_CODES.RECEIPT};},
    checkReceipt(rc,body){return shapeOk(rc,body.journal);},
    describe(){let independent=false;try{independent=lstatSync(socket).uid!==process.getuid();}catch{}return {id,tier:2,kind:'witness-socket',independent};},
  });
}
