#!/usr/bin/env node
// guard-anchor-witness: the Tier 2 anchor witness daemon (src/anchor/witness-server.mjs). Run it as its own OS user, so that the
// Broker's user can neither read its key nor rewrite its log.
//   guard-anchor-witness init   --dir /abs/witness-dir            new witness: key (0600), sentinel and state; prints the key id
//   guard-anchor-witness check  --dir /abs/witness-dir            the start-up integrity check only (exit 0 ok, 1 refused)
//   guard-anchor-witness key-id --dir /abs/witness-dir            print the public key id (pin it in the Broker config)
//   guard-anchor-witness rotate-key --dir /abs/witness-dir [--reason TEXT]   opt-in key rotation (witness stopped); prints the new key id
//   guard-anchor-witness serve  --dir /abs/witness-dir --socket /abs/witness.sock [--allowed-uid UID[,UID...] --peercred-helper /abs/broker-peercred]
//                               [--preload /abs/libset-nondumpable.so] [--ready-file /abs/file] [--socket-mode 660|600]
// The directory must be 0700 and belong to the user running this command. serve refuses to start (exit 2, WITNESS_* code) when the
// state is missing, rolled back or inconsistent with the log, including the log and the state deleted together. With --preload the
// process re-executes itself once with that library preloaded (core dumps off, not dumpable), as the Broker does, and refuses to run
// otherwise. With --allowed-uid only those peer uids are answered (SO_PEERCRED through the helper). Keys are never printed.
import {parseArgs} from 'node:util';
import {isAbsolute,normalize} from 'node:path';
import {lstatSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {initWitness,openWitness,serveWitness,rotateWitnessDaemonKey} from '../src/anchor/witness-server.mjs';
import {socketPathMax,darwinCoreZero} from '../src/platform.mjs';
if(process.argv.slice(2).some((x)=>x==='--help'||x==='-h')){process.stdout.write('Usage: guard-anchor-witness <init|check|key-id|rotate-key|serve> --dir /abs/witness-dir [--socket /abs/witness.sock]\n');process.exit(0);}
const say=(o)=>process.stdout.write(JSON.stringify(o)+'\n');
const die=(rc,code)=>{say({ok:false,code});process.exit(rc);};
let a;try{a=parseArgs({allowPositionals:true,options:{dir:{type:'string'},socket:{type:'string'},'allowed-uid':{type:'string'},'peercred-helper':{type:'string'},
  preload:{type:'string'},'ready-file':{type:'string'},'socket-mode':{type:'string'},id:{type:'string'},reason:{type:'string'}}});}catch{die(2,'WITNESS_USAGE');}
const V=a.values,cmd=a.positionals[0];
const abs=(p)=>typeof p==='string'&&isAbsolute(p)&&normalize(p)===p;
if(a.positionals.length!==1||!['init','check','key-id','rotate-key','serve'].includes(cmd)||!abs(V.dir)||(V.reason!==undefined&&cmd!=='rotate-key'))die(2,'WITNESS_USAGE');
if(cmd==='rotate-key'){try{const r=rotateWitnessDaemonKey(V.dir,V.reason!==undefined?{reason:V.reason}:{});say({ok:true,...r,next:'set witness_socket.key_id to the new key_id'});process.exit(0);}catch(e){die(1,e.code??'WITNESS_ROTATION_FAILED');}}
if(cmd==='init'){try{const r=initWitness(V.dir);say({ok:true,key_id:r.key_id});process.exit(0);}catch(e){die(1,e.code??'WITNESS_INIT_FAILED');}}
if(cmd==='check'||cmd==='key-id'){const O=openWitness(V.dir,{readOnly:cmd==='key-id'});if(!O.ok)die(1,O.code);say({ok:true,key_id:O.key_id,...(cmd==='check'?{wseq:O.wseq,...(O.epoch>1?{epoch:O.epoch}:{})}:{})});process.exit(0);}
// serve
if(!abs(V.socket))die(2,'WITNESS_USAGE');
// a Unix socket path must fit sockaddr_un.sun_path (107 bytes plus the NUL on Linux): same code as before, now with the length and the limit
{const sm=socketPathMax(),n=Buffer.byteLength(V.socket);if(n>sm){say({ok:false,code:'WITNESS_SOCKET_BAD',message:'--socket path too long: '+n+' bytes (the Unix-socket limit is '+sm+' bytes)',next:'use a shorter --socket path'});process.exit(2);}}
const REEXEC='IMMUNE_GUARD_WITNESS_NODUMP_REEXEC';
const coreZero=()=>{try{const l=readFileSync('/proc/self/limits','utf8').split('\n').find((x)=>x.startsWith('Max core file size'));const f=l.slice(18).trim().split(/\s+/);return f[0]==='0'&&f[1]==='0';}catch{return false;}};
const nonDumpable=()=>{try{return process.getuid()!==0&&lstatSync('/proc/self/environ').uid===0;}catch{return false;}};
if(V.preload!==undefined){
  if(!abs(V.preload))die(2,'WITNESS_PRELOAD_BAD');
  if(process.platform==='darwin'){
    let st;try{st=lstatSync(V.preload);}catch{die(2,'WITNESS_PRELOAD_BAD');}
    if(st.isSymbolicLink()||!st.isFile()||(st.uid!==process.getuid()&&st.uid!==0)||(st.mode&0o022))die(2,'WITNESS_PRELOAD_BAD');
    if(!darwinCoreZero()){
      if(process.env[REEXEC]==='1')die(2,'WITNESS_DUMPABLE');
      if(typeof process.execve!=='function')die(2,'WITNESS_NODE_TOO_OLD');
      try{process.execve('/bin/sh',['/bin/sh','-c','ulimit -c 0 && exec "$@"','--',process.execPath,...process.execArgv,...process.argv.slice(1)],{...process.env,[REEXEC]:'1'});}catch{die(2,'WITNESS_DUMPABLE');}
    }
  }else if(!(coreZero()&&nonDumpable())){
    if(process.env[REEXEC]==='1')die(2,'WITNESS_DUMPABLE');
    let st;try{st=lstatSync(V.preload);}catch{die(2,'WITNESS_PRELOAD_BAD');}
    if(st.isSymbolicLink()||!st.isFile()||(st.uid!==process.getuid()&&st.uid!==0)||(st.mode&0o022))die(2,'WITNESS_PRELOAD_BAD');
    if(typeof process.execve!=='function')die(2,'WITNESS_NODE_TOO_OLD');
    try{process.execve(process.execPath,[process.execPath,...process.execArgv,...process.argv.slice(1)],{...process.env,LD_PRELOAD:V.preload,[REEXEC]:'1'});}catch{die(2,'WITNESS_DUMPABLE');}
  }
}
let allowed=null;
if(V['allowed-uid']!==undefined){allowed=V['allowed-uid'].split(',').map((x)=>/^[0-9]{1,10}$/.test(x)?Number(x):NaN);if(!allowed.length||allowed.some((x)=>!Number.isInteger(x)))die(2,'WITNESS_USAGE');
  const h=V['peercred-helper'];if(!abs(h))die(2,'WITNESS_PEERCRED_HELPER_BAD');let st;try{st=lstatSync(h);}catch{die(2,'WITNESS_PEERCRED_HELPER_BAD');}
  if(st.isSymbolicLink()||!st.isFile()||(st.uid!==process.getuid()&&st.uid!==0)||(st.mode&0o022)||!(st.mode&0o111))die(2,'WITNESS_PEERCRED_HELPER_BAD');}
const mode=V['socket-mode']===undefined?0o660:V['socket-mode']==='660'?0o660:V['socket-mode']==='600'?0o600:null;if(mode===null)die(2,'WITNESS_USAGE');
let srv;try{srv=await serveWitness({dir:V.dir,socket:V.socket,allowedUids:allowed,peercredHelper:allowed?V['peercred-helper']:null,socketMode:mode,...(V.id?{id:V.id}:{})});}
catch(e){die(2,typeof e?.code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code)?e.code:'WITNESS_START_FAILED');}
const ready={ready:true,pid:process.pid,socket:V.socket,key_id:srv.key_id,nondumpable:nonDumpable(),at:new Date().toISOString()};
if(V['ready-file']!==undefined){if(!abs(V['ready-file']))die(2,'WITNESS_USAGE');writeFileSync(V['ready-file'],JSON.stringify(ready)+'\n',{mode:0o600});chmodSync(V['ready-file'],0o600);}
say(ready);
const stop=async()=>{await srv.close();process.exit(0);};
process.on('SIGTERM',stop);process.on('SIGINT',stop);
