// RC tool-table fixtures: a throwaway s4 Broker for ONE operation kind, built from s4's own conformance fixture for that kind
// (test/actuator-fixtures/<kind>.mjs: loopback mock counterparty or a Broker-owned directory; no network beyond 127.0.0.1), a throwaway
// approver key (test/ssh-approver.mjs) and the guard_wiring object for the shell config (host module: kinds-host.mjs).
import {mkdtempSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {fork} from 'node:child_process';
import {ROOT} from './u9-fx.mjs';
import {REAL} from './clear-fx.mjs';
import {s4SrcPin} from '../../../src/mcp/guard-wiring.mjs';
import {sockDir} from '../../helpers/sock-dir.mjs';
export const S4=ROOT;
export const KHOST=join(ROOT,'test','mcp','helpers','kinds-host.mjs');
const s4u=(rel)=>pathToFileURL(join(S4,rel)).href;
export const khostMod=()=>import(pathToFileURL(KHOST).href);
/** guard tool / MCP tool per Broker kind */
export const KINDS=Object.freeze({
  'discord.post':{mcp:'discord_post',guard:'discord_post'},
  'http.request':{mcp:'http_request',guard:'http_request'},
  'file.delete':{mcp:'file_delete',guard:'broker_file_delete'},
  'github.release':{mcp:'github_release',guard:'github_release'},
  'payment.refund':{mcp:'payment_refund',guard:'payment_refund'},
  'slack.post':{mcp:'slack_post',guard:'slack_post'},
  'resource.delete':{mcp:'resource_delete',guard:'resource_delete'},
  'authority.grant':{mcp:'authority_grant',guard:'authority_grant'},
});
export async function startKindBroker(base,kind,behaviours=['ok'],brokerExtra={}){
  const rig=await import(s4u('test/rig.mjs'));const H=await import(s4u('test/conformance/harness.mjs'));const SA=await import(s4u('test/ssh-approver.mjs'));
  const fx=await H.loadFixture(kind);const dels=H.delegationSet(kind,fx,new Date(Date.now()+3600000).toISOString());
  const bc=await childCounterparty(base,kind);
  // from here on every failure (a socket path too long, a Broker that does not come up, ...) stops the counterparty child first, so a
  // failed start never leaves a process behind or hangs the test run
  try{return await brokerOn(base,kind,bc,{rig,H,SA,fx,dels,brokerExtra});}catch(e){await bc.stop();throw e;}
}
async function brokerOn(base,kind,bc,{rig,H,SA,fx,dels,brokerExtra={}}){
  const d=bc.dir;const ap=SA.sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[REAL]},actuators:{[kind]:{}},guard_uids:[],approval:ap.cfg,...brokerExtra});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([dels.valid]),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=sockDir('r-');const sock=join(r,'b.sock');
  if(Buffer.byteLength(sock)>107)throw Object.assign(new Error('SOCKET_PATH_TOO_LONG: '+Buffer.byteLength(sock)+' bytes (limit 107); use a shorter TMPDIR / checkout path'),{code:'SOCKET_PATH_TOO_LONG'});
  const b=await rig.startBroker(base,d,sock,join(r,'b.ready'));
  const {delegationSha}=await import(s4u('src/delegation.mjs'));
  return {kind,dir:d,sock,ap,delSha:delegationSha(dels.valid),records:bc.records,args:bc.args,secrets:bc.secrets,
    stop:async()=>{try{rig.stopChild(b.child);}catch{}await bc.stop();},stderr:b.stderr};
}
/** the counterparty in a child process (see kinds-counterparty-child.mjs); records() / args() are async IPC calls */
export async function childCounterparty(base,kind){
  const ch=fork(join(ROOT,'test','mcp','helpers','kinds-counterparty-child.mjs'),[S4,kind,base],{stdio:['ignore','ignore','inherit','ipc'],env:process.env});
  let n=0;const waits=new Map();let ready;const readyP=new Promise((r,j)=>{ready=r;ch.once('exit',()=>j(new Error('counterparty child exited')));});
  ch.on('message',(m)=>{if(m&&m.ready){ready(m);return;}const w=waits.get(m.id);if(w){waits.delete(m.id);m.error?w.j(new Error(m.error)):w.r(m);}});
  const ask=(o)=>new Promise((r,j)=>{const id=++n;waits.set(id,{r,j});ch.send({...o,id});});
  let dir;try{({dir}=await Promise.race([readyP,new Promise((_,j)=>setTimeout(()=>j(new Error('counterparty child not ready in 30 s')),30000).unref())]));}
  catch(e){if(ch.exitCode===null&&ch.signalCode===null)ch.kill('SIGKILL');throw e;}
  return {dir,records:async()=>(await ask({op:'records'})).records,args:async(text)=>(await ask({op:'args',text})).args,secrets:async()=>(await ask({op:'secrets'})).secrets,
    stop:async()=>{if(ch.exitCode!==null||ch.signalCode!==null)return;const ex=new Promise((r)=>ch.once('exit',r));try{await Promise.race([ask({op:'stop'}),new Promise((r)=>setTimeout(r,3000))]);}catch{}
      if(ch.exitCode===null&&ch.signalCode===null)ch.kill('SIGKILL');await ex;}};
}
export function kindWiring(br,guardTool=KINDS[br.kind].guard){
  return {s4_dir:S4,s4_src_sha256:s4SrcPin(S4,{rootUid:REAL}),host_module:KHOST,
    host_options:{socket:br.sock,agent:'agent:c1',op_kind:br.kind,guard_tool:guardTool,delegation_sha:br.delSha,
      allowed_signers:br.ap.cfg.allowed_signers,krl:br.ap.cfg.krl,sig_dir:br.ap.cfg.sig_dir,labels:join(S4,'config','labels.default.json')}};
}
