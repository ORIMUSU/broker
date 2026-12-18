// Test fixtures: a throwaway s4 Broker (own state dir under the test base, loopback/local only: a LOCAL bare git repo as the git.push counterparty,
// no network), a throwaway approver key (s4 test/ssh-approver.mjs), the guard_wiring object for the mcp-shell config, and the seam env with the REAL
// wiring loader (rootUid = the test uid stands in for root; root ownership itself is NOT proved here). The s4 checkout is used READ-ONLY: its src tree is
// pinned and imported through guard-wiring.mjs; its test helpers (rig.mjs, conformance harness, git.push fixture, ssh-approver.mjs) are imported to run
// the Broker exactly as s4's own tests do. Nothing here touches /var/lib/guard-broker-*, a production key or a running Broker.
import {existsSync,mkdtempSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {ROOT,seamEnv} from './u9-fx.mjs';
import {REAL} from './clear-fx.mjs';
import {loadGuardWiring,s4SrcPin} from '../../../src/mcp/guard-wiring.mjs';
import {sockDir} from '../../helpers/sock-dir.mjs';
export const S4=process.env.MCP_S4_DIR||ROOT;
export const S4_SKIP=process.env.MCP_S4_SKIP==='1'||!existsSync(join(S4,'src','guard.mjs'))?'s4 checkout absent (MCP_S4_DIR) or MCP_S4_SKIP=1':false;
export const HOST=join(ROOT,'test','mcp','helpers','u11-host.mjs');
export const REF='refs/heads/trial';
const s4u=(rel)=>pathToFileURL(join(S4,rel)).href;
export const hostMod=()=>import(pathToFileURL(HOST).href);
export const seamWiredEnv=(o={})=>seamEnv({wireGuard:(w)=>loadGuardWiring(w,{rootUid:REAL,requireProdGuard:false}),...o});
/** a throwaway Broker for git.push. behaviours: the s4 git.push fixture's fault list (one per push: 'ok' | 'error_created' | ...). */
export async function startS4Broker(base,behaviours=['ok']){
  const rig=await import(s4u('test/rig.mjs'));const H=await import(s4u('test/conformance/harness.mjs'));const SA=await import(s4u('test/ssh-approver.mjs'));
  const fx=await H.loadFixture('git.push');const dels=H.delegationSet('git.push',fx,new Date(Date.now()+3600000).toISOString());
  const bc=await fx.brokerCounterparty(base,behaviours);const d=bc.dir;const ap=SA.sshApprover(base);
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[REAL]},actuators:{'git.push':{}},guard_uids:[],approval:ap.cfg});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([dels.valid]),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
  const r=sockDir('r-');const sock=join(r,'b.sock');
  const b=await rig.startBroker(base,d,sock,join(r,'b.ready'));
  const {delegationSha}=await import(s4u('src/delegation.mjs'));
  return {sock,ap,dels,delSha:delegationSha(dels.valid),records:bc.records,bare:bc.canary,
    stop:()=>{try{rig.stopChild(b.child);}catch{}try{bc.stop();}catch{}},stderr:b.stderr};
}
/** the guard_wiring config object for a running throwaway Broker */
export function wiringFor(br,{env='E-P',shape='ok',host=HOST,s4=S4,pin}={}){
  return {s4_dir:s4,s4_src_sha256:pin??s4SrcPin(s4,{rootUid:REAL}),host_module:host,
    host_options:{socket:br.sock,agent:'agent:c1',delegation_sha:br.delSha,allowed_signers:br.ap.cfg.allowed_signers,krl:br.ap.cfg.krl,sig_dir:br.ap.cfg.sig_dir,
      labels:join(S4,'config','labels.default.json'),env,shape}};
}
