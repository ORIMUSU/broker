// IMMUNE Guard MCP shell: launcher wiring, CORE. Trusted side; never reachable from an MCP tool.
// startShellCore(argv, env) runs the start-up chain in this order; the FIRST failure refuses with ONE code (rc 2, nothing on stdout) and undoes what it took:
//   1 argv: exactly one non-empty config path                                     LAUNCH_USAGE
//   2 config (root-owned signer files, lock parent, store dirs)                STARTUP_CONFIG_*
//   3 guard_host_uids: the shell's uid is NOT a Guard-host uid                 STARTUP_HOST_UIDS_* / STARTUP_SHELL_UID_IS_GUARD_HOST / STARTUP_UID_UNKNOWN
//   4 owner-clear verifier set-up (profile, allowed_signers, krl root-owned; principal; NS.CLEAR; ssh-keygen present)
//                                                                                  NOT_ROOT_OWNED / PROFILE_PRINCIPAL_MISMATCH / SSH_KEYGEN_MISSING / ...
//   5 the Guard factory: config guard_wiring -> env.wireGuard WIRING_* — BEFORE anything is written;
//     no guard_wiring and no test factory                                          HOST_WIRING_NOT_IMPLEMENTED (unchanged)
//   6 single-instance lock (an owner-clear admin session holds the same lock)  STARTUP_LOCK_*
//   7 block store (replay, chain, hard link, owner/mode) + low-room warning    STARTUP_STORE_*
//   8 nonce store, then the cross-check (every clear has its nonce)            STARTUP_NONCE_* / STARTUP_CLEAR_WITHOUT_NONCE
//   9 the Guard: factory -> {guard, sessionId, isExternalSend, nonOverridable}     STARTUP_GUARD_FAILED
//  10 tool table pinned to config.tool_table_pin; Guard host; MCP server          TOOL_TABLE_PIN_MISMATCH / STARTUP_* / STARTUP_LAUNCH_INTERNAL
// The running session puts a block gate in front of the Guard host: before EVERY gated Guard call it re-reads both stores
// (a store that is latched, changed, missing or tampered stops the shell: M8_STORE_INTEGRITY), refuses a key that has a durable block
// (REREQUEST_BLOCKED; a block survives a restart and an OUTCOME_UNKNOWN block is removed only by the signed owner clear), and refuses every new gated
// call when the block store has no room for a normal event (STORE_FULL). None of these call the Guard.
// approveAndRecord(nonce, sig, opts) is the ONE trusted wrapper around guard.approve(): the outcome is written to the durable store FIRST
// (outcome-map.mjs; SINK_FAILED -> unknown, write-once); if that write fails the session is dead (M8_RECORD_FAILED) and the shell stops (rc 2).
// The raw recordOutcome is not exposed. The owner clear itself is the offline admin command: mcp-shell-admin owner-clear.
// env: {loadConfig(path), hostUids(config), ownerUid, now, rootUid, sshKeygen (TEST-ONLY), pid/proc/fs (TEST-ONLY), caps (TEST-ONLY), createGuard (TEST-ONLY fake factory;
//       null in production), wireGuard(guard_wiring, {rootUid, profile}), warn(line)}.
// A config with profile "light" (one OS user) checks the signer files and the Guard wiring against the shell's own uid instead of root;
// see config-core.mjs and launcher-prod.mjs. Without it (or with "strict") nothing changes.
// The Guard's close runs first in undo, so a refused start or a closed session also ends the Guard session.
import {createHash} from 'node:crypto';
import {createClearVerifier} from './clear-verifier.mjs';
import {acquireInstanceLock} from './instance-lock.mjs';
import {openBlockStoreCore,RUNTIME_CODES} from './block-store-core.mjs';
import {startupUsageWarning} from './block-store.mjs';
import {openNonceStoreCore} from './nonce-store-core.mjs';
import {crossCheckStores} from './owner-clear.mjs';
import {recordApproveOutcome,mapApproveResult} from './outcome-map.mjs';
import {outcomeFields} from './outcome-view.mjs';
import {createToolTable} from './tool-table.mjs';
import {loadMcpManifestTools} from './manifest-tools.mjs';
import {createGuardHost} from './guard-host.mjs';
import {createMcpServer} from './server.mjs';
import {validateArgs} from './validate.mjs';
import {argsSha256,idempotencyKey} from './binding.mjs';
import {attachStdio} from './transport.mjs';
import {createApprovalReceiver,listenApprovalReceiver,openReceiverJournal} from './approval-receiver.mjs';
export const LAUNCH_CODES=Object.freeze({USAGE:'LAUNCH_USAGE',NO_GUARD:'HOST_WIRING_NOT_IMPLEMENTED',GUARD:'STARTUP_GUARD_FAILED',INTERNAL:'STARTUP_LAUNCH_INTERNAL'});
export const GATE_CODES=Object.freeze({BLOCKED:'REREQUEST_BLOCKED',FULL:'STORE_FULL',INTEGRITY:'M8_STORE_INTEGRITY',RECORD:'M8_RECORD_FAILED',UNKNOWN_NONCE:'M8_UNKNOWN_NONCE',
  CHARTER:'CHARTER_EXPIRED',ARGS:'ARGS_INVALID',DEAD:'SHELL_STOPPED',DUPLICATE:'M8_OUTCOME_DUPLICATE',HUMAN_REJECTED:'REJECTED_RETRY_BLOCKED'});
const LC=LAUNCH_CODES,G=GATE_CODES;
const WRITE_ONCE_CODES=[RUNTIME_CODES.OUTCOME_CONFLICT,RUNTIME_CODES.BLOCK_AFTER_OUTCOME];
const CODE_RE=/^[A-Z][A-Z0-9_]{0,63}$/;
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const codeOf=(x,fallback)=>typeof x==='string'&&CODE_RE.test(x)?x:fallback;
const lineCode=(r,fallback)=>codeOf(r&&typeof r.code==='string'?r.code:typeof r?.stderr==='string'?r.stderr.replace(/\n$/,''):null,fallback);
/** nh written to the block store for an approval nonce (sha256 of the nonce text; the nonce itself is never written) */
export const approvalNonceHash=(nonce)=>sha(nonce);
const deny=(code)=>({decision:'DENY',op:'none',reasons:[code]});
/** the block gate in front of the Guard host. onFatal(code) is called once when the shell must stop. */
export function createBlockGate({host,table,expose,blockStore,nonceStore,onFatal,expired=()=>false,evidenceStore=null}){
  const byGuardTool=new Map();for(const n of expose){const e=table.get(n);if(e&&e.kind==='gated')byGuardTool.set(e.guardTool,e);}
  const cards=new Map();let dead=null;
  const stop=(code)=>{if(dead===null){dead=code;try{onFatal(code);}catch{}}return deny(code);};
  const integrityBad=()=>blockStore.latched()!==null||nonceStore.latched()!==null||blockStore.verify()!==null||nonceStore.verify()!==null||(evidenceStore!==null&&evidenceStore.intact()!==null);
  const evidenceLost=()=>evidenceStore!==null&&evidenceStore.latched()!==null;
  const keyOf=(tool,args)=>{const e=byGuardTool.get(tool);if(!e)return null;const v=validateArgs(e,args);if(!v.ok)return null;
    return {key:idempotencyKey({serverPin:table.serverPin,tool:e.name,inputSchemaSha256:e.inputSchemaSha256,argsSha:argsSha256(v.canonical)}),tool:e.name};};
  const gated=Object.freeze({
    isExternalSend:(t)=>host.isExternalSend(t),
    request:async(tool,args,opts)=>{
      if(dead!==null)return deny(G.DEAD);
      if(expired())return deny(G.CHARTER);
      if(integrityBad())return stop(G.INTEGRITY);   // re-read both stores before every gated call
      const k=keyOf(tool,args);if(k===null)return deny(G.ARGS);
      const blk=blockStore.isBlocked(k.key);
      if(blk!==null)return deny(blk.cause==='HUMAN_REJECTED'?G.HUMAN_REJECTED:G.BLOCKED);   // durable fail-closed block
      if(blockStore.full()||evidenceStore?.full())return deny(G.FULL);
      let res;try{res=opts===undefined?await host.request(tool,args):await host.request(tool,args,opts);}catch(e){if(evidenceLost())stop(G.INTEGRITY);throw e;}
      if(res&&res.decision==='APPROVE'&&res.pending&&typeof res.pending.nonce==='string')cards.set(res.pending.nonce,k);
      // a logged git.push the Broker ran (or may have run) without a card: its outcome goes to the durable store FIRST, like an approved
      // card's (an UNKNOWN one also blocks the same request until the signed owner clear). A failed write stops the shell.
      if(res&&res.decision==='AUTO'&&res.logged&&typeof res.logged==='object'&&(res.logged.outcome==='DELIVERED'||res.logged.outcome==='UNKNOWN')){
        const ref=typeof res.logged.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(res.logged.attempt_ref)?res.logged.attempt_ref:'none';
        const nh=sha('git-push-logged\u0000'+k.key+'\u0000'+ref);const unknown=res.logged.outcome==='UNKNOWN';
        try{
          if(unknown){const b=blockStore.recordBlock({key:k.key,cause:'OUTCOME_UNKNOWN',nh,tool:k.tool});if(!b||!b.ok)return stop(G.RECORD);}
          const o=blockStore.recordOutcome({nh,status:unknown?'unknown':'executed',code:unknown?'UNKNOWN_DELIVERY':'GIT_PUSH_LOGGED',attempt_ref:ref});if(!o||!o.ok)return stop(G.RECORD);
        }catch{return stop(G.RECORD);}
      }
      // a run under an owner grant (grant_id): recorded the same way (an UNKNOWN one blocks the same request until the signed owner clear)
      if(res&&res.decision==='AUTO'&&res.grant&&typeof res.grant==='object'&&(res.grant.outcome==='DELIVERED'||res.grant.outcome==='UNKNOWN')){
        const ref=typeof res.grant.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(res.grant.attempt_ref)?res.grant.attempt_ref:'none';
        const nh=sha('grant-run\u0000'+k.key+'\u0000'+ref+'\u0000'+String(res.grant.grant_id));const unknown=res.grant.outcome==='UNKNOWN';
        try{
          if(unknown){const b=blockStore.recordBlock({key:k.key,cause:'OUTCOME_UNKNOWN',nh,tool:k.tool});if(!b||!b.ok)return stop(G.RECORD);}
          const o=blockStore.recordOutcome({nh,status:unknown?'unknown':'executed',code:unknown?'UNKNOWN_DELIVERY':'GRANT_USED',attempt_ref:ref});if(!o||!o.ok)return stop(G.RECORD);
        }catch{return stop(G.RECORD);}
      }
      // the Guard swallows a failed decision row: no card is offered without its evidence, and the shell stops
      if(evidenceLost()){
        const p=res?.pending?.nonce;
        if(res?.decision==='AUTO'){stop(G.INTEGRITY);return res;}
        if(typeof p==='string'){cards.delete(p);host.withdraw(p);}
        return stop(G.INTEGRITY);
      }
      return res;
    },
    isPending:(n)=>host.isPending(n),
    withdraw:(n)=>host.withdraw(n),
  });
  /** the same store and block checks as a gated call, for an approval of the card k. -> null or a code */
  const approvalRefusal=(k)=>{
    if(dead!==null)return G.DEAD;
    if(expired())return G.CHARTER;
    if(integrityBad()){stop(G.INTEGRITY);return G.INTEGRITY;}
    const blk=blockStore.isBlocked(k.key);
    return blk===null?null:blk.cause==='HUMAN_REJECTED'?G.HUMAN_REJECTED:G.BLOCKED;};
  return {host:gated,cardOf:(n)=>cards.get(n)??null,dead:()=>dead,stop,approvalRefusal};
}
/** -> {ok:false,rc:2,code,stderr} | {ok:true,session}. Never throws. */
export async function startShellCore(argv,env){
  // the code line comes first; a refusal with a detail (a socket path that is too long) adds one GUARD_HINT line naming it
  const refuse=(code,detail)=>({ok:false,rc:2,code,stderr:code+'\n'+(typeof detail==='string'&&detail?'GUARD_HINT: '+detail+'\n':'')});
  let lock=null,bs=null,ns=null,gwClose=null;
  const undo=()=>{try{gwClose&&gwClose();}catch{}gwClose=null;try{ns&&ns.close();}catch{}try{if(bs)bs.close();else if(lock)lock.release();}catch{}ns=null;bs=null;lock=null;};
  try{
    if(!Array.isArray(argv)||argv.length!==1||typeof argv[0]!=='string'||argv[0].length===0)return refuse(LC.USAGE);
    if(!env||typeof env.loadConfig!=='function'||typeof env.hostUids!=='function'||typeof env.now!=='function')return refuse(LC.INTERNAL);
    const c=env.loadConfig(argv[0]);if(!c||c.ok!==true)return refuse(lineCode(c,LC.INTERNAL),c&&typeof c.detail==='string'?c.detail:undefined);
    const cfg=c.config;
    const h=env.hostUids(cfg);if(!h||h.ok!==true)return refuse(lineCode(h,LC.INTERNAL));
    const light=cfg.profile==='light';   // one-user install: the signer files belong to the shell's own uid (config-core.mjs); not isolation
    try{createClearVerifier(cfg.owner_clear,{rootUid:light?env.ownerUid:env.rootUid,sigDir:cfg.nonce_store.dir,sshKeygen:env.sshKeygen});}   // set-up only; the clear is the admin command
    catch(e){return refuse(codeOf(e?.code,LC.INTERNAL));}
    let createGuard=env.createGuard;
    if(cfg.guard_wiring!==undefined){                                                                    // the config names the real Guard wiring
      if(typeof env.wireGuard!=='function')return refuse(LC.NO_GUARD);
      let w;try{w=await env.wireGuard(cfg.guard_wiring,{rootUid:env.rootUid,profile:light?'light':'strict'});}catch{w=null;}
      if(!w||w.ok!==true||typeof w.createGuard!=='function')return refuse(lineCode(w,LC.INTERNAL));   // before anything is written
      createGuard=w.createGuard;
    }
    if(typeof createGuard!=='function')return refuse(LC.NO_GUARD);   // before anything is written
    const senv={ownerUid:env.ownerUid,now:env.now,pid:env.pid,proc:env.proc,fs:env.fs,caps:env.caps};
    for(const k of Object.keys(senv))if(senv[k]===undefined)delete senv[k];
    const l=acquireInstanceLock(cfg.lock_path,senv);if(!l.ok)return refuse(codeOf(l.code,LC.INTERNAL));lock=l;
    const b=openBlockStoreCore(cfg.block_store,{...senv,lock});if(!b.ok){undo();return refuse(codeOf(b.code,LC.INTERNAL));}bs=b.store;
    const w=startupUsageWarning(bs.usage());if(w!==null&&typeof env.warn==='function')env.warn(w);
    const n=openNonceStoreCore(cfg.nonce_store,{...senv,lock});if(!n.ok){undo();return refuse(codeOf(n.code,LC.INTERNAL));}ns=n.store;
    const x=crossCheckStores(bs,ns);if(x!==null){undo();return refuse(x);}
    let extraGated=undefined,extraTools=undefined;
    if(typeof cfg.actuator_manifest==='string'){
      try{const mt=await loadMcpManifestTools(cfg.actuator_manifest);extraGated=mt.extraGated;extraTools=mt.extraTools;}
      catch(e){undo();return refuse(codeOf(e?.code,LC.INTERNAL));}
    }
    let gw;try{gw=await createGuard({config:cfg,...(extraTools?{extraTools}:{})});}catch(e){gw=null;if(typeof e?.code==='string'&&/^STARTUP_EVIDENCE_/.test(e.code)){undo();return refuse(codeOf(e.code,LC.GUARD));}}
    if(gw&&typeof gw.close==='function')gwClose=gw.close;
    if(!gw||!gw.guard||typeof gw.guard.approve!=='function'||typeof gw.isExternalSend!=='function'){undo();return refuse(LC.GUARD);}
    let table,host,server;let fatal=null;let onStop=()=>{};
    try{table=createToolTable({expose:[...cfg.expose],isExternalSend:gw.isExternalSend,pinnedListSha256:cfg.tool_table_pin,...(extraGated?{extraGated}:{})});}   // pinned
    catch(e){undo();return refuse(codeOf(e?.code,LC.INTERNAL));}
    try{host=createGuardHost({guard:gw.guard,sessionId:gw.sessionId,isExternalSend:gw.isExternalSend});}catch(e){undo();return refuse(codeOf(e?.code,LC.INTERNAL));}
    const blockStore=bs,nonceStore=ns;
    // the signed charter's end is checked on every call, not only at start
    const until=gw.charterExpiresAt;
    if(until!==undefined&&!Number.isFinite(until)){undo();return refuse(LC.GUARD);}
    const expired=()=>until!==undefined&&!(Date.now()<until);
    const evidenceStore=gw.evidenceStore??null;
    const gate=createBlockGate({host,table,expose:cfg.expose,blockStore,nonceStore,expired,evidenceStore,onFatal:(code)=>{fatal=code;onStop(code);}});
    let receiverJournal=null;
    const pollJobStatus=(typeof gw.guard.actuateStatus==='function')?({request_id,op_kind})=>expired()?{ok:false,error:G.CHARTER}:gw.guard.actuateStatus({request_id,op_kind}):null;
    try{server=createMcpServer({host:gate.host,table,now:env.now,isRejectedPendingId:(pid)=>Boolean(receiverJournal&&receiverJournal.isRejectedPendingId(pid)),pollJobStatus});}catch(e){undo();return refuse(codeOf(e?.code,LC.INTERNAL));}
    const nonOverridable=typeof gw.nonOverridable==='string'?gw.nonOverridable:undefined;
    let closed=false;let receiverClose=null;
    const session=Object.freeze({
      server,table,
      /** the ONE trusted approve wrapper: durable record first, then the answer. Never reachable through MCP. */
      approveAndRecord:async(nonce,sig,opts)=>{
        if(closed||gate.dead()!==null)return {ok:false,code:G.DEAD};
        const k=typeof nonce==='string'?gate.cardOf(nonce):null;
        if(k===null)return {ok:false,code:G.UNKNOWN_NONCE};   // only cards this session issued
        if(blockStore.outcomeOf(approvalNonceHash(nonce))!==null)return {ok:false,code:G.DUPLICATE};   // write-once: approve() is not called again
        if(expired())return {ok:false,code:G.CHARTER};
        // the stores and the key's block, now and again after the Guard has verified the signature
        const beforeExecute=()=>closed?G.DEAD:gate.approvalRefusal(k);
        const early=beforeExecute();
        if(early===G.INTEGRITY)return {ok:false,code:G.INTEGRITY};
        let ret;
        if(early!==null){try{gate.host.withdraw(nonce);}catch{}ret={decision:'DENY',reasons:[early]};}
        else try{ret=await gw.guard.approve(nonce,sig,{...(opts&&typeof opts==='object'?opts:{}),beforeExecute});}catch{ret=undefined;}   // a throw is `unknown` (outcome-map)
        if(ret?.decision==='DENY'&&(ret.reasons?.[0]===G.INTEGRITY||(ret.reasons?.[0]===G.DEAD&&(closed||gate.dead()!==null))))return {ok:false,code:ret.reasons[0]};
        let r;try{r=recordApproveOutcome(blockStore,{key:k.key,nh:approvalNonceHash(nonce),tool:k.tool},ret,{nonOverridable});}catch{r={ok:false};}
        if(r&&r.ok===false&&WRITE_ONCE_CODES.includes(r.code))return {ok:false,code:G.DUPLICATE};   // the first outcome stays; nothing overwritten
        if(!r||r.ok!==true){gate.stop(G.RECORD);return {ok:false,code:G.RECORD};}   // write failed -> the shell stops
        if(evidenceStore&&evidenceStore.latched()!==null)gate.stop(G.INTEGRITY);   // the outcome stays recorded; no further work
        if(r.recorded===false)return {ok:true,recorded:false};
        const isStarted=Boolean(ret&&typeof ret==='object'&&ret.decision==='STARTED');
        let more={};
        try{if(ret&&typeof ret==='object'&&ret.broker===true){const m=mapApproveResult(ret,{nonOverridable});
          more=outcomeFields({code:r.status==='executed'?undefined:r.status==='unknown'&&typeof ret.detail==='string'?ret.detail:m.code,attempt_ref:m.attempt_ref,verification:r.status==='executed'?ret.verification??'NOT_CHECKED':ret.verification});}}catch{more={};}
        try{server.trusted.recordOutcome(nonce,isStarted?{...more,status:'started',record_ref:ret.record_ref??ret.job_id??null,job_id:ret.job_id??ret.record_ref??null,request_id:ret.request_id??null,op_kind:ret.op_kind??null}:{status:r.status,...more});}catch{}                                  // the in-memory display copy, AFTER the durable record 
        return {ok:true,status:isStarted?'started':r.status,...(isStarted&&ret.job_id?{job_id:ret.job_id}:{}),...more};
      },
      /** durable human-rejection recorder: blocks identical re-requests across restarts, records OWNER_DENIED outcome, withdraws card */
      denyAndRecord:(nonce)=>{
        if(closed||gate.dead()!==null)return false;
        const k=typeof nonce==='string'?gate.cardOf(nonce):null;
        if(k!==null){
          const nh=approvalNonceHash(nonce);
          try{
            const ex=blockStore.isBlocked(k.key);
            if(!(ex&&ex.cause==='HUMAN_REJECTED'&&ex.nh===nh)){
              const b=blockStore.recordBlock({key:k.key,cause:'HUMAN_REJECTED',nh,tool:k.tool});
              if(!b||!b.ok){gate.stop(G.RECORD);return false;}
            }
            if(blockStore.outcomeOf(nh)===null){
              const o=blockStore.recordOutcome({nh,status:'refused',code:'OWNER_DENIED',attempt_ref:'none'});
              if(!o||!o.ok){gate.stop(G.RECORD);return false;}
            }
          }catch{gate.stop(G.RECORD);return false;}
        }
        return gate.host.withdraw(nonce);
      },
      /** null, or the code that stopped the session */
      stopped:()=>fatal,
      onStop:(f)=>{onStop=typeof f==='function'?f:()=>{};if(fatal!==null)onStop(fatal);},
      close:()=>{if(closed)return;closed=true;try{receiverClose&&receiverClose();}catch{}receiverClose=null;try{server.close();}catch{}undo();},
    });
    // 11 optional trusted approval receiver (approval-receiver.mjs): the owner's signed approvals arrive here, never through MCP
    if(cfg.approval_receiver){
      const live=()=>{let l;try{l=gw.guard.pendingList();}catch{return [];}if(!Array.isArray(l))return [];
        return l.filter((p)=>p&&typeof p.nonce==='string'&&gate.cardOf(p.nonce)!==null).map((p)=>({nonce:p.nonce,statement:typeof p.statement==='string'?p.statement:Buffer.from(p.statement??'').toString('utf8'),
          pending_id:server.trusted.pendingIdOf(p.nonce)})).filter((c)=>typeof c.pending_id==='string');};
      if(cfg.approval_receiver.journal_path){try{receiverJournal=openReceiverJournal(cfg.approval_receiver.journal_path);}catch{session.close();return refuse('M8_RECEIVER_JOURNAL_FAILED');}}
      const rcv=createApprovalReceiver({cards:live,journal:receiverJournal,expired,approve:(n,s,o)=>session.approveAndRecord(n,s,o),withdraw:(n)=>gate.host.withdraw(n),deny:(n)=>session.denyAndRecord(n),
        refused:(n,code)=>server.trusted.recordOutcome(n,{status:'refused',code}),now:typeof env.receiverNow==='function'?env.receiverNow:env.now});   // receiverNow: TEST-ONLY clock seam
      const lr=await listenApprovalReceiver(rcv,cfg.approval_receiver.socket_path,{uid:typeof env.ownerUid==='number'?env.ownerUid:process.getuid()});
      if(!lr.ok){session.close();return refuse(lr.code,lr.detail);}
      receiverClose=lr.close;
    }
    return {ok:true,rc:0,session};
  }catch{undo();return refuse(LC.INTERNAL);}
}
/** runs the shell over a stdio pair. io: {input, output, stderr(line), exit(rc), signals (EventEmitter like process, optional)}. Resolves when started or refused. */
export async function runShellProcess(argv,env,io){
  const r=await startShellCore(argv,env);
  if(!r.ok){io.stderr(r.stderr);io.exit(r.rc);return r;}   // stdout stays empty
  const s=r.session;let done=false;
  const finish=(rc,code)=>{if(done)return;done=true;try{t.close();}catch{}s.close();if(code)io.stderr(code+'\n');io.exit(rc);};
  const t=attachStdio({server:s.server,input:io.input,output:io.output,onClosed:()=>finish(s.stopped()?2:0,s.stopped())});
  s.onStop((code)=>setImmediate(()=>finish(2,code)));   // one code line, rc 2; the reply that hit the stop is written first
  if(io.signals)for(const sig of ['SIGTERM','SIGINT'])io.signals.once(sig,()=>finish(0,null));
  return r;
}
