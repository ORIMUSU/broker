#!/usr/bin/env node
// IMMUNE Guard Common Spec v2 — Independent Conformance Kit (outside src/).
// Usage: node tools/conformance-kit.mjs --manifest <abs-path> --op <op_kind> --fixture <abs-path> [--json]
// Runs against UNMODIFIED tools/guard-broker.mjs and tools/guard-mcp.mjs in an isolated temp dir under TMPDIR (no /tmp, no /dev/shm).
// Judges pass/fail from core ledger, Broker/MCP responses, and independent counterparty request observations — never fixture self-claims.
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,chmodSync,existsSync,unlinkSync,rmSync,lstatSync,readdirSync,readlinkSync} from 'node:fs';
import {join,resolve,dirname,relative,isAbsolute} from 'node:path';
import {homedir,tmpdir} from 'node:os';
import {createHash,randomBytes} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {socketPathMax,helperSpec} from '../src/platform.mjs';
import { probeBwrap } from '../src/security/strict-sandbox.mjs';
import { canonicalJson, verifyGovernanceInvariants } from '../src/security/governance-invariants.mjs';


const HERE=resolve(dirname(fileURLToPath(import.meta.url)));
const WT=resolve(HERE,'..');
const BROKER_BIN=join(WT,'tools','guard-broker.mjs');
const MCP_BIN=join(WT,'bin','guard-mcp.mjs');
const APPROVE_MCP_BIN=join(WT,'tools','guard-approve-mcp.mjs');
const PIN_TOOL_BIN=join(WT,'tools','mcp-pin.mjs');
const LABELS_FILE=join(WT,'config','labels.default.json');

const sha=(s)=>createHash('sha256').update(s).digest('hex');
const rid=()=>randomBytes(16).toString('hex');

function hashDir(root){
  const h=createHash('sha256');
  function walk(d){
    for(const name of readdirSync(d).sort()){
      const p=join(d,name),st=lstatSync(p);
      if(st.isDirectory()){walk(p);continue;}
      h.update(relative(root,p)+'\0');
      h.update(readFileSync(p));
      h.update('\0');
    }
  }
  walk(root);
  return h.digest('hex');
}

function runNodeSync(script,argv,extraEnv={}){
  const r=spawnSync(process.execPath,[script,...argv],{encoding:'utf8',timeout:30000,env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR||tmpdir(),...extraEnv}});
  return {rc:r.status,out:r.stdout??'',err:r.stderr??''};
}

function runNodeAsync(script,argv,extraEnv={}){
  return new Promise((res)=>{
    const ch=spawn(process.execPath,[script,...argv],{env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR||tmpdir(),...extraEnv},stdio:['ignore','pipe','pipe']});
    let out='',err='';
    ch.stdout.on('data',(d)=>{out+=d;});
    ch.stderr.on('data',(d)=>{err+=d;});
    ch.once('exit',(rc)=>res({rc,out,err}));
  });
}

function createMcpClient(cfgPath,children){
  const child=spawn(process.execPath,[MCP_BIN,cfgPath],{
    env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR||tmpdir()},
    stdio:['pipe','pipe','pipe'],
  });
  children.set(child.pid,child);
  let buf='',stderr='';
  const waiters=new Map();
  child.stderr.on('data',(d)=>{stderr+=d.toString('utf8');});
  child.stdout.on('data',(d)=>{
    buf+=d.toString('utf8');
    let nl;
    while((nl=buf.indexOf('\n'))>=0){
      const line=buf.slice(0,nl).trim();buf=buf.slice(nl+1);
      if(!line)continue;
      let msg;try{msg=JSON.parse(line);}catch{continue;}
      if(msg.id!==undefined&&waiters.has(msg.id)){const w=waiters.get(msg.id);waiters.delete(msg.id);w.resolve(msg);}
    }
  });
  const req=(id,method,params)=>new Promise((resolveP,rejectP)=>{
    const timer=setTimeout(()=>{waiters.delete(id);rejectP(new Error('MCP_TIMEOUT '+method+' stderr='+stderr));},15000);
    waiters.set(id,{resolve:(m)=>{clearTimeout(timer);resolveP(m);}});
    child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
  });
  return {
    req,
    init:async()=>{
      const r=await req(1,'initialize',{protocolVersion:'2025-03-26',capabilities:{},clientInfo:{name:'conformance-kit',version:'2'}});
      child.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized',params:{}})+'\n');
      return r;
    },
    logs:()=>stderr,
    stop:async()=>{
      try{child.kill('SIGTERM');}catch{}
      await Promise.race([new Promise((r)=>child.once('exit',r)),new Promise((r)=>setTimeout(r,3000))]);
      if(child.exitCode===null)try{child.kill('SIGKILL');}catch{}
      children.delete(child.pid);
    },
  };
}

function parseSc(rpc){
  const t=rpc?.result?.content?.[0]?.text;
  if(typeof t!=='string')throw new Error('MCP_BAD_RESPONSE: '+JSON.stringify(rpc));
  return JSON.parse(t);
}

/**
 * Run the Common Spec v2 Conformance Kit against an external manifest adapter.
 * @param {{manifestPath:string, opKind:string, fixturePath:string, tmpBase?:string}} opts
 * @returns {Promise<{ok:boolean, op_kind:string, checks:Array<{id:string,name:string,ok:boolean,detail:string}>, passed:number, failed:number}>}
 */
export async function runConformanceKit({manifestPath,opKind,fixturePath,tmpBase}){
  const {REGISTRY}=await import(pathToFileURL(join(WT,'src','actuators','index.mjs')).href);
  const {loadActuators}=await import(pathToFileURL(join(WT,'src','actuators','load.mjs')).href);
  const {buildStatement}=await import(pathToFileURL(join(WT,'src','approval.mjs')).href);
  const {bindSha256}=await import(pathToFileURL(join(WT,'src','actuate-approval.mjs')).href);
  const {deriveCoreBudget,buildCorePreview}=await import(pathToFileURL(join(WT,'src','actuate-preview.mjs')).href);
  const {delegationSha}=await import(pathToFileURL(join(WT,'src','delegation.mjs')).href);
  const {GRANT_NS,GRANT_V2_NS,buildGrantStatement}=await import(pathToFileURL(join(WT,'src','grant.mjs')).href);
  const {loadEvidenceKey}=await import(pathToFileURL(join(WT,'src','evidence-key.mjs')).href);
  const {checkJournalChain,checkJournalAnchor}=await import(pathToFileURL(join(WT,'src','actuate-record-verify.mjs')).href);
  const {brokerAsk,sshSign}=await import(pathToFileURL(join(WT,'src','cli','guard-approve-cli.mjs')).href);
  const {EVIDENCE_RANK}=await import(pathToFileURL(join(WT,'src','actuator-types.mjs')).href);
  const {canon}=await import(pathToFileURL(join(WT,'src','canon.mjs')).href);

  const checks=[];
  const rec=(id,name,ok,detail='')=>{checks.push({id,name,ok:!!ok,detail:String(detail||'')});return !!ok;};
  const rawTmp=tmpBase??process.env.TMPDIR??tmpdir();
  if(typeof rawTmp!=='string'||!rawTmp.trim()||!isAbsolute(rawTmp)){
    const e=new Error('TMPDIR must be an absolute path (got '+JSON.stringify(rawTmp)+'); set a short absolute directory (<= 78 bytes), e.g. TMPDIR=/tmp/ig-kit');
    e.code='CKIT_TMPDIR_RELATIVE';e.cliMessage=e.message;throw e;
  }
  const TMP_BASE=resolve(rawTmp);
  const projectedSockBytes=Buffer.byteLength(join(TMP_BASE,'cks-XXXXXX','rcv','approval.sock'));
  const sockMax=socketPathMax();
  if(projectedSockBytes>sockMax){
    const e=new Error('TMPDIR is too long for Unix domain sockets (projected socket path '+projectedSockBytes+' bytes > '+sockMax+'-byte limit on '+process.platform+'; TMPDIR='+JSON.stringify(TMP_BASE)+'). Set a short absolute TMPDIR (e.g. a short absolute directory under $HOME).');
    e.code='CKIT_SOCKET_PATH_TOO_LONG';e.cliMessage=e.message;throw e;
  }
  mkdirSync(TMP_BASE,{recursive:true});
  const runDir=mkdtempSync(join(TMP_BASE,'ckit-'));chmodSync(runDir,0o700);
  const sockDir=mkdtempSync(join(TMP_BASE,'cks-'));chmodSync(sockDir,0o700);
  const children=new Map();
  let fx=null,broker=null,mcp=null;
  const collectedBlobs=[];
  const srcDigestBefore=hashDir(join(WT,'src'));

  try{
    // ---- C1: Contract & Owner Manifest Hygiene ----
    let acts,mod;
    try{
      acts=await loadActuators(REGISTRY,{manifestPath});
      mod=acts.get(opKind);
      rec('C1.load','Manifest v2 loads cleanly with ownerSpec',!!mod&&!!mod.ownerSpec,mod?JSON.stringify({risk_class:mod.ownerSpec.risk_class,reversible:mod.ownerSpec.reversible,precondition_mode:mod.ownerSpec.precondition_mode,max_evidence_tier:mod.ownerSpec.max_evidence_tier}):'missing');
    }catch(e){
      rec('C1.load','Manifest v2 loads cleanly with ownerSpec',false,e.code||e.message);
      return finalize();
    }
    if(!mod||!mod.ownerSpec)return finalize();
    const os=mod.ownerSpec;
    const fxMod=await import(pathToFileURL(fixturePath).href);
    fx=await fxMod.createFixture({tmpDir:runDir,opKind});

    // ---- C2: Deterministic Plan & Core Hybrid Preview (D4=C) ----
    const req1={request_id:'11'.repeat(16),op_kind:opKind,agent:'agent:ckit',args:fx.validArgs};
    const p1=await mod.resolveTarget(req1,{config:fx.actuatorConfig});
    const p2=await mod.resolveTarget(req1,{config:fx.actuatorConfig});
    const detOk=!!(p1&&p1.ok===true&&p2&&p2.ok===true&&canon(p1.plan)===canon(p2.plan));
    rec('C2.determinism','resolveTarget is deterministic for identical inputs',detOk,detOk?'plan identical':JSON.stringify({p1ok:p1?.ok,p2ok:p2?.ok,code:p1?.code}));
    if(!detOk)return finalize();

    let coreBudget=null;
    if(os.budget_source){
      const bd=deriveCoreBudget({ownerSpec:os,bind:p1.plan.bind,args:fx.validArgs,facts:p1.plan.facts});
      rec('C2.budget','Core derives budget amount/unit from bind/args (H-1)',bd&&bd.ok===true,bd?.ok?JSON.stringify(bd.budget):bd?.code);
      if(!bd||!bd.ok)return finalize();
      coreBudget=bd.budget;
    }
    const digest1=typeof p1.plan.body_digest==='string'?p1.plan.body_digest:sha(canon(p1.plan.body??null));
    const pv1=buildCorePreview({op_kind:opKind,target_kind:p1.plan.target_kind,target_id:p1.plan.target_id,ownerSpec:os,budget:coreBudget,precondition:p1.plan.precondition??null,body_content:p1.plan.body?.content,body_sha256:digest1,adapter_note:p1.plan.preview_note});
    rec('C2.preview','Core hybrid preview builds cleanly without forbidden chars/forged labels (D4=C)',pv1.ok===true,pv1.ok?pv1.preview_sha256.slice(0,16):pv1.code);
    if(!pv1.ok)return finalize();

    // ---- Setup Real Unmodified Broker + Keys ----
    const UID=process.getuid();
    const bdir=join(runDir,'broker');mkdirSync(bdir,{mode:0o700});
    const sshDir=join(bdir,'ssh');mkdirSync(sshDir,{mode:0o700});
    const ownerKey=join(sshDir,'owner_ed25519');
    if(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','ckit-owner','-f',ownerKey]).status!==0)throw new Error('ssh-keygen failed');
    const pub=readFileSync(ownerKey+'.pub','utf8').trim().split(' ').slice(0,2).join(' ');
    const fp=spawnSync('/usr/bin/ssh-keygen',['-lf',ownerKey+'.pub','-E','sha256'],{encoding:'utf8'}).stdout.trim().split(' ')[1];
    const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
    const allowedSigners=join(sshDir,'allowed_signers');
    writeFileSync(allowedSigners,`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${pub}\n`,{mode:0o600});
    const ownerSigners=join(sshDir,'owner_signers');
    writeFileSync(ownerSigners,`owner@orimusu namespaces="${GRANT_NS},${GRANT_V2_NS}",valid-after="${day(-1)}",valid-before="${day(2)}" ${pub}\n`,{mode:0o600});
    const krl=join(sshDir,'krl');
    if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl]).status!==0)throw new Error('krl failed');
    chmodSync(krl,0o600);
    const hmacKey=join(bdir,'evidence-hmac.key');writeFileSync(hmacKey,randomBytes(32),{mode:0o600});
    const hspec=helperSpec(bdir);
    const so=hspec.libPath,pc=hspec.pcPath;
    if(spawnSync('cc',[...hspec.libFlags,'-o',so,join(WT,'src','set-nondumpable.c')]).status!==0)throw new Error('cc so failed');
    if(spawnSync('cc',[...hspec.pcFlags,'-o',pc,join(WT,'src','broker-peercred.c')]).status!==0)throw new Error('cc pc failed');

    mkdirSync(join(bdir,'actuator-config'),{mode:0o700});
    writeFileSync(join(bdir,'actuator-config',opKind+'.json'),JSON.stringify(fx.actuatorConfig),{mode:0o600});

    const exp=new Date(Date.now()+3600000).toISOString();
    const delPre={v:1,delegator:'owner:ckit',agent:'agent:ckit',op_kind:opKind,target:{kind:fx.targetKind,id_pattern:fx.targetPattern},conditions:fx.delegationConditions??[],expires_at:exp,approval:'pre'};
    const delCard={...delPre,approval:'card'};
    const delMcp={v:1,delegator:'owner:ckit',agent:'agent:ckit-mcp',op_kind:opKind,target:{kind:fx.targetKind,id_pattern:fx.targetPattern},conditions:fx.delegationConditions??[],expires_at:exp,approval:'card'};
    const delPreSha=delegationSha(delPre),delCardSha=delegationSha(delCard),delMcpSha=delegationSha(delMcp);
    const delPath=join(bdir,'delegations.json');
    writeFileSync(delPath,JSON.stringify([delPre,delCard,delMcp]),{mode:0o600});

    writeFileSync(join(bdir,'guard-broker.json'),JSON.stringify({
      evidence_key_path:hmacKey,allowed_uids:[UID],delegations_path:delPath,
      agents:{'agent:ckit':[UID],'agent:ckit-mcp':[UID]},
      actuators:{[opKind]:{}},actuator_manifest:manifestPath,
      approval:{mode:'test',allowed_signers:allowedSigners,krl,sig_dir:sshDir},
      grants:{owner_signers:ownerSigners,krl,principal:'owner@orimusu',sig_dir:sshDir},
    }),{mode:0o600});

    const bSock=join(sockDir,'broker.sock');
    const bReady=join(bdir,'broker.ready');
    async function startBroker(){
      if(existsSync(bReady))try{unlinkSync(bReady);}catch{}
      if(existsSync(bSock))try{unlinkSync(bSock);}catch{}
      const child=spawn(process.execPath,[BROKER_BIN,'--socket',bSock,'--serve-guard','--preload',so,'--peercred-helper',pc,'--ready-file',bReady],{
        cwd:bdir,env:{PATH:'/usr/bin:/bin',TMPDIR:TMP_BASE},stdio:['ignore','pipe','pipe'],
      });
      children.set(child.pid,child);
      let bErr='';child.stderr.on('data',(d)=>{bErr+=d.toString('utf8');});
      const exited=new Promise((r)=>child.once('exit',(code,sig)=>r({code,sig})));
      const dl=Date.now()+12000;
      while(!existsSync(bReady)){
        if(child.exitCode!==null)throw new Error('Broker exited early: '+child.exitCode+' '+bErr);
        if(Date.now()>dl)throw new Error('Broker ready timeout: '+bErr);
        await new Promise((r)=>setTimeout(r,25));
      }
      return {
        call:async(m)=>{const ans=await brokerAsk(bSock,m,15000);collectedBlobs.push(JSON.stringify(ans));return ans;},
        stop:async(sig='SIGTERM')=>{
          collectedBlobs.push(bErr);
          try{child.kill(sig);}catch{}
          await Promise.race([exited,new Promise((r)=>setTimeout(r,3000))]);
          if(child.exitCode===null)try{child.kill('SIGKILL');}catch{}
          children.delete(child.pid);
        },
      };
    }

    broker=await startBroker();

    // Helper: prepare + sign Guard proof using Broker's actuate_prepare
    async function prepareAndSign(args,requestId,{tamperPreview=false}={}){
      const pr=await broker.call({op:'actuate_prepare',request_id:requestId,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args});
      if(pr.verdict!=='PREPARED')return {ok:false,prepare:pr};
      const pSha=tamperPreview?('0'.repeat(64)):pr.preview_sha256;
      const st=buildStatement({kind:'approve',nonce:rid(),op:opKind,env:'E-C',recipient:{id:pr.target_id},preview:{text:pr.content},labels:{c:'public',i:'clean'},expires_at:new Date(Date.now()+600000).toISOString(),bind_sha256:pr.bind_sha256,preview_sha256:pSha,op_kind:opKind});
      const sig=sshSign(ownerKey,'immune-guard-test-v1',st.bytes);
      return {ok:true,prepare:pr,proof:{statement:st.bytes.toString('utf8'),sig}};
    }

    // ---- C3: Pillar 1 High-Risk Grant Policy (H-2 / D2=B fail-closed defaults) ----
    const gId=rid();
    const nowIso=new Date(Date.now()-1000).toISOString();
    const gStmt=buildGrantStatement({grant_id:gId,agent:'agent:ckit',op_kind:opKind,target_kind:fx.targetKind,target_pattern:fx.targetPattern,max_uses:2,issued_at:nowIso,expires_at:exp,issuer_fingerprint:fp}).toString('utf8');
    const gSig=sshSign(ownerKey,GRANT_NS,Buffer.from(gStmt,'utf8'));
    const gAdd=await broker.call({op:'actuate_grant_add',statement:gStmt,sig:gSig,cli:'conformance-kit'});
    const highRisk=os.reversible!==true||os.risk_class==='money'||os.risk_class==='delete';
    if(highRisk){
      rec('C3.grant_policy','High-risk/irreversible external op rejected for grant v1 (H-2 / D2=B fail-closed)',gAdd.ok===false&&gAdd.error==='GRANT_FORBIDDEN_OP',JSON.stringify({ok:gAdd.ok,error:gAdd.error}));
      if(os.budget_source&&coreBudget){
        const gv2NoFlagStmt=buildGrantStatement({v:2,grant_id:rid(),agent:'agent:ckit',op_kind:opKind,target_kind:fx.targetKind,target_pattern:fx.targetPattern,max_uses:2,budget:{metric:'amount',unit:coreBudget.unit,max_total:coreBudget.amount*2,max_per_op:coreBudget.amount,per_window:{window_s:3600,max_amount:coreBudget.amount*2}},issued_at:nowIso,expires_at:exp,issuer_fingerprint:fp}).toString('utf8');
        const gv2NoFlag=await broker.call({op:'actuate_grant_add',statement:gv2NoFlagStmt,sig:sshSign(ownerKey,GRANT_V2_NS,Buffer.from(gv2NoFlagStmt,'utf8')),cli:'conformance-kit'});
        const gv2NoWinStmt=buildGrantStatement({v:2,allow_high_risk:true,grant_id:rid(),agent:'agent:ckit',op_kind:opKind,target_kind:fx.targetKind,target_pattern:fx.targetPattern,max_uses:2,budget:{metric:'amount',unit:coreBudget.unit,max_total:coreBudget.amount*2,max_per_op:coreBudget.amount},issued_at:nowIso,expires_at:exp,issuer_fingerprint:fp}).toString('utf8');
        const gv2NoWin=await broker.call({op:'actuate_grant_add',statement:gv2NoWinStmt,sig:sshSign(ownerKey,GRANT_V2_NS,Buffer.from(gv2NoWinStmt,'utf8')),cli:'conformance-kit'});
        rec('C3.grant_v2_fail_closed','High-risk Grant v2 without allow_high_risk or without per_window rejected fail-closed (D2=B)',gv2NoFlag.ok===false&&gv2NoFlag.error==='GRANT_FORBIDDEN_OP'&&gv2NoWin.ok===false&&gv2NoWin.error==='GRANT_FORBIDDEN_OP',JSON.stringify({noFlag:gv2NoFlag.error,noWin:gv2NoWin.error}));
      }
    }else{
      rec('C3.grant_policy','Reversible low-risk op grant registered cleanly',gAdd.ok===true&&gAdd.registered===true,JSON.stringify({ok:gAdd.ok,error:gAdd.error}));
    }

    // ---- C4: Pillar 2 Precondition & Pillar 4 Preview Tamper Rejection ----
    const badPvRid=rid();
    const badPv=await prepareAndSign(fx.validArgs,badPvRid,{tamperPreview:true});
    rec('C4.prepare','actuate_prepare succeeds and returns bind_sha256 + preview_sha256',badPv.ok===true&&/^[0-9a-f]{64}$/.test(badPv.prepare?.preview_sha256??''),badPv.ok?'ok':JSON.stringify(badPv.prepare));
    if(badPv.ok){
      const rBadPv=await broker.call({op:'actuate',request_id:badPvRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:fx.validArgs,proof:badPv.proof});
      rec('C4.preview_tamper','Tampered preview_sha256 rejected fail-closed (IFC_PROOF_MISMATCH)',rBadPv.verdict==='DENIED'&&rBadPv.reason==='IFC_PROOF_MISMATCH',`${rBadPv.verdict} ${rBadPv.reason}`);
    }

    // Out-of-scope rejection
    if(fx.outOfScopeArgs){
      // Call actuate_prepare (needs no signed proof) so the denial must come from the delegation target scope
      // (targetPattern / target id), never from a missing proof (IFC_PROOF_REQUIRED) or any other reason.
      const rOos=await broker.call({op:'actuate_prepare',request_id:rid(),agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:fx.outOfScopeArgs});
      rec('C4.out_of_scope','Out-of-scope target rejected by delegation scope at actuate_prepare (DELEGATION_TARGET_OUT_OF_SCOPE)',rOos.verdict==='DENIED'&&rOos.reason==='DELEGATION_TARGET_OUT_OF_SCOPE'&&fx.countCommitted()===0,`${rOos.verdict} ${rOos.reason}`);
    }

    // ---- C5: Pillar 3 Broker E2E, Tamper, Faults, Restart Recovery ----
    const okRid=rid();
    const okPrep=await prepareAndSign(fx.validArgs,okRid);
    const rOk=okPrep.ok?await broker.call({op:'actuate',request_id:okRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:fx.validArgs,proof:okPrep.proof}):null;
    const cAfterOk=fx.countCommitted();
    rec('C5.execute_match','Normal execution -> DELIVERED + MATCH + counterparty committed=1',!!(rOk&&rOk.outcome==='DELIVERED'&&rOk.verify==='MATCH'&&cAfterOk===1),`outcome=${rOk?.outcome} verify=${rOk?.verify} committed=${cAfterOk}`);

    // Tamper detection
    if(typeof fx.tamperLatest==='function'&&typeof fx.restoreLatest==='function'){
      fx.tamperLatest();
      const vT=await broker.call({op:'actuate_verify',attempt_id:okRid});
      fx.restoreLatest();
      const vR=await broker.call({op:'actuate_verify',attempt_id:okRid});
      rec('C5.tamper','Counterparty tamper -> MISMATCH; restore -> MATCH',vT.result==='MISMATCH'&&vR.result==='MATCH',`tampered=${vT.result} restored=${vR.result}`);
    }

    // lost_after_commit + real Broker restart -> 0 re-exec -> MATCH/delivered
    if(typeof fx.injectFault==='function'){
      fx.injectFault('lost_after_commit');
      const lacRid=rid();
      const lacArgs=fx.secondValidArgs||fx.validArgs;
      const lacPrep=await prepareAndSign(lacArgs,lacRid);
      const rLac=lacPrep.ok?await broker.call({op:'actuate',request_id:lacRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:lacArgs,proof:lacPrep.proof}):null;
      const cBeforeRestart=fx.countCommitted();
      await broker.stop('SIGTERM');
      broker=await startBroker();
      const dupLac=lacPrep.ok?await broker.call({op:'actuate',request_id:lacRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:lacArgs,proof:lacPrep.proof}):null;
      const vLac=await broker.call({op:'actuate_verify',attempt_id:lacRid});
      rec('C5.lost_after_commit','lost_after_commit + Broker restart -> 0 re-exec -> MATCH & delivered',rLac?.outcome==='UNKNOWN'&&dupLac?.duplicate===true&&fx.countCommitted()===cBeforeRestart&&vLac.result==='MATCH'&&vLac.resolved==='delivered',`r=${rLac?.outcome} dup=${dupLac?.duplicate} v=${vLac.result}/${vLac.resolved}`);

      // lost_before_commit + restart -> NOT_FOUND
      fx.injectFault('lost_before_commit');
      const lbcRid=rid();
      const lbcArgs=fx.thirdValidArgs||fx.validArgs;
      const lbcPrep=await prepareAndSign(lbcArgs,lbcRid);
      const rLbc=lbcPrep.ok?await broker.call({op:'actuate',request_id:lbcRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:lbcArgs,proof:lbcPrep.proof}):null;
      await broker.stop('SIGTERM');
      broker=await startBroker();
      const vLbc=await broker.call({op:'actuate_verify',attempt_id:lbcRid});
      const expectResolved=os.max_evidence_tier==='E3'&&mod.meta.reconcile?.lookup==='attempt_key'&&os.risk_class!=='delete'?'not_executed':null;
      rec('C5.lost_before_commit','lost_before_commit + restart -> NOT_FOUND (resolved per E3/owner tier)',rLbc?.outcome==='UNKNOWN'&&vLbc.result==='NOT_FOUND'&&vLbc.resolved===expectResolved,`v=${vLbc.result}/${vLbc.resolved}`);

      // Unreachable / 5xx / has_more -> fail-closed UNREACHABLE (NEVER NOT_FOUND!)
      fx.injectFault('verify_unreachable');
      const unrRid=rid();
      const unrArgs=fx.fourthValidArgs||fx.validArgs;
      const unrPrep=await prepareAndSign(unrArgs,unrRid);
      fx.injectFault('lost_before_commit');
      const rUnr=unrPrep.ok?await broker.call({op:'actuate',request_id:unrRid,agent:'agent:ckit',op_kind:opKind,delegation_sha:delPreSha,args:unrArgs,proof:unrPrep.proof}):null;
      const vUnr=await broker.call({op:'actuate_verify',attempt_id:unrRid});
      fx.clearFaults?.();
      rec('C5.unreachable_safe_stop','Unreachable/faulty verify -> UNREACHABLE safe-stop (resolved: null, never NOT_FOUND)',rUnr?.outcome==='UNKNOWN'&&vUnr.result==='UNREACHABLE'&&vUnr.resolved===null,`v=${vUnr.result}/${vUnr.resolved}`);
    }

    // ---- C6: MCP Path E2E (Real guard-mcp + guard-approve-mcp) ----
    const mcpDir=join(runDir,'mcp');mkdirSync(mcpDir,{mode:0o700});
    const storeDir=join(mcpDir,'store');mkdirSync(storeDir,{mode:0o700});
    const charterDir=join(mcpDir,'charter');
    const rcvDir=join(sockDir,'rcv');mkdirSync(rcvDir,{mode:0o700});
    const rcvSock=join(rcvDir,'approval.sock');
    const clearPrincipal='owner-'+randomBytes(16).toString('hex')+'@deploy.invalid';
    const clearSigners=join(sshDir,'clear_signers');
    writeFileSync(clearSigners,`${clearPrincipal} namespaces="immune-guard-mcp-clear-v1" ${pub}\n`,{mode:0o600});
    const clearProfile=join(sshDir,'clear_profile');
    writeFileSync(clearProfile,`profile v1\nprincipal ${clearPrincipal}\npin ${fp}\n`,{mode:0o600});
    const charterBin=join(WT,'tools','guard-charter.mjs');
    const cInit=runNodeSync(charterBin,['init','--dir',charterDir,'--id','ckit-mcp','--profile','light','--broker-socket',bSock,'--agent','agent:ckit-mcp','--delegation',`${opKind}=${delMcpSha}`,'--tools',mod.meta.tool,'--expires-at',exp,'--purpose','Conformance Kit MCP E2E']);
    if(cInit.rc!==0)throw new Error('charter init: '+cInit.err+cInit.out);
    const cSign=runNodeSync(charterBin,['sign','--dir',charterDir,'--key',ownerKey,'--local']);
    if(cSign.rc!==0)throw new Error('charter sign: '+cSign.err+cSign.out);
    const pinTool=runNodeSync(PIN_TOOL_BIN,['tool-list','--manifest',manifestPath,mod.meta.tool]);
    if(pinTool.rc!==0)throw new Error('pinTool: '+pinTool.err);
    const pinS4=runNodeSync(PIN_TOOL_BIN,['s4-tree',WT,'--owner-uid',String(UID)]);
    if(pinS4.rc!==0)throw new Error('pinS4: '+pinS4.err);
    const mcpCfgPath=join(mcpDir,'guard-mcp.json');
    writeFileSync(mcpCfgPath,JSON.stringify({
      version:1,profile:'light',expose:[mod.meta.tool],tool_table_pin:pinTool.out.trim(),actuator_manifest:manifestPath,
      guard_host_uids:[],guard_uid_enabled:false,
      block_store_path:join(storeDir,'block.jsonl'),nonce_store_path:join(storeDir,'nonce.jsonl'),
      owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:clearPrincipal,allowed_signers:clearSigners,profile:clearProfile,krl},
      lock_path:join(mcpDir,'shell.lock'),
      approval_receiver:{socket_path:rcvSock,journal_path:join(rcvDir,'rcv.jsonl')},
      guard_wiring:{
        s4_dir:WT,s4_src_sha256:pinS4.out.trim(),host_module:join(WT,'src','mcp','prod-host.mjs'),
        host_options:{
          profile:'light',signer_mode:'local',broker_socket:bSock,agent:'agent:ckit-mcp',
          delegations:{[opKind]:delMcpSha},charter_dir:charterDir,charter_id:'ckit-mcp',
          signer:{allowed_signers:allowedSigners,krl,sig_dir:sshDir},labels:LABELS_FILE,
        },
      },
    }),{mode:0o600});

    const cBeforeMcp=fx.countCommitted();
    mcp=createMcpClient(mcpCfgPath,children);
    await mcp.init();
    const mcpArgs=fx.mcpValidArgs||fx.validArgs;
    const mcpCall=parseSc(await mcp.req(10,'tools/call',{name:mod.meta.tool,arguments:mcpArgs}));
    collectedBlobs.push(JSON.stringify(mcpCall));
    let mcpOk=false,mcpDetail=JSON.stringify(mcpCall);
    if(mcpCall.status==='pending_approval'){
      const targetConfirm=mod.meta.target_from?mod.meta.target_from.prefix+mcpArgs[mod.meta.target_from.arg]:p1.plan.target_id;
      const appR=await runNodeAsync(APPROVE_MCP_BIN,['approve','--socket',rcvSock,'--pending-id',mcpCall.pending_id,'--key',ownerKey,'--confirm',targetConfirm,'--ns','immune-guard-test-v1']);
      collectedBlobs.push(appR.out+appR.err);
      const stR=parseSc(await mcp.req(11,'tools/call',{name:'guard_status',arguments:{pending_id:mcpCall.pending_id}}));
      collectedBlobs.push(JSON.stringify(stR));
      mcpOk=appR.rc===0&&stR.status==='executed'&&fx.countCommitted()===cBeforeMcp+1;
      mcpDetail=`rc=${appR.rc} status=${stR.status} committed=${fx.countCommitted()-cBeforeMcp}`;
    }
    collectedBlobs.push(mcp.logs());
    await mcp.stop();mcp=null;
    rec('C6.mcp_e2e','MCP path (guard-mcp + guard-approve-mcp) executes with preview_sha256 bound',mcpOk,mcpDetail);

    // ---- C7: Secret 0-Byte Redaction ----
    await broker.stop('SIGTERM');broker=null;
    const jPath=join(bdir,'actuator-journal.jsonl');
    const jText=existsSync(jPath)?readFileSync(jPath,'utf8'):'';
    collectedBlobs.push(jText);
    if(fx.canarySecret){
      const allText=collectedBlobs.join('\n');
      const leaked=allText.includes(fx.canarySecret);
      rec('C7.secret_redaction','Canary secret 0-byte leak across responses, logs, and journal',!leaked,leaked?'SECRET_LEAKED':'0 bytes');
    }else{
      rec('C7.secret_redaction','No canary secret configured (N/A)',true,'no secret');
    }

    // ---- C8: HMAC Ledger Chain, Anchor & Evidence Tier Audit ----
    const {hmac}=loadEvidenceKey(hmacKey);
    const ch=checkJournalChain(jText,hmac);
    const an=ch.ok?checkJournalAnchor(ch,readFileSync(jPath+'.anchor','utf8'),hmac):{ok:false,code:'CHAIN_BAD'};
    const verifyRows=ch.ok?ch.rows.filter((r)=>r.type==='verify'):[];
    const tierBoundOk=verifyRows.length>0&&verifyRows.every((r)=>typeof r.evidence_tier==='string'&&(EVIDENCE_RANK[r.evidence_tier]??99)<=(EVIDENCE_RANK[os.max_evidence_tier]??-1));
    rec('C8.ledger_audit','HMAC chain, tail anchor, and verify evidence_tier <= owner max_evidence_tier',ch.ok&&an.ok&&tierBoundOk,`chain=${ch.ok} anchor=${an.ok} verify_rows=${verifyRows.length} tierBoundOk=${tierBoundOk}`);

    // ---- C9: Zero-Core-Edit Check ----
    const srcDigestAfter=hashDir(join(WT,'src'));
    rec('C9.zero_core_edit','src/ tree SHA-256 unchanged (0-byte core edit)',srcDigestBefore===srcDigestAfter,srcDigestAfter.slice(0,16));

    return finalize();
  }finally{
    if(mcp)try{await mcp.stop();}catch{}
    if(broker)try{await broker.stop('SIGTERM');}catch{}
    for(const [pid,ch] of [...children]){
      let cwd=null;try{cwd=readlinkSync(`/proc/${pid}/cwd`);}catch{}
      if(cwd!==null&&!cwd.startsWith(runDir))continue;
      try{ch.kill('SIGKILL');}catch{}
    }
    if(fx&&typeof fx.cleanup==='function')try{await fx.cleanup();}catch{}
    try{rmSync(runDir,{recursive:true,force:true});}catch{}
    try{rmSync(sockDir,{recursive:true,force:true});}catch{}
  }

  function finalize(){
    const passed=checks.filter((c)=>c.ok).length;
    const failed=checks.length-passed;
    return {ok:failed===0&&checks.length>0,op_kind:opKind,checks,passed,failed};
  }
}


// ---- Stage B-2: Third-Party Offline Broker Conformance Kit ----
function parseNodeTestSummary(output) {
  const txt = String(output || '');
  const pick = (label) => {
    const m = new RegExp('^[#ℹ]\s*' + label + '\s+(\d+)', 'm').exec(txt);
    return m ? Number(m[1]) : null;
  };
  return {
    tests: pick('tests'),
    pass: pick('pass'),
    fail: pick('fail'),
    skipped: pick('skipped'),
  };
}

function runNodeTestFiles(rootDir, relFiles, env) {
  const absFiles = relFiles.map((f) => join(rootDir, f));
  const r = spawnSync(process.execPath, ['--test', '--test-concurrency=1', ...absFiles], {
    cwd: rootDir,
    env,
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  const combined = (r.stdout || '') + '\n' + (r.stderr || '');
  const counts = parseNodeTestSummary(combined);
  return {
    ok: r.status === 0 && (counts.fail === null || counts.fail === 0),
    exit_code: r.status,
    counts,
    error_excerpt: r.status === 0 ? null : combined.trim().split('\n').slice(-12).join('\n'),
  };
}

function runMatrixSuite(rootDir, env) {
  const r = spawnSync(process.execPath, [join(rootDir, 'tools', 'run-matrix.mjs')], {
    cwd: rootDir,
    env,
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 4 * 1024 * 1024,
  });
  const combined = (r.stdout || '') + '\n' + (r.stderr || '');
  const blockedMatch = /Blocked:\s*(\d+)\/(\d+)/i.exec(combined) || /(\d+)\/(\d+)\s+blocked/i.exec(combined);
  const legitMatch = /Legitimate:\s*(\d+)\/(\d+)/i.exec(combined) || /(\d+)\/(\d+)\s+legitimate/i.exec(combined);
  return {
    ok: r.status === 0,
    exit_code: r.status,
    blocked: blockedMatch ? Number(blockedMatch[1]) : null,
    blocked_total: blockedMatch ? Number(blockedMatch[2]) : null,
    legitimate: legitMatch ? Number(legitMatch[1]) : null,
    legitimate_total: legitMatch ? Number(legitMatch[2]) : null,
    error_excerpt: r.status === 0 ? null : combined.trim().split('\n').slice(-12).join('\n'),
  };
}

/**
 * Single-command offline third-party conformance kit for ORIMUSU Broker.
 * Requires ZERO external API keys, ZERO billing, and ZERO network access.
 * Produces a deterministic canonical JSON report and a verifiable SHA-256 evidence digest.
 */
export function runBrokerConformanceKit({
  rootDir = WT,
  outPath = null,
  tmpDir = null,
  bwrapPath = undefined,
} = {}) {
  const root = resolve(rootDir);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

  // Create isolated short scratch dir (never /tmp if tmpDir or TMPDIR provided; falls back to repo .tmp-run)
  const isRepoTmpRun = !tmpDir && !(process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp'));
  const baseTmp = tmpDir
    ? resolve(tmpDir)
    : (process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(root, '.tmp-run'));
  const repoTmpRunPath = join(root, '.tmp-run');
  const repoTmpRunExisted = existsSync(repoTmpRunPath);
  const baseTmpExisted = existsSync(baseTmp);
  mkdirSync(baseTmp, { recursive: true, mode: 0o700 });
  let scratchDir = mkdtempSync(join(baseTmp, 'ck-'));
  chmodSync(scratchDir, 0o700);
  // [M-RC2-1 follow-up] When the fallback base is <root>/.tmp-run, the extra ck-XXXXXX level pushes
  // Stage A-1 Unix socket paths past the 107-byte Linux limit (listen EINVAL). If the nested scratch
  // would exceed the limit but the base itself fits, run directly in the base and remove only the
  // entries created during this run.
  const sockLimit = process.platform === 'darwin' ? 103 : 107;
  const projectedNested = Buffer.byteLength(join(scratchDir, 'a1-l506-0000000-00000000', 'sock-only', 'broker.sock'));
  const projectedBase = Buffer.byteLength(join(baseTmp, 'a1-l506-0000000-00000000', 'sock-only', 'broker.sock'));
  let scratchIsBase = false;
  let homeFallbackBase = null;
  let baseEntriesBefore = null;
  if (projectedNested > sockLimit && projectedBase <= sockLimit) {
    rmSync(scratchDir, { recursive: true, force: true });
    scratchDir = baseTmp;
    scratchIsBase = true;
    baseEntriesBefore = new Set(readdirSync(baseTmp));
  } else if (projectedNested > sockLimit && projectedBase > sockLimit && !tmpDir && !(process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp'))) {
    // [v0.9 Wave 3] Deep checkout paths make <root>/.tmp-run itself too long for Stage A-1 Unix
    // sockets (listen EINVAL) when TMPDIR is unset or under /tmp. Fall back to a short private
    // directory under the user's home (never /tmp or /dev/shm) and remove it afterwards.
    const homeBase = join(homedir(), '.orimusu-ck');
    const projectedHome = Buffer.byteLength(join(homeBase, 'ck-XXXXXX', 'a1-l506-0000000-00000000', 'sock-only', 'broker.sock'));
    if (isAbsolute(homeBase) && !homeBase.startsWith('/tmp') && projectedHome <= sockLimit) {
      rmSync(scratchDir, { recursive: true, force: true });
      mkdirSync(homeBase, { recursive: true, mode: 0o700 });
      chmodSync(homeBase, 0o700);
      scratchDir = mkdtempSync(join(homeBase, 'ck-'));
      chmodSync(scratchDir, 0o700);
      homeFallbackBase = homeBase;
    }
  }

  const childEnv = {
    ...process.env,
    TMPDIR: scratchDir,
    GUARD_TEST_SOCK_DIR: scratchDir,
    GUARD_NO_NATIVE_NOTIFY: '1',
    LC_ALL: 'C',
  };
  delete childEnv.DISCORD_TEST_WEBHOOK_URL;
  delete childEnv.__CURSOR_SANDBOX_ENV_RESTORE;

  try {
    const suites = [];

    // Suite 1: Entry Policy / DLP / IFC / Cumulative Budget
    const s1 = runNodeTestFiles(root, ['test/mcp/arg-policy.test.mjs', 'test/wave2-adoption.test.mjs'], childEnv);
    suites.push({
      id: 'entry_policy_dlp_ifc_budget',
      name: 'Entry Policy, DLP, IFC & Cumulative Budget',
      status: s1.ok ? 'PASS' : 'FAIL',
      exit_code: s1.exit_code,
      tests: s1.counts.tests,
      passed: s1.counts.pass,
      failed: s1.counts.fail,
      ...(s1.error_excerpt ? { error_excerpt: s1.error_excerpt } : {}),
    });

    // Suite 2: Attack Matrix (12/12 blocked, 5/5 legitimate)
    const s2 = runMatrixSuite(root, childEnv);
    suites.push({
      id: 'attack_matrix',
      name: 'Attack Matrix (12/12 Blocked, 5/5 Legitimate)',
      status: s2.ok ? 'PASS' : 'FAIL',
      exit_code: s2.exit_code,
      blocked: s2.blocked,
      blocked_total: s2.blocked_total,
      legitimate: s2.legitimate,
      legitimate_total: s2.legitimate_total,
      ...(s2.error_excerpt ? { error_excerpt: s2.error_excerpt } : {}),
    });

    // Suite 3: L3-L5 Representative Defenses
    const s3 = runNodeTestFiles(root, ['test/wave3-l3l5-defense.test.mjs'], childEnv);
    suites.push({
      id: 'l3_l5_defense',
      name: 'L3-L5 Representative Defenses',
      status: s3.ok ? 'PASS' : 'FAIL',
      exit_code: s3.exit_code,
      tests: s3.counts.tests,
      passed: s3.counts.pass,
      failed: s3.counts.fail,
      ...(s3.error_excerpt ? { error_excerpt: s3.error_excerpt } : {}),
    });

    // Suite 4: Stage A-1 strict Isolation (auto-detects bwrap; explicit SKIPPED_NO_BWRAP if unavailable)
    const bwrapProbe = probeBwrap(bwrapPath ? { bwrapPath } : {});
    if (bwrapProbe.ok) {
      const s4 = runNodeTestFiles(root, ['test/stageA-strict-isolation.test.mjs'], childEnv);
      suites.push({
        id: 'stageA1_strict_isolation',
        name: 'Stage A-1 Strict Isolation (bwrap)',
        status: s4.ok ? 'PASS' : 'FAIL',
        bwrap_available: true,
        bwrap_version: bwrapProbe.version,
        exit_code: s4.exit_code,
        tests: s4.counts.tests,
        passed: s4.counts.pass,
        failed: s4.counts.fail,
        ...(s4.error_excerpt ? { error_excerpt: s4.error_excerpt } : {}),
      });
    } else {
      suites.push({
        id: 'stageA1_strict_isolation',
        name: 'Stage A-1 Strict Isolation (bwrap)',
        status: 'SKIPPED_NO_BWRAP',
        bwrap_available: false,
        skip_reason: bwrapProbe.reason,
        exit_code: null,
        tests: 0,
        passed: 0,
        failed: 0,
      });
    }

    // Suite 5: Stage A-2 10-Stage Transaction Control & Fault Injection
    const s5 = runNodeTestFiles(root, ['test/stageA-tx-fault-injection.test.mjs'], childEnv);
    suites.push({
      id: 'stageA2_tx_fault_injection',
      name: 'Stage A-2 10-Stage Transaction Control & Fault Injection',
      status: s5.ok ? 'PASS' : 'FAIL',
      exit_code: s5.exit_code,
      tests: s5.counts.tests,
      passed: s5.counts.pass,
      failed: s5.counts.fail,
      ...(s5.error_excerpt ? { error_excerpt: s5.error_excerpt } : {}),
    });

    // Suite 6: Governance Core Self-Protection Invariants
    const s6 = verifyGovernanceInvariants({ rootDir: root });
    suites.push({
      id: 'governance_core_invariants',
      name: 'Governance Core Invariants',
      status: s6.ok ? 'PASS' : 'FAIL',
      checked_files: s6.checked_files,
      manifest_sha256: s6.manifest_sha256,
      violations: s6.violations,
    });

    // Suite 7: Stage C Distributed Fencing, Multi-Tenant Isolation, HA Backpressure, OIDC/Telemetry & Supply-Chain
    const s7 = runNodeTestFiles(
      root,
      [
        'test/stageC-distributed-fencing.test.mjs',
        'test/stageC-tenant-isolation.test.mjs',
        'test/stageC-ha-backpressure.test.mjs',
        'test/stageC-observability-enterprise.test.mjs',
        'test/stageC-supply-chain.test.mjs',
      ],
      childEnv,
    );
    suites.push({
      id: 'stageC_distributed_ha_enterprise_supply_chain',
      name: 'Stage C Distributed Fencing, Multi-Tenant, HA Backpressure, OIDC/Telemetry & Supply-Chain',
      status: s7.ok ? 'PASS' : 'FAIL',
      exit_code: s7.exit_code,
      tests: s7.counts.tests,
      passed: s7.counts.pass,
      failed: s7.counts.fail,
      ...(s7.error_excerpt ? { error_excerpt: s7.error_excerpt } : {}),
    });

    const passedSuites = suites.filter((s) => s.status === 'PASS').length;
    const skippedSuites = suites.filter((s) => s.status === 'SKIPPED_NO_BWRAP').length;
    const failedSuites = suites.filter((s) => s.status === 'FAIL').length;
    const verdict = failedSuites === 0 ? 'CONFORMANT' : 'NON_CONFORMANT';

    const report = {
      schema_version: 'orimusu-broker-conformance-v1',
      package_name: pkg.name,
      package_version: pkg.version,
      offline_only: true,
      external_dependencies: Object.keys(pkg.dependencies || {}).length,
      verdict,
      summary: {
        total_suites: suites.length,
        passed_suites: passedSuites,
        skipped_suites: skippedSuites,
        failed_suites: failedSuites,
      },
      environment: {
        node_version: process.version,
        platform: process.platform,
        arch: process.arch,
        bwrap_available: bwrapProbe.ok,
      },
      suites,
    };

    const canonicalPayload = canonicalJson(report);
    const reportSha256 = sha(canonicalPayload);
    const envelope = {
      report,
      report_sha256: reportSha256,
    };

    const absOut = outPath ? resolve(outPath) : null;
    if (absOut) {
      mkdirSync(dirname(absOut), { recursive: true, mode: 0o700 });
      writeFileSync(absOut, JSON.stringify(envelope, null, 2) + '\n', 'utf8');
    }

    return envelope;
  } finally {
    try {
      const absOutKeep = outPath ? resolve(outPath) : null;
      if (scratchIsBase) {
        for (const e of readdirSync(baseTmp)) {
          const full = join(baseTmp, e);
          if (absOutKeep && (full === absOutKeep || absOutKeep.startsWith(full + '/'))) continue;
          if (!baseEntriesBefore.has(e)) rmSync(full, { recursive: true, force: true });
        }
      } else {
        rmSync(scratchDir, { recursive: true, force: true });
      }
      if (homeFallbackBase) {
        try { if (readdirSync(homeFallbackBase).length === 0) rmSync(homeFallbackBase, { recursive: true, force: true }); } catch {}
      }
      if (isRepoTmpRun && !baseTmpExisted) {
        try { if (existsSync(baseTmp) && readdirSync(baseTmp).length === 0) rmSync(baseTmp, { recursive: true, force: true }); } catch {}
      }
      if (!repoTmpRunExisted) {
        try { if (existsSync(repoTmpRunPath) && readdirSync(repoTmpRunPath).length === 0) rmSync(repoTmpRunPath, { recursive: true, force: true }); } catch {}
      }
    } catch {}
  }
}

// CLI entrypoint
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  const args=process.argv.slice(2);
  let manifestPath=null,opKind=null,fixturePath=null,asJson=false,outPath=null;
  for(let i=0;i<args.length;i++){
    if(args[i]==='--manifest')manifestPath=resolve(args[++i]||'');
    else if(args[i]==='--op')opKind=args[++i]||'';
    else if(args[i]==='--fixture')fixturePath=resolve(args[++i]||'');
    else if(args[i]==='--out')outPath=resolve(args[++i]||'');
    else if(args[i]==='--json')asJson=true;
    else if(args[i]==='-h'||args[i]==='--help'){
      process.stdout.write(
        'Usage:\n' +
        '  Offline Broker Conformance Kit:\n' +
        '    node tools/conformance-kit.mjs [--out <report.json>] [--json]\n' +
        '  Common Spec v2 Per-Operation Conformance Kit:\n' +
        '    node tools/conformance-kit.mjs --manifest <path> --op <op_kind> --fixture <path> [--json]\n'
      );
      process.exit(0);
    }
  }
  if(manifestPath||opKind||fixturePath){
    if(!manifestPath||!opKind||!fixturePath){
      process.stderr.write('Usage: node tools/conformance-kit.mjs --manifest <path> --op <op_kind> --fixture <path> [--json]\n');
      process.exit(2);
    }
    let r;
    try{
      r=await runConformanceKit({manifestPath,opKind,fixturePath});
    }catch(e){
      if(e&&e.cliMessage){process.stderr.write('conformance-kit: '+e.cliMessage+'\n');process.exit(2);}
      throw e;
    }
    if(asJson){
      process.stdout.write(JSON.stringify(r,null,2)+'\n');
    }else{
      process.stdout.write(`=== ORIMUSU Broker Common Spec v2 Conformance Kit: ${r.op_kind} ===\n`);
      for(const c of r.checks)process.stdout.write(`  [${c.ok?'PASS':'FAIL'}] ${c.id} ${c.name}${c.detail?' -> '+c.detail:''}\n`);
      process.stdout.write(`SUMMARY: ${r.ok?'PASS':'FAIL'} (${r.passed}/${r.checks.length} passed)\n`);
    }
    process.exit(r.ok?0:1);
  } else {
    const envReport = runBrokerConformanceKit({ rootDir: WT, outPath });
    if (asJson) {
      process.stdout.write(JSON.stringify(envReport, null, 2) + '\n');
    } else {
      const rep = envReport.report;
      process.stdout.write('=== ORIMUSU Broker Offline Conformance Kit (' + rep.package_name + '@' + rep.package_version + ') ===\n');
      for (const s of rep.suites) {
        const extra = s.tests != null ? ' (' + s.passed + '/' + s.tests + ' tests)' : (s.checked_files != null ? ' (' + s.checked_files + ' core files)' : '');
        process.stdout.write('  [' + s.status + '] ' + s.id + ' - ' + s.name + extra + '\n');
      }
      process.stdout.write('VERDICT      : ' + rep.verdict + ' (' + rep.summary.passed_suites + '/' + rep.summary.total_suites + ' passed, ' + rep.summary.skipped_suites + ' skipped, ' + rep.summary.failed_suites + ' failed)\n');
      process.stdout.write('REPORT SHA256: ' + envReport.report_sha256 + '\n');
      if (outPath) process.stdout.write('WRITTEN TO   : ' + outPath + '\n');
    }
    process.exit(envReport.report.verdict === 'CONFORMANT' ? 0 : 1);
  }
}
