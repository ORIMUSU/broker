#!/usr/bin/env node
// IMMUNE Guard generic-v1 — one-command local offline demo.
//   node examples/ops/generic-demo/run-demo.mjs
// Zero network, zero PATs, zero external dependencies, 0-byte edit to src/.
// Every child process is recorded by pid and stopped in finally (only recorded pids; never pkill).
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,chmodSync,existsSync,unlinkSync,rmSync,cpSync,lstatSync,readdirSync,readlinkSync} from 'node:fs';
import {join,resolve,dirname,relative} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash,randomBytes} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {socketPathMax,helperSpec} from '../../../src/platform.mjs';

const DEMO_DIR=resolve(dirname(fileURLToPath(import.meta.url)));
const WT=resolve(DEMO_DIR,'..','..','..');
const TMP_BASE=process.env.TMPDIR||tmpdir();
const ADAPTER=join(DEMO_DIR,'demo-op.mjs');
const OP='demo.ticket';
const AGENT='agent:demo';
const UID=process.getuid();
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const rid=()=>randomBytes(16).toString('hex');
const short=(s)=>typeof s==='string'?s.slice(0,12):String(s);
const load=(rel)=>import(pathToFileURL(join(WT,rel)).href);

const results=[];
let stepNo=0;
const say=(s)=>process.stdout.write(s+'\n');
function step(title){stepNo++;say('');say(`[STEP ${stepNo}] ${title}`);}
function check(label,ok,detail=''){results.push({label,ok});say(`   ${ok?'PASS':'FAIL'}  ${label}${detail?'  -> '+detail:''}`);if(!ok)throw new Error('CHECK_FAILED: '+label);}
const info=(label,v)=>say(`         ${label}: ${v}`);

const children=new Map();   // pid -> child (only processes this demo spawned)
const runDirs=[];
let runDir=null,sockDir=null;

function gitRO(dir,args){const r=spawnSync('/usr/bin/git',['-C',dir,'--no-optional-locks',...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_OPTIONAL_LOCKS:'0'}});return r.status===0?r.stdout.trim():null;}
function hashDir(root){
  const h=createHash('sha256');
  let demoHits=0;
  function walk(d){
    for(const name of readdirSync(d).sort()){
      const p=join(d,name),st=lstatSync(p);
      if(st.isDirectory()){walk(p);continue;}
      const rel=relative(root,p),buf=readFileSync(p);
      h.update(rel+'\0');h.update(buf);h.update('\0');
      if(buf.includes('demo.ticket'))demoHits++;
    }
  }
  walk(root);
  return {digest:h.digest('hex'),demoHits};
}
function srcState(){
  const s=hashDir(join(WT,'src'));
  const hasGit=existsSync(join(WT,'.git'));
  const srcStatus=hasGit?gitRO(WT,['status','--short','--','src']):'';
  const repoStatus=hasGit?gitRO(WT,['status','--short']):'';
  return {...s,hasGit,srcStatus,repoStatus};
}

function runNode(script,args,extraEnv={}){
  const r=spawnSync(process.execPath,[script,...args],{encoding:'utf8',timeout:30000,env:{PATH:'/usr/bin:/bin',TMPDIR:TMP_BASE,...extraEnv}});
  return {rc:r.status,out:r.stdout??'',err:r.stderr??''};
}
const put=(p,s)=>{writeFileSync(p,s,{mode:0o600});chmodSync(p,0o600);};

async function main(){
  const t0=Date.now();
  say('=== ORIMUSU Broker generic-v1: one-command local demo (zero network / zero PAT / zero /tmp) ===');
  const {brokerAsk,sshSign}=await load('src/cli/guard-approve-cli.mjs');
  const {buildStatement}=await load('src/approval.mjs');
  const {bindSha256}=await load('src/actuate-approval.mjs');
  const {buildCorePreview}=await load('src/actuate-preview.mjs');
  const {loadEvidenceKey}=await load('src/evidence-key.mjs');
  const {checkJournalChain,checkJournalAnchor}=await load('src/actuate-record-verify.mjs');

  // ---------------------------------------------------------------- STEP 1
  step('Zero-core-edit registration of a brand-new operation (demo.ticket) via a static C1 manifest');
  const s0=srcState();
  check('src/ tree SHA-256 digest captured before run',/^[0-9a-f]{64}$/.test(s0.digest),s0.digest);
  check('src/ contains zero references to demo.ticket',s0.demoHits===0,'hits='+s0.demoHits);
  check('src/ has no uncommitted changes before run',s0.srcStatus==='',s0.hasGit?JSON.stringify(s0.srcStatus):'source-tarball');
  check('external adapter lives outside src/',!ADAPTER.startsWith(join(WT,'src')+ '/'),relative(WT,ADAPTER));

  mkdirSync(TMP_BASE,{recursive:true});
  runDir=mkdtempSync(join(TMP_BASE,'demo-run-'));chmodSync(runDir,0o700);runDirs.push(runDir);
  sockDir=mkdtempSync(join(TMP_BASE,'demo-'));chmodSync(sockDir,0o700);runDirs.push(sockDir);
  const B=join(runDir,'broker');mkdirSync(B,{mode:0o700});
  const M=join(runDir,'manifest');mkdirSync(M,{mode:0o700});
  const S=join(runDir,'store');mkdirSync(S,{mode:0o700});
  cpSync(ADAPTER,join(M,'demo-op.mjs'));chmodSync(join(M,'demo-op.mjs'),0o600);
  const manifestPath=join(M,'manifest.json');
  const demoOwnerSpec={module:'demo-op.mjs',risk_class:'state_change',reversible:false,precondition_mode:'broker_recheck',max_evidence_tier:'E3',settle_delay_s:0,reconcile:{lookup:'attempt_key'}};
  put(manifestPath,JSON.stringify({v:2,operations:{[OP]:demoOwnerSpec}}));
  info('run dir',runDir);
  info('manifest',`${manifestPath} (mode ${(lstatSync(manifestPath).mode&0o777).toString(8)}), operations: ${OP} -> demo-op.mjs`);

  const storePath=join(S,'tickets.jsonl');
  const faultFile=join(S,'faults.json');put(faultFile,'[]');
  const unreadableFlag=join(S,'unreadable.flag');
  mkdirSync(join(B,'actuator-config'),{mode:0o700});
  put(join(B,'actuator-config',OP+'.json'),JSON.stringify({store_path:storePath,tickets:['tkt_ok_1','tkt_ok_2','tkt_ok_3','tkt_other'],test_fault_file:faultFile,unreadable_flag_file:unreadableFlag}));
  const countRecords=()=>existsSync(storePath)?readFileSync(storePath,'utf8').split('\n').filter((l)=>l.trim()).length:0;
  const setFaults=(a)=>put(faultFile,JSON.stringify(a));

  // keys (throwaway, local only)
  const sshDir=join(B,'ssh');mkdirSync(sshDir,{mode:0o700});
  const ownerKey=join(sshDir,'owner_ed25519');
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','demo-owner','-f',ownerKey]).status!==0)throw new Error('ssh-keygen failed');
  const pub=readFileSync(ownerKey+'.pub','utf8').trim().split(' ').slice(0,2).join(' ');
  const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
  const allowedSigners=join(sshDir,'allowed_signers');
  put(allowedSigners,`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${pub}\n`);
  const krl=join(sshDir,'krl');
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl]).status!==0)throw new Error('krl failed');chmodSync(krl,0o600);
  const hmacKey=join(B,'evidence-hmac.key');put(hmacKey,randomBytes(32));

  const HS=helperSpec(B);
  const so=HS.libPath,pc=HS.pcPath;
  if(spawnSync('cc',[...HS.libFlags,'-o',so,join(WT,'src/set-nondumpable.c')]).status!==0)throw new Error('cc helper failed');
  if(spawnSync('cc',[...HS.pcFlags,'-o',pc,join(WT,'src/broker-peercred.c')]).status!==0)throw new Error('cc peercred failed');

  // ---------------------------------------------------------------- STEP 2
  step('Delegation: delegation_sha via guard delegation sha --manifest, then out-of-scope rejection');
  const exp=new Date(Date.now()+3600000).toISOString();
  const delBase={v:1,delegator:'owner:local',agent:AGENT,op_kind:OP,target:{kind:'demo_ticket',id_pattern:'demoticket:tkt_ok_*'},conditions:[{fact:'priority',cmp:'le',value:3}],expires_at:exp};
  const delPre={...delBase,approval:'pre'},delCard={...delBase,approval:'card'};
  const delPath=join(B,'delegations.json');put(delPath,JSON.stringify([delPre,delCard]));
  const dsCli=join(WT,'bin/guard.mjs');
  const off=runNode(dsCli,['delegation','sha',delPath]);
  check('default OFF: without a manifest, demo.ticket is refused by delegation-sha',off.rc!==0&&/DELEGATION_MALFORMED OP_KIND/.test(off.err),`exit ${off.rc} ${off.err.trim()}`);
  const ds=runNode(dsCli,['delegation','sha','--manifest',manifestPath,delPath]);
  check('delegation-sha --manifest accepts the manifest-defined op',ds.rc===0,ds.err.trim());
  const [delPreSha,delCardSha]=ds.out.trim().split('\n');
  info('delegation (pre , approval:pre ) sha',delPreSha);
  info('delegation (card, approval:card) sha',delCardSha);
  info('delegation scope','target demoticket:tkt_ok_* , condition priority <= 3');

  put(join(B,'guard-broker.json'),JSON.stringify({
    evidence_key_path:hmacKey,allowed_uids:[UID],delegations_path:delPath,agents:{[AGENT]:[UID]},
    actuators:{[OP]:{}},actuator_manifest:manifestPath,
    approval:{mode:'test',allowed_signers:allowedSigners,krl,sig_dir:sshDir},
  }));

  const bSock=join(sockDir,'b.sock'),bReady=join(B,'b.ready');
  if(Buffer.byteLength(bSock)>socketPathMax())throw new Error('socket path too long ('+Buffer.byteLength(bSock)+' bytes; limit '+socketPathMax()+' on '+process.platform+'): '+bSock);
  async function startBroker(){
    if(existsSync(bReady))unlinkSync(bReady);
    const child=spawn(process.execPath,[join(WT,'tools/guard-broker.mjs'),'--socket',bSock,'--preload',so,'--peercred-helper',pc,'--ready-file',bReady],
      {cwd:B,stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:TMP_BASE}});
    children.set(child.pid,child);
    let err='';child.stderr.on('data',(c)=>{err+=c.toString('utf8');});
    const exited=new Promise((res)=>child.once('exit',(code,sig)=>{children.delete(child.pid);res({code,sig});}));
    const deadline=Date.now()+15000;
    while(!existsSync(bReady)){
      if(child.exitCode!==null)throw new Error('Broker exited early: '+child.exitCode+' '+err);
      if(Date.now()>deadline)throw new Error('Broker ready timeout: '+err);
      await new Promise((r)=>setTimeout(r,20));
    }
    return {pid:child.pid,call:(m)=>brokerAsk(bSock,m,15000),stop:async(sig='SIGTERM')=>{try{child.kill(sig);}catch{}return exited;}};
  }
  const signProof=(args)=>{
    const bind={ticket_id:args.ticket_id,priority:args.priority,note_sha256:sha(args.note),store_path:storePath};
    const content=`${args.ticket_id}:${args.priority}:${args.note}`;
    const digest=sha(JSON.stringify([OP,args.ticket_id,args.priority,sha(args.note)]));
    const pv=buildCorePreview({op_kind:OP,target_kind:'demo_ticket',target_id:'demoticket:'+args.ticket_id,ownerSpec:{risk_class:'state_change',reversible:false,target_charset:'ascii'},budget:null,precondition:{enforced_by:'broker_recheck',kind:'ticket_exists',expected:args.ticket_id},body_content:content,body_sha256:digest,adapter_note:`Demo ticket priority ${args.priority}`});
    const st=buildStatement({kind:'approve',nonce:rid(),op:OP,env:'E-C',recipient:{id:'demoticket:'+args.ticket_id},preview:{text:content},labels:{c:'public',i:'clean'},expires_at:new Date(Date.now()+600000).toISOString(),bind_sha256:bindSha256(bind),preview_sha256:pv.preview_sha256,op_kind:OP});
    const sig=sshSign(ownerKey,'immune-guard-test-v1',st.bytes);
    if(!sig)throw new Error('sshSign failed');
    return {statement:st.bytes.toString('utf8'),sig};
  };
  const act=(dsha,args,extra={})=>({op:'actuate',request_id:rid(),agent:AGENT,op_kind:OP,delegation_sha:dsha,args,...extra});

  let Br=await startBroker();
  info('real Broker started',`pid ${Br.pid} (tools/guard-broker.mjs, actuator_manifest set)`);

  const aOver={ticket_id:'tkt_ok_1',priority:5,note:'priority above delegation limit'};
  const rOver=await Br.call({...act(delPreSha,aOver),proof:signProof(aOver)});
  check('condition violation (priority 5 > 3) -> DENIED DELEGATION_CONDITION_VIOLATED',rOver.verdict==='DENIED'&&rOver.reason==='DELEGATION_CONDITION_VIOLATED',`${rOver.verdict} ${rOver.reason}`);
  const aOther={ticket_id:'tkt_other',priority:1,note:'target outside delegation'};
  const rOther=await Br.call({...act(delPreSha,aOther),proof:signProof(aOther)});
  check('target out of scope (tkt_other) -> DENIED DELEGATION_TARGET_OUT_OF_SCOPE',rOther.verdict==='DENIED'&&rOther.reason==='DELEGATION_TARGET_OUT_OF_SCOPE',`${rOther.verdict} ${rOther.reason}`);
  const aNoProof={ticket_id:'tkt_ok_1',priority:1,note:'no signed statement'};
  const rNoProof=await Br.call(act(delPreSha,aNoProof));
  check('pre delegation without owner-signed statement -> DENIED IFC_PROOF_REQUIRED',rNoProof.verdict==='DENIED'&&rNoProof.reason==='IFC_PROOF_REQUIRED',`${rNoProof.verdict} ${rNoProof.reason}`);
  check('store untouched after rejections',countRecords()===0,`records=${countRecords()}`);

  // ---------------------------------------------------------------- STEP 3
  step('Owner card approval -> execution -> read-back MATCH');
  const cardRid=rid();
  const aCard={ticket_id:'tkt_ok_1',priority:2,note:'card flow'};
  const rCard1=await Br.call({...act(delCardSha,aCard),request_id:cardRid,proof:signProof(aCard)});
  check('card delegation -> UNRESOLVED CARD_PENDING (nothing executed)',rCard1.verdict==='UNRESOLVED'&&rCard1.reason==='CARD_PENDING'&&countRecords()===0,`${rCard1.verdict} ${rCard1.reason}, records=${countRecords()}`);
  const pend=await Br.call({op:'actuate_pending'});
  const card=(pend.cards??[]).find((c)=>c.request_id===cardRid);
  check('owner sees the pending card (actuate_pending)',!!card&&typeof card.statement==='string',card?`target ${card.target_id}`:'no card');
  const cardSig=sshSign(ownerKey,'immune-guard-test-v1',Buffer.from(card.statement,'utf8'));
  const app=await Br.call({op:'actuate_approve',request_id:cardRid,sig:cardSig});
  check('owner signs the exact card statement -> approved',app.approved===true,JSON.stringify({ok:app.ok,approved:app.approved}));
  const rCard2=await Br.call({...act(delCardSha,aCard),request_id:cardRid,proof:signProof(aCard)});
  check('re-send after approval -> ADMITTED DELIVERED',rCard2.verdict==='ADMITTED'&&rCard2.outcome==='DELIVERED'&&countRecords()===1,`${rCard2.verdict} ${rCard2.outcome} verify=${rCard2.verify}, records=${countRecords()}`);
  const v1=await Br.call({op:'actuate_verify',attempt_id:cardRid});
  check('read-back reconciliation -> MATCH',v1.result==='MATCH',`result=${v1.result} resolved=${v1.resolved}`);
  info('attempt_id (card flow)',cardRid);

  // ---------------------------------------------------------------- STEP 4
  step('Tamper detection: store rewritten -> MISMATCH (UNVERIFIED hold) -> restored -> MATCH');
  const orig=readFileSync(storePath,'utf8');
  const lines=orig.trim().split('\n');const rec0=JSON.parse(lines[0]);const p0=rec0.priority;
  rec0.priority=p0===3?1:3;
  writeFileSync(storePath,[JSON.stringify(rec0),...lines.slice(1)].join('\n')+'\n',{mode:0o600});
  const vT=await Br.call({op:'actuate_verify',attempt_id:cardRid});
  const pT=await Br.call({op:'actuate_pending'});
  const held=(pT.attempts??[]).some((a)=>a.attempt_id===cardRid&&a.state==='UNVERIFIED'&&a.verify==='MISMATCH');
  check('tampered record -> actuate_verify MISMATCH',vT.result==='MISMATCH',`priority ${p0} -> ${rec0.priority}, result=${vT.result}`);
  check('tampered attempt is held as UNVERIFIED / MISMATCH (actuate_pending)',held);
  writeFileSync(storePath,orig,{mode:0o600});
  const vR=await Br.call({op:'actuate_verify',attempt_id:cardRid});
  check('restored record -> MATCH',vR.result==='MATCH',`result=${vR.result}`);

  // ---------------------------------------------------------------- STEP 5
  step('Lost response + real Broker restart: lost_after_commit / lost_before_commit / UNREACHABLE safe-stop');
  const restart=async(sig)=>{await Br.stop(sig);Br=await startBroker();info('Broker restarted',`pid ${Br.pid} (${sig})`);};

  setFaults(['lost_after_commit']);
  const lacRid=rid();const aLac={ticket_id:'tkt_ok_2',priority:1,note:'lost after commit'};
  const rLac=await Br.call({...act(delPreSha,aLac),request_id:lacRid,proof:signProof(aLac)});
  check('lost_after_commit -> ADMITTED UNKNOWN (committed, answer lost)',rLac.outcome==='UNKNOWN'&&countRecords()===2,`${rLac.outcome} ${rLac.code??''}, records=${countRecords()}`);
  await restart('SIGKILL');
  const dup=await Br.call({...act(delPreSha,aLac),request_id:lacRid,proof:signProof(aLac)});
  check('replay of the same request_id after restart -> duplicate, nothing re-executed',dup.duplicate===true&&countRecords()===2,`duplicate=${dup.duplicate} outcome=${dup.outcome}, records=${countRecords()}`);
  const same=await Br.call({...act(delPreSha,aLac),proof:signProof(aLac)});
  check('same body with a new request_id -> UNKNOWN_PRIOR_SAME_BODY, nothing re-executed',same.code==='UNKNOWN_PRIOR_SAME_BODY'&&countRecords()===2,`code=${same.code}, records=${countRecords()}`);
  const vLac=await Br.call({op:'actuate_verify',attempt_id:lacRid});
  check('reconcile by attempt_id -> MATCH, resolved delivered',vLac.result==='MATCH'&&vLac.resolved==='delivered',`result=${vLac.result} resolved=${vLac.resolved}`);

  setFaults(['lost_before_commit']);
  const lbcRid=rid();const aLbc={ticket_id:'tkt_ok_3',priority:1,note:'lost before commit'};
  const rLbc=await Br.call({...act(delPreSha,aLbc),request_id:lbcRid,proof:signProof(aLbc)});
  check('lost_before_commit -> ADMITTED UNKNOWN (nothing committed)',rLbc.outcome==='UNKNOWN'&&countRecords()===2,`${rLbc.outcome} ${rLbc.code??''}, records=${countRecords()}`);
  await restart('SIGTERM');
  const dup2=await Br.call({...act(delPreSha,aLbc),request_id:lbcRid,proof:signProof(aLbc)});
  check('replay after restart -> duplicate, no automatic re-execution',dup2.duplicate===true&&countRecords()===2,`duplicate=${dup2.duplicate}, records=${countRecords()}`);
  const vLbc=await Br.call({op:'actuate_verify',attempt_id:lbcRid});
  check('reconcile (complete lookup by attempt_id, not found) -> NOT_FOUND, resolved not_executed',vLbc.result==='NOT_FOUND'&&vLbc.resolved==='not_executed',`result=${vLbc.result} resolved=${vLbc.resolved}`);

  setFaults(['lost_after_commit']);
  const unrRid=rid();const aUnr={ticket_id:'tkt_ok_3',priority:2,note:'store becomes unreadable'};
  const rUnr=await Br.call({...act(delPreSha,aUnr),request_id:unrRid,proof:signProof(aUnr)});
  check('lost_after_commit (store will be unreadable) -> UNKNOWN',rUnr.outcome==='UNKNOWN'&&countRecords()===3,`${rUnr.outcome}, records=${countRecords()}`);
  put(unreadableFlag,'1');
  await restart('SIGKILL');
  const vUnr=await Br.call({op:'actuate_verify',attempt_id:unrRid});
  check('store unreadable -> UNREACHABLE, safe-stop: resolved null',vUnr.result==='UNREACHABLE'&&vUnr.resolved===null,`result=${vUnr.result} resolved=${vUnr.resolved}`);
  const pUnr=await Br.call({op:'actuate_pending'});
  check('attempt stays UNKNOWN for a human (actuate_pending)',(pUnr.attempts??[]).some((a)=>a.attempt_id===unrRid&&a.state==='UNKNOWN'));
  const res=await Br.call({op:'actuate_resolve',attempt_id:unrRid,resolution:'delivered'});
  check('human actuate_resolve -> resolved delivered',res.resolved==='delivered',`resolved=${res.resolved}`);
  unlinkSync(unreadableFlag);

  // ---------------------------------------------------------------- STEP 6
  step('HMAC-chained ledger audit (read-only)');
  await Br.stop('SIGTERM');
  const {hmac}=loadEvidenceKey(hmacKey);
  const jPath=join(B,'actuator-journal.jsonl');
  const ch=checkJournalChain(readFileSync(jPath,'utf8'),hmac);
  check('journal HMAC chain',ch.ok===true,`chain: "${ch.ok?'ok':ch.code}"`);
  const an=checkJournalAnchor(ch,readFileSync(jPath+'.anchor','utf8'),hmac);
  check('journal tail anchor',an.ok===true,`anchor: "${an.ok?'ok':an.code}"`);
  const rows=ch.rows;
  const types=[...new Set(rows.map((r)=>r.type))];
  info('ledger rows / types',`${rows.length} / ${types.join(', ')}`);
  for(const t of ['card','approve','consume','begin','end','verify','resolve'])check('ledger contains '+t,types.includes(t));
  const bys=[...new Set(rows.filter((r)=>r.type==='resolve').map((r)=>r.by))].sort();
  check('resolve recorded by verify, reconcile and owner',JSON.stringify(bys)==='["owner","reconcile","verify"]',bys.join(', '));
  for(const [name,id] of [['card flow',cardRid],['lost_after_commit',lacRid],['lost_before_commit',lbcRid],['unreadable',unrRid]]){
    const trail=rows.filter((r)=>r.attempt_id===id).map((r)=>r.type+(r.type==='verify'?':'+r.result:'')+(r.type==='resolve'?':'+r.resolution+'/'+r.by:'')+(r.type==='end'?':'+r.outcome:''));
    check(`attempt_id ${short(id)} (${name}) links begin -> end -> verify`,trail.includes('begin')&&trail.some((x)=>x.startsWith('end'))&&trail.some((x)=>x.startsWith('verify')),trail.join(' '));
  }
  // tamper the ledger copy? no: read-only. Instead show that a modified in-memory copy is detected.
  const jt=readFileSync(jPath,'utf8');const tamperedJ=jt.replace('"outcome":"DELIVERED"','"outcome":"NOT_SENT"');
  const chT=checkJournalChain(tamperedJ,hmac);
  check('a modified ledger line is detected (in-memory copy only)',tamperedJ!==jt&&chT.ok===false,`chain: "${chT.ok?'ok':chT.code}"`);

  // ---------------------------------------------------------------- STEP 7
  step('Zero-core-edit re-check');
  const s1=srcState();
  check('src/ tree SHA-256 digest unchanged after run (0-byte core edit)',s1.digest===s0.digest,s1.digest);
  check('src/ still has no uncommitted changes after run',s1.srcStatus==='');
  check('working tree status unchanged (no leftover demo files)',s1.repoStatus===s0.repoStatus);
  info('wall time',((Date.now()-t0)/1000).toFixed(2)+' s');
}

async function cleanup(){
  const stopped=[];
  for(const [pid,child] of [...children]){
    let cwd=null;try{cwd=process.platform==='darwin'?null:readlinkSync(`/proc/${pid}/cwd`);}catch{}
    if(cwd!==null&&runDir&&!cwd.startsWith(runDir)){say(`cleanup: pid ${pid} cwd ${cwd} is not ours; not killed`);continue;}
    try{child.kill('SIGTERM');}catch{}
    await Promise.race([new Promise((r)=>child.once('exit',r)),new Promise((r)=>setTimeout(r,3000))]);
    if(child.exitCode===null&&child.signalCode===null){try{child.kill('SIGKILL');}catch{}}
    stopped.push(pid);
  }
  for(const d of runDirs){try{rmSync(d,{recursive:true,force:true});}catch{}}
  return stopped;
}

let failed=null;
try{await main();}catch(e){failed=e;}
const stopped=await cleanup();
const left=runDirs.filter((d)=>existsSync(d));
const alive=[...children.keys()].filter((pid)=>{if(process.platform==='darwin'){try{process.kill(pid,0);return true;}catch{return false;}}return existsSync('/proc/'+pid);});
say('');
say('[CLEANUP] stopped own recorded child pids: '+(stopped.length?stopped.join(', '):'(none left running)')+`; leftover run dirs: ${left.length}; own children still alive: ${alive.length}`);
const pass=results.filter((r)=>r.ok).length;
say(`[SUMMARY] ${pass}/${results.length} checks PASS${failed?'  (aborted: '+(failed&&failed.message)+')':''}`);
say(failed||pass!==results.length||left.length||alive.length?'DEMO RESULT: FAIL':'DEMO RESULT: PASS');
process.exitCode=failed||pass!==results.length||left.length||alive.length?1:0;
