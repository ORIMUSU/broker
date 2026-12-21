// Track 1 (H11): End-to-end verification of MCP Path Generalization + tools/delegation-sha.mjs manifest support.
// Uses the REAL bin/guard-mcp.mjs stdio server, REAL tools/guard-broker.mjs process, REAL tools/guard-approve-mcp.mjs CLI,
// REAL tools/delegation-sha.mjs, REAL tools/mcp-pin.mjs, and examples/ops/mock-refund/mock-refund.mjs via C1 manifest.
// Zero network, zero PATs, zero edits to src/mcp/tool-table.mjs for adding operations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,chmodSync,existsSync,unlinkSync,symlinkSync,cpSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {buildCorePreview} from '../src/actuate-preview.mjs';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {checkJournalChain,checkJournalAnchor} from '../src/actuate-record-verify.mjs';
import {loadWorkspaceMeta,grantStatementFor,sshSign,brokerAsk} from '../src/cli/guard-approve-cli.mjs';
import {GRANT_NS} from '../src/grant.mjs';
import {computeListSha256} from '../src/mcp/tool-table.mjs';
import {loadMcpManifestTools} from '../src/mcp/manifest-tools.mjs';
import {sockDir} from './helpers/sock-dir.mjs';

const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const BROKER=join(ROOT,'tools','guard-broker.mjs');
const GUARD_MCP=join(ROOT,'bin','guard-mcp.mjs');
const APPROVE_MCP=join(ROOT,'tools','guard-approve-mcp.mjs');
const DEL_SHA_CLI=join(ROOT,'tools','delegation-sha.mjs');
const MCP_PIN_CLI=join(ROOT,'tools','mcp-pin.mjs');
const CHARTER_CLI=join(ROOT,'tools','guard-charter.mjs');
const EXAMPLE_OP=join(ROOT,'examples','ops','mock-refund','mock-refund.mjs');
const LABELS_FILE=join(ROOT,'config','labels.default.json');

const BASE=sockDir('h-',24);
const spawnedPids=new Set();
test.after(()=>{
  for(const pid of spawnedPids){try{process.kill(pid,'SIGKILL');}catch{}}
  rmSync(BASE,{recursive:true,force:true});
});

const runNode=(script,args,extraEnv={})=>{
  const r=spawnSync(process.execPath,[script,...args],{
    encoding:'utf8',
    env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE,...extraEnv},
    timeout:30000,
  });
  return {rc:r.status,out:r.stdout??'',err:r.stderr??''};
};

function setupKeys(dir){
  const sshDir=join(dir,'ssh');mkdirSync(sshDir,{mode:0o700});
  const ownerKey=join(sshDir,'owner_ed25519');
  const kr=spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','h11-owner','-f',ownerKey],{encoding:'utf8'});
  assert.equal(kr.status,0,kr.stderr);
  const pub=readFileSync(ownerKey+'.pub','utf8').trim().split(' ').slice(0,2).join(' ');
  const fpOut=spawnSync('/usr/bin/ssh-keygen',['-lf',ownerKey+'.pub','-E','sha256'],{encoding:'utf8'});
  assert.equal(fpOut.status,0);
  const fingerprint=fpOut.stdout.trim().split(/\s+/)[1];
  const from='20200101',to='20350101';
  const allowedSigners=join(sshDir,'allowed_signers');
  const ownerSigners=join(sshDir,'owner_signers');
  const clearPrincipal='owner-'+randomBytes(16).toString('hex')+'@deploy.invalid';
  const clearSigners=join(sshDir,'clear_signers');
  const clearProfile=join(sshDir,'clear_profile');
  const krl=join(sshDir,'krl');
  writeFileSync(allowedSigners,`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${from}",valid-before="${to}" ${pub}\n`,{mode:0o600});
  writeFileSync(ownerSigners,`owner@orimusu namespaces="immune-guard-grant-v1",valid-after="${from}",valid-before="${to}" ${pub}\n`,{mode:0o600});
  writeFileSync(clearSigners,`${clearPrincipal} namespaces="immune-guard-mcp-clear-v1" ${pub}\n`,{mode:0o600});
  writeFileSync(clearProfile,`profile v1\nprincipal ${clearPrincipal}\npin ${fingerprint}\n`,{mode:0o600});
  const krlR=spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl],{encoding:'utf8'});
  assert.equal(krlR.status,0,krlR.stderr);chmodSync(krl,0o600);
  return {sshDir,ownerKey,fingerprint,allowedSigners,ownerSigners,clearPrincipal,clearSigners,clearProfile,krl};
}

function buildBrokerHelpers(dir){
  const so=join(dir,'libset-nondumpable.so');
  const pc=join(dir,'broker-peercred');
  assert.equal(spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src','set-nondumpable.c')],{encoding:'utf8'}).status,0);
  assert.equal(spawnSync('cc',['-O2','-o',pc,join(ROOT,'src','broker-peercred.c')],{encoding:'utf8'}).status,0);
  return {so,pc};
}

function createMcpClient(cfgPath){
  const child=spawn(process.execPath,[GUARD_MCP,cfgPath],{
    stdio:['pipe','pipe','pipe'],
    env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE},
  });
  spawnedPids.add(child.pid);
  let buf='',stderr='';
  const waiters=new Map();
  child.stderr.on('data',(d)=>{stderr+=d.toString('utf8');});
  child.stdout.on('data',(d)=>{
    buf+=d.toString('utf8');
    let i;
    while((i=buf.indexOf('\n'))>=0){
      const line=buf.slice(0,i);buf=buf.slice(i+1);
      if(!line.trim())continue;
      const msg=JSON.parse(line);
      if(msg.id!==undefined&&waiters.has(msg.id)){const w=waiters.get(msg.id);waiters.delete(msg.id);w(msg);}
    }
  });
  const exited=new Promise((res)=>child.once('exit',(code,sig)=>{spawnedPids.delete(child.pid);for(const [,w] of waiters)w({__exited:true,code,sig,stderr});waiters.clear();res({code,sig});}));
  const send=(msg)=>child.stdin.write(JSON.stringify(msg)+'\n');
  const req=(id,method,params)=>new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error('MCP timeout for id='+id+' stderr='+stderr)),25000);
    waiters.set(id,(m)=>{clearTimeout(timer);if(m&&m.__exited)reject(new Error('MCP exited '+m.code+' stderr='+m.stderr));else resolve(m);});
    send({jsonrpc:'2.0',id,method,params});
  });
  const init=async()=>{
    const r=await req(1,'initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'h11-test',version:'1.0'}});
    assert.ok(r.result&&r.result.serverInfo,'initialize ok');
    send({jsonrpc:'2.0',method:'notifications/initialized'});
    return r;
  };
  const stop=async()=>{try{child.stdin.end();}catch{}try{child.kill('SIGTERM');}catch{}return exited;};
  return {child,exited,send,req,init,stop,stderr:()=>stderr};
}

function parseSc(reply){
  assert.ok(reply&&reply.result&&reply.result.structuredContent,'structuredContent present: '+JSON.stringify(reply));
  return reply.result.structuredContent;
}

test('tools/delegation-sha.mjs: manifest resolution (--manifest, --broker-config, env) and C1 fail-closed',()=>{
  const d=mkdtempSync(join(BASE,'del-'));chmodSync(d,0o700);
  const mdir=join(d,'manifest');mkdirSync(mdir,{mode:0o700});
  cpSync(EXAMPLE_OP,join(mdir,'mock-refund.mjs'));chmodSync(join(mdir,'mock-refund.mjs'),0o600);
  const manPath=join(mdir,'manifest.json');
  writeFileSync(manPath,JSON.stringify({v:2,operations:{'mock.refund':{"module":"mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});

  const exp=new Date(Date.now()+3600000).toISOString();
  const delPre={v:1,delegator:'owner:local',agent:'agent:h11',op_kind:'mock.refund',target:{kind:'mock_order',id_pattern:'mockrefund:ord_ok_*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'pre'};
  const delCard={...delPre,approval:'card'};
  const delPath=join(d,'delegations.json');
  writeFileSync(delPath,JSON.stringify([delPre,delCard]),{mode:0o600});
  const want=[delegationSha(delPre),delegationSha(delCard)].join('\n')+'\n';

  // Default OFF: without manifest, mock.refund is malformed
  const r0=runNode(DEL_SHA_CLI,[delPath]);
  assert.equal(r0.rc,1);
  assert.match(r0.err,/DELEGATION_MALFORMED OP_KIND/);

  // 1) --manifest
  const r1=runNode(DEL_SHA_CLI,['--manifest',manPath,delPath]);
  assert.equal(r1.rc,0,r1.err);
  assert.equal(r1.out,want);

  // 2) --broker-config
  const bcfg=join(d,'guard-broker.json');
  writeFileSync(bcfg,JSON.stringify({actuator_manifest:manPath}),{mode:0o600});
  const r2=runNode(DEL_SHA_CLI,['--broker-config',bcfg,delPath]);
  assert.equal(r2.rc,0,r2.err);
  assert.equal(r2.out,want);

  // 3) GUARD_ACTUATOR_MANIFEST env
  const r3=runNode(DEL_SHA_CLI,[delPath],{GUARD_ACTUATOR_MANIFEST:manPath});
  assert.equal(r3.rc,0,r3.err);
  assert.equal(r3.out,want);

  // Mutually exclusive flags -> exit 2
  const r4=runNode(DEL_SHA_CLI,['--manifest',manPath,'--broker-config',bcfg,delPath]);
  assert.equal(r4.rc,2);

  // Symlink manifest -> fail-closed exit 2 with C1 code
  const sym=join(mdir,'sym.json');symlinkSync(manPath,sym);
  const r5=runNode(DEL_SHA_CLI,['--manifest',sym,delPath]);
  assert.equal(r5.rc,2);
  assert.equal(r5.out,'');
  assert.match(r5.err,/ACTUATOR_MANIFEST_SYMLINK/);
});

test('H11 security & fail-closed: symlink, traversal, tool-name collision, and default-OFF preserved',async()=>{
  const d=mkdtempSync(join(BASE,'sec-'));chmodSync(d,0o700);
  const mdir=join(d,'m');mkdirSync(mdir,{mode:0o700});
  cpSync(EXAMPLE_OP,join(mdir,'mock-refund.mjs'));chmodSync(join(mdir,'mock-refund.mjs'),0o600);
  const goodMan=join(mdir,'good.json');
  writeFileSync(goodMan,JSON.stringify({v:2,operations:{'mock.refund':{"module":"mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});

  // Symlink manifest refused
  const sym=join(mdir,'sym.json');symlinkSync(goodMan,sym);
  await assert.rejects(()=>loadMcpManifestTools(sym),(e)=>e&&e.code==='ACTUATOR_MANIFEST_SYMLINK');
  const pinSym=runNode(MCP_PIN_CLI,['tool-list','--manifest',sym,'mock_refund']);
  assert.equal(pinSym.rc,2);assert.match(pinSym.err,/ACTUATOR_MANIFEST_SYMLINK/);

  // Path traversal refused
  const trav=join(mdir,'trav.json');
  writeFileSync(trav,JSON.stringify({v:2,operations:{'mock.refund':{"module":"../m/mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});
  await assert.rejects(()=>loadMcpManifestTools(trav),(e)=>e&&e.code==='ACTUATOR_MANIFEST_TRAVERSAL');

  // Built-in MCP tool name collision refused (meta.tool = 'git_push')
  const colMod=join(mdir,'col.mjs');
  const origSrc=readFileSync(EXAMPLE_OP,'utf8');
  writeFileSync(colMod,origSrc.replace("tool:'mock_refund'","tool:'git_push'").replace("op_kind:'mock.refund'","op_kind:'mock.collide'").replace("['mockrefund:']","['mockcol:']"),{mode:0o600});
  const colMan=join(mdir,'col.json');
  writeFileSync(colMan,JSON.stringify({v:2,operations:{'mock.collide':{"module":"col.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});
  await assert.rejects(()=>loadMcpManifestTools(colMan),(e)=>e&&e.code==='ACTUATOR_MANIFEST_TOOL_COLLISION');

  // Default OFF: computeListSha256 without extraGated rejects mock_refund, accepts built-in
  assert.throws(()=>computeListSha256(['mock_refund']),(e)=>e&&e.code==='STARTUP_UNKNOWN_TOOL');
  const builtinPin=computeListSha256(['http_request']);
  assert.match(builtinPin,/^[0-9a-f]{64}$/);

  // Valid manifest pin via tools/mcp-pin.mjs matches library computation
  const {extraGated}=await loadMcpManifestTools(goodMan);
  const wantPin=computeListSha256(['mock_refund'],extraGated);
  const pinOk=runNode(MCP_PIN_CLI,['tool-list','--manifest',goodMan,'mock_refund']);
  assert.equal(pinOk.rc,0,pinOk.err);
  assert.equal(pinOk.out.trim(),wantPin);
});

test('H11 End-to-End (Real guard-mcp + Real guard-broker + Real guard-approve-mcp): all 5 pass bars',{timeout:180000},async()=>{
  const uid=process.getuid();
  const d=mkdtempSync(join(BASE,'e2e-'));chmodSync(d,0o700);
  const bdir=join(d,'b');mkdirSync(bdir,{mode:0o700});
  const mdir=join(d,'m');mkdirSync(mdir,{mode:0o700});
  const sdir=join(d,'st');mkdirSync(sdir,{mode:0o700});
  const mcpDir=join(d,'mcp');mkdirSync(mcpDir,{mode:0o700});
  const storeDir=join(mcpDir,'s');mkdirSync(storeDir,{mode:0o700});
  const rcvDir=join(mcpDir,'r');mkdirSync(rcvDir,{mode:0o700});

  const K=setupKeys(d);
  const H=buildBrokerHelpers(d);

  // External manifest + op copy outside src/
  cpSync(EXAMPLE_OP,join(mdir,'mock-refund.mjs'));chmodSync(join(mdir,'mock-refund.mjs'),0o600);
  const manifestPath=join(mdir,'manifest.json');
  writeFileSync(manifestPath,JSON.stringify({v:2,operations:{'mock.refund':{"module":"mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});

  // Broker store & actuator config
  const storePath=join(sdir,'refunds.jsonl');
  const faultFile=join(sdir,'faults.json');
  const markerFile=join(sdir,'commit.marker');
  const unreadableFlag=join(sdir,'unreadable.flag');
  writeFileSync(faultFile,'[]',{mode:0o600});
  const setFaults=(arr)=>writeFileSync(faultFile,JSON.stringify(arr),{mode:0o600});
  const countRecords=()=>existsSync(storePath)?readFileSync(storePath,'utf8').trim().split('\n').filter(Boolean).length:0;

  mkdirSync(join(bdir,'actuator-config'),{mode:0o700});
  writeFileSync(join(bdir,'actuator-config','mock.refund.json'),JSON.stringify({
    store_path:storePath,orders:{ord_ok_1:{currency_code:'JPY',captured_minor:10000},ord_ok_2:{currency_code:'JPY',captured_minor:10000},ord_ok_3:{currency_code:'JPY',captured_minor:10000},ord_ok_4:{currency_code:'JPY',captured_minor:10000},ord_ok_5:{currency_code:'JPY',captured_minor:10000},ord_other:{currency_code:'JPY',captured_minor:10000}},
    test_fault_file:faultFile,commit_marker_file:markerFile,unreadable_flag_file:unreadableFlag,
  }),{mode:0o600});

  // HMAC key + Delegations (pre + card)
  const hmacKey=join(bdir,'ev.key');writeFileSync(hmacKey,randomBytes(32),{mode:0o600});
  const exp=new Date(Date.now()+3600000).toISOString();
  const delPre={v:1,delegator:'owner:local',agent:'agent:h11',op_kind:'mock.refund',target:{kind:'mock_order',id_pattern:'mockrefund:ord_ok_*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'pre'};
  const delCard={...delPre,approval:'card'};
  const delPath=join(bdir,'delegations.json');
  writeFileSync(delPath,JSON.stringify([delPre,delCard]),{mode:0o600});

  // Compute delegation_sha using tools/delegation-sha.mjs --manifest!
  const dsOut=runNode(DEL_SHA_CLI,['--manifest',manifestPath,delPath]);
  assert.equal(dsOut.rc,0,dsOut.err);
  const [delPreSha,delCardSha]=dsOut.out.trim().split('\n');
  assert.equal(delPreSha,delegationSha(delPre));
  assert.equal(delCardSha,delegationSha(delCard));

  writeFileSync(join(bdir,'guard-broker.json'),JSON.stringify({
    evidence_key_path:hmacKey,
    allowed_uids:[uid],
    delegations_path:delPath,
    agents:{'agent:h11':[uid]},
    actuators:{'mock.refund':{}},
    actuator_manifest:manifestPath,
    approval:{mode:'test',allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sshDir},
    grants:{owner_signers:K.ownerSigners,krl:K.krl,principal:'owner@orimusu',sig_dir:K.sshDir},
    prepare_rate:{window_ms:60000,max:60},
  }),{mode:0o600});

  const bSock=join(BASE,'b.sock');
  const bReady=join(bdir,'b.ready');
  assert.ok(Buffer.byteLength(bSock)<=107,'broker sock path <= 107B');

  async function startBroker(){
    if(existsSync(bReady))try{unlinkSync(bReady);}catch{}
    const child=spawn(process.execPath,[BROKER,'--socket',bSock,'--serve-guard','--preload',H.so,'--peercred-helper',H.pc,'--ready-file',bReady],{
      cwd:bdir,stdio:['ignore','pipe','pipe'],
      env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE},
    });
    spawnedPids.add(child.pid);
    let err='';child.stderr.on('data',(c)=>{err+=c.toString('utf8');});
    const exited=new Promise((res)=>child.once('exit',(code,sig)=>{spawnedPids.delete(child.pid);res({code,sig});}));
    const deadline=Date.now()+10000;
    while(!existsSync(bReady)){
      if(child.exitCode!==null)throw new Error('Broker exited early: '+child.exitCode+' '+err);
      if(Date.now()>deadline)throw new Error('Broker ready timeout: '+err);
      await new Promise((r)=>setTimeout(r,25));
    }
    return {
      child,exited,
      call:(m)=>brokerAsk(bSock,m,15000),
      stop:async(sig='SIGTERM')=>{try{child.kill(sig);}catch{}return exited;},
    };
  }

  let B=await startBroker();
  let mcp=null;
  try{
    // Build owner-signed charter (light profile, local signer)
    const charterDir=join(d,'charter');
    const cInit=runNode(CHARTER_CLI,['init','--dir',charterDir,'--id','h11','--profile','light','--broker-socket',bSock,'--agent','agent:h11','--delegation','mock.refund='+delPreSha,'--tools','mock_refund','--expires-at',exp,'--purpose','H11 MCP manifest test']);
    assert.equal(cInit.rc,0,cInit.err+cInit.out);
    const cSign=runNode(CHARTER_CLI,['sign','--dir',charterDir,'--key',K.ownerKey,'--local']);
    assert.equal(cSign.rc,0,cSign.err+cSign.out);

    // Compute pins via tools/mcp-pin.mjs
    const pinTool=runNode(MCP_PIN_CLI,['tool-list','--manifest',manifestPath,'mock_refund']);
    assert.equal(pinTool.rc,0,pinTool.err);
    const toolPin=pinTool.out.trim();
    const pinS4=runNode(MCP_PIN_CLI,['s4-tree',ROOT,'--owner-uid',String(uid)]);
    assert.equal(pinS4.rc,0,pinS4.err);
    const s4Pin=pinS4.out.trim();

    const rcvSock=join(BASE,'a.sock');
    assert.ok(Buffer.byteLength(rcvSock)<=107,'receiver sock path <= 107B');
    const mcpCfgPath=join(mcpDir,'guard-mcp.json');
    writeFileSync(mcpCfgPath,JSON.stringify({
      version:1,
      profile:'light',
      expose:['mock_refund'],
      tool_table_pin:toolPin,
      actuator_manifest:manifestPath,
      guard_host_uids:[],
      guard_uid_enabled:false,
      block_store_path:join(storeDir,'block.jsonl'),
      nonce_store_path:join(storeDir,'nonce.jsonl'),
      owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:K.clearPrincipal,allowed_signers:K.clearSigners,profile:K.clearProfile,krl:K.krl},
      lock_path:join(mcpDir,'shell.lock'),
      approval_receiver:{socket_path:rcvSock,journal_path:join(rcvDir,'rcv.jsonl')},
      guard_wiring:{
        s4_dir:ROOT,
        s4_src_sha256:s4Pin,
        host_module:join(ROOT,'src','mcp','prod-host.mjs'),
        host_options:{
          profile:'light',
          signer_mode:'local',
          broker_socket:bSock,
          agent:'agent:h11',
          delegations:{'mock.refund':delPreSha},
          charter_dir:charterDir,
          charter_id:'h11',
          signer:{allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sshDir},
          labels:LABELS_FILE,
        },
      },
    }),{mode:0o600});

    // Launch real bin/guard-mcp.mjs!
    mcp=createMcpClient(mcpCfgPath);
    await mcp.init();

    // Verify tools/list exposes mock_refund + guard_status only
    const tl=await mcp.req(2,'tools/list',{});
    assert.deepEqual(tl.result.tools.map((t)=>t.name),['mock_refund','guard_status']);

    let rpcId=10;
    const callTool=(name,args)=>mcp.req(++rpcId,'tools/call',{name,arguments:args});
    const statusOf=async(pid)=>parseSc(await callTool('guard_status',{pending_id:pid}));

    // Fail-closed: unknown tool -> -32602 UNKNOWN_TOOL
    const unkTool=await callTool('nonexistent_tool',{});
    assert.equal(unkTool.error.code,-32602);
    assert.equal(unkTool.error.data.code,'UNKNOWN_TOOL');

    // Fail-closed: unknown arg & bad arg type
    const badArg1=parseSc(await callTool('mock_refund',{order_id:'ord_ok_1',refund_minor:100,currency_code:'JPY',reason:'x',extra:1}));
    assert.equal(badArg1.status,'refused');assert.equal(badArg1.code,'ARGS_INVALID');assert.equal(badArg1.detail,'ARGS_UNKNOWN_FIELD');
    const badArg2=parseSc(await callTool('mock_refund',{order_id:'ord_ok_1',refund_minor:12.5,currency_code:'JPY',reason:'x'}));
    assert.equal(badArg2.status,'refused');assert.equal(badArg2.code,'ARGS_INVALID');assert.equal(badArg2.detail,'ARGS_TYPE');

    // ---- Pass Bar 1: Out-of-scope rejection via MCP ----
    const over=parseSc(await callTool('mock_refund',{order_id:'ord_ok_1',refund_minor:6000,currency_code:'JPY',reason:'over limit'}));
    assert.equal(over.status,'refused');assert.equal(over.code,'DELEGATION_CONDITION_VIOLATED');
    assert.equal(countRecords(),0);

    const outTgt=parseSc(await callTool('mock_refund',{order_id:'ord_other',refund_minor:500,currency_code:'JPY',reason:'wrong target'}));
    assert.equal(outTgt.status,'refused');assert.equal(outTgt.code,'DELEGATION_TARGET_OUT_OF_SCOPE');
    assert.equal(countRecords(),0);

    // ---- Pass Bar 2: Owner card approval via MCP + guard-approve-mcp.mjs ----
    const c1=parseSc(await callTool('mock_refund',{order_id:'ord_ok_1',refund_minor:1200,currency_code:'JPY',reason:'mcp card approval'}));
    assert.equal(c1.status,'pending_approval',JSON.stringify(c1));
    assert.equal(countRecords(),0);

    // Owner lists & approves via real guard-approve-mcp.mjs CLI
    const listR=runNode(APPROVE_MCP,['list','--socket',rcvSock]);
    assert.equal(listR.rc,0,listR.err);
    assert.ok(listR.out.includes(c1.pending_id),'pending_id listed by owner CLI');
    const appR=runNode(APPROVE_MCP,['approve','--socket',rcvSock,'--pending-id',c1.pending_id,'--key',K.ownerKey,'--confirm','mockrefund:ord_ok_1','--ns','immune-guard-test-v1']);
    assert.equal(appR.rc,0,appR.err+appR.out);

    const st1=await statusOf(c1.pending_id);
    assert.equal(st1.status,'executed',JSON.stringify(st1));
    assert.equal(countRecords(),1);

    // Identify attempt_id from store for verify/tamper checks
    const rec0=JSON.parse(readFileSync(storePath,'utf8').trim().split('\n')[0]);
    const aid1=rec0.attempt_id;

    // ---- Pass Bar 3: Read-back reconcile (MATCH, tamper -> MISMATCH / UNVERIFIED, restore -> MATCH) ----
    const vOk=await B.call({op:'actuate_verify',attempt_id:aid1});
    assert.equal(vOk.result,'MATCH');

    // Tamper store
    const origMinor=rec0.refund_minor;
    rec0.refund_minor=origMinor+777;
    writeFileSync(storePath,JSON.stringify(rec0)+'\n',{mode:0o600});
    const vTamper=await B.call({op:'actuate_verify',attempt_id:aid1});
    assert.equal(vTamper.result,'MISMATCH');
    const pTamper=await B.call({op:'actuate_pending'});
    assert.ok(pTamper.attempts.some((a)=>a.attempt_id===aid1&&a.state==='UNVERIFIED'&&a.verify==='MISMATCH'));

    // Restore store
    rec0.refund_minor=origMinor;
    writeFileSync(storePath,JSON.stringify(rec0)+'\n',{mode:0o600});
    const vRestored=await B.call({op:'actuate_verify',attempt_id:aid1});
    assert.equal(vRestored.result,'MATCH');

    // H-2 / D2=Default A: money/irreversible external op must be refused for grant!
    const {axesMap,targetKinds}=await loadWorkspaceMeta(bdir);
    assert.equal(targetKinds['mock.refund'],'mock_order');
    const gStmt=grantStatementFor({op:'mock.refund',target:'mockrefund:ord_ok_*',uses:'5',ttl:'1h'},{now:Date.now(),fingerprint:K.fingerprint,agent:'agent:h11',axesMap,targetKinds});
    assert.equal(gStmt.ok,true,gStmt.code);
    const gSig=sshSign(K.ownerKey,GRANT_NS,Buffer.from(gStmt.text,'utf8'));
    const gAdd=await B.call({op:'actuate_grant_add',statement:gStmt.text,sig:gSig,cli:'guard grant issue'});
    assert.equal(gAdd.ok,false);assert.equal(gAdd.error,'GRANT_FORBIDDEN_OP');

    const runNodeAsyncLocal=(script,argv)=>new Promise((res)=>{const ch=spawn(process.execPath,[script,...argv],{env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR||tmpdir()},stdio:['ignore','pipe','pipe']});let out='',err='';ch.stdout.on('data',(d)=>{out+=d;});ch.stderr.on('data',(d)=>{err+=d;});ch.once('exit',(rc)=>res({rc,out,err}));});
    const runViaMcpCard=async(args,fault=null)=>{
      const c=parseSc(await callTool('mock_refund',args));
      assert.equal(c.status,'pending_approval',JSON.stringify(c));
      if(fault)setFaults([fault]);
      const ar=await runNodeAsyncLocal(APPROVE_MCP,['approve','--socket',rcvSock,'--pending-id',c.pending_id,'--key',K.ownerKey,'--confirm','mockrefund:'+args.order_id,'--ns','immune-guard-test-v1']);assert.ok(ar.rc===0||/UNKNOWN/.test(ar.out+ar.err),ar.out+ar.err);
      return parseSc(await callTool('guard_status',{pending_id:c.pending_id}));
    };

    const gCall=await runViaMcpCard({order_id:'ord_ok_2',refund_minor:800,currency_code:'JPY',reason:'mcp card 2'});
    assert.equal(gCall.status,'executed',JSON.stringify(gCall));
    assert.equal(countRecords(),2);

    // ---- Pass Bar 4a: lost_after_commit via MCP -> Broker restart -> 0 re-exec -> MATCH -> delivered ----
    const lac=await runViaMcpCard({order_id:'ord_ok_3',refund_minor:900,currency_code:'JPY',reason:'lost after'},'lost_after_commit');
    assert.equal(lac.status,'unknown',JSON.stringify(lac));
    assert.equal(countRecords(),3);
    await mcp.stop();
    await B.stop('SIGTERM');
    B=await startBroker();
    mcp=createMcpClient(mcpCfgPath);await mcp.init();
    const pLac=await B.call({op:'actuate_pending'});
    const lacAtt=pLac.attempts.find((a)=>a.state==='UNKNOWN');
    assert.ok(lacAtt,'lost_after_commit attempt UNKNOWN after restart');
    assert.equal(countRecords(),3,'zero unauthorized re-executions');
    const vLac=await B.call({op:'actuate_verify',attempt_id:lacAtt.attempt_id});
    assert.equal(vLac.result,'MATCH');assert.equal(vLac.resolved,'delivered');

    // ---- Pass Bar 4b: lost_before_commit via MCP -> Broker restart -> 0 auto re-exec -> NOT_FOUND -> not_executed ----
    const lbc=await runViaMcpCard({order_id:'ord_ok_4',refund_minor:700,currency_code:'JPY',reason:'lost before'},'lost_before_commit');
    assert.equal(lbc.status,'unknown',JSON.stringify(lbc));
    assert.equal(countRecords(),3);
    await mcp.stop();
    await B.stop('SIGTERM');
    B=await startBroker();
    mcp=createMcpClient(mcpCfgPath);await mcp.init();
    const pLbc=await B.call({op:'actuate_pending'});
    const lbcAtt=pLbc.attempts.find((a)=>a.state==='UNKNOWN');
    assert.ok(lbcAtt,'lost_before_commit attempt UNKNOWN after restart');
    const vLbc=await B.call({op:'actuate_verify',attempt_id:lbcAtt.attempt_id});
    assert.equal(vLbc.result,'NOT_FOUND');assert.equal(vLbc.resolved,'not_executed');
    assert.equal(countRecords(),3,'zero automatic re-executions');

    // ---- Pass Bar 4c: UNREACHABLE (store_unreadable) via MCP -> restart -> UNKNOWN safe-stop -> human actuate_resolve ----
    const unr=await runViaMcpCard({order_id:'ord_ok_5',refund_minor:600,currency_code:'JPY',reason:'unreadable'},'lost_after_commit');
    assert.equal(unr.status,'unknown',JSON.stringify(unr));
    assert.equal(countRecords(),4);
    writeFileSync(unreadableFlag,'1',{mode:0o600});
    await mcp.stop();mcp=null;
    await B.stop('SIGTERM');
    B=await startBroker();
    const pUnr=await B.call({op:'actuate_pending'});
    const unrAtt=pUnr.attempts.find((a)=>a.state==='UNKNOWN');
    assert.ok(unrAtt);
    const vUnr=await B.call({op:'actuate_verify',attempt_id:unrAtt.attempt_id});
    assert.equal(vUnr.result,'UNREACHABLE');assert.equal(vUnr.resolved,null);
    const resOwner=await B.call({op:'actuate_resolve',attempt_id:unrAtt.attempt_id,resolution:'delivered'});
    assert.equal(resOwner.ok,true);assert.equal(resOwner.resolved,'delivered');
    unlinkSync(unreadableFlag);

    // ---- Pass Bar 5: HMAC-chained ledger + tail anchor audit ----
    const {hmac}=loadEvidenceKey(hmacKey);
    const ch=checkJournalChain(readFileSync(join(bdir,'actuator-journal.jsonl'),'utf8'),hmac);
    assert.equal(ch.ok,true,ch.code);
    const an=checkJournalAnchor(ch,readFileSync(join(bdir,'actuator-journal.jsonl.anchor'),'utf8'),hmac);
    assert.equal(an.ok,true,an.code);
    const types=new Set(ch.rows.map((r)=>r.type));
    for(const t of ['policy-change','consume','begin','end','verify','resolve']){
      assert.ok(types.has(t),'ledger has '+t);
    }
    const resolveBys=new Set(ch.rows.filter((r)=>r.type==='resolve').map((r)=>r.by));
    assert.ok(resolveBys.has('verify')&&resolveBys.has('reconcile')&&resolveBys.has('owner'),'resolve by verify/reconcile/owner');
    assert.ok(ch.rows.some((r)=>r.type==='begin'&&r.attempt_id===aid1&&r.lookup_k===aid1&&r.claims_k),'begin carries lookup_k & claims_k');
  }finally{
    if(mcp)await mcp.stop();
    await B.stop('SIGTERM');
  }
});

// H11-M1: approval:"card" delegation through the MCP path. The owner approves the MCP card ONCE (guard-approve-mcp); the Broker accepts
// that owner-signed Guard card (BROKER_OPERATION + op_kind, target, body, bind) as the per-request approval, executes once and reconciles.
// Fail closed: no approval, a forged owner signature, a Guard-card statement whose bind does not match, and a statement WITHOUT the
// Guard's Broker-card marks (the direct Broker path keeps its own card).
test('H11-M1: approval:"card" delegation via MCP: one owner approval -> DELIVERED + MATCH + ledger; unapproved / forged / mismatched-bind fail closed',{timeout:180000},async()=>{
  const uid=process.getuid();
  const d=mkdtempSync(join(BASE,'m1-'));chmodSync(d,0o700);
  const bdir=join(d,'b');mkdirSync(bdir,{mode:0o700});
  const mdir=join(d,'m');mkdirSync(mdir,{mode:0o700});
  const sdir=join(d,'st');mkdirSync(sdir,{mode:0o700});
  const mcpDir=join(d,'mcp');mkdirSync(mcpDir,{mode:0o700});
  const storeDir=join(mcpDir,'s');mkdirSync(storeDir,{mode:0o700});
  const rcvDir=join(mcpDir,'r');mkdirSync(rcvDir,{mode:0o700});
  const K=setupKeys(d);
  const H=buildBrokerHelpers(d);
  const sha=(s)=>createHash('sha256').update(s).digest('hex');

  cpSync(EXAMPLE_OP,join(mdir,'mock-refund.mjs'));chmodSync(join(mdir,'mock-refund.mjs'),0o600);
  const manifestPath=join(mdir,'manifest.json');
  writeFileSync(manifestPath,JSON.stringify({v:2,operations:{'mock.refund':{"module":"mock-refund.mjs","risk_class":"money","reversible":false,"precondition_mode":"broker_recheck","max_evidence_tier":"E3","settle_delay_s":0,"reconcile":{"lookup":"attempt_key"},"budget_source":{"amount_field":"refund_minor","unit_field":"currency_code","unit_exponents":{"JPY":0,"USD":2}}}}}),{mode:0o600});

  const storePath=join(sdir,'refunds.jsonl');
  mkdirSync(join(bdir,'actuator-config'),{mode:0o700});
  writeFileSync(join(bdir,'actuator-config','mock.refund.json'),JSON.stringify({
    store_path:storePath,orders:{ord_ok_1:{currency_code:'JPY',captured_minor:10000},ord_ok_2:{currency_code:'JPY',captured_minor:10000}},
  }),{mode:0o600});
  const countRecords=()=>existsSync(storePath)?readFileSync(storePath,'utf8').trim().split('\n').filter(Boolean).length:0;

  const hmacKey=join(bdir,'ev.key');writeFileSync(hmacKey,randomBytes(32),{mode:0o600});
  const exp=new Date(Date.now()+3600000).toISOString();
  // ONLY an approval:"card" delegation
  const delCard={v:1,delegator:'owner:local',agent:'agent:h11',op_kind:'mock.refund',target:{kind:'mock_order',id_pattern:'mockrefund:ord_ok_*'},conditions:[{fact:'refund_minor',cmp:'le',value:5000}],expires_at:exp,approval:'card'};
  const delPath=join(bdir,'delegations.json');
  writeFileSync(delPath,JSON.stringify([delCard]),{mode:0o600});
  const dsOut=runNode(DEL_SHA_CLI,['--manifest',manifestPath,delPath]);
  assert.equal(dsOut.rc,0,dsOut.err);
  const delCardSha=dsOut.out.trim();
  assert.equal(delCardSha,delegationSha(delCard));

  writeFileSync(join(bdir,'guard-broker.json'),JSON.stringify({
    evidence_key_path:hmacKey,allowed_uids:[uid],delegations_path:delPath,agents:{'agent:h11':[uid]},
    actuators:{'mock.refund':{}},actuator_manifest:manifestPath,
    approval:{mode:'test',allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sshDir},
  }),{mode:0o600});

  const bSock=join(BASE,'b1.sock');
  const bReady=join(bdir,'b.ready');
  assert.ok(Buffer.byteLength(bSock)<=107,'broker sock path <= 107B');
  const child=spawn(process.execPath,[BROKER,'--socket',bSock,'--serve-guard','--preload',H.so,'--peercred-helper',H.pc,'--ready-file',bReady],{
    cwd:bdir,stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',TMPDIR:process.env.TMPDIR??BASE}});
  spawnedPids.add(child.pid);
  let berr='';child.stderr.on('data',(x)=>{berr+=x.toString('utf8');});
  const bExited=new Promise((res)=>child.once('exit',(code,sig)=>{spawnedPids.delete(child.pid);res({code,sig});}));
  const stopBroker=async()=>{try{child.kill('SIGTERM');}catch{}return bExited;};
  let mcp=null;
  try{
    const deadline=Date.now()+10000;
    while(!existsSync(bReady)){if(child.exitCode!==null)throw new Error('Broker exited early: '+child.exitCode+' '+berr);if(Date.now()>deadline)throw new Error('Broker ready timeout: '+berr);await new Promise((r)=>setTimeout(r,25));}
    const B=(m)=>brokerAsk(bSock,m,15000);

    const charterDir=join(d,'charter');
    const cInit=runNode(CHARTER_CLI,['init','--dir',charterDir,'--id','h11m1','--profile','light','--broker-socket',bSock,'--agent','agent:h11','--delegation','mock.refund='+delCardSha,'--tools','mock_refund','--expires-at',exp,'--purpose','H11-M1 card delegation via MCP']);
    assert.equal(cInit.rc,0,cInit.err+cInit.out);
    const cSign=runNode(CHARTER_CLI,['sign','--dir',charterDir,'--key',K.ownerKey,'--local']);
    assert.equal(cSign.rc,0,cSign.err+cSign.out);
    const pinTool=runNode(MCP_PIN_CLI,['tool-list','--manifest',manifestPath,'mock_refund']);
    assert.equal(pinTool.rc,0,pinTool.err);
    const pinS4=runNode(MCP_PIN_CLI,['s4-tree',ROOT,'--owner-uid',String(uid)]);
    assert.equal(pinS4.rc,0,pinS4.err);
    const rcvSock=join(BASE,'a1.sock');
    assert.ok(Buffer.byteLength(rcvSock)<=107,'receiver sock path <= 107B');
    const mcpCfgPath=join(mcpDir,'guard-mcp.json');
    writeFileSync(mcpCfgPath,JSON.stringify({
      version:1,profile:'light',expose:['mock_refund'],tool_table_pin:pinTool.out.trim(),actuator_manifest:manifestPath,
      guard_host_uids:[],guard_uid_enabled:false,
      block_store_path:join(storeDir,'block.jsonl'),nonce_store_path:join(storeDir,'nonce.jsonl'),
      owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:K.clearPrincipal,allowed_signers:K.clearSigners,profile:K.clearProfile,krl:K.krl},
      lock_path:join(mcpDir,'shell.lock'),
      approval_receiver:{socket_path:rcvSock,journal_path:join(rcvDir,'rcv.jsonl')},
      guard_wiring:{s4_dir:ROOT,s4_src_sha256:pinS4.out.trim(),host_module:join(ROOT,'src','mcp','prod-host.mjs'),
        host_options:{profile:'light',signer_mode:'local',broker_socket:bSock,agent:'agent:h11',delegations:{'mock.refund':delCardSha},
          charter_dir:charterDir,charter_id:'h11m1',signer:{allowed_signers:K.allowedSigners,krl:K.krl,sig_dir:K.sshDir},labels:LABELS_FILE}},
    }),{mode:0o600});

    mcp=createMcpClient(mcpCfgPath);
    await mcp.init();
    let rpcId=10;
    const callTool=(name,args)=>mcp.req(++rpcId,'tools/call',{name,arguments:args});
    const statusOf=async(pid)=>parseSc(await callTool('guard_status',{pending_id:pid}));
    const journalRows=()=>readFileSync(join(bdir,'actuator-journal.jsonl'),'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l));

    // (a) unapproved: MCP call -> pending_approval, nothing executed, no Broker card created
    const args1={order_id:'ord_ok_1',refund_minor:1200,currency_code:'JPY',reason:'m1 card delegation'};
    const c1=parseSc(await callTool('mock_refund',args1));
    assert.equal(c1.status,'pending_approval',JSON.stringify(c1));
    assert.equal(countRecords(),0);
    assert.equal((await statusOf(c1.pending_id)).status,'pending_approval');
    assert.equal(journalRows().filter((r)=>r.type==='card').length,0,'no Broker card before approval');

    // (b) forged: approve with a key that is not the owner's -> refused, nothing executed
    const forgedKey=join(K.sshDir,'forged_ed25519');
    assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','forged','-f',forgedKey]).status,0);
    const forged=runNode(APPROVE_MCP,['approve','--socket',rcvSock,'--pending-id',c1.pending_id,'--key',forgedKey,'--confirm','mockrefund:ord_ok_1','--ns','immune-guard-test-v1']);
    assert.notEqual(forged.rc,0,'forged approval refused');
    assert.equal(countRecords(),0);
    assert.notEqual((await statusOf(c1.pending_id)).status,'executed');

    // (c) owner approves the MCP card ONCE -> executed
    const pend1=parseSc(await callTool('mock_refund',{...args1,reason:'m1 card delegation approved'}));
    assert.equal(pend1.status,'pending_approval',JSON.stringify(pend1));
    const appR=runNode(APPROVE_MCP,['approve','--socket',rcvSock,'--pending-id',pend1.pending_id,'--key',K.ownerKey,'--confirm','mockrefund:ord_ok_1','--ns','immune-guard-test-v1']);
    assert.equal(appR.rc,0,appR.err+appR.out);
    const st1=await statusOf(pend1.pending_id);
    assert.equal(st1.status,'executed',JSON.stringify(st1));
    assert.equal(countRecords(),1);
    const rows1=journalRows();
    assert.equal(rows1.filter((r)=>r.type==='card').length,0,'no second Broker-side card');
    const begins=rows1.filter((r)=>r.type==='begin');
    assert.equal(begins.length,1);
    const aid=begins[0].attempt_id;
    assert.ok(rows1.some((r)=>r.type==='consume'),'owner statement consumed (single use)');
    const v=await B({op:'actuate_verify',attempt_id:aid});
    assert.equal(v.result,'MATCH');
    const pendB=await B({op:'actuate_pending'});
    assert.equal((pendB.cards??[]).length,0,'no Broker card pending');

    // (d) mismatched bind / missing marks, straight to the Broker with the card delegation
    const dArgs={order_id:'ord_ok_2',refund_minor:900,currency_code:'JPY',reason:'m1 direct'};
    const content=`${dArgs.order_id}:${dArgs.refund_minor}:${dArgs.currency_code}:${dArgs.reason}`;
    const goodBind={order_id:dArgs.order_id,refund_minor:dArgs.refund_minor,currency_code:dArgs.currency_code,reason_sha256:sha(dArgs.reason),store_path:storePath};
    const mkProof=(extra,bind,key=K.ownerKey)=>{
      const digest=sha(JSON.stringify(['mock.refund',dArgs.order_id,dArgs.refund_minor,dArgs.currency_code,sha(dArgs.reason)]));
      const pv=buildCorePreview({op_kind:'mock.refund',target_kind:'mock_order',target_id:'mockrefund:'+dArgs.order_id,ownerSpec:{risk_class:'money',reversible:false,target_charset:'ascii'},budget:{amount:dArgs.refund_minor,unit:dArgs.currency_code.toUpperCase(),exponent:0},precondition:{enforced_by:'broker_recheck',kind:'order_cap',expected:`${dArgs.order_id}:${dArgs.currency_code}:10000`},body_content:content,body_sha256:digest,adapter_note:`Mock refund (${dArgs.reason})`});
      const st=buildStatement({kind:'approve',nonce:randomBytes(16).toString('hex'),op:'mock.refund',env:'E-C',recipient:{id:'mockrefund:'+dArgs.order_id},preview:{text:content},labels:{c:'public',i:'clean'},
        expires_at:new Date(Date.now()+600000).toISOString(),bind_sha256:bindSha256(bind),preview_sha256:pv.preview_sha256,...extra});
      const sig=sshSign(key,'immune-guard-test-v1',st.bytes);assert.ok(sig);
      return {statement:st.bytes.toString('utf8'),sig};
    };
    const direct=(proof)=>B({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:h11',op_kind:'mock.refund',delegation_sha:delCardSha,args:dArgs,proof});
    // Guard Broker card marks, but a bind that does not match the plan -> IFC_PROOF_MISMATCH
    const mm=await direct(mkProof({reasons:['BROKER_OPERATION'],op_kind:'mock.refund'},{...goodBind,refund_minor:901}));
    assert.equal(mm.verdict,'DENIED');assert.equal(mm.reason,'IFC_PROOF_MISMATCH');
    // Guard Broker card marks, wrong op_kind -> refused
    const wo=await direct(mkProof({reasons:['BROKER_OPERATION'],op_kind:'http.request'},goodBind));
    assert.equal(wo.verdict,'DENIED');
    // forged signature with the marks -> refused
    const fg=await direct(mkProof({reasons:['BROKER_OPERATION'],op_kind:'mock.refund'},goodBind,forgedKey));
    assert.equal(fg.verdict,'DENIED');assert.equal(fg.reason,'IFC_PROOF_BAD_SIGNATURE');
    // a valid owner statement WITHOUT the Guard's Broker-card marks: direct path unchanged -> Broker card (CARD_PENDING)
    const plain=await direct(mkProof({op_kind:'mock.refund'},goodBind));
    assert.equal(plain.verdict,'UNRESOLVED');assert.equal(plain.reason,'CARD_PENDING');
    assert.equal(countRecords(),1,'none of the refused / pending direct requests executed');

    // (e) ledger: HMAC chain + anchor, consume -> begin -> end DELIVERED -> verify MATCH for the MCP attempt
    await mcp.stop();mcp=null;
    await stopBroker();
    const {hmac}=loadEvidenceKey(hmacKey);
    const jt=readFileSync(join(bdir,'actuator-journal.jsonl'),'utf8');
    const ch=checkJournalChain(jt,hmac);
    assert.equal(ch.ok,true,ch.code);
    const an=checkJournalAnchor(ch,readFileSync(join(bdir,'actuator-journal.jsonl.anchor'),'utf8'),hmac);
    assert.equal(an.ok,true,an.code);
    const trail=ch.rows.filter((r)=>r.attempt_id===aid||r.request_id===aid).map((r)=>r.type+(r.type==='end'?':'+r.outcome:'')+(r.type==='verify'?':'+r.result:''));
    assert.ok(trail.includes('begin')&&trail.includes('end:DELIVERED')&&trail.includes('verify:MATCH'),trail.join(' '));
    assert.equal(ch.rows.filter((r)=>r.type==='card').length,1,'only the direct plain statement created a Broker card');
  }finally{
    if(mcp)await mcp.stop();
    await stopBroker();
  }
});
