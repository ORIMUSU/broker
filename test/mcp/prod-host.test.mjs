// The production host module (src/mcp/prod-host.mjs) and the charter tool (tools/guard-charter.mjs), with throwaway keys only.
// Everything that must be "genuine prod" (the signer-profile verifier, the Guard in mode prod, the Broker's own approval check) runs
// from a private copy of src/ and tools/ whose one root-ownership check is removed (test/helpers/src-copy.mjs NOROOT): this proves
// everything except real root ownership. The Broker is a throwaway one (own state dir, a LOCAL bare git repository, no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,cpSync,readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawn,spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {createHash,randomBytes} from 'node:crypto';
import {ROOT,brokerDir,buildHelpers,waitFor,stopChild} from '../rig.mjs';
import {applyEdits,NOROOT} from '../helpers/src-copy.mjs';
import {createFx} from '../helpers/signer-fx.mjs';
import {NS} from '../../src/approval.mjs';
import {delegationSha} from '../../src/delegation.mjs';
import {git,agentClone} from '../actuator-fixtures/git.push_commits.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'ph-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const FX=createFx(base);const P=FX.profileOpts();
const SIGNER={allowed_signers:P.allowedSigners,krl:P.krl,test_signers:P.testSigners,deployment_profile:P.deploymentProfile,sig_dir:P.sigDir};
// the private copy (src + tools + config) with the root-ownership check removed
const COPY=mkdtempSync(join(base,'cp-'));for(const d of ['src','tools','config'])cpSync(join(ROOT,d),join(COPY,d),{recursive:true});applyEdits(join(COPY,'src'),[NOROOT]);
const mods=new Map();const load=(n)=>{if(!mods.has(n))mods.set(n,import(pathToFileURL(join(COPY,'src',n)).href));return mods.get(n);};
const MAIN='refs/heads/main';
let BR=null;
async function broker(){if(BR)return BR;
  const d=mkdtempSync(join(base,'r-'));chmodSync(d,0o700);const bare=join(d,'remote.git');git(['init','-q','--bare',bare]);
  const blob=git(['--git-dir='+bare,'hash-object','-w','--stdin'],{input:'x\n'});const tree=git(['--git-dir='+bare,'mktree'],{input:'100644 blob '+blob+'\tREADME\n'});
  const first=git(['--git-dir='+bare,'commit-tree',tree,'-m','initial']);git(['--git-dir='+bare,'update-ref',MAIN,first]);
  const bd=brokerDir(base,{port:9});mkdirSync(join(bd,'actuator-config'),{mode:0o700});
  writeFileSync(join(bd,'actuator-config','git.push_commits.json'),JSON.stringify({bare,work:join(d,'work.git'),refs:[MAIN]}),{mode:0o600});
  const del={v:1,delegator:'owner:t',agent:'agent:c1',op_kind:'git.push_commits',target:{kind:'git_ref',id_pattern:'git-commits:refs/heads/*'},conditions:[{fact:'chars',cmp:'le',value:100000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  writeFileSync(join(bd,'delegations.json'),JSON.stringify([del]),{mode:0o600});
  const cfg=JSON.parse(readFileSync(join(bd,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(bd,'delegations.json'),agents:{'agent:c1':[process.getuid()]},actuators:{'git.push_commits':{}},approval:{mode:'prod',...SIGNER}});
  writeFileSync(join(bd,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});
  const sock=join(d,'b.sock'),ready=join(d,'b.ready');const h=buildHelpers(base);let err='';
  const child=spawn(process.execPath,[join(COPY,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],{cwd:bd,stdio:['ignore','ignore','pipe']});
  child.stderr.on('data',(x)=>err+=x);kids.push(()=>stopChild(child));
  await Promise.race([waitFor(ready),new Promise((_,rej)=>child.on('exit',(c)=>rej(Error('broker exited '+c+': '+err))))]);
  const agent=agentClone(bare,join(d,'agent'));
  return BR={sock,bare,first,agent,delSha:delegationSha(del),stderr:()=>err};}
const charterTool=(args)=>{const r=spawnSync(process.execPath,[join(COPY,'tools/guard-charter.mjs'),...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'}});return {status:r.status,out:r.stdout?JSON.parse(r.stdout.trim()):null,err:r.stderr};};
let seq=0;
function charter(br,{id='c1',profile='light',expires=new Date(Date.now()+3600000).toISOString(),tools='git_push_commits',key=FX.OWNER,sign=true}={}){
  const dir=join(base,'ch-'+(seq++));
  const i=charterTool(['init','--dir',dir,'--id',id,'--profile',profile,'--broker-socket',br.sock,'--agent','agent:c1','--delegation','git.push_commits='+br.delSha,'--tools',tools,'--expires-at',expires,'--purpose','Push reviewed commits']);
  assert.equal(i.status,0,JSON.stringify(i));
  if(sign){const s=charterTool(['sign','--dir',dir,'--key',key.f]);assert.equal(s.status,0,JSON.stringify(s));}
  return dir;}
const options=(br,dir,o={})=>({profile:'light',broker_socket:br.sock,agent:'agent:c1',delegations:{'git.push_commits':br.delSha},charter_dir:dir,charter_id:'c1',signer:SIGNER,
  labels:join(ROOT,'config','labels.default.json'),...o});
async function host(opts,expose=['git_push_commits']){const H=await import(pathToFileURL(join(COPY,'src/mcp/prod-host.mjs')).href);
  const st=mkdtempSync(join(base,'st-'));chmodSync(st,0o700);
  return H.createShellGuard({s4:{guard:await load('guard.mjs'),load,pin:'0'.repeat(64)},options:opts,expose,evidencePath:join(st,'guard-evidence.jsonl')});}
const codeOf=async(p)=>{try{const h=await p;try{h.close();}catch{}return null;}catch(e){return e.code??'X:'+e.message;}};

test('a charter signed by the owner boots a production Guard (mode prod, verified task, no test-only option); the light profile says what it does not isolate',async()=>{
  const br=await broker();const dir=charter(br);
  const v=charterTool(['verify','--dir',dir,'--id','c1','--allowed-signers',SIGNER.allowed_signers,'--krl',SIGNER.krl,'--deployment-profile',SIGNER.deployment_profile,'--sig-dir',SIGNER.sig_dir,'--test-signers',SIGNER.test_signers]);
  assert.equal(v.status,0,JSON.stringify(v));assert.deepEqual([v.out.profile,v.out.agent,v.out.tools],['light','agent:c1',['git_push_commits']]);
  const h=await host(options(br,dir));
  try{assert.equal(h.guard.mode,'prod');assert.equal(h.guard.ownershipMocked,false);assert.equal(typeof h.sessionId,'string');
    assert.equal(h.profile,'light');assert.match(h.warnings[0],/^GUARD_WARNING: profile "light"/);}
  finally{h.close();}
  const src=readFileSync(join(ROOT,'src/mcp/prod-host.mjs'),'utf8');assert.ok(!src.includes('testOnly'),'no test-only option in the production host');
});
test('tampered, unsigned, wrong-key, edited, expired, mis-bound or tool-mismatched charters fail closed before any Guard exists',async()=>{
  const br=await broker();
  {const dir=charter(br);const f=join(dir,'tasks','c1.json');writeFileSync(f,readFileSync(f,'utf8').replace('Push reviewed commits','Push anything'));
    assert.equal(await codeOf(host(options(br,dir))),'CHARTER_TAMPERED');
    assert.equal(charterTool(['verify','--dir',dir,'--id','c1','--allowed-signers',SIGNER.allowed_signers,'--krl',SIGNER.krl,'--deployment-profile',SIGNER.deployment_profile,'--sig-dir',SIGNER.sig_dir,'--test-signers',SIGNER.test_signers]).out.code,'CHARTER_TAMPERED');}
  {const dir=charter(br,{sign:false});assert.equal(await codeOf(host(options(br,dir))),'CHARTER_SIGNATURE_INVALID','unsigned');}
  {const dir=charter(br,{key:FX.STRANGER});assert.equal(await codeOf(host(options(br,dir))),'CHARTER_SIGNATURE_INVALID','wrong key');}
  {const dir=charter(br,{key:FX.TESTK});assert.equal(await codeOf(host(options(br,dir))),'CHARTER_SIGNATURE_INVALID','test key');}
  {const dir=charter(br);const f=join(dir,'tasks','c1.json');const t=JSON.parse(readFileSync(f,'utf8'));t.structured['task.tools'].push('mail_send');
    const b=Buffer.from(JSON.stringify(t));writeFileSync(f,b);writeFileSync(join(dir,'MANIFEST.json'),JSON.stringify({files:[{path:'tasks/c1.json',sha256:sha(b)}]}));
    assert.equal(await codeOf(host(options(br,dir))),'CHARTER_SIGNATURE_INVALID','MANIFEST edited to cover an edited task');}
  {const dir=charter(br,{expires:'2026-01-01T00:00:00Z'});assert.equal(await codeOf(host(options(br,dir))),'CHARTER_EXPIRED');}
  {const dir=charter(br);
    assert.equal(await codeOf(host(options(br,dir,{agent:'agent:other'}))),'CHARTER_BINDING_MISMATCH','agent');
    assert.equal(await codeOf(host(options(br,dir,{delegations:{'git.push_commits':'0'.repeat(64)}}))),'CHARTER_BINDING_MISMATCH','delegation');
    assert.equal(await codeOf(host(options(br,dir,{profile:'strict'}))),'CHARTER_BINDING_MISMATCH','profile');
    assert.equal(await codeOf(host(options(br,dir,{charter_id:'c2'}))),'CHARTER_MISSING');
    assert.equal(await codeOf(host(options(br,dir),['git_push_commits','mail_send'])),'CHARTER_TOOL_MISMATCH');
    assert.equal(await codeOf(host({...options(br,dir),testOnlyAcceptUnverifiedTasks:true})),'PROD_HOST_OPTIONS_BAD');
    assert.equal(await codeOf(host(options(br,dir,{signer:{...SIGNER,deployment_profile:'relative'}}))),'PROD_HOST_OPTIONS_BAD');}
  {const dir=charter(br,{profile:'strict'});assert.equal(await codeOf(host(options(br,dir,{profile:'strict'}))),'PROD_HOST_STRICT_SAME_UID','strict needs a Broker of another uid');}
});
test('a Broker-backed call returns an owner card; nothing runs until the owner signs it; then the commits are pushed',async()=>{
  const br=await broker();const h=await host(options(br,charter(br)));
  try{
    br.agent.fetch();const tip=br.agent.tip(MAIN);
    br.agent.commit({'src/x.js':'export const x=1;\n','.github/ci.yml':'on: push\n'},'add x',{onto:tip});const sha2=br.agent.commit({'docs/x.md':'x\n'},'doc x');
    const args={ref:MAIN,new_sha:sha2,bundle:br.agent.bundle(sha2,tip)};
    const c=await h.guard.call(h.sessionId,'git_push_commits',args);
    assert.equal(c.decision,'APPROVE',JSON.stringify(c).slice(0,600));assert.ok(c.pending&&c.pending.statement.includes(sha2),'the card binds the new tip');
    assert.equal(git(['--git-dir='+br.bare,'rev-parse',MAIN]),br.first,'nothing pushed while the card waits');
    const st=Buffer.from(c.pending.statement);const screenSha=sha(st);
    const bad=await h.guard.approve(c.pending.nonce,FX.sign(FX.STRANGER,NS.APPROVE,st),{screenSha});
    assert.equal(bad.decision,'DENY');assert.ok(bad.reasons.includes('BAD_SIGNATURE'),JSON.stringify(bad));
    assert.equal(git(['--git-dir='+br.bare,'rev-parse',MAIN]),br.first,'a stranger signature pushes nothing');
    const c2=await h.guard.call(h.sessionId,'git_push_commits',args);assert.equal(c2.decision,'APPROVE',JSON.stringify(c2).slice(0,400));
    const st2=Buffer.from(c2.pending.statement);
    const ok=await h.guard.approve(c2.pending.nonce,FX.sign(FX.OWNER,NS.APPROVE,st2),{screenSha:sha(st2)});
    assert.notEqual(ok.decision,'DENY',JSON.stringify(ok).slice(0,600)+' '+br.stderr().slice(-400));
    assert.equal(git(['--git-dir='+br.bare,'rev-parse',MAIN]),sha2,'pushed after the owner signed');
    assert.equal(git(['--git-dir='+br.bare,'show',MAIN+':.github/ci.yml']),'on: push');
  }finally{h.close();}
});
