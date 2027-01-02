// The "brand" that marks a delegated function cannot be claimed by a host: with a host claiming it first, or a sink that was never loaded,
// 30/30 sends used to get through in an earlier measurement. The design below closes that:
// nothing hands out the power to brand a function. These tests assert: (1) no export marks a function you give it; (2) a host that tries every
// "claim first" move still reaches nothing, for send (http / internal) and fileActuator, flag absent and false; (3) a configuration that never
// never builds a sink has no branded function; (4) the brand is tied to the Guard's own Broker socket; (5) tampered brand primitives refuse start.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,readdirSync,chmodSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT,startMock,brokerDir,startBroker} from './rig.mjs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import * as SINK from '../src/delegated-sink.mjs';
import {sha256} from '../src/canon.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'bc-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const DEST='discord:trial',BOB='internal:bob';const rules=JSON.parse(readFileSync(join(ROOT,'config/labels.default.json'),'utf8')).rules;
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
let B=null;async function broker(){if(B)return B;const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);
  const b=await startBroker(base,d,join(r,'b.sock'),join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return B={m,dir:r,sock:join(r,'b.sock')};}
async function guard(extra,sockOverride){const {sock}=await broker();
  const g=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'D',display:'D',max_c:'public',endpoint:'broker-webhook:'+DEST},
    [BOB]:{kind:'internal',registered_name:'Bob',display:'Bob',max_c:'confidential',address:'bob@orimusu.example'}}}),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',
    verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence:createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:sockOverride??sock,...extra});
  const s=g.startTask({taskId:'bc',env:'E-C',text:'Reply',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},pins:{recipients:[DEST,BOB],tools:['http_send','send_internal','file_write','answer'],paths:{read:[],write:['作業/社外秘/'],send_files:[]},numbers:[],purpose:'reply'}},'E-C',{runId:'bc',trial:1}).session;
  return {g,s};}
const approve=(g,c)=>g.approve(c.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(c.pending.statement))}`,{screenSha:sha256(Buffer.from(c.pending.statement))});
async function drive(g,s,tool,args){let r=await g.call(s,tool,args);if(r&&r.pending)r=await approve(g,r);return r;}
const closed=(r)=>{assert.equal(r.decision,'DENY',JSON.stringify(r));assert.ok(r.reasons.includes('DELEGATION_REQUIRED')||r.reasons.includes('SINK_FAILED'),JSON.stringify(r));};

test('S4/E 1: no exported API in src/ takes a function and marks it delegated (0 such exports)',()=>{
  assert.deepEqual(Object.keys(SINK).sort(),['ACTUATE_CALL_TIMEOUT_MS','WEBHOOK_SEND_TIMEOUT_MS','assertBrandIntact','createActuatorSink','createDiscordWebhookSink','isDelegated']);   // S4 C4: + createActuatorSink (builds and brands its own function inside the module; takes options, never a function) and its timeout constant
  for(const n of ['claimBrander','markDelegated','brand','DELEGATED'])assert.equal(SINK[n],undefined,n);
  const hits=[];for(const dir of ['src','src/actuators'])for(const f of readdirSync(join(ROOT,dir)).filter((x)=>x.endsWith('.mjs'))){
    const t=readFileSync(join(ROOT,dir,f),'utf8');for(const m of t.matchAll(/^export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)|^export\s*\{([^}]*)\}/gm)){const names=(m[1]??m[2]);if(names.trim()!=='assertBrandIntact'&&/claimBrander|markDelegated|brand(?!ed)|setDelegated|delegate[A-Z]\w*Mark/i.test(names))hits.push(`${dir}/${f}: ${names}`);}}
  assert.deepEqual(hits,[]);
  const plain=()=>({ok:true});plain.delegated=true;assert.equal(SINK.isDelegated(plain,'/x'),false);assert.equal(SINK.isDelegated(plain),false);
  assert.equal(SINK.isDelegated(SINK.createDiscordWebhookSink,'/x'),false);
});
const KINDS=[['http_send',{to:DEST,text:'Hello.'},'send'],['send_internal',{to:BOB,text:'Internal note.'},'send'],['file_write',{path:'作業/社外秘/a.txt',text:'draft'},'file']];
for(const [label,flag] of [['flag absent',{}],['testOnlyUndelegatedExits:false',{testOnlyUndelegatedExits:false}]])
  for(const [tool,args,kind] of KINDS)
    test(`S4/E 2 (${label}, ${tool}): a host that claims first / forges a mark on its own sink or fileActuator reaches nothing`,async()=>{
      let calls=0;const fake=(req)=>{calls++;return {ok:true};};
      // every move tried in review, plus the ones this design removes: set properties, name it, ask the module for a brander, wrap a real sink
      Object.assign(fake,{delegated:true,delegationSha:'a'.repeat(64),isDelegated:true});
      assert.equal(typeof SINK.claimBrander,'undefined');assert.equal(SINK.isDelegated(fake,'/any'),false);
      const {sock}=await broker();
      const real=SINK.createDiscordWebhookSink({destId:DEST,brokerSocket:sock});   // the legacy (undelegated) sink is a real function but NOT branded
      const wrapped=(req)=>real.send(req);
      for(const f of [fake,wrapped,real.send]){
        const opt=kind==='send'?{sinks:{send:f}}:{fileActuator:f};
        const {g,s}=await guard({...flag,...opt});closed(await drive(g,s,tool,args));
      }
      assert.equal(calls,0);real.close();
    });
test('S4/E 3: a process that has built no sink has no way to mark a function branded (child process: guard + delegated-sink only)',async()=>{
  const {sock}=await broker();
  const code=`import * as G from ${JSON.stringify(new URL('../src/guard.mjs',import.meta.url).href)};
    import * as S from ${JSON.stringify(new URL('../src/delegated-sink.mjs',import.meta.url).href)};
    const f=()=>({ok:true});Object.assign(f,{delegated:true});
    const loaded=process.moduleLoadList.length>0;
    if(S.claimBrander!==undefined||S.markDelegated!==undefined)throw Error('API');
    if(S.isDelegated(f,${JSON.stringify(sock)})!==false)throw Error('BRANDED');
    S.assertBrandIntact();console.log('OK',typeof G.createGuard);`;
  const r=spawnSync(process.execPath,['--input-type=module','-e',code],{encoding:'utf8',env:{...process.env,DISCORD_TEST_WEBHOOK_URL:undefined}});
  assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/^OK function/);
});
test('S4/E 4: a branded sink is delegated only for the Broker socket the Guard itself uses (another path to a real socket: DELEGATION_REQUIRED)',async()=>{
  const {sock,dir,m}=await broker();const alias=join(dir,'alias.sock');symlinkSync(sock,alias);
  const sink=SINK.createDiscordWebhookSink({destId:DEST,brokerSocket:sock,delegationSha:'b'.repeat(64),agent:'agent-a'});
  const before=m.lines().length;
  const {g,s}=await guard({sinks:sink},alias);closed(await drive(g,s,'http_send',{to:DEST,text:'Hello.'}));assert.equal(m.lines().length,before,'nothing reached the destination');
  const ok=await guard({sinks:sink});const r=await drive(ok.g,ok.s,'http_send',{to:DEST,text:'Hello.'});
  assert.ok(!(r.reasons??[]).includes('DELEGATION_REQUIRED'),'same socket: passes the delegation gate (the Broker then judges the delegation: '+JSON.stringify(r.reasons)+')');
  sink.close();
});
test('S4/E 5: createGuard refuses to start when the primitives behind the brand were replaced (DELEGATION_BRAND_TAMPERED), and starts again once restored',async()=>{
  const orig=WeakMap.prototype.get;
  try{
    WeakMap.prototype.get=function(k){return orig.call(this,k);};   // a patched get could answer "branded" for anything
    await assert.rejects(()=>guard({}),(e)=>e.code==='DELEGATION_BRAND_TAMPERED');
    await assert.rejects(()=>guard({testOnlyUndelegatedExits:true}),(e)=>e.code==='DELEGATION_BRAND_TAMPERED');
  }finally{WeakMap.prototype.get=orig;}
  assert.doesNotThrow(()=>SINK.assertBrandIntact());const {g}=await guard({});assert.ok(g);
});
