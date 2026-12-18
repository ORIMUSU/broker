// MCP shell tools with grant_id, end to end: MCP client over stdio -> guard-mcp launcher -> the REAL Guard (test mode) -> its branded
// actuatorSink (which now forwards grant_id with actuate) -> a REAL throwaway Broker with grants enabled -> the loopback Slack mock.
// A call with a registered grant runs without a card, inside the grant's budget; a call the grant does not cover is refused and never
// becomes a card; a call without grant_id keeps the card. Plus the table and result-shape checks that need no Broker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,writeFileSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {connect} from 'node:net';
import {createHash,randomBytes} from 'node:crypto';
import {runShellProcess} from '../../src/mcp/launcher-core.mjs';
import {computeListSha256,createToolTable,GRANTABLE_TOOLS,KNOWN_GATED_TOOLS} from '../../src/mcp/tool-table.mjs';
import {validateArgs} from '../../src/mcp/validate.mjs';
import {isExternalSend} from '../../src/external-send.mjs';
import {interpretGuardResult} from '../../src/mcp/card.mjs';
import {GRANT_NS} from '../../src/grant.mjs';
import {grantStatementFor} from '../../src/cli/guard-approve-cli.mjs';
import {ROOT,withU9Fx,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
import {seamWiredEnv} from './helpers/u11-fx.mjs';
import {startKindBroker,kindWiring,khostMod} from './helpers/kinds-fx.mjs';
import {TARGET_NS} from '../../src/actuators/index.mjs';
const FBASE=mkdtempSync(join(ROOT,'.tmp-run','grant-'));
test.after(()=>{rmSync(FBASE,{recursive:true,force:true});});
const opt={timeout:180000};
function rpc(sock,msg){return new Promise((res,rej)=>{const c=connect(sock);let b='';c.on('error',rej);c.on('connect',()=>c.write(JSON.stringify({id:1,...msg})+'\n'));
  c.on('data',(d)=>{b+=d;const i=b.indexOf('\n');if(i>=0){c.destroy();try{res(JSON.parse(b.slice(0,i)));}catch(e){rej(e);}}});});}

test('table: grant_id is an optional argument of exactly the tools a grant may cover; never of payment_refund, resource_delete, authority_grant, file_delete',()=>{
  assert.deepEqual([...GRANTABLE_TOOLS].sort(),['discord_post','git_push','git_push_commits','github_release','http_request','mail_send','slack_post']);
  const all=[...KNOWN_GATED_TOOLS];const t=createToolTable({expose:all,isExternalSend,pinnedListSha256:computeListSha256(all)});
  for(const n of all){const e=t.get(n);const has=Object.hasOwn(e.inputSchema.properties,'grant_id');assert.equal(has,GRANTABLE_TOOLS.has(n),n);assert.equal(e.grantable,GRANTABLE_TOOLS.has(n),n);
    assert.ok(!e.inputSchema.required.includes('grant_id'),n+': optional');}
  assert.equal(validateArgs(t.get('payment_refund'),{payment_intent:'pi_ok1',amount:1,note:'',grant_id:'0123456789abcdef0123456789abcdef'}).ok,false,'not a grant tool: refused by the schema');
  assert.equal(validateArgs(t.get('slack_post'),{channel:'trial-alerts',text:'x',grant_id:'not-hex'}).ok,false,'a malformed grant id is refused');
  assert.equal(validateArgs(t.get('file_delete'),{path:'out/a.txt',grant_id:'0123456789abcdef0123456789abcdef'}).ok,false,'file_delete takes no grant (always a card)');
});

test('result shape: GRANT_USED is accepted only for a call that named that same grant on a grant tool; a card answered to a grant call is withdrawn',()=>{
  const entry={name:'slack_post',guardTool:'slack_post',grantable:true,targetFrom:null};const now=()=>Date.now();const gid='0123456789abcdef0123456789abcdef';
  const ok={decision:'AUTO',op:'slack.post',reasons:['GRANT_USED'],grant:{outcome:'DELIVERED',attempt_ref:'0123456789ab',grant_id:gid}};
  assert.deepEqual(interpretGuardResult(ok,{entry,args:{},now,grantId:gid}),{kind:'executed',attemptRef:'0123456789ab',grantId:gid});
  assert.equal(interpretGuardResult(ok,{entry,args:{},now}).kind,'latch','no grant was named');
  assert.equal(interpretGuardResult(ok,{entry,args:{},now,grantId:'f'.repeat(32)}).kind,'latch','another grant');
  assert.equal(interpretGuardResult(ok,{entry:{...entry,grantable:false},args:{},now,grantId:gid}).kind,'latch','not a grant tool');
  assert.equal(interpretGuardResult({...ok,reasons:['GRANT_USED','UNKNOWN_DELIVERY'],grant:{...ok.grant,outcome:'UNKNOWN'}},{entry,args:{},now,grantId:gid}).kind,'unknown');
  assert.deepEqual(interpretGuardResult({decision:'APPROVE',reasons:['BROKER_OPERATION'],pending:{nonce:'n'.repeat(20),statement:'x'}},{entry,args:{},now,grantId:gid}),{kind:'bad_card',code:'GRANT_CARD_UNEXPECTED',nonce:'n'.repeat(20)});
  assert.equal(interpretGuardResult({decision:'DENY',reasons:['GRANT_UNKNOWN']},{entry,args:{},now,grantId:gid}).code,'GRANT_UNKNOWN');
});

test('slack_post with grant_id through the MCP shell: runs without a card inside the budget (grant-use in the Broker journal), then GRANT_BUDGET_EXHAUSTED; an unknown grant is refused; without grant_id the card stays',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'k-'));chmodSync(base,0o700);
  const ok=join(base,'ok');spawnSync('/usr/bin/mkdir',['-m','700',ok]);const KEY=join(ok,'owner');
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
  const pub=readFileSync(KEY+'.pub','utf8').split(' ').slice(0,2).join(' ');
  const fp='SHA256:'+createHash('sha256').update(Buffer.from(pub.split(' ')[1],'base64')).digest('base64').replace(/=+$/,'');
  writeFileSync(join(ok,'grant_signers'),'owner@guard.local namespaces="'+GRANT_NS+'" '+pub+'\n',{mode:0o600});
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(ok,'krl')]).status,0);
  const br=await startKindBroker(base,'slack.post',['ok'],{grants:{owner_signers:join(ok,'grant_signers'),krl:join(ok,'krl'),principal:'owner@guard.local',sig_dir:ok}});
  try{
    const A=await br.args('Grant run through the MCP shell.');
    const g=grantStatementFor({op:'slack.post',target:'slack:*',uses:'2'},{now:Date.now(),fingerprint:fp,agent:'agent:c1'});assert.equal(g.ok,true,JSON.stringify(g));
    const sig=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n',GRANT_NS,'-q'],{input:Buffer.from(g.text,'utf8')}).stdout.toString('utf8');
    const reg=await rpc(br.sock,{op:'actuate_grant_add',statement:g.text,sig});assert.equal(reg.ok&&reg.registered,true,JSON.stringify(reg));
    const gid=g.grant.grant_id;
    await withU9Fx(async(fx)=>{
      fx.writeCfg((c)=>{c.expose=['slack_post'];c.tool_table_pin=computeListSha256(['slack_post']);c.guard_wiring=kindWiring(br);});
      const {handles}=await khostMod();const n0=handles.length;
      const io=mkIo();const {env}=seamWiredEnv();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));
      const h=handles[n0];let id=10;for(const m of INIT)io.send(m);await io.reply(1);
      const ask=async(args)=>{io.send(callMsg(++id,args,'slack_post'));return sc(await io.reply(id,30000));};
      const r1=await ask({...A,grant_id:gid});assert.equal(r1.status,'executed',JSON.stringify(r1));assert.equal(h.guard.pendingList().length,0,'no card');assert.equal(await br.records(),1);
      const r2=await ask({...A,text:A.text+' Two.',grant_id:gid});assert.equal(r2.status,'executed',JSON.stringify(r2));assert.equal(await br.records(),2);
      const r3=await ask({...A,text:A.text+' Three.',grant_id:gid});assert.equal(r3.status,'refused',JSON.stringify(r3));assert.equal(r3.code,'GRANT_BUDGET_EXHAUSTED');
      assert.equal(h.guard.pendingList().length,0,'a refused grant call never becomes a card');assert.equal(await br.records(),2);
      const r4=await ask({...A,text:A.text+' Four.',grant_id:'ab'.repeat(16)});assert.equal(r4.status,'refused');assert.equal(r4.code,'GRANT_UNKNOWN');
      const r5=await ask({...A,text:A.text+' Five.'});assert.equal(r5.status,'pending_approval','without grant_id: the owner card');assert.equal(h.guard.pendingList().length,1);
      io.io.input.end();await io.waitFor(()=>io.rc()!==null,10000).catch(()=>{});
    });
    const J=readFileSync(join(br.dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map((l)=>JSON.parse(l));
    assert.equal(J.filter((l)=>l.type==='grant-use'&&l.grant_id===gid).length,2,'one grant-use line per run, before it');
    const gl=await rpc(br.sock,{op:'actuate_grant_list'});assert.deepEqual(gl.grants.map((x)=>[x.grant_id,x.uses,x.state]),[[gid,2,'exhausted']]);
  }finally{await br.stop();}
});

// the same through every other tool a grant may cover, each over the real Broker with its conformance counterparty (loopback mock on
// 127.0.0.1, or a Broker-owned directory / local bare repository under .tmp-run): a valid grant runs once without a card; an exhausted,
// unknown or out-of-scope grant is refused and never becomes a card; a grant for an operation kind this Broker does not run cannot even be
// registered; without grant_id the owner card stays.
const GRANT_KINDS=[['discord.post','discord_post','discord_post'],['http.request','http_request','http_request'],['github.release','github_release','github_release'],['mail.send','mail_send','mail_send'],['git.push','git_push','git_push'],['git.push_commits','git_push_commits','git_push_commits']];
function ownerKey(base){const ok=join(base,'ok');spawnSync('/usr/bin/mkdir',['-m','700',ok]);const KEY=join(ok,'owner');
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
  const pub=readFileSync(KEY+'.pub','utf8').split(' ').slice(0,2).join(' ');
  const fp='SHA256:'+createHash('sha256').update(Buffer.from(pub.split(' ')[1],'base64')).digest('base64').replace(/=+$/,'');
  writeFileSync(join(ok,'grant_signers'),'owner@guard.local namespaces="'+GRANT_NS+'" '+pub+'\n',{mode:0o600});
  assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(ok,'krl')]).status,0);
  return {cfg:{owner_signers:join(ok,'grant_signers'),krl:join(ok,'krl'),principal:'owner@guard.local',sig_dir:ok},
    issue:async(sock,op,target,uses)=>{const g=grantStatementFor({op,target,uses:String(uses)},{now:Date.now(),fingerprint:fp,agent:'agent:c1'});if(!g.ok)return g;
      const sig=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n',GRANT_NS,'-q'],{input:Buffer.from(g.text,'utf8')}).stdout.toString('utf8');
      const r=await rpc(sock,{op:'actuate_grant_add',statement:g.text,sig,cli:'test'});return r&&r.ok&&r.registered?{ok:true,id:g.grant.grant_id}:{ok:false,code:r&&(r.error??r.code)};}};}
for(const [kind,tool,guardTool] of GRANT_KINDS){
  test(tool+' with grant_id through the MCP shell and the real Broker: valid grant runs once with no card; exhausted / unknown / out-of-scope grant refused with no card; no grant_id keeps the card',opt,async()=>{
    const base=mkdtempSync(join(FBASE,'g-'));chmodSync(base,0o700);const O=ownerKey(base);
    const br=await startKindBroker(base,kind,['ok'],{grants:O.cfg});
    try{
      const ns=TARGET_NS[kind][0];const A0=await br.args(tool+' probe.');
      // git kinds: a grant never covers a protected ref, so it names exactly the fixture's ref
      const pat=kind==='git.push'||kind==='git.push_commits'?ns+A0.ref:ns+'*';
      const g1=await O.issue(br.sock,kind,pat,1);assert.equal(g1.ok,true,'grant registered: '+JSON.stringify(g1));
      const gOut=await O.issue(br.sock,kind,kind==='git.push'||kind==='git.push_commits'?ns+'refs/heads/zz-no-such/*':ns+'zz-no-such-target-*',5);assert.equal(gOut.ok,true,'out-of-scope grant registered: '+JSON.stringify(gOut));
      const other=kind==='slack.post'?'discord.post':'slack.post';const gOther=await O.issue(br.sock,other,TARGET_NS[other][0]+'*',5);
      await withU9Fx(async(fx)=>{
        fx.writeCfg((c)=>{c.expose=[tool];c.tool_table_pin=computeListSha256([tool]);c.guard_wiring=kindWiring(br,guardTool);});
        const {handles}=await khostMod();const n0=handles.length;
        const io=mkIo();const {env}=seamWiredEnv();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));
        const h=handles[n0];let id=10;for(const m of INIT)io.send(m);await io.reply(1);
        const ask=async(args)=>{io.send(callMsg(++id,args,tool));return sc(await io.reply(id,60000));};
        const A1=await br.args(tool+' grant run one.');
        const r1=await ask({...A1,grant_id:g1.id});assert.equal(r1.status,'executed',JSON.stringify(r1));assert.equal(h.guard.pendingList().length,0,'no card');
        assert.equal(await br.records(),1,'the counterparty saw exactly one run');
        const r2=await ask({...(await br.args(tool+' grant run two.')),grant_id:g1.id});assert.deepEqual([r2.status,r2.code],['refused','GRANT_BUDGET_EXHAUSTED'],JSON.stringify(r2));
        const r3=await ask({...(await br.args(tool+' grant run three.')),grant_id:'cd'.repeat(16)});assert.deepEqual([r3.status,r3.code],['refused','GRANT_UNKNOWN'],JSON.stringify(r3));
        const r4=await ask({...(await br.args(tool+' grant run four.')),grant_id:gOut.id});assert.equal(r4.status,'refused',JSON.stringify(r4));assert.match(r4.code,/^GRANT_TARGET_/);
        if(gOther.ok){const r6=await ask({...(await br.args(tool+' grant run six.')),grant_id:gOther.id});assert.equal(r6.status,'refused',JSON.stringify(r6));assert.match(r6.code,/^GRANT_/,'a grant for another operation kind');}
        assert.equal(h.guard.pendingList().length,0,'a refused grant call never becomes a card');assert.equal(await br.records(),1,'nothing else ran');
        const r5=await ask(await br.args(tool+' no grant.'));assert.equal(r5.status,'pending_approval','without grant_id: the owner card');
        io.io.input.end();await io.waitFor(()=>io.rc()!==null,10000).catch(()=>{});
      });
      const J=readFileSync(join(br.dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map((l)=>JSON.parse(l));
      assert.equal(J.filter((l)=>l.type==='grant-use').length,1,'one grant-use line');
      assert.ok(J.filter((l)=>l.type==='grant').every((l)=>l.actor&&l.actor.cli==='test'&&Number.isInteger(l.actor.uid)),'grant lines name the OS uid and the program');
    }finally{await br.stop();}
  });
}

// path A: a client that sends file.delete straight to the Broker socket with a valid grant (no MCP shell, no Guard task plan).
// The Broker's own decision: a registered grant stands in for the owner card (src/actuate.mjs card condition requires !grant), so it
// runs with no card and one grant-use line; the MCP shell's file_delete has no grant_id because the Guard always asks the owner for it.
test('path A: file.delete straight to the Broker with a valid grant runs with no card (grant-use, then exhausted); without a grant it needs a card',opt,async()=>{
  const base=mkdtempSync(join(FBASE,'pa-'));chmodSync(base,0o700);const O=ownerKey(base);
  const br=await startKindBroker(base,'file.delete',['ok'],{grants:O.cfg});
  try{
    const g=await O.issue(br.sock,'file.delete',TARGET_NS['file.delete'][0]+'*',1);assert.equal(g.ok,true,JSON.stringify(g));
    const req=async(args,extra={})=>rpc(br.sock,{op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:c1',op_kind:'file.delete',delegation_sha:br.delSha,args,...extra});
    const r1=await req(await br.args('path A one.'),{grant_id:g.id});
    process.stdout.write('PATH-A probe r1 '+JSON.stringify({verdict:r1.verdict,outcome:r1.outcome,reasons:r1.reasons})+'\n');
    assert.deepEqual([r1.verdict,r1.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r1));
    assert.equal(await br.records(),1);
    const r2=await req(await br.args('path A two.'),{grant_id:g.id});assert.equal(r2.reason,'GRANT_BUDGET_EXHAUSTED',JSON.stringify(r2));
    const r3=await req(await br.args('path A three.'));
    process.stdout.write('PATH-A probe r3 (no grant) '+JSON.stringify({verdict:r3.verdict,reasons:r3.reasons})+'\n');
    assert.notEqual(r3.verdict,'ADMITTED','without a grant or an owner statement it does not run');
    const J=readFileSync(join(br.dir,'actuator-journal.jsonl'),'utf8').trim().split('\n').map((l)=>JSON.parse(l));
    const gu=J.filter((l)=>l.type==='grant-use');assert.equal(gu.length,1);
    const firstBegin=J.find((l)=>l.type==='begin');assert.ok(firstBegin&&gu[0].seq<firstBegin.seq,'grant-use is written before the run begins');
    const cardsBefore=J.filter((l)=>l.type==='card'&&l.seq<firstBegin.seq).length;assert.equal(cardsBefore,0,'no card line for the grant run');
    process.stdout.write('PATH-A probe journal types '+JSON.stringify(J.map((l)=>l.type))+'\n');
  }finally{await br.stop();}
});
