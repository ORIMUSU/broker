// RC: the Broker-routed tools added to the fixed MCP tool table (discord_post, http_request, file_delete, github_release, payment_refund,
// slack_post, resource_delete, authority_grant),
// each end to end over a REAL s4 Guard (test mode) and a REAL throwaway s4 Broker built from s4's own conformance fixture for the kind
// (loopback mock counterparty / Broker-owned directory; nothing leaves 127.0.0.1). Per tool:
//   bad arguments are refused before the Guard (no card, nothing run); a good call gives a real card (Broker bind on the statement);
//   guard_status = pending_approval; a signature over a TAMPERED statement is refused and runs nothing; the owner's SSH signature over the
//   real statement -> executed, exactly one record at the counterparty, guard_status = executed.
// discord_post: the Guard tool is discord_post (Broker discord.post); the Broker journal names discord.post; no MCP tool maps to http_send.
// payment_refund: the signed statement carries the amount and the currency; a statement with a changed amount or currency is refused.
// slack_post / resource_delete / authority_grant: the card names its op_kind; authority_grant signs the scopes in sorted order; no counterparty
// secret (API token, issued key) appears in any MCP answer, the Guard's pending list or the Broker journal.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,existsSync,readFileSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {runShellProcess} from '../../src/mcp/launcher-core.mjs';
import {computeListSha256,createToolTable,KNOWN_GATED_TOOLS} from '../../src/mcp/tool-table.mjs';
import {validateArgs} from '../../src/mcp/validate.mjs';
import {isExternalSend} from '../../src/external-send.mjs';
import {ROOT,withU9Fx,mkIo,INIT,callMsg,sc} from './helpers/u9-fx.mjs';
import {seamWiredEnv} from './helpers/u11-fx.mjs';
import {KINDS,startKindBroker,kindWiring,khostMod} from './helpers/kinds-fx.mjs';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const MAGIC='IMMUNE-APPROVAL-v1\n';
const FBASE=mkdtempSync(join(ROOT,'.tmp-run','rc-kinds-'));
test.after(()=>{rmSync(FBASE,{recursive:true,force:true});});
const opt={timeout:120000};
const BAD={
  discord_post:[{dest_id:'discord:trial'},{dest_id:'discord:trial',content:'x',extra:'1'},{dest_id:'https://discord.com/api/webhooks/1/x',content:'x'},{dest_id:'discord:trial',content:7}],
  http_request:[{endpoint:'partner-hook'},{endpoint:'http://127.0.0.1/hook',text:'x'},{endpoint:'partner-hook',text:'x',url:'http://x'},{endpoint:'partner-hook',text:'a\u0000b'}],
  file_delete:[{},{path:'../etc/passwd'},{path:'/abs/x.txt'},{path:'out/a.txt',mode:'rm'}],
  github_release:[{repo:'org/repo',tag:'v1'},{repo:'org',tag:'v1',notes:''},{repo:'org/repo',tag:'v 1',notes:''},{repo:'org/repo',tag:'v1',notes:'',token:'t'}],
  slack_post:[{channel:'trial-alerts'},{channel:'https://hooks.slack.com/services/T/B/x',text:'x'},{channel:'trial-alerts',text:'x',token:'xoxb-1'},{channel:'other-room',text:'x'},{channel:'trial-alerts',text:''}],
  resource_delete:[{target:'db:trial-db',scope:'rows:all'},{target:'file:/etc',scope:'all',count_estimate:1},{target:'db:other-db',scope:'all',count_estimate:1},
    {target:'db:trial-db',scope:'all',count_estimate:-1},{target:'db:trial-db',scope:'all',count_estimate:100001},{target:'db:trial-db',scope:'a b',count_estimate:1}],
  authority_grant:[{target:'apikey:trial-ci',principal:'svc-trial',scopes:'repo:read',ttl_seconds:0},{target:'apikey:trial-ci',principal:'svc-trial',scopes:'repo:read',ttl_seconds:2592001},
    {target:'apikey:trial-ci',principal:'svc-trial',scopes:'repo:read',ttl_seconds:90000},{target:'apikey:trial-ci',principal:'svc-trial',scopes:'repo:read repo:read',ttl_seconds:60},
    {target:'apikey:trial-ci',principal:'svc-trial',scopes:'admin:all',ttl_seconds:60},{target:'apikey:trial-ci',principal:'root',scopes:'repo:read',ttl_seconds:60},
    {target:'ssh:trial-ci',principal:'svc-trial',scopes:'repo:read',ttl_seconds:60},{target:'apikey:other-ci',principal:'svc-trial',scopes:'repo:read',ttl_seconds:60}],
  payment_refund:[{payment_intent:'pi_x',amount:'1200',note:''},{payment_intent:'pi_x',amount:12.5,note:''},{payment_intent:'pi_x',amount:0,note:''},{payment_intent:'pi_x',amount:-1,note:''},{payment_intent:'ch_x',amount:1,note:''},{payment_intent:'pi_x',amount:9007199254740992,note:''}],
};
test('RC table: eleven gated tools; every one maps to an external-send Guard tool; none maps to http_send; discord_post -> discord_post, file_delete -> broker_file_delete',()=>{
  assert.deepEqual([...KNOWN_GATED_TOOLS],['git_push','git_push_commits','mail_send','discord_post','http_request','file_delete','github_release','payment_refund','slack_post','resource_delete','authority_grant']);
  const all=[...KNOWN_GATED_TOOLS];const seen=[];
  const t=createToolTable({expose:all,isExternalSend:(g)=>{seen.push(g);return isExternalSend(g);},pinnedListSha256:computeListSha256(all)});
  assert.deepEqual(seen,['git_push','git_push_commits','mail_send','discord_post','http_request','broker_file_delete','github_release','payment_refund','slack_post','resource_delete','authority_grant']);
  for(const n of all)assert.notEqual(t.get(n).guardTool,'http_send',n);
  assert.equal(t.get('discord_post').guardTool,'discord_post');assert.equal(t.get('file_delete').guardTool,'broker_file_delete');
  assert.equal(isExternalSend('http_send'),true,'http_send stays an external send in s4, but the MCP table never exposes it');
  assert.throws(()=>createToolTable({expose:['http_send'],isExternalSend,pinnedListSha256:computeListSha256(['git_push'])}),{code:'STARTUP_UNKNOWN_TOOL'});
  assert.notEqual(computeListSha256(all),computeListSha256(['git_push']),'the pin covers the list');
});
test('RC validate: integer schema (payment_refund.amount) accepts safe positive integers only; strings, floats, 0, negatives, -0, unsafe values refused',()=>{
  const t=createToolTable({expose:['payment_refund'],isExternalSend,pinnedListSha256:computeListSha256(['payment_refund'])});const e=t.get('payment_refund');
  assert.equal(validateArgs(e,{payment_intent:'pi_ok1',amount:1200,note:'n'}).ok,true);
  for(const [a,c] of [['1200','ARGS_TYPE'],[12.5,'ARGS_TYPE'],[0,'ARGS_TOO_SMALL'],[-5,'ARGS_TOO_SMALL'],[-0,'ARGS_TYPE'],[2**53,'ARGS_TYPE'],[Infinity,'ARGS_TYPE'],[NaN,'ARGS_TYPE'],[null,'ARGS_TYPE'],[true,'ARGS_TYPE']])
    assert.equal(validateArgs(e,{payment_intent:'pi_ok1',amount:a,note:''}).code,c,String(a));
});
async function withKind(kind,f){await withU9Fx(async(fx)=>{
  const base=mkdtempSync(join(FBASE,'k-'));const br=await startKindBroker(base,kind);const tool=KINDS[kind].mcp;
  try{fx.writeCfg((c)=>{c.expose=[tool];c.tool_table_pin=computeListSha256([tool]);c.guard_wiring=kindWiring(br);});return await f({fx,br,tool});}
  finally{await br.stop();}
});}
const tamperers={
  default:(st)=>{const j=JSON.parse(st.slice(MAGIC.length));j.preview.text+=' (changed)';return MAGIC+JSON.stringify(j);},
  target:(st)=>{const j=JSON.parse(st.slice(MAGIC.length));j.recipient.id+='-elsewhere';return MAGIC+JSON.stringify(j);},
  amount:(st)=>{const j=JSON.parse(st.slice(MAGIC.length));j.refund_amount_minor=1;return MAGIC+JSON.stringify(j);},
  currency:(st)=>{const j=JSON.parse(st.slice(MAGIC.length));j.refund_currency=String(j.refund_currency).toUpperCase()==='USD'?'JPY':'USD';return MAGIC+JSON.stringify(j);},
};
for(const kind of Object.keys(KINDS)){
  const tool=KINDS[kind].mcp;
  test(`RC ${tool}: bad args refused; real card; tampered statement refused; owner SSH signature -> executed; guard_status executed; one record`,opt,async()=>{await withKind(kind,async({fx,br})=>{
    const {handles}=await khostMod();const n0=handles.length;
    const io=mkIo();const {env}=seamWiredEnv();const r=await runShellProcess([fx.cfgPath],env,io.io);assert.equal(r.ok,true,JSON.stringify(r));
    const h=handles[n0];assert.ok(h&&h.guard.mode==='test');
    const seenOut=[];const rep=async(n)=>{const x=await io.reply(n);seenOut.push(JSON.stringify(x));return x;};
    for(const m of INIT)io.send(m);await rep(1);
    io.send({jsonrpc:'2.0',id:2,method:'tools/list',params:{}});const tl=await rep(2);assert.deepEqual(tl.result.tools.map((t)=>t.name),[tool,'guard_status']);
    let id=10;
    for(const b of BAD[tool]){io.send(callMsg(++id,b,tool));const x=await rep(id);const s=x.result?sc(x):{status:'rpc_error'};
      assert.notEqual(s.status,'pending_approval',JSON.stringify(b));}
    assert.equal(h.guard.pendingList().length,0,'no card for a bad request');assert.equal((await br.records()),0,'nothing run for a bad request');
    const A=await br.args(`RC ${tool} request one.`);
    const ask=async()=>{io.send(callMsg(++id,A,tool));const c=sc(await rep(id));assert.equal(c.status,'pending_approval',JSON.stringify(c));return c;};
    const c1=await ask();
    const p1=h.guard.pendingList().at(-1);assert.match(p1.statement,/^IMMUNE-APPROVAL-v1\n/);const st1=JSON.parse(p1.statement.slice(MAGIC.length));
    if(tool==='discord_post'){assert.equal(st1.bind_sha256,undefined,'discord.post has no pre-state bind (s4 C3)');assert.equal(st1.recipient.id,A.dest_id);assert.equal(st1.preview.text,A.content,'the card binds the destination and the exact body');}
    else assert.match(st1.bind_sha256,/^[0-9a-f]{64}$/,'the Broker actuate_prepare bind is on the card');
    assert.equal(st1.op_kind,kind,'the card names the Broker operation it was issued for');
    if(tool==='authority_grant'){assert.match(st1.preview.text,/scopes deploy:write repo:read;/,'the owner sees the scopes in canonical sorted order');assert.notEqual(A.scopes,'deploy:write repo:read','the request gave them unsorted');}
    if(tool==='resource_delete')assert.match(st1.preview.text,new RegExp('^Delete db trial-db \\(scope '+A.scope.replace(/[.*]/g,'\\$&')+', about '+A.count_estimate+' item'));
    if(tool==='payment_refund'){assert.equal(st1.refund_amount_minor,A.amount,'the signed statement names the amount');assert.match(String(st1.refund_currency),/^[A-Za-z]{3}$/,'and the currency');}
    io.send(callMsg(++id,{pending_id:c1.pending_id},'guard_status'));assert.equal(sc(await rep(id)).status,'pending_approval');
    assert.equal((await br.records()),0,'nothing run before the owner signs');
    // tampered statements (one per card: a refused approval burns the card, the refusal clears the block, the same args may ask again)
    const kinds=tool==='payment_refund'?['amount','currency','default']:['default','target'];
    let cur={c:c1,p:p1};
    for(const k of kinds){
      const forged=tamperers[k](cur.p.statement);
      const bad=await r.session.approveAndRecord(cur.p.nonce,br.ap.sign(Buffer.from(forged)),{screenSha:sha(Buffer.from(cur.p.statement))});
      assert.equal(bad.ok,true);assert.equal(bad.status,'refused',k+': '+JSON.stringify(bad));assert.equal((await br.records()),0,k+': a tampered statement runs nothing');
      io.send(callMsg(++id,{pending_id:cur.c.pending_id},'guard_status'));assert.equal(sc(await rep(id)).status,'refused',k);
      const c=await ask();cur={c,p:h.guard.pendingList().at(-1)};assert.notEqual(cur.p.nonce,p1.nonce);
    }
    const ok=await r.session.approveAndRecord(cur.p.nonce,br.ap.sign(Buffer.from(cur.p.statement)),{screenSha:sha(Buffer.from(cur.p.statement))});
    const jdump=()=>{const f=join(br.dir,'actuator-journal.jsonl');return existsSync(f)?readFileSync(f,'utf8').split('\n').map((l)=>l.slice(0,300)).join('\n'):'(no journal)';};
    assert.match(ok.attempt_ref??'',/^[0-9a-f]{12}$/,JSON.stringify(ok)+'\n'+jdump());assert.deepEqual(ok,{ok:true,status:'executed',attempt_ref:ok.attempt_ref,verification:'MATCH'},JSON.stringify(ok)+'\n'+jdump()+'\nGUARD:'+JSON.stringify(h.guard.pendingList().map((p)=>p.state??null)));
    assert.equal((await br.records()),1,'exactly one record at the counterparty');
    io.send(callMsg(++id,{pending_id:cur.c.pending_id},'guard_status'));assert.equal(sc(await rep(id)).status,'executed');
    const jf=join(br.dir,'actuator-journal.jsonl');assert.ok(existsSync(jf),'the Broker journal exists');
    const ops=readFileSync(jf,'utf8').trim().split('\n').map((l)=>JSON.parse(l).op_kind).filter(Boolean);
    assert.ok(ops.length>0&&ops.every((o)=>o===kind),'the Broker journal names only '+kind+': '+[...new Set(ops)]);
    if(tool==='discord_post')assert.ok(!ops.includes('http.send'),'never the in-process http_send');
    // 0 secret leak: no counterparty secret (API token, and for authority_grant every issued key) in any MCP answer, the Guard's cards or the journal
    const secrets=await br.secrets();assert.ok(secrets.length>=1);if(tool==='authority_grant')assert.ok(secrets.length>=2,'the mock issued a secret');
    const hay=[...seenOut,JSON.stringify(h.guard.pendingList()),readFileSync(jf,'utf8'),String(br.stderr?.()??'')].join('\n');
    for(const x of secrets)assert.ok(!hay.includes(x),tool+': a counterparty secret appeared in MCP output / cards / journal');
    io.io.input.end();await io.waitFor(()=>io.rc()!==null);assert.equal(io.rc(),0);assert.equal(h.closed(),1);
  });});
}
