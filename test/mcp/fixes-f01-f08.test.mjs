// Fixes F-01..F-08: fixed texts stay true; withdrawal failures, nameless cards and an unreadable
// pending list fail closed. Fake Guard / fake Broker only; reads source files inside mcp-shell, writes nothing.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {mkRig,GOOD_PUSH,EXPOSE,isExternalSendFake} from './helpers/rig.mjs';
import {createFakeGuard} from './helpers/fake-guard.mjs';
import {createToolTable,computeListSha256} from '../../src/mcp/tool-table.mjs';
import {createGuardHost} from '../../src/mcp/guard-host.mjs';
import {createMcpServer} from '../../src/mcp/server.mjs';
import {MESSAGES,messageFor,toolResult} from '../../src/mcp/result.mjs';
const sc=(r)=>r.result.structuredContent;
const NOT_NEVER_RAN=/nothing has run|nothing was sent to the broker/i;
function rigWith({mode='card',patch,now=Date.now}={}){
  const guard=createFakeGuard({mode,now});if(patch)patch(guard);
  const table=createToolTable({expose:[...EXPOSE],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256([...EXPOSE])});
  const host=createGuardHost({guard,sessionId:'E-C-test-session',isExternalSend:isExternalSendFake});
  const server=createMcpServer({host,table,now});
  let n=0;
  const rpc=async(method,params)=>server.handleLine(JSON.stringify({jsonrpc:'2.0',id:++n,method,...(params!==undefined?{params}:{})}),null);
  const init=async()=>{await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});};
  const callTool=(name,args)=>rpc('tools/call',{name,arguments:args});
  return {guard,host,server,init,callTool,rpc};
}
const PID='p_'+'0'.repeat(32);

test('F-01: expired / not_pending texts do not claim that nothing ran',async()=>{
  let t=Date.parse('2026-12-08T00:00:00Z');const now=()=>t;
  const {init,callTool}=mkRig({now});await init();
  const a=sc(await callTool('git_push',GOOD_PUSH));
  t+=10*60*1000+1;
  const s=sc(await callTool('guard_status',{pending_id:a.pending_id}));
  assert.equal(s.status,'expired');
  assert.doesNotMatch(s.message,NOT_NEVER_RAN);assert.match(s.message,/cannot say whether the operation ran/);
  assert.doesNotMatch(MESSAGES.not_pending,NOT_NEVER_RAN);assert.match(MESSAGES.not_pending,/may have been approved and run/);
  assert.doesNotMatch(MESSAGES.unknown,/Broker holds/);
});
test('F-02: refused text does not claim "nothing was sent to the Broker"; latched and early refusals say what is true',async()=>{
  const auto=rigWith({mode:'auto'});await auto.init();
  const r=sc(await auto.callTool('git_push',GOOD_PUSH));
  assert.equal(r.status,'refused');assert.equal(r.code,'UNEXPECTED_GUARD_DECISION');
  assert.equal(r.message,MESSAGES.refused_latched);assert.match(r.message,/cannot rule out that the Guard or the Broker acted/);
  const again=sc(await auto.callTool('git_push',GOOD_PUSH));assert.equal(again.code,'SHELL_LATCHED');assert.equal(again.message,MESSAGES.refused_latched);
  const bad=rigWith();await bad.init();
  const e=sc(await bad.callTool('git_push',{...GOOD_PUSH,ref:'main'}));
  assert.equal(e.code,'ARGS_INVALID');assert.equal(e.message,MESSAGES.refused_early);assert.equal(bad.guard.calls.length,0);
  const deny=rigWith({mode:'deny'});await deny.init();
  const d=sc(await deny.callTool('git_push',GOOD_PUSH));assert.equal(d.status,'refused');assert.equal(d.message,MESSAGES.refused);
  for(const k of ['refused','refused_early','refused_latched'])assert.doesNotMatch(MESSAGES[k],NOT_NEVER_RAN);
  assert.equal(messageFor('refused','TOO_MANY_PENDING'),MESSAGES.refused_early);
});
test('F-03: unresolved (IN_FLIGHT) text says the Guard request is in progress, not a Broker target failure',()=>{
  const r=toolResult({status:'unresolved',code:'IN_FLIGHT',pending_id:PID,tool:'git_push'}).structuredContent;
  assert.equal(r.status,'unresolved');assert.match(r.message,/still in progress/);assert.doesNotMatch(r.message,/resolve the target|nothing has run/i);
});
test('F-04: tool descriptions, instructions and pending text use the approved phrase; forbidden phrases appear nowhere in the shell',async()=>{
  const PH='approval and signature are required';
  const {rpc}=rigWith();
  const i=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'t',version:'0'}});
  assert.ok(i.result.instructions.includes(PH));
  const l=await rpc('tools/list');
  for(const t of l.result.tools.filter((x)=>x.name!=='guard_status'))assert.ok(t.description.includes(PH),t.name);
  // plain English for every client: no Japanese text in the tool list or the instructions
  for(const t of l.result.tools)assert.doesNotMatch(t.description,/[\u3040-\u30ff\u4e00-\u9fff]/,t.name);assert.doesNotMatch(i.result.instructions,/[\u3040-\u30ff\u4e00-\u9fff]/);
  assert.ok(MESSAGES.pending_approval.includes(PH));
  const forbidden=['同じプロセスで','印を偽造できない','全出口を','github.com:443','DNS only','Broker で枝を削除'];
  for(const f of ['README.md','docs/MCP-QUICKSTART.md','bin/guard-mcp.mjs','src/mcp/result.mjs','src/mcp/server.mjs','src/mcp/tool-table.mjs']){
    const s=readFileSync(new URL('../../'+f,import.meta.url),'utf8');
    for(const w of forbidden)assert.ok(!s.includes(w),f+' contains a forbidden phrase');
  }
});
test('F-05: a withdrawal the host cannot confirm latches the shell (fail-closed); a confirmed one does not',async()=>{
  const r=rigWith({mode:'wrong_body',patch:(g)=>{g.withdraw=()=>({decision:'ERROR'});}});await r.init();   // returns a value, throws nothing, card stays
  const s=sc(await r.callTool('git_push',GOOD_PUSH));
  assert.equal(s.status,'refused');assert.equal(s.code,'WITHDRAW_FAILED');assert.equal(s.message,MESSAGES.refused_latched);
  assert.equal(r.server.trusted.latched(),'WITHDRAW_FAILED');
  assert.equal(sc(await r.callTool('git_push',{...GOOD_PUSH,content:'x'})).code,'SHELL_LATCHED');
  assert.equal(r.guard.calls.length,1);
  assert.equal(sc(await r.callTool('guard_status',{pending_id:PID})).status,'unknown_id');   // status still answers
  const ok=rigWith({mode:'wrong_body'});await ok.init();
  assert.equal(sc(await ok.callTool('git_push',GOOD_PUSH)).code,'CARD_BODY_MISMATCH');assert.equal(ok.server.trusted.latched(),null);
  // host level: withdraw is true only when the card is gone from pendingList
  const g=createFakeGuard();const h=createGuardHost({guard:g,sessionId:'s',isExternalSend:isExternalSendFake});
  g.pending.set('n'.repeat(64),{nonce:'n'.repeat(64),statement:'x'});
  assert.equal(h.withdraw('n'.repeat(64)),true);
  g.pending.set('m'.repeat(64),{nonce:'m'.repeat(64),statement:'x'});g.withdraw=()=>({});
  assert.equal(h.withdraw('m'.repeat(64)),false);
});
test('F-06: an APPROVE card without a readable nonce cannot be withdrawn -> refused CARD_NO_NONCE and the shell latches',async()=>{
  const r=rigWith({patch:(g)=>{g.call=async()=>({decision:'APPROVE',op:'git.push',reasons:['BROKER_OPERATION'],pending:{nonce:'short',statement:'x'}});}});await r.init();
  const s=sc(await r.callTool('git_push',GOOD_PUSH));
  assert.equal(s.status,'refused');assert.equal(s.code,'CARD_NO_NONCE');assert.equal(s.message,MESSAGES.refused_latched);
  assert.equal(r.server.trusted.latched(),'CARD_NO_NONCE');
  assert.equal(sc(await r.callTool('git_push',GOOD_PUSH)).code,'SHELL_LATCHED');
  assert.equal(JSON.stringify(s).includes('short'),false);
});
test('F-07: an unreadable pendingList is "unknown", not "gone": no second card, record kept, status unknown, recovers',async()=>{
  const r=rigWith();await r.init();
  const a=sc(await r.callTool('git_push',GOOD_PUSH));assert.equal(a.status,'pending_approval');
  const realList=r.guard.pendingList;
  r.guard.pendingList=()=>{throw new Error('list failed /secret');};
  assert.equal(r.host.isPending('x'.repeat(64)),null);
  const b=sc(await r.callTool('git_push',GOOD_PUSH));
  assert.equal(b.status,'refused');assert.equal(b.code,'PENDING_STATE_UNKNOWN');assert.equal(b.message,MESSAGES.refused_early);
  assert.equal(r.guard.calls.length,1);assert.equal(r.guard.pending.size,1);assert.equal(r.guard.withdrawn.length,0);
  const st=sc(await r.callTool('guard_status',{pending_id:a.pending_id}));
  assert.equal(st.status,'unknown');assert.equal(st.code,'PENDING_STATE_UNKNOWN');assert.equal(st.pending_id,a.pending_id);
  assert.equal(JSON.stringify(st).includes('secret'),false);
  r.guard.pendingList=realList;
  const c=sc(await r.callTool('git_push',GOOD_PUSH));
  assert.equal(c.status,'pending_approval');assert.equal(c.pending_id,a.pending_id);assert.equal(c.duplicate,true);assert.equal(r.guard.calls.length,1);
  assert.equal(sc(await r.callTool('guard_status',{pending_id:a.pending_id})).status,'pending_approval');
});
