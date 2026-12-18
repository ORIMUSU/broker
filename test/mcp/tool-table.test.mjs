// MCP-T43 (table vs pin, external-send check at startup). NOT RUN in slice 1.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createToolTable,computeListSha256,KNOWN_GATED_TOOLS} from '../../src/mcp/tool-table.mjs';
import {isExternalSendFake} from './helpers/rig.mjs';
const code=(fn)=>{try{fn();return null;}catch(e){return e.code;}};
const mk=(o)=>createToolTable({expose:['git_push'],isExternalSend:isExternalSendFake,pinnedListSha256:computeListSha256(['git_push']),...o});
test('known gated tools are exactly the eleven Broker-routed tools, in table order',()=>{assert.deepEqual([...KNOWN_GATED_TOOLS],['git_push','git_push_commits','mail_send','discord_post','http_request','file_delete','github_release','payment_refund','slack_post','resource_delete','authority_grant']);});
test('pin required and checked',()=>{
  assert.equal(code(()=>mk({pinnedListSha256:undefined})),'TOOL_TABLE_PIN_REQUIRED');
  assert.equal(code(()=>mk({pinnedListSha256:'0'.repeat(64)})),'TOOL_TABLE_PIN_MISMATCH');
  assert.equal(code(()=>mk({pinnedListSha256:computeListSha256(['git_push','mail_send'])})),'TOOL_TABLE_PIN_MISMATCH');
  assert.equal(code(()=>mk({})),null);
});
test('expose: unknown, duplicate, non-array refused',()=>{
  assert.equal(code(()=>mk({expose:['approve']})),'STARTUP_UNKNOWN_TOOL');
  assert.equal(code(()=>mk({expose:['git_push','git_push']})),'STARTUP_DUPLICATE_TOOL');
  assert.equal(code(()=>mk({expose:'git_push'})),'STARTUP_EXPOSE_BAD');
  assert.equal(code(()=>mk({expose:['guard_status']})),'STARTUP_UNKNOWN_TOOL');
});
test('a gated tool whose Guard tool is not an external send refuses startup',()=>{
  assert.equal(code(()=>mk({isExternalSend:()=>false})),'STARTUP_NOT_EXTERNAL_SEND');
  assert.equal(code(()=>mk({isExternalSend:()=>{throw new Error('x');}})),'STARTUP_NOT_EXTERNAL_SEND');
  assert.equal(code(()=>mk({isExternalSend:()=>1})),'STARTUP_NOT_EXTERNAL_SEND');
});
test('table is frozen; lookups are own-key only; server pin is stable',()=>{
  const t=mk({});const t2=mk({});
  assert.ok(Object.isFrozen(t.list()));assert.ok(Object.isFrozen(t.list()[0].inputSchema.properties));
  assert.equal(t.get('toString'),null);assert.equal(t.get('__proto__'),null);assert.equal(t.get(1),null);
  assert.equal(t.serverPin,t2.serverPin);assert.match(t.serverPin,/^[0-9a-f]{64}$/);
  assert.deepEqual(t.list().map((x)=>x.name),['git_push','guard_status']);
});
