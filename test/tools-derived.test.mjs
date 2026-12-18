// S1: TOOLS = hand-written table + actuator meta. Today's table must come out exactly as before (content, key order, and
// the shape of every entry), and a new actuator's tool must become visible to control.mjs without touching the hand-written table.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {TOOLS,BASE_TOOLS} from '../src/tools.mjs';
import {deriveTools} from '../src/tools-derived.mjs';
const old=JSON.parse(readFileSync(fileURLToPath(new URL('./fixtures/tools.c2e3f2a6.json',import.meta.url)),'utf8'));   // TOOLS of c2e3f2a6, as JSON
// The hand-written table is still exactly c2e3f2a6 (18); the five bound partner
// sends now carry their own tool names, appended after it in registry order (23 in all). Nothing before them moved.
test('TOOLS = the c2e3f2a6 table (18, unchanged, same order) + the five per-op send tools from actuator meta (23)',()=>{
  assert.equal(Object.keys(old).length,18);assert.equal(JSON.stringify(BASE_TOOLS),JSON.stringify(old));
  assert.deepEqual(Object.keys(TOOLS),[...Object.keys(old),'git_push','git_push_commits','github_release','mail_send','http_request','payment_refund','slack_post','resource_delete','authority_grant','mcp_call','github_pr_create','discord_post','broker_file_delete']);   // RC: + BROKER_CARD_TOOLS, appended last
  assert.deepEqual(TOOLS.discord_post,{op:'discord.post',exit:'EXIT-SEND-PARTNER',control:['dest_id']});assert.deepEqual(TOOLS.broker_file_delete,{op:'file.delete',exit:'EXIT-SEND-PARTNER',control:['path'],destructive:true});
  assert.deepEqual(TOOLS.http_send,old.http_send,'http_send unchanged');assert.deepEqual(TOOLS.file_delete,old.file_delete,'file_delete unchanged');
  assert.deepEqual(Object.fromEntries(Object.entries(TOOLS).slice(0,18)),old);
  assert.deepEqual(TOOLS.git_push,{op:'git.push',exit:'EXIT-SEND-PARTNER',control:['ref']});assert.deepEqual(TOOLS.github_release,{op:'github.release',exit:'EXIT-SEND-PARTNER',control:['repo']});
  assert.deepEqual(TOOLS.mail_send,{op:'mail.send',exit:'EXIT-SEND-PARTNER',control:['to']});assert.deepEqual(TOOLS.http_request,{op:'http.request',exit:'EXIT-SEND-PARTNER',control:['endpoint']});
  assert.deepEqual(TOOLS.payment_refund,{op:'payment.refund',exit:'EXIT-SEND-PARTNER',control:['payment_intent'],destructive:true});
  assert.ok(Object.isFrozen(TOOLS));
});
const toy=(kind,tool,extra={})=>[kind,async()=>({meta:{op_kind:kind,tool,target_kind:'x',exit:'EXIT-SEND-PARTNER',control:['to'],...extra},resolveTarget(){return {ok:false,code:'X'};},async execute(){return {};},async verify(){return {};}})];
test('a new actuator is appended after the hand-written entries; an existing entry is never overridden or reordered',async()=>{
  const d=await deriveTools(BASE_TOOLS,[toy('mail.send','mail_send'),toy('discord.post','http_send',{control:['other']}),toy('file.delete','zap_all',{destructive:true})]);
  assert.deepEqual(Object.keys(d),[...Object.keys(BASE_TOOLS),'mail_send','zap_all']);
  assert.equal(JSON.stringify(d.http_send),JSON.stringify(BASE_TOOLS.http_send));
  assert.deepEqual(d.mail_send,{op:'mail.send',exit:'EXIT-SEND-PARTNER',control:['to']});assert.deepEqual(d.zap_all,{op:'file.delete',exit:'EXIT-SEND-PARTNER',control:['to'],destructive:true});
  assert.equal(JSON.stringify(BASE_TOOLS),JSON.stringify(old),'the hand-written table is untouched');
});
test('a malformed actuator or tool name refuses (TOOLS_DERIVE_BAD)',async()=>{
  await assert.rejects(()=>deriveTools(BASE_TOOLS,[['mail.send',async()=>({meta:{}})]]),/TOOLS_DERIVE_BAD/);
  await assert.rejects(()=>deriveTools(BASE_TOOLS,[toy('mail.send','Bad-Name')]),/TOOLS_DERIVE_BAD/);
  await assert.rejects(()=>deriveTools(BASE_TOOLS,[toy('mail.send','mail_send'),toy('mail.read','mail_send',{op_kind:'nope'})]),/TOOLS_DERIVE_BAD/);
});
