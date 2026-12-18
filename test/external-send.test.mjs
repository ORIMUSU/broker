// one decision point for "external send". Behaviour unchanged: today it is exactly {http_send}.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {ROOT} from './rig.mjs';
import {TOOLS} from '../src/tools.mjs';
import {isExternalSend,EXTERNAL_SEND_TOOLS} from '../src/external-send.mjs';
import {EXTERNAL_TOOLS} from '../src/nonoverridable.mjs';
test('C1 isExternalSend: exactly the TOOLS entries with exit EXIT-SEND-PARTNER (http_send + the C2 per-op send tools); unknown and odd names are not',()=>{
  assert.deepEqual([...EXTERNAL_SEND_TOOLS],['http_send','git_push','git_push_commits','github_release','mail_send','http_request','payment_refund','slack_post','resource_delete','authority_grant','mcp_call','github_pr_create','discord_post','broker_file_delete']);assert.ok(Object.isFrozen(EXTERNAL_SEND_TOOLS));
  for(const t of Object.keys(TOOLS))assert.equal(isExternalSend(t),TOOLS[t].exit==='EXIT-SEND-PARTNER',t);
  for(const t of ['nope','__proto__','toString','constructor','',null,undefined,1,{},['http_send']])assert.equal(isExternalSend(t),false,String(t));
  assert.deepEqual([...EXTERNAL_TOOLS],[...EXTERNAL_SEND_TOOLS,'board_post','declassify'],'the old list with the C2 send tools in http_send\'s place');
});
test('C1 no classification by the literal http_send is left in guard / nonoverridable / policy-1a (only the http_send handler names itself)',()=>{
  const left=[];for(const f of ['src/guard.mjs','src/nonoverridable.mjs','src/policy-1a.mjs'])readFileSync(join(ROOT,f),'utf8').split('\n').forEach((l,i)=>{if(l.includes("'http_send'"))left.push(`${f}:${i+1}`);});
  assert.equal(left.length,2,left.join(' '));
  for(const at of left){const l=readFileSync(join(ROOT,at.split(':')[0]),'utf8').split('\n')[Number(at.split(':')[1])-1];assert.match(l,/combined\(s,'http_send'|finish\(s,'http_send'/,at);}
});
