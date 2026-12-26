#!/usr/bin/env node
// discord: the OWNER's tool (run as the Broker's own OS user; the Broker answers these ops only when the connecting
// peer uid equals its own uid — the agent's uid gets OWNER_ONLY). Prints codes / ids only; never the Webhook URL.
//   guard-webhook-owner.mjs --socket /abs/sock health
//   guard-webhook-owner.mjs --socket /abs/sock unknown                       list UNKNOWN_DELIVERY attempts not yet resolved
//   guard-webhook-owner.mjs --socket /abs/sock resolve <attempt_id> delivered|not_delivered
//        after looking in the channel for the author name "Guard ref <first 12 hex>"; releases the same-body hold
//   guard-webhook-owner.mjs --socket /abs/sock verify-screen <screen-....txt> <screen_k>
//        sha256 of the exported screen bytes vs the evidence row 'approval-screen'.screen_k (HMAC under K, checked in the Broker)
//   guard-webhook-owner.mjs --socket /abs/sock actuate-pending
//        OWNER-only: pending actuate cards, unresolved attempts, and proof-reuse warnings (ids only; never a body or URL)
import {connect} from 'node:net';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const a=process.argv.slice(2);if(a.includes('--help')||a.includes('-h')){process.stdout.write('Usage: guard-webhook-owner --socket /abs/sock <health | unknown | resolve <attempt_id> delivered|not_delivered | verify-screen <file> <screen_k> | actuate-pending>\n');process.exit(0);}
const i=a.indexOf('--socket');if(i<0||!a[i+1])fail('need --socket /abs/sock');
const sock=a[i+1];const rest=a.filter((_,k)=>k!==i&&k!==i+1);
function fail(m){process.stderr.write(m+'\n');process.exit(2);}
function rpc(req){return new Promise((res,rej)=>{const c=connect(sock);let b='';c.setEncoding('utf8');
  c.on('connect',()=>c.write(JSON.stringify({...req,id:1})+'\n'));c.on('data',(d)=>{b+=d;const n=b.indexOf('\n');if(n>=0){c.end();try{res(JSON.parse(b.slice(0,n)));}catch(e){rej(e);}}});c.on('error',rej);});}
const [cmd,...args]=rest;
let r;
if(cmd==='health')r=await rpc({op:'webhook_health'});
else if(cmd==='unknown')r=await rpc({op:'webhook_unknown'});
else if(cmd==='resolve')r=await rpc({op:'webhook_resolve',attempt_id:args[0],resolution:args[1]});
else if(cmd==='verify-screen'){const sha=createHash('sha256').update(readFileSync(args[0])).digest('hex');r={screen_sha256:sha,...(await rpc({op:'owner_compare',domain:'screensha',raw:sha,mac:String(args[1]??'')}))};}
else if(cmd==='actuate-pending'){const p=await rpc({op:'actuate_pending'});r={ok:true,cards:p.cards??[],attempts:p.attempts??[],warnings:p.warnings??[]};}
else fail('commands: health | unknown | resolve <attempt_id> delivered|not_delivered | verify-screen <file> <screen_k> | actuate-pending');
process.stdout.write(JSON.stringify(r)+'\n');process.exit(r&&r.ok?0:1);
