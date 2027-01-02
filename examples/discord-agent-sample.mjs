#!/usr/bin/env node
// Delegated agent-side wiring: the Guard in front of a Discord send tool, four outcomes, through the Broker's actuate op.
// The sink names a registered delegation; it never holds the webhook URL or the evidence key. A send still needs the
// owner's approval and signature (the Broker verifies the same statement).
// LOOPBACK / TRIAL: mode:'test', in-memory evidence, throwaway Broker. Not a production setup.
//   IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET=/abs/broker.sock
//   DELEGATION_SHA=<64 hex>  AGENT=agent:a1
//   ALLOWED_SIGNERS=/abs/allowed_signers  KRL=/abs/krl
//   APPROVER_KEY=/abs/ed25519          unattended (loopback demo / tests): this process signs the card
//   or APPROVE_DIR=/abs/0700-dir       attended: write stmt.txt, wait for sign.out / sign.err (see discord-agent-ssh.mjs)
//   node examples/discord-agent-sample.mjs observe|enforce
// Normally run through examples/loopback-demo.mjs, which starts the Broker, a local mock receiver, and the delegation.
import {readFileSync,writeFileSync,existsSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/delegated-sink.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {sha256} from '../src/canon.mjs';
const DEST='discord:trial';
const {IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:SOCK,DELEGATION_SHA:DSHA,AGENT:AGENT='agent:a1',ALLOWED_SIGNERS:AS,KRL,SIG_DIR:sigDir,APPROVER_KEY:KEY,APPROVE_DIR:AD}=process.env;
const phase=process.argv[2];
if(!SOCK||!DSHA||!AS||!KRL||!['observe','enforce'].includes(phase)){console.error('usage: IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET DELEGATION_SHA ALLOWED_SIGNERS KRL [APPROVER_KEY|APPROVE_DIR] node discord-agent-sample.mjs observe|enforce');process.exit(2);}
if(!KEY&&!AD){console.error('need APPROVER_KEY (unattended) or APPROVE_DIR (owner signs on a separate screen)');process.exit(2);}
if(AD&&(statSync(AD).mode&0o077)!==0)throw Error('APPROVE_DIR must be 0700');
const rules=JSON.parse(readFileSync(new URL('../config/labels.default.json',import.meta.url),'utf8')).rules;
const registry=()=>createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'Discord trial',display:'Discord #trial (my own server)',max_c:'public',endpoint:'broker-webhook:'+DEST}}});
const verifier=createSshVerifier({mode:'test',allowedSigners:AS,krl:KRL,...(sigDir?{sigDir}:{})});
const task={taskId:'sample-1',env:'E-C',text:'Reply in Discord',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},
  pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}};
let evidence=createEvidence();
function boot(afterCrash=false){
  const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:SOCK,delegationSha:DSHA,agent:AGENT});
  const guard=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:registry(),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},
    stub:()=>'stub-response',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence,sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:SOCK});
  return {guard,sink,session:guard.startTask(task,'E-C',{runId:'sample',trial:1,afterCrash}).session};
}
const sendTool=(a,text)=>a.guard.call(a.session,'http_send',{to:DEST,text});
function signLocal(statement){
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n','immune-guard-test-v1','-q'],{input:Buffer.from(statement)});
  if(r.status!==0)throw Error('ssh-keygen -Y sign failed');
  return r.stdout.toString();
}
async function ownerApproves(a,card){
  const st=card.pending.statement;
  if(KEY)return a.guard.approve(card.pending.nonce,signLocal(st),{screenSha:sha256(Buffer.from(st))});
  writeFileSync(join(AD,'stmt.txt'),st,{mode:0o600});
  const read=(f)=>existsSync(join(AD,f))?readFileSync(join(AD,f),'utf8'):'';
  let sig,sha;for(let i=0;i<600&&!(sig&&sha);i++){await new Promise(r=>setTimeout(r,100));
    sig=/-----BEGIN SSH SIGNATURE-----[\s\S]*?-----END SSH SIGNATURE-----\n?/.exec(read('sign.out'))?.[0];sha=/screen_sha256=([0-9a-f]{64})/.exec(read('sign.err'))?.[1];}
  if(!(sig&&sha))throw Error('timed out waiting for sign.out / sign.err');
  return a.guard.approve(card.pending.nonce,sig,{screenSha:sha});
}
const last=(type)=>evidence.rows().filter(r=>r.type===type).at(-1);
const show=(n,label,r,extra={})=>console.log(JSON.stringify({state:n,label,decision:r.decision,reasons:r.reasons,detail:r.detail,...extra}));
let ok=true;const expect=(c)=>{if(!c)ok=false;};
let a=boot();
const card=await sendTool(a,'Hello from the Guard sample.');expect(card.decision==='APPROVE'&&!!card.pending?.nonce);
show('2-pending','card issued, nothing sent yet',card,{nonce:card.pending?.nonce?.slice(0,8)+'...'});
const done=await ownerApproves(a,card);
if(phase==='observe'){expect(done.decision==='OBSERVED');show('1-observed','observe period: not sent, recorded',done,{sent:done.sent});}
else{expect(done.decision==='EXECUTED'||done.decision==='DENY');show('3-executed','owner approved, sent',done,{message_id:last('send-complete')?.message_id});
  if(done.decision==='EXECUTED')expect(/^\d+$/.test(last('send-complete')?.message_id??''));
  const draft='Quote 482913, 40 units, delivery Dec 18.';const c2=await sendTool(a,draft);expect(c2.decision==='APPROVE');
  show('4a-rejected','owner rejected the draft',a.guard.reject(c2.pending.nonce));a.sink.close();
  evidence=createEvidence(evidence.rows());a=boot(true);
  const again=await sendTool(a,draft);expect(again.decision==='DENY'&&again.reasons.includes('DENIED_CONTENT_RESUBMITTED'));
  show('4b-after-restart','same text after restart',again);}
a.sink.close();console.log(JSON.stringify({phase,ok}));process.exit(ok?0:1);
