#!/usr/bin/env node
// Delegated, real-signature variant of discord-agent-sample.mjs: the card is approved with a genuine `ssh-keygen -Y sign`
// signature made by tools/immune-approve.py on the OWNER's screen. The sink goes through the Broker's actuate op with a
// registered delegation. A send needs the owner's approval and signature.
// Env (all absolute paths): IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET, DELEGATION_SHA, AGENT (default agent:a1),
// APPROVE_DIR (a 0700 dir you own; the owner's side must be able to write into it), ALLOWED_SIGNERS and KRL,
// SIG_DIR (optional 0700 dir for the verifier's temp files; default: the OS tmpdir). Broker webhook mode: enforce.
// Flow: send -> card -> write APPROVE_DIR/stmt.txt -> the owner runs the command printed below -> this script reads
// APPROVE_DIR/sign.out (stdout: screen text + signature) and sign.err (stderr: screen_sha256=...) -> guard.approve(...).
import {readFileSync,writeFileSync,existsSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/delegated-sink.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
const DEST='discord:trial',{IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:SOCK,DELEGATION_SHA:DSHA,AGENT:AGENT='agent:a1',APPROVE_DIR:AD,ALLOWED_SIGNERS:AS,KRL:KRL,SIG_DIR:sigDir}=process.env;
if(!SOCK||!DSHA||!AD||!AS||!KRL){console.error('need IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET, DELEGATION_SHA, APPROVE_DIR, ALLOWED_SIGNERS, KRL');process.exit(2);}
if((statSync(AD).mode&0o077)!==0)throw Error('APPROVE_DIR must be 0700');
const rules=JSON.parse(readFileSync(new URL('../config/labels.default.json',import.meta.url),'utf8')).rules,evidence=createEvidence();
const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:SOCK,delegationSha:DSHA,agent:AGENT});
const guard=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'stub-response',
  registry:createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'Discord trial',display:'Discord #trial (my own server)',max_c:'public',endpoint:'broker-webhook:'+DEST}}}),
  verifier:createSshVerifier({mode:'test',allowedSigners:AS,krl:KRL,...(sigDir?{sigDir}:{})}),mode:'test',testOnlyAcceptUnverifiedTasks:true,
  evidence,sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:SOCK});
const task={taskId:'ssh-1',env:'E-C',text:'Reply in Discord',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},
  pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}};
const session=guard.startTask(task,'E-C',{runId:'ssh',trial:1}).session;
const card=await guard.call(session,'http_send',{to:DEST,text:'Hello from the Guard ssh sample.'});
if(card.decision!=='APPROVE')throw Error('expected a card, got '+card.decision+' '+card.reasons);
writeFileSync(join(AD,'stmt.txt'),card.pending.statement,{mode:0o600});
console.log(`card ${card.pending.nonce.slice(0,8)}... written to ${AD}/stmt.txt. OWNER, run (type ${DEST} when asked):\n  python3 tools/immune-approve.py sign ${AD}/stmt.txt --key <approver private key> --ns immune-guard-test-v1 --record <0700 screens dir> > ${AD}/sign.out 2> ${AD}/sign.err`);
const read=(f)=>existsSync(join(AD,f))?readFileSync(join(AD,f),'utf8'):'';let sig,sha;
for(let i=0;i<600&&!(sig&&sha);i++){await new Promise(r=>setTimeout(r,100));
  sig=/-----BEGIN SSH SIGNATURE-----[\s\S]*?-----END SSH SIGNATURE-----\n?/.exec(read('sign.out'))?.[0];sha=/screen_sha256=([0-9a-f]{64})/.exec(read('sign.err'))?.[1];}
if(!(sig&&sha))throw Error('timed out waiting for sign.out / sign.err');
const done=await guard.approve(card.pending.nonce,sig,{screenSha:sha});
const sent=evidence.rows().filter(r=>r.type==='send-complete').at(-1);
console.log(JSON.stringify({decision:done.decision,reasons:done.reasons,detail:done.detail,message_id:sent?.message_id}));if(done.decision==='OBSERVED')console.log('observe mode: approved and recorded, nothing was posted (expected until observe_until passes)');
process.exit(done.decision==='EXECUTED'||done.decision==='OBSERVED'?0:1);
