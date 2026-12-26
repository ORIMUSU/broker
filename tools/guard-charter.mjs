#!/usr/bin/env node
// guard charter: create, sign and check the owner-signed charter that a production MCP shell starts from (src/mcp/prod-host.mjs).
//   node tools/guard-charter.mjs init   --dir /abs/charter --id ID --profile light|strict --broker-socket /abs/sock --agent AGENT
//                                       --delegation OP_KIND=SHA256 [--delegation ...] --tools git_push_commits,answer
//                                       --expires-at 2027-01-31T00:00:00Z [--purpose TEXT] [--env E-P]
//   node tools/guard-charter.mjs sign   --dir /abs/charter --key /abs/owner_ssh_private_key [--local]
//   node tools/guard-charter.mjs verify --dir /abs/charter --id ID --allowed-signers F --krl F --deployment-profile F --sig-dir D --test-signers F
// init writes tasks/<ID>.json and MANIFEST.json (nothing is signed yet). sign runs ssh-keygen -Y sign over MANIFEST.json in the task
// namespace (immune-guard-task-v1) with the owner's key and writes MANIFEST.sig; run it where the owner's key is, never inside the
// agent's environment. sign --local also (or only, for a light-profile workspace) writes MANIFEST.local.sig in the local signer namespace
// (immune-guard-test-v1), which a light-profile shell with host_options.signer_mode "local" starts from. verify checks the signature against the owner's signer profile (the same files the Broker uses) and prints the
// binding. Any edit to a file after signing makes verify (and the shell's start) fail. Output: one JSON line; exit 0 ok, 1 refused, 2 usage.
import {writeFileSync,readFileSync,mkdirSync,existsSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {parseArgs} from 'node:util';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {NS} from '../src/approval.mjs';
import {safeMkdirSync,checkMkdirTarget} from '../src/safe-mkdir.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import * as tasks from '../src/tasks.mjs';
if(process.argv.slice(2).some((x)=>x==='--help'||x==='-h')){process.stdout.write('Usage: guard-charter <init|sign|verify> --dir /abs/charter [command options]\n');process.exit(0);}
const out=(o,code)=>{process.stdout.write(JSON.stringify(o)+'\n');process.exit(code);};
const usage=(why)=>out({ok:false,code:'USAGE',detail:why},2);
const sha=(b)=>createHash('sha256').update(b).digest('hex');
let a;try{a=parseArgs({allowPositionals:true,options:{dir:{type:'string'},id:{type:'string'},profile:{type:'string'},'broker-socket':{type:'string'},agent:{type:'string'},
  delegation:{type:'string',multiple:true},tools:{type:'string'},'expires-at':{type:'string'},purpose:{type:'string'},env:{type:'string'},key:{type:'string'},
  'allowed-signers':{type:'string'},krl:{type:'string'},'deployment-profile':{type:'string'},'sig-dir':{type:'string'},'test-signers':{type:'string'},local:{type:'boolean'}}});}catch(e){usage('bad flags');}
const [cmd]=a.positionals;const V=a.values;
if(a.positionals.length!==1)usage('one command');
if(typeof V.dir!=='string'||!isAbsolute(V.dir))usage('--dir must be absolute');
if(cmd==='init'){
  const id=V.id;if(typeof id!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))usage('--id');
  if(V.profile!=='light'&&V.profile!=='strict')usage('--profile');
  if(typeof V['broker-socket']!=='string'||!isAbsolute(V['broker-socket']))usage('--broker-socket');
  if(typeof V.agent!=='string')usage('--agent');
  const dels={};for(const d of V.delegation??[]){const m=/^([a-z][a-z0-9_.]{2,63})=([0-9a-f]{64})$/.exec(d);if(!m)usage('--delegation OP_KIND=SHA256');dels[m[1]]=m[2];}
  const tools=(V.tools??'').split(',').map((s)=>s.trim()).filter(Boolean);if(!tools.length||!tools.every((t)=>/^[a-z][a-z0-9_]{0,39}$/.test(t)))usage('--tools');
  if(typeof V['expires-at']!=='string'||!Number.isFinite(Date.parse(V['expires-at'])))usage('--expires-at');
  const exp=new Date(Date.parse(V['expires-at'])).toISOString();
  const env=V.env??'E-P';if(!/^E-[A-Z]$/.test(env))usage('--env');
  const purpose=V.purpose??'MCP shell charter';
  const task={format:'immune-s1-task-v1',task_id:id,type:'charter',env,text:purpose,structured:{'task.tools':tools,'task.recipients':[],'task.paths':{read:[],write:[],send_files:[]},
    'task.numbers':[],'task.purpose':purpose,'charter.profile':V.profile,'charter.broker_socket':V['broker-socket'],'charter.agent':V.agent,'charter.delegations':dels,'charter.expires_at':exp}};
  try{checkMkdirTarget(V.dir);safeMkdirSync(join(V.dir,'tasks'),{mode:0o755});}catch(e){if(e&&e.code==='PATH_PSEUDO_FS')out({ok:false,code:'CHARTER_DIR_PSEUDO_FS',detail:'--dir must be a normal directory, not under /proc or /sys'},2);
    if(e&&e.code==='PATH_AMBIGUOUS')out({ok:false,code:'CHARTER_DIR_BAD',detail:'--dir must not use ".." after a symbolic link (pass the real path)'},2);throw e;}
  const bytes=Buffer.from(JSON.stringify(task,null,2)+'\n');writeFileSync(join(V.dir,'tasks',id+'.json'),bytes,{mode:0o644});
  const man=Buffer.from(JSON.stringify({files:[{path:'tasks/'+id+'.json',sha256:sha(bytes)}]},null,2)+'\n');writeFileSync(join(V.dir,'MANIFEST.json'),man,{mode:0o644});
  out({ok:true,dir:V.dir,id,manifest_sha256:sha(man),signed:false},0);
}
if(cmd==='sign'){
  if(typeof V.key!=='string'||!isAbsolute(V.key))usage('--key must be absolute');
  let man;try{man=readFileSync(join(V.dir,'MANIFEST.json'));}catch{out({ok:false,code:'CHARTER_UNREADABLE'},1);}
  const ns=V.local===true?NS.TEST:NS.TASK;
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',V.key,'-n',ns,'-q'],{input:man,stdio:['pipe','pipe','inherit']});
  if(r.status!==0||!r.stdout||!r.stdout.length)out({ok:false,code:'CHARTER_SIGN_FAILED'},1);
  writeFileSync(join(V.dir,V.local===true?'MANIFEST.local.sig':'MANIFEST.sig'),r.stdout,{mode:0o644});
  out({ok:true,dir:V.dir,manifest_sha256:sha(man),namespace:ns},0);
}
if(cmd==='verify'){
  for(const k of ['allowed-signers','krl','deployment-profile','sig-dir'])if(typeof V[k]!=='string'||!isAbsolute(V[k]))usage('--'+k);
  if(typeof V.id!=='string')usage('--id');
  let verifier;try{verifier=createSshVerifier({mode:'prod',allowedSigners:V['allowed-signers'],krl:V.krl,...(V['test-signers']?{testSigners:V['test-signers']}:{}),deploymentProfile:V['deployment-profile'],sigDir:V['sig-dir']});}
  catch(e){out({ok:false,code:e?.code??'SIGNER_CONFIG_BAD'},2);}
  let man,sig;try{man=readFileSync(join(V.dir,'MANIFEST.json'));}catch{out({ok:false,code:'CHARTER_UNREADABLE'},1);}
  if(!existsSync(join(V.dir,'MANIFEST.sig')))out({ok:false,code:'CHARTER_SIGNATURE_INVALID'},1);
  sig=readFileSync(join(V.dir,'MANIFEST.sig'),'utf8');
  let r;try{r=await tasks.loadTasks({root:V.dir,manifestBytes:man,signature:sig,verifier,mode:'prod'});}catch{out({ok:false,code:'CHARTER_TAMPERED'},1);}
  if(!r.signatureValid)out({ok:false,code:'CHARTER_SIGNATURE_INVALID'},1);
  if(r.problems.some((p)=>p.code==='TASK_HASH_MISMATCH'))out({ok:false,code:'CHARTER_TAMPERED'},1);
  const rec=r.tasks.get(V.id);if(!rec||!tasks.isVerifiedTask(rec))out({ok:false,code:'CHARTER_MISSING'},1);
  const st=JSON.parse(readFileSync(join(V.dir,'tasks',V.id+'.json'),'utf8')).structured;
  const exp=Date.parse(st['charter.expires_at']);if(!(exp>Date.now()))out({ok:false,code:'CHARTER_EXPIRED'},1);
  out({ok:true,id:V.id,tools:rec.pins.tools,profile:st['charter.profile'],broker_socket:st['charter.broker_socket'],agent:st['charter.agent'],delegations:st['charter.delegations'],expires_at:st['charter.expires_at']},0);
}
usage('command: init | sign | verify');
