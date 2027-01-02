// IMMUNE Guard MCP shell: the production host module (guard_wiring.host_module). It builds a production-mode Guard from an
// owner-signed CHARTER, so guard-mcp runs without custom host code and without any test-only option.
//
// The charter is a signed work order in the Guard's own task format (src/tasks.mjs): a directory with MANIFEST.json, MANIFEST.sig
// (ssh-keygen -Y sign, namespace immune-guard-task-v1, by the owner's key) and tasks/<charter_id>.json. Besides the usual task fields
// (task.tools, task.purpose, ...) its "structured" part binds this deployment:
//   charter.profile        "light" | "strict"
//   charter.broker_socket  the Broker socket the Guard must use
//   charter.agent          the Broker agent id
//   charter.delegations    {op_kind: delegation sha256} the Guard may name
//   charter.expires_at     ISO time after which the charter is refused
// host_options (from the root-owned shell config) must name exactly the same values; the signed charter is the authority, the
// config only points at it. Refused, with one code, before any Guard exists: options of the wrong shape (PROD_HOST_OPTIONS_BAD),
// an unreadable / oversized charter (CHARTER_UNREADABLE), a signature that does not verify against the owner's signer profile
// (CHARTER_SIGNATURE_INVALID: unsigned, wrong key, wrong namespace, edited MANIFEST), a task file whose bytes differ from the signed
// MANIFEST (CHARTER_TAMPERED), no such charter id (CHARTER_MISSING), an expired charter (CHARTER_EXPIRED), a binding that differs
// from the options (CHARTER_BINDING_MISMATCH), an exposed tool the charter does not list (CHARTER_TOOL_MISMATCH).
//
// Profiles (an honest statement of the boundary, also returned as {profile, warnings}):
//   light   the agent, the shell and the Broker may run under ONE uid. The owner signature on every card is still required and still
//           checked by the Broker, but a process of that uid can read the Broker's state; this is a convenience boundary, not
//           isolation. A GUARD_WARNING banner says so on stderr.
//   strict  the Broker socket must be owned by another uid than this process (the Broker runs as its own user), so this process
//           cannot read the Broker's key, journal or credentials. Same uid -> PROD_HOST_STRICT_SAME_UID.
// Signer mode (host_options.signer_mode, optional, default "prod"):
//   prod    a production-mode Guard with the owner's root-owned signer profile (signer.deployment_profile); the charter is MANIFEST.sig.
//   local   light profile only: one OS user without root-owned files. The Guard runs in its local signer mode: cards and the charter
//           are checked with ssh-keygen against signer.allowed_signers (the owner key, namespace immune-guard-test-v1, the same files the
//           light Broker checks cards with); the charter signature is MANIFEST.local.sig. The owner signature is still required for every
//           card, but the signer files belong to this uid, so this is a convenience boundary only; a second GUARD_WARNING line says so.
// The MCP client never holds approval authority: the owner signs cards outside the client, with a key the client never sees.
// The Guard's evidence is kept in ctx.evidencePath (src/evidence.mjs openEvidenceFile). Each start sees only its own rows.
import {openSync,fstatSync,readSync,closeSync,lstatSync,constants as FS} from 'node:fs';
import {join,isAbsolute,normalize} from 'node:path';
import {createHash} from 'node:crypto';
export const PROD_HOST_CODES=Object.freeze({OPTIONS:'PROD_HOST_OPTIONS_BAD',UNREADABLE:'CHARTER_UNREADABLE',SIG:'CHARTER_SIGNATURE_INVALID',TAMPERED:'CHARTER_TAMPERED',
  MISSING:'CHARTER_MISSING',EXPIRED:'CHARTER_EXPIRED',BINDING:'CHARTER_BINDING_MISMATCH',TOOLS:'CHARTER_TOOL_MISMATCH',STRICT:'PROD_HOST_STRICT_SAME_UID',
  SOCKET:'PROD_HOST_SOCKET_BAD'});
const C=PROD_HOST_CODES;
const KEYS=['profile','broker_socket','agent','delegations','charter_dir','charter_id','signer','labels'];
const OPTIONAL_KEYS=['signer_mode'];
const SIGNER_KEYS=['allowed_signers','krl','test_signers','deployment_profile','sig_dir'];
const ID_RE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const OP_RE=/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*)+$/;
const AGENT_RE=/^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/;
const HEX64=/^[0-9a-f]{64}$/;
// MCP tool name -> Guard tool name, where they differ (src/mcp/tool-table.mjs)
const GUARD_TOOL=Object.freeze({file_delete:'broker_file_delete'});
/** the Guard tool name a charter lists for an exposed MCP tool (the guardTool of src/mcp/tool-table.mjs) */
export const guardToolOf=(n)=>Object.hasOwn(GUARD_TOOL,n)?GUARD_TOOL[n]:n;
export const LOCAL_SIGNER_WARNING='GUARD_WARNING: signer mode "local": cards and the charter are checked against a signer file owned by this uid (no root-owned signer profile). Fine for a first trial; use profile "strict" before production credentials.';
export const LIGHT_WARNING='GUARD_WARNING: profile "light": the agent, this shell and the Broker may share one uid. Every operation still needs the owner\'s signed card, but an agent with a shell as this same OS user can read the credential files, edit the Guard\'s own files and sign with a passphrase-less local owner key, so credentials are not isolated from it. Use profile "strict" (a separate Broker OS user) before adding production credentials.';
const fail=(c)=>Object.assign(new Error(c),{code:c});
const isPlain=(v)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
const absOk=(p)=>typeof p==='string'&&p.length>0&&p.length<=4096&&!p.includes('\0')&&isAbsolute(p)&&normalize(p)===p&&(p==='/'||!p.endsWith('/'));
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const canonDel=(d)=>JSON.stringify(Object.keys(d).sort().map((k)=>[k,d[k]]));
/** strict shape of host_options -> a frozen copy. Throws PROD_HOST_OPTIONS_BAD. */
export function checkProdHostOptions(o){
  if(!isPlain(o)||Object.keys(o).some((k)=>!KEYS.includes(k)&&!OPTIONAL_KEYS.includes(k)))throw fail(C.OPTIONS);
  if(o.signer_mode!==undefined&&o.signer_mode!=='prod'&&!(o.signer_mode==='local'&&o.profile==='light'))throw fail(C.OPTIONS);   // local: light profile only
  for(const k of KEYS)if(!Object.hasOwn(o,k))throw fail(C.OPTIONS);
  if(o.profile!=='light'&&o.profile!=='strict')throw fail(C.OPTIONS);
  if(!absOk(o.broker_socket)||!absOk(o.charter_dir)||!absOk(o.labels))throw fail(C.OPTIONS);
  if(typeof o.agent!=='string'||!AGENT_RE.test(o.agent)||typeof o.charter_id!=='string'||!ID_RE.test(o.charter_id))throw fail(C.OPTIONS);
  if(!isPlain(o.delegations)||Object.keys(o.delegations).length>32||Object.entries(o.delegations).some(([k,v])=>!OP_RE.test(k)||typeof v!=='string'||!HEX64.test(v)))throw fail(C.OPTIONS);
  const s=o.signer;if(!isPlain(s)||Object.keys(s).some((k)=>!SIGNER_KEYS.includes(k)))throw fail(C.OPTIONS);
  for(const k of o.signer_mode==='local'?['allowed_signers','krl','sig_dir']:['allowed_signers','krl','deployment_profile','sig_dir'])if(!absOk(s[k]))throw fail(C.OPTIONS);
  if(s.deployment_profile!==undefined&&!absOk(s.deployment_profile))throw fail(C.OPTIONS);
  if(s.test_signers!==undefined&&!absOk(s.test_signers))throw fail(C.OPTIONS);
  return Object.freeze({...o,delegations:Object.freeze({...o.delegations}),signer:Object.freeze({...s})});
}
function readSmall(p,max){
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{throw fail(C.UNREADABLE);}
  try{const st=fstatSync(fd);if(!st.isFile()||st.size>max)throw fail(C.UNREADABLE);const b=Buffer.alloc(st.size);let n=0;
    while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}if(n!==st.size)throw fail(C.UNREADABLE);return b;}
  catch(e){throw e&&e.code?e:fail(C.UNREADABLE);}finally{try{closeSync(fd);}catch{}}
}
/**
 * Load and check the charter (no Guard is created). -> {rec, charter:{profile,broker_socket,agent,delegations,expires_at}, tools}
 * @param {{options:object, verifier:Function, tasks:{loadTasks:Function,isVerifiedTask:Function}, expose?:string[], now?:number}} a
 */
export async function loadCharter({options,verifier,tasks,expose=[],now=Date.now()}){
  const o=checkProdHostOptions(options);
  const local=o.signer_mode==='local';
  const dir=o.charter_dir;const man=readSmall(join(dir,'MANIFEST.json'),256*1024);
  let sig;try{sig=readSmall(join(dir,local?'MANIFEST.local.sig':'MANIFEST.sig'),16*1024).toString('utf8');}catch{throw fail(C.SIG);}
  let parsed;try{parsed=JSON.parse(man.toString('utf8'));}catch{throw fail(C.UNREADABLE);}
  const path='tasks/'+o.charter_id+'.json';
  if(!parsed||!Array.isArray(parsed.files)||!parsed.files.some((f)=>f&&f.path===path))throw fail(C.MISSING);
  // loadTasks reads every listed task file; one that is missing is a tampered charter, not a crash
  let r;try{r=await tasks.loadTasks({root:dir,manifestBytes:man,signature:sig,verifier,mode:local?'test':'prod'});}catch(e){throw fail(e&&e.code==='ENOENT'?C.TAMPERED:e&&/^[A-Z][A-Z0-9_]{0,63}$/.test(e.code??'')?e.code:C.UNREADABLE);}
  if(r.signatureValid!==true)throw fail(C.SIG);
  if((r.problems??[]).some((p)=>p.path===path&&p.code==='TASK_HASH_MISMATCH'))throw fail(C.TAMPERED);
  const rec=[...r.tasks.values()].find((t)=>t&&t.sha&&tasks.isVerifiedTask(t)&&r.tasks.get(t.taskId)===t&&t.taskId===o.charter_id);
  if(!rec)throw fail(C.MISSING);
  // the bytes the signed MANIFEST covers are the bytes the binding is read from (read again: the record keeps no structured part)
  const bytes=readSmall(join(dir,path),256*1024);if(sha(bytes)!==rec.sha)throw fail(C.TAMPERED);
  let st;try{st=JSON.parse(bytes.toString('utf8')).structured;}catch{throw fail(C.TAMPERED);}
  if(!isPlain(st))throw fail(C.BINDING);
  const ch={profile:st['charter.profile'],broker_socket:st['charter.broker_socket'],agent:st['charter.agent'],delegations:st['charter.delegations'],expires_at:st['charter.expires_at']};
  const exp=typeof ch.expires_at==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(ch.expires_at)?Date.parse(ch.expires_at):NaN;
  if(!Number.isFinite(exp))throw fail(C.BINDING);
  if(now>=exp)throw fail(C.EXPIRED);
  if(ch.profile!==o.profile||ch.broker_socket!==o.broker_socket||ch.agent!==o.agent||!isPlain(ch.delegations)||canonDel(ch.delegations)!==canonDel(o.delegations))throw fail(C.BINDING);
  const tools=new Set(rec.pins&&Array.isArray(rec.pins.tools)?rec.pins.tools:[]);
  if(!Array.isArray(expose))throw fail(C.TOOLS);
  for(const n of expose){if(typeof n!=='string'||!tools.has(guardToolOf(n)))throw fail(C.TOOLS);}
  return {rec,charter:Object.freeze(ch),tools:[...tools],options:o};
}
/** the boundary check of a profile: {warnings} or throws PROD_HOST_STRICT_SAME_UID / PROD_HOST_SOCKET_BAD */
export function checkProfile(o,{uid=process.getuid()}={}){
  let st;try{st=lstatSync(o.broker_socket);}catch{throw fail(C.SOCKET);}
  if(!st.isSocket())throw fail(C.SOCKET);
  if(o.profile==='strict'){if(st.uid===uid)throw fail(C.STRICT);return {warnings:[]};}
  return {warnings:[LIGHT_WARNING]};
}
/** guard_wiring host module entry: ctx = {s4:{guard, load(name)}, options, expose, evidencePath} -> {guard, sessionId, close, profile, warnings, charter, evidenceStore} */
export async function createShellGuard(ctx){
  const o=checkProdHostOptions(ctx&&ctx.options);
  const [tasks,ssh,ev,pl,rg,ds]=await Promise.all(['tasks.mjs','sshsig.mjs','evidence.mjs','placement.mjs','registry.mjs','delegated-sink.mjs'].map((n)=>ctx.s4.load(n)));
  const s=o.signer;const local=o.signer_mode==='local';
  let verifier;
  try{verifier=local?ssh.createSshVerifier({mode:'test',allowedSigners:s.allowed_signers,krl:s.krl,sigDir:s.sig_dir})
    :ssh.createSshVerifier({mode:'prod',allowedSigners:s.allowed_signers,krl:s.krl,...(s.test_signers?{testSigners:s.test_signers}:{}),deploymentProfile:s.deployment_profile,sigDir:s.sig_dir});}
  catch(e){throw local?fail(C.OPTIONS):e;}
  const {rec,charter}=await loadCharter({options:o,verifier,tasks,expose:ctx.expose??[]});
  const {warnings:pw}=checkProfile(o);const warnings=local?[...pw,LOCAL_SIGNER_WARNING]:pw;
  for(const w of warnings)try{process.stderr.write(w+'\n');}catch{}
  let rules;try{rules=JSON.parse(readSmall(o.labels,256*1024).toString('utf8')).rules;}catch{throw fail(C.OPTIONS);}
  if(!absOk(ctx.evidencePath))throw fail('STARTUP_EVIDENCE_BAD');
  if(typeof ev.openEvidenceFile!=='function')throw fail('STARTUP_EVIDENCE_BAD');
  const sink=ds.createActuatorSink({brokerSocket:o.broker_socket,agent:o.agent,delegations:{...o.delegations}});
  let store;try{store=ev.openEvidenceFile(ctx.evidencePath);}catch(e){try{sink.close();}catch{}throw fail(/^STARTUP_EVIDENCE_/.test(e?.code??'')?e.code:'STARTUP_EVIDENCE_BAD');}
  const evidence={append:(t,f)=>store.append(t,f),rows:()=>store.rows(),verify:()=>store.verify(),head:()=>store.head()};
  let g;
  try{g=ctx.s4.guard.createGuard({files:{get:()=>null,keys:()=>[]},placement:pl.createPlacement(rules),registry:rg.createRegistry({recipients:{}}),
    provider:{id:'none',maxC:'public',origin:['public']},stub:()=>'',verifier,mode:local?'test':'prod',evidence,requireApprovalScreen:true,
    evidenceBrokerSocket:o.broker_socket,actuatorSink:sink,...(ctx.extraTools?{extraTools:ctx.extraTools}:{})});}
  catch(e){store.close();try{sink.close();}catch{}throw e;}
  let sid;try{sid=g.startTask(rec,rec.env,{runId:'charter-'+o.charter_id,trial:1}).session;}catch(e){store.close();try{sink.close();}catch{}throw e;}
  return {guard:g,sessionId:sid,close:()=>{store.close();try{sink.close();}catch{}},evidenceStore:store,profile:o.profile,warnings,charter};
}
