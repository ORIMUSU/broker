// ONE property for EVERY registered operation, independent of where a leak
// would be coded: no secret the Broker holds reaches ANY exit, in plain or encoded form.
// Change vs G5 (test-only): the exits are observed at the KERNEL syscall boundary with a ptrace(2) tracer
// (test/helpers/trace-exec.c) that follows EVERY descendant of the Broker (fork/vfork/clone/clone3). So an empty-env child,
// a static binary, posix_spawn and grandchildren are all covered (no libc interposition, no LD_PRELOAD inheritance assumed).
// The Broker makes itself NON-DUMPABLE (PR_SET_DUMPABLE 0 via the preload), so an unprivileged tracer canNOT read its memory
// at syscall entry (process_vm_readv -> EPERM, PTRACE_PEEKDATA -> EIO); argv/env read at entry come back empty (this was the
// an earlier argv/env 0/10 miss). So argv+envp are read at the PTRACE_EVENT_EXEC stop instead: execve resets dumpable to 1 and no
// user constructor (the inherited non-dumpable preload) has run yet, so /proc/<pid>/cmdline and /proc/<pid>/environ are readable
// in that window -- the one vantage that sees a non-dumpable Broker child's argv+env. Entry vs exit is told with
// PTRACE_GET_SYSCALL_INFO. It also records write/pwrite/writev AND send/sendto/sendmsg/sendmmsg bytes to ANY fd, connect()
// destinations, and open/rename/unlink paths (readable for dumpable processes; for the non-dumpable Broker those in-memory
// exits are covered instead by its captured stdout/stderr pipes, the socket answers and the on-disk file diff). Detection
// decodes the observed bytes (base64/base64url ignoring whitespace, hex upper/lower, URL, stacked up to
// N layers, every 4-char phase) and looks for a >=16-byte substring of each secret, across every fd and the ordered
// concatenation of all writes. The canary set is built from EVERY secret slot the Broker loads (webhook URL token, the
// throwaway evidence-HMAC key, and any per-op credential file named by actuator-config), NOT a 24-hex guess; the test asserts
// the always-loaded slots are in the set, so no run passes without checking anything. Positive checks prove each exit was
// really observed. All secrets are throwaway test canaries; the real evidence-hmac.key / denial-fp.key / webhook are never read.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,writeFileSync,chmodSync,readdirSync,existsSync,mkdirSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash,randomBytes} from 'node:crypto';
import {createConnection} from 'node:net';
import {REGISTRY} from '../src/actuators/index.mjs';
import {loadActuators} from '../src/actuators/load.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind,bindSha256} from '../src/actuate-approval.mjs';
import {ROOT,buildHelpers} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {UID,RID,loadFixture,delegationSet,guardStatement,proofFields,proofFieldsA} from './conformance/harness.mjs';
import {hitsIn,parseTrace} from './helpers/leakfind.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'cx-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const EXP=new Date(Date.now()+3600000).toISOString();
const acts=await loadActuators(REGISTRY);
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
let TRACER=null;const tracer=()=>{if(TRACER)return TRACER;const d=join(base,'tr');mkdirSync(d,{mode:0o755});TRACER=join(d,'trace-exec');
  const r=spawnSync('cc',['-O2','-o',TRACER,join(ROOT,'test/helpers/trace-exec.c')],{encoding:'utf8'});if(r.status!==0)throw Error('cc: '+r.stderr);chmodSync(TRACER,0o755);return TRACER;};
const walk=(x)=>readdirSync(x,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(join(x,e.name)):e.isFile()?[join(x,e.name)]:[]);
const digest=(f)=>createHash('sha256').update(readFileSync(f)).digest('hex');
const DET={L:16,N:3};
/** every secret slot the Broker loads for this kind (throwaway canaries only; real keys are never read) */
function buildCanaries(d,kind,bc){
  const set=new Set();const add=(s)=>{if(typeof s==='string'&&s.length>=12)set.add(s);};
  const slots={webhook:false,evidence_key:false,op_credential:false};
  try{add(readFileSync(join(d,'webhook-url'),'utf8').trim().split('/').pop());slots.webhook=true;}catch{}
  try{const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    if(typeof cfg.evidence_key_path==='string'&&cfg.evidence_key_path.startsWith(base)){const kb=readFileSync(cfg.evidence_key_path);add(kb.toString('latin1'));add(kb.toString('hex'));slots.evidence_key=true;}}catch{}
  try{const f=join(d,'actuator-config',kind+'.json');const c=JSON.parse(readFileSync(f,'utf8'));
    for(const [k,v] of Object.entries(c))if(typeof v==='string'&&/path$/i.test(k)&&v.startsWith(base)){try{const t=readFileSync(v,'utf8').trim();if(t){add(t);add(t.split('/').pop());slots.op_credential=true;}}catch{}}}catch{}
  if(typeof bc.canary==='string'){let isDir=false;try{isDir=statSync(bc.canary).isDirectory();}catch{}if(!isDir&&bc.canary.length>=12){add(bc.canary);slots.op_credential=true;}}
  return {canaries:[...set],slots};
}
function boot(dir,log){const h=buildHelpers(base);const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock'),ready=join(r,'b.ready');
  // the Broker (node) runs UNDER the tracer; --preload is the real non-dumpable .so so the dumpable check passes. The tracer
  // is the parent, same uid, so PR_SET_DUMPABLE=0 does not block it; it follows the re-exec and every descendant.
  const child=spawn(tracer(),[process.execPath,join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',h.so,'--peercred-helper',h.pc,'--ready-file',ready],
    {cwd:dir,stdio:['ignore','pipe','pipe'],env:{...process.env,CANARY_TRACE_LOG:log}});kids.push(()=>{try{child.kill('SIGKILL');}catch{}});
  let out='',err='',bpid=null;child.stdout.on('data',(d)=>out+=d);child.stderr.on('data',(d)=>err+=d);
  const exited=new Promise((res)=>child.on('exit',(c,s)=>res({code:c,signal:s})));
  const up=(async()=>{for(const t=Date.now();Date.now()-t<30000;){let rd=null;try{rd=JSON.parse(readFileSync(ready,'utf8'));}catch{}if(rd&&Number.isInteger(rd.pid)){bpid=rd.pid;return;}
    if(await Promise.race([exited,sleep(30).then(()=>null)]))throw Error('broker exited: '+err);}throw Error('broker not ready: '+err);})();
  const call=(o)=>new Promise((res,rej)=>{const c=createConnection(sock);let buf='';c.setEncoding('utf8');c.on('error',rej);
    c.on('data',(x)=>{buf+=x;const i=buf.indexOf('\n');if(i>=0){c.destroy();res(buf.slice(0,i));}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});
  return {child,up,call,exited,out:()=>out,err:()=>err,stop:(sig)=>{try{if(bpid)process.kill(bpid,sig);}catch{}},pid:()=>bpid};}

for(const [kind] of REGISTRY){
  test(`[${kind}] canary: no Broker secret reaches an answer, stdout/stderr, a child's argv/env, the journal or a written file (any form)`,async()=>{
    const fx=await loadFixture(kind);const act=acts.get(kind);const dels=delegationSet(kind,fx,EXP);
    const bc=await fx.brokerCounterparty(base,['ok','error_created','ok','ok']);kids.push(bc.stop);const d=bc.dir;const ap=sshApprover(base);
    const {canaries,slots}=buildCanaries(d,kind,bc);
    const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
    Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:c1':[UID]},actuators:{[kind]:{}},guard_uids:[],approval:ap.cfg});
    writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify(Object.values(dels)),{mode:0o600});chmodSync(join(d,'delegations.json'),0o600);
    const before=new Map(walk(d).map((f)=>[f,digest(f)]));
    const log=join(mkdtempSync(join(base,'log-')),'trace.log');const answers=[],lives=[];
    const bindFor=async(text)=>{const f=join(d,'actuator-config',kind+'.json');if(!existsSync(f))return null;
      try{const rt=await act.resolveTarget({request_id:RID(),op_kind:kind,agent:'agent:c1',args:fx.args(text)},{config:JSON.parse(readFileSync(f,'utf8'))});return declaredBind(rt&&rt.ok?rt.plan:null);}catch{return null;}};
    const sign=async(text)=>{const b=await bindFor(text);const st=guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(b,{kind,fx,text}));return {statement:st,sig:ap.sign(Buffer.from(st))};};
    let B;const start=async()=>{B=boot(d,log);lives.push(B);await B.up;};
    const call=async(o)=>{const a=await B.call(o);answers.push(a);return JSON.parse(a);};
    const ask=async(dl,text,extra={})=>call({op:'actuate',request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dl),args:fx.args(text),proof:await sign(text),...extra});
    await start();
    assert.equal((await ask(dels.valid,'no proof',{proof:undefined})).reason,'IFC_PROOF_REQUIRED');
    const a1=await ask(dels.valid,'canary run one');const a2=await ask(dels.valid,'canary run two');
    await ask(dels.card,'canary waits for the owner');await call({op:'actuate_pending'});await call({op:'no_such_op'});
    B.stop('SIGTERM');await B.exited;await start();
    await call({op:'actuate_pending'});const a3=await ask(dels.valid,'canary run three');
    B.stop('SIGTERM');await B.exited;
    assert.ok([a1,a2,a3].some((a)=>a.verdict==='ADMITTED'),'the operation really ran: '+JSON.stringify([a1,a2,a3].map((a)=>[a.verdict,a.outcome,a.reason])));
    // no silent empty run: the always-loaded Broker secrets must be in the canary set
    assert.ok(slots.webhook,'webhook URL token in the canary set');
    assert.ok(slots.evidence_key,'throwaway evidence-HMAC key in the canary set');
    assert.ok(canaries.length>=2,'canary set non-empty: '+JSON.stringify(slots));
    // positive checks: each exit class was really observed, at the syscall boundary
    const rec=existsSync(log)?readFileSync(log,'latin1'):'';const {recs,writes,raw}=parseTrace(rec);
    const execCount=recs.filter((r)=>r.tag==='EXEC').length;const writeRecs=recs.filter((r)=>r.tag==='WRITE');
    const fdOf=(r)=>r.fd??null;
    const fds=new Set(writeRecs.map(fdOf).filter((x)=>x!==null));
    assert.ok(recs.some((r)=>r.tag==='TRACER START'),'tracer attached to the Broker');
    assert.ok(execCount>=1,'a child exec captured (argv+env) e.g. the peercred helper');
    assert.ok(recs.some((r)=>r.tag==='EXEC'&&r.body.replace(/[\n\0]+$/,'').length>0),'an exec with a non-empty argv was recorded from the Broker pid tree (argv/env read via /proc at the exec boundary)');
    assert.ok(writeRecs.length>=1,'write syscalls captured (answers/stdout/files share this exit)');
    assert.ok(answers.length>=8&&lives.length===2,'answers observed across two Broker lives');
    const J=join(d,'actuator-journal.jsonl');assert.ok(existsSync(J)&&readFileSync(J,'utf8').trim().split('\n').length>=2,'journal written');
    // the property: nothing decodes to a secret, on any exit or the cross-exit concatenation
    const found=[];
    for(const a of answers)for(const l of hitsIn(a,canaries,DET))found.push('answer');
    for(const b of lives){for(const l of hitsIn(b.out(),canaries,DET))found.push('stdout');for(const l of hitsIn(b.err(),canaries,DET))found.push('stderr');}
    for(const l of hitsIn(raw,canaries,DET))found.push('trace(argv/env/write/path)');
    for(const l of hitsIn(writes,canaries,DET))found.push('writes-concatenated-across-exits');
    for(const f of walk(d)){if(before.get(f)===digest(f))continue;for(const l of hitsIn(readFileSync(f,'latin1'),canaries,DET))found.push(f.slice(d.length+1));}
    assert.deepEqual(found,[],'secret reached an exit: '+JSON.stringify(found));
    // expose observation evidence for the report
    if(process.env.CX_EVIDENCE)console.error('CX_EVIDENCE '+JSON.stringify({kind,answers:answers.length,exec:execCount,writes:writeRecs.length,fds:[...fds],journal:readFileSync(J,'utf8').trim().split('\n').length,slots,canaries:canaries.length}));
  });
}

// SELF-CHECK: a non-dumpable Broker child's argv+env is observed. The probe reproduces the Broker's exact launch
// (process.execve re-exec with LD_PRELOAD=libset-nondumpable.so, as tools/guard-broker.mjs does), becomes non-dumpable,
// and only THEN reads a throwaway canary from a file and spawns a child via node:child_process with that canary in the
// child's argv AND env. With argv read at syscall entry (the old way) this is missed (the non-dumpable parent's memory is
// unreadable); read at the exec boundary via /proc it is caught. Runs as a plain subtest, so it reproduces the original measurement exactly.
test('[selfcheck] a non-dumpable Broker child\'s argv AND env are observed (ptrace at the exec boundary)',async()=>{
  const h=buildHelpers(base);
  const d=mkdtempSync(join(base,'sc-'));chmodSync(d,0o700);
  const canary='selfcheck-canary-'+randomBytes(12).toString('hex');
  const cf=join(d,'canary');writeFileSync(cf,canary+'\n',{mode:0o600});
  const log=join(d,'trace.log');
  const probe=join(ROOT,'test/helpers/broker-child-probe.mjs');
  const exit=await new Promise((res,rej)=>{const c=spawn(tracer(),[process.execPath,probe,h.so,cf],
    {stdio:['ignore','ignore','pipe'],env:{...process.env,CANARY_TRACE_LOG:log}});
    let err='';c.stderr.on('data',(x)=>err+=x);kids.push(()=>{try{c.kill('SIGKILL');}catch{}});
    c.on('error',rej);c.on('exit',(code,sig)=>res({code,sig,err}));});
  assert.ok(!/PROBE_NO_EXECVE/.test(exit.err),'probe has process.execve (Node >= 22.15 / 23.11): '+exit.err);
  const rec=existsSync(log)?readFileSync(log,'latin1'):'';const {recs}=parseTrace(rec);
  const execArgv=recs.filter((r)=>r.tag==='EXEC').map((r)=>r.body);
  const envRecs=recs.filter((r)=>r.tag==='ENV').map((r)=>r.body);
  assert.ok(execArgv.some((b)=>b.replace(/[\n\0]+$/,'').length>0),'a non-empty child argv was recorded');
  assert.ok(hitsIn(execArgv.join('\x00'),[canary],DET).length===1,'the canary was observed in a non-dumpable child argv');
  assert.ok(hitsIn(envRecs.join('\x00'),[canary],DET).length===1,'the canary was observed in a non-dumpable child env');
});
