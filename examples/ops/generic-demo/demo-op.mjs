// Track 2B demo adapter: 'demo.ticket' (a local mock support-ticket operation).
// Lives outside src/ and is registered only through a static C1 manifest (actuator_manifest), with 0-byte edits to Guard core.
// Minimal generic contract: resolveTarget (Normalize) / execute / verify (Reconcile). No network, no credentials.
// Counterparty: an append-only JSONL store (<store_path>), one line {attempt_id, record_ref, ticket_id, priority, note_sha256}.
// Fault injection (test only): test_fault_file holds a JSON array of fault names consumed one per execute():
//   lost_after_commit  -> the record is committed, then the answer is lost (UNKNOWN, record_ref null)
//   lost_before_commit -> nothing is committed and the answer is lost (UNKNOWN, record_ref null)
// unreadable_flag_file present -> verify() reports reachable:false (UNREACHABLE).
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,openSync,writeSync,fsyncSync,closeSync,existsSync,lstatSync,constants as FS} from 'node:fs';
import {isAbsolute,dirname} from 'node:path';

const sha=(s)=>createHash('sha256').update(s).digest('hex');
const ID_RE=/^[A-Za-z0-9_-]{1,64}$/;

export const meta=Object.freeze({
  op_kind:'demo.ticket',
  tool:'demo_ticket',
  exit:'EXIT-SEND-PARTNER',
  control:Object.freeze(['ticket_id']),
  target_kind:'demo_ticket',
  target_ns:Object.freeze(['demoticket:']),
  risk_class:'state_change',
  reversible:false,
  widens_authority:false,
  precondition_mode:'broker_recheck',
  args:Object.freeze(['ticket_id','priority','note']),
  target_from:Object.freeze({arg:'ticket_id',prefix:'demoticket:'}),
  reconcile:Object.freeze({lookup:'attempt_key'}),
  exec_timeout_ms:2500,
});

function conf(ctx){
  const c=ctx&&ctx.config&&typeof ctx.config==='object'?ctx.config:null;
  if(!c||typeof c.store_path!=='string'||!isAbsolute(c.store_path))return null;
  if(!Array.isArray(c.tickets)||!c.tickets.every((t)=>typeof t==='string'))return null;
  return {
    store_path:c.store_path,
    tickets:new Set(c.tickets),
    test_fault_file:typeof c.test_fault_file==='string'&&isAbsolute(c.test_fault_file)?c.test_fault_file:null,
    unreadable_flag_file:typeof c.unreadable_flag_file==='string'&&isAbsolute(c.unreadable_flag_file)?c.unreadable_flag_file:null,
  };
}

function nextFault(c){
  if(!c.test_fault_file)return null;
  try{
    const arr=JSON.parse(readFileSync(c.test_fault_file,'utf8'));
    if(!Array.isArray(arr)||!arr.length)return null;
    const f=arr.shift();
    writeFileSync(c.test_fault_file,JSON.stringify(arr),{mode:0o600});
    return typeof f==='string'?f:null;
  }catch{return null;}
}

function readRecords(p){
  if(!existsSync(dirname(p)))return {ok:false};
  if(!existsSync(p))return {ok:true,records:[]};
  try{
    const st=lstatSync(p);
    if(!st.isFile()||st.isSymbolicLink())return {ok:false};
    const records=[];
    for(const line of readFileSync(p,'utf8').split('\n')){
      if(!line.trim())continue;
      const o=JSON.parse(line);
      if(!o||typeof o!=='object'||Array.isArray(o))return {ok:false};
      records.push(o);
    }
    return {ok:true,records};
  }catch{return {ok:false};}
}

export function resolveTarget(req,ctx){
  const c=conf(ctx);
  if(!c)return {ok:false,code:'DEMO_TICKET_NOT_CONFIGURED'};
  const a=req&&req.args&&typeof req.args==='object'&&!Array.isArray(req.args)?req.args:{};
  if(typeof a.ticket_id!=='string'||!ID_RE.test(a.ticket_id)||!c.tickets.has(a.ticket_id))return {ok:false,code:'DEMO_TICKET_UNKNOWN'};
  if(!Number.isSafeInteger(a.priority)||a.priority<1||a.priority>5)return {ok:false,code:'DEMO_PRIORITY_BAD'};
  const note=typeof a.note==='string'?a.note:'';
  if([...note].length>500)return {ok:false,code:'DEMO_NOTE_TOO_LONG'};
  const note_sha256=sha(note);
  const precondition={enforced_by:'broker_recheck',kind:'ticket_exists',expected:a.ticket_id};
  return {ok:true,plan:{
    precondition,
    preview_note:`Demo ticket priority ${a.priority}`,
    target_kind:meta.target_kind,
    target_id:'demoticket:'+a.ticket_id,
    facts:{priority:a.priority,note_chars:[...note].length},
    body:{content:`${a.ticket_id}:${a.priority}:${note}`,ticket_id:a.ticket_id,priority:a.priority,note},
    body_digest:sha(JSON.stringify(['demo.ticket',a.ticket_id,a.priority,note_sha256])),
    deny_key:sha(JSON.stringify([a.ticket_id,a.priority,note])),
    bind:{ticket_id:a.ticket_id,priority:a.priority,note_sha256,store_path:c.store_path},
    lookup_key:req.request_id,
    expected_claims:{ticket_id:a.ticket_id,priority:a.priority,note_sha256},
  }};
}

export async function execute(plan,key,ctx){
  const c=conf(ctx);
  if(!c)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'DEMO_TICKET_NOT_CONFIGURED'};
  const fault=nextFault(c);
  if(fault==='lost_before_commit')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'DEMO_LOST_BEFORE_COMMIT'};
  const b=plan.body;
  const note_sha256=sha(b.note);
  const rd=readRecords(c.store_path);
  if(!rd.ok)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'DEMO_STORE_UNAVAILABLE'};
  const dup=rd.records.find((r)=>r.attempt_id===key);
  const record_ref=dup?dup.record_ref:'dtk_'+String(key).slice(0,16);
  if(!dup){
    const rec={attempt_id:key,record_ref,ticket_id:b.ticket_id,priority:b.priority,note_sha256};
    let fd;
    try{fd=openSync(c.store_path,FS.O_WRONLY|FS.O_CREAT|FS.O_APPEND|FS.O_NOFOLLOW,0o600);writeSync(fd,JSON.stringify(rec)+'\n');fsyncSync(fd);}
    catch{return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'DEMO_STORE_WRITE_FAILED'};}
    finally{if(fd!==undefined)closeSync(fd);}
  }
  if(fault==='lost_after_commit')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'DEMO_LOST_AFTER_COMMIT'};
  return {outcome:'DELIVERED',record_ref,claims:{ticket_id:b.ticket_id,priority:b.priority,note_sha256}};
}

export async function verify(rc,ctx){
  const c=conf(ctx);
  if(!c)return {reachable:false,found:false,observed:{}};
  if(c.unreadable_flag_file&&existsSync(c.unreadable_flag_file))return {reachable:false,found:false,observed:{}};
  const rd=readRecords(c.store_path);
  if(!rd.ok)return {reachable:false,found:false,observed:{}};
  const key=(rc&&typeof rc.lookup_k==='string'&&rc.lookup_k)||(rc&&typeof rc.attempt_id==='string'&&rc.attempt_id)||null;
  const ref=(rc&&typeof rc.record_ref==='string'&&rc.record_ref)||null;
  const hit=rd.records.find((r)=>(key&&r.attempt_id===key)||(ref&&r.record_ref===ref));
  if(!hit)return {reachable:true,found:false,lookup_complete:true,observed:{}};
  return {reachable:true,found:true,lookup_complete:true,observed:{ticket_id:hit.ticket_id,priority:hit.priority,note_sha256:hit.note_sha256}};
}
