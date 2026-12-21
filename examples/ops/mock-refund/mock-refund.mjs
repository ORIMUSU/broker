// Sample external adapter: local mock refund adapter ('mock.refund') implementing the minimal generic contract
// (Normalize = resolveTarget, Execute = execute, Reconcile = verify).
// Lives outside Guard core (src/) and is registered solely via actuator_manifest in guard-broker.json.
// Bind avoids payment.refund's H7 special-casing (uses order_id / refund_minor / currency_code, not payment_intent / amount / currency).
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,openSync,writeSync,fsyncSync,closeSync,existsSync,lstatSync,constants as FS} from 'node:fs';
import {isAbsolute,dirname} from 'node:path';

const sha=(s)=>createHash('sha256').update(s).digest('hex');
const ORDER_RE=/^[A-Za-z0-9_-]{1,64}$/;
const CUR_RE=/^[A-Z]{3}$/;

export const meta=Object.freeze({
  op_kind:'mock.refund',
  tool:'mock_refund',
  exit:'EXIT-SEND-PARTNER',
  control:Object.freeze(['order_id']),
  target_kind:'mock_order',
  target_ns:Object.freeze(['mockrefund:']),
  risk_class:'money',
  reversible:false,
  widens_authority:false,
  precondition_mode:'broker_recheck',
  args:Object.freeze(['order_id','refund_minor','currency_code','reason']),
  target_from:Object.freeze({arg:'order_id',prefix:'mockrefund:'}),
  reconcile:Object.freeze({lookup:'attempt_key'}),
  exec_timeout_ms:2500,
});

function conf(ctx){
  const c=ctx&&ctx.config&&typeof ctx.config==='object'?ctx.config:null;
  if(!c||typeof c.store_path!=='string'||!isAbsolute(c.store_path))return null;
  if(!c.orders||typeof c.orders!=='object'||Array.isArray(c.orders))return null;
  return {
    store_path:c.store_path,
    orders:c.orders,
    test_fault_file:typeof c.test_fault_file==='string'&&isAbsolute(c.test_fault_file)?c.test_fault_file:null,
    commit_marker_file:typeof c.commit_marker_file==='string'&&isAbsolute(c.commit_marker_file)?c.commit_marker_file:null,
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

function readRecords(storePath){
  if(!existsSync(dirname(storePath)))return {ok:false};
  if(!existsSync(storePath))return {ok:true,records:[]};
  try{
    const st=lstatSync(storePath);
    if(!st.isFile()||st.isSymbolicLink())return {ok:false};
    const raw=readFileSync(storePath,'utf8');
    const records=[];
    for(const line of raw.split('\n')){
      if(!line.trim())continue;
      const obj=JSON.parse(line);
      if(!obj||typeof obj!=='object'||Array.isArray(obj))return {ok:false};
      records.push(obj);
    }
    return {ok:true,records};
  }catch{return {ok:false};}
}

export function resolveTarget(req,ctx){
  const c=conf(ctx);
  if(!c)return {ok:false,code:'MOCK_REFUND_NOT_CONFIGURED'};
  const a=req&&req.args&&typeof req.args==='object'&&!Array.isArray(req.args)?req.args:{};
  if(typeof a.order_id!=='string'||!ORDER_RE.test(a.order_id)||!Object.hasOwn(c.orders,a.order_id))return {ok:false,code:'MOCK_ORDER_UNKNOWN'};
  const ord=c.orders[a.order_id];
  if(!ord||typeof ord!=='object'||!Number.isSafeInteger(ord.captured_minor)||typeof ord.currency_code!=='string')return {ok:false,code:'MOCK_ORDER_BAD'};
  if(!Number.isSafeInteger(a.refund_minor)||a.refund_minor<1)return {ok:false,code:'MOCK_AMOUNT_BAD'};
  if(a.refund_minor>ord.captured_minor)return {ok:false,code:'MOCK_AMOUNT_OVER_CAPTURED'};
  if(typeof a.currency_code!=='string'||!CUR_RE.test(a.currency_code)||a.currency_code!==ord.currency_code)return {ok:false,code:'MOCK_CURRENCY_MISMATCH'};
  const reason=typeof a.reason==='string'?a.reason:'';
  if([...reason].length>500)return {ok:false,code:'MOCK_REASON_TOO_LONG'};
  const reason_sha256=sha(reason);
  const content=`${a.order_id}:${a.refund_minor}:${a.currency_code}:${reason}`;
  const expected_claims={order_id:a.order_id,refund_minor:a.refund_minor,currency_code:a.currency_code,reason_sha256};
  const precondition={enforced_by:'broker_recheck',kind:'order_cap',expected:`${a.order_id}:${a.currency_code}:${ord.captured_minor}`};
  return {
    ok:true,
    plan:{
      precondition,
      preview_note:reason?`Mock refund (${reason})`:'Mock refund',
      target_kind:meta.target_kind,
      target_id:'mockrefund:'+a.order_id,
      facts:{refund_minor:a.refund_minor,reason_chars:[...reason].length},
      body:{content,order_id:a.order_id,refund_minor:a.refund_minor,currency_code:a.currency_code,reason},
      body_digest:sha(JSON.stringify(['mock.refund',a.order_id,a.refund_minor,a.currency_code,reason_sha256])),
      deny_key:sha(JSON.stringify([a.order_id,a.refund_minor,reason.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
      bind:{order_id:a.order_id,refund_minor:a.refund_minor,currency_code:a.currency_code,reason_sha256,store_path:c.store_path},
      lookup_key:req.request_id,
      expected_claims,
    }
  };
}

export async function execute(plan,key,ctx){
  const c=conf(ctx);
  if(!c)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'MOCK_REFUND_NOT_CONFIGURED'};
  const fault=nextFault(c);
  if(fault==='lost_before_commit'){
    return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'MOCK_LOST_BEFORE_COMMIT'};
  }
  const b=plan.body;
  const reason_sha256=sha(b.reason);
  const existing=readRecords(c.store_path);
  if(!existing.ok)return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'MOCK_STORE_UNAVAILABLE'};
  const dup=existing.records.find((r)=>r.attempt_id===key);
  let record_ref=dup?dup.record_ref:'mrf_'+String(key).slice(0,16);
  if(!dup){
    const rec={attempt_id:key,record_ref,order_id:b.order_id,refund_minor:b.refund_minor,currency_code:b.currency_code,reason_sha256,state:'committed'};
    let fd;
    try{
      fd=openSync(c.store_path,FS.O_WRONLY|FS.O_CREAT|FS.O_APPEND|FS.O_NOFOLLOW,0o600);
      writeSync(fd,JSON.stringify(rec)+'\n');
      fsyncSync(fd);
    }catch{return {outcome:'NOT_SENT',record_ref:null,claims:{},code:'MOCK_STORE_WRITE_FAILED'};}
    finally{if(fd!==undefined)closeSync(fd);}
  }
  if(fault==='lost_after_commit'){
    return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'MOCK_LOST_AFTER_COMMIT'};
  }
  if(fault==='hang_after_commit'){
    return new Promise(()=>{});
  }
  if(fault==='kill_after_commit'){
    if(c.commit_marker_file)try{writeFileSync(c.commit_marker_file,String(key),{mode:0o600});}catch{}
    return new Promise(()=>{});
  }
  return {
    outcome:'DELIVERED',
    record_ref,
    claims:{order_id:b.order_id,refund_minor:b.refund_minor,currency_code:b.currency_code,reason_sha256},
  };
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
  return {
    reachable:true,
    found:true,
    lookup_complete:true,
    observed:{order_id:hit.order_id,refund_minor:hit.refund_minor,currency_code:hit.currency_code,reason_sha256:hit.reason_sha256},
  };
}
