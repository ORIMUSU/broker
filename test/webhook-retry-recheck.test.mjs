// A webhook retry rechecks permission. A refusal is NOT_SENT only when no earlier attempt reached the target.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createServer} from 'node:http';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildGrantStatement} from '../src/grant.mjs';
import {parseWebhookConfig,createWebhookService} from '../src/webhook-broker.mjs';
import * as discord from '../src/actuators/discord-post.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'wr-'));chmodSync(base,0o700);test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const RID=()=>randomBytes(16).toString('hex');
const FP='SHA256:'+'A'.repeat(43);
const DEST='discord:trial';
const dirOf=()=>{const d=mkdtempSync(join(base,'d-'));chmodSync(d,0o700);return d;};
function service(dir,port,now=Date.now){
  const u=join(dir,'hook.url');writeFileSync(u,'http://127.0.0.1:'+port+'/api/webhooks/123456789/abcdefghij\n',{mode:0o600});
  const cfg=parseWebhookConfig({dest_id:DEST,url_path:u,mode:'enforce',trial_expires_at:new Date(now()+3600000).toISOString(),test_loopback_only:true,max_tries:3,request_timeout_ms:2000});
  const ws=createWebhookService(cfg,{hmac,journalFile:join(dir,'webhook-journal.jsonl'),now});assert.equal(ws.ready(),true,JSON.stringify(ws.health()));return ws;
}
async function target(onHit){
  const s={hits:0};
  const srv=createServer((req,res)=>{req.resume();req.on('end',()=>{s.hits++;const out=onHit(s.hits);res.writeHead(out.status,{'content-type':'application/json'});res.end(JSON.stringify(out.body));});});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
  s.port=srv.address().port;s.close=()=>new Promise((r)=>{srv.closeAllConnections();srv.close(r);});return s;
}
const closedPort=async()=>{const t=await target(()=>({status:200,body:{}}));await t.close();return t.port;};
const limited={status:429,body:{retry_after:0.05}};
const created={status:200,body:{id:'123456'}};

test('webhook_send rechecks before a retry',async()=>{
  const ws=service(dirOf(),await closedPort());
  const r=await ws.send({dest_id:DEST,content:'a',attempt_id:RID()},()=>'KILL_SWITCH_ACTIVE');
  assert.deepEqual([r.outcome,r.code,r.tries],['NOT_SENT','KILL_SWITCH_ACTIVE',1],JSON.stringify(r));
  const t=await ws.send({dest_id:DEST,content:'b',attempt_id:RID()},()=>{throw Error('x');});
  assert.deepEqual([t.outcome,t.code],['NOT_SENT','WEBHOOK_RETRY_CHECK_FAILED'],JSON.stringify(t));

  const tg=await target((n)=>n===1?limited:created);
  try{
    const w2=service(dirOf(),tg.port);
    const ok=await w2.send({dest_id:DEST,content:'c',attempt_id:RID()},()=>null);
    assert.deepEqual([ok.outcome,ok.tries],['DELIVERED',2],JSON.stringify(ok));
    tg.hits=0;
    const u=await w2.send({dest_id:DEST,content:'d',attempt_id:RID()},()=>'KILL_SWITCH_ACTIVE');
    assert.deepEqual([u.outcome,u.code,u.http_status,tg.hits],['UNKNOWN_DELIVERY','KILL_SWITCH_ACTIVE',429,1],JSON.stringify(u));
  }finally{await tg.close();}

  let clock=Date.now();
  const w3=service(dirOf(),await closedPort(),()=>clock);
  const x=await w3.send({dest_id:DEST,content:'e',attempt_id:RID()},()=>{clock+=7200000;return null;});
  assert.deepEqual([x.outcome,x.code],['NOT_SENT','WEBHOOK_TRIAL_EXPIRED'],JSON.stringify(x));
});

// discord.post with an owner budget spec, so that a Grant v2 reservation can be released or held
function engine(dir,ws){
  const op='discord.post';
  const ownerSpec=Object.freeze({risk_class:'state_change',reversible:true,precondition_mode:'broker_recheck',precondition_required:true,max_evidence_tier:'E3',settle_delay_s:0,
    pending_max_s:3600,reservation_review_after_s:3600,reconcile:{lookup:'none'},budget_source:{amount_field:'amount',unit_const:'CREDITS',exponent:0},target_charset:'ascii'});
  const act={...discord,ownerSpec,resolveTarget(req,ctx){const r=discord.resolveTarget(req,ctx);if(r.ok)Object.assign(r.plan,{bind:{amount:1},precondition:{enforced_by:'broker_recheck',kind:'version',expected:'v1'}});return r;}};
  const T=Date.now();
  const D={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:op,target:{kind:'discord_dest',id_pattern:'discord:*'},conditions:[],expires_at:new Date(T+86400000).toISOString(),approval:'pre'};
  const ds=delegationSha(D);const store=new Map([[ds,D]]);
  const grantVerifier=Object.assign(async(bytes,sig)=>sig==='G:'+sha(bytes),{fingerprints:new Set([FP])});
  const jf=join(dir,'actuator-journal.jsonl');
  const e=createActuatorEngine({actuators:new Map([[op,act]]),ctxFor:()=>({webhook:ws}),journalFile:jf,hmac,delegations:{get:(x)=>store.get(x)??null},
    agents:new Map([['agent:a1',new Set([1000])]]),cardTtlMs:600000,execTimeoutMs:10000,approvalMode:'test',verifier:async()=>false,grantVerifier,selfUid:4242});
  const grant=async()=>{const g={v:2,grant_id:RID(),agent:'agent:a1',op_kind:op,target_kind:'discord_dest',target_pattern:'discord:*',max_uses:10,budget:{metric:'amount',unit:'CREDITS',max_total:1000,max_per_op:600},
    issued_at:new Date(T-1000).toISOString(),expires_at:new Date(T+3600000).toISOString(),issuer_fingerprint:FP};
    const statement=buildGrantStatement(g).toString('utf8');assert.equal((await e.grantAdd({statement,sig:'G:'+sha(Buffer.from(statement))})).registered,true);return g.grant_id;};
  const run=(grant_id,rid)=>e.request({request_id:rid,agent:'agent:a1',op_kind:op,delegation_sha:ds,args:{dest_id:DEST,content:'hello '+rid},grant_id},{uid:1000});
  const lines=()=>readFileSync(jf,'utf8').trim().split('\n').map((l)=>JSON.parse(l));
  return {e,grant,run,lines};
}

test('discord.post: a retry refused after a failed connect is NOT_SENT and releases the grant',async()=>{
  const dir=dirOf();const ws=service(dir,await closedPort());
  let gid;const s=engine(dir,{...ws,deliverCore:(...a)=>{const p=ws.deliverCore(...a);setTimeout(()=>s.e.grantRevoke({grant_id:gid}),50);return p;}});
  gid=await s.grant();const rid=RID();
  const r=await s.run(gid,rid);
  assert.deepEqual([r.outcome,r.code],['NOT_SENT','GRANT_REVOKED'],JSON.stringify(r));
  assert.ok(s.lines().some((l)=>l.type==='grant-release'&&l.attempt_id===rid));
});

test('discord.post: a retry refused after the target answered stays UNKNOWN and holds the grant',async()=>{
  let gid;const tg=await target((n)=>{if(n===1){s.e.grantRevoke({grant_id:gid});return limited;}return created;});
  const dir=dirOf();const s=engine(dir,service(dir,tg.port));
  try{
    gid=await s.grant();const rid=RID();
    const r=await s.run(gid,rid);
    assert.deepEqual([r.outcome,r.code,tg.hits],['UNKNOWN','GRANT_REVOKED',1],JSON.stringify(r));
    const L=s.lines();
    assert.ok(L.some((l)=>l.type==='grant-reserve'&&l.attempt_id===rid));
    assert.equal(L.some((l)=>l.type==='grant-release'&&l.attempt_id===rid),false);
  }finally{await tg.close();}
});
