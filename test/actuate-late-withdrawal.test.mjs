// A denial, a revoked grant or a removed delegation that arrives while an actuate request waits stops it before execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
import {buildGrantStatement} from '../src/grant.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'alw-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-14T01:00:00Z');
const FP='SHA256:'+'A'.repeat(43);
const peer={uid:1000};
const BIND={amount:1};
const D={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:'2026-12-20T00:00:00Z',approval:'pre'};
const DC={...D,approval:'card'};
const ds=delegationSha(D);
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeSig=(bytes)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(bytes))}`;
const grantVerifier=Object.assign(async(bytes,sig)=>sig==='GRANT:'+sha(bytes),{fingerprints:new Set([FP])});
function proofFor(text='hello',to='counter:c1',bind){
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:to},purpose:{text:'p'},reasons:[],issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},
    ...(bind?{bind_sha256:bindSha256(bind)}:{})}).bytes.toString('utf8');
  return {statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
}
const RID=()=>randomBytes(16).toString('hex');
let seq=0;const txt=()=>'t'+(++seq);
const args=(text)=>({to:'counter:team-1',text});
const q=(text,o={})=>({request_id:RID(),agent:'agent:a1',op_kind:'http.request',delegation_sha:ds,args:args(text),proof:proofFor(text,'counter:team-1',BIND),...o});
function setup(){
  const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);
  const s={calls:0,resolves:0,onResolve:null,onPublish:null};
  const act={meta:{op_kind:'http.request',tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],target_ns:['counter:']},
    resolveTarget(req){s.resolves++;s.onResolve?.(s.resolves);const t=req.args.text;
      return {ok:true,plan:{target_kind:'counter',target_id:req.args.to,facts:{chars:t.length,bytes:t.length},body:{content:t},body_digest:sha(t),deny_key:sha(t),bind:BIND}};},
    async execute(){s.calls++;return {outcome:'DELIVERED',record_ref:null,claims:{}};},
    async verify(){return {reachable:true,found:false,observed:{}};}};
  const store=new Map([[ds,D],[delegationSha(DC),DC]]);
  const anchorPolicy={startup:async()=>({ok:true}),classify:()=>'high',needsPublish:()=>true,noteLogged:()=>{},publish:async()=>{s.onPublish?.();return {ok:true,receipts:[{sink:'t'}]};}};
  const e=createActuatorEngine({actuators:new Map([['http.request',act]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),hmac,anchorPolicy,
    delegations:{get:(x)=>store.get(x)??null},agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:600000,execTimeoutMs:500,
    approvalMode:'test',verifier,grantVerifier,selfUid:4242});
  const grant=async()=>{const g={grant_id:RID(),agent:'agent:a1',op_kind:'http.request',target_kind:'counter',target_pattern:'counter:team-*',max_uses:5,issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+7200000).toISOString(),issuer_fingerprint:FP};
    const gs=buildGrantStatement(g).toString('utf8');assert.equal((await e.grantAdd({statement:gs,sig:'GRANT:'+sha(Buffer.from(gs))})).registered,true);return g.grant_id;};
  return Object.assign(s,{e,store,grant});
}
for(const when of ['resolve','publish']){
  test('withdrawals during the '+when+' step stop actuate before execution',async()=>{
    const s=setup();
    const during=(fn)=>{if(when==='publish')s.onPublish=()=>{s.onPublish=null;fn();};else{const at=s.resolves+2;s.onResolve=(n)=>{if(n===at){s.onResolve=null;fn();}};}};
    const want=when==='publish'?'NOT_SENT':'NOT_EXECUTED';
    assert.equal((await s.e.request(q(txt()),peer)).outcome,'DELIVERED');

    const t=txt(),card=q(t,{delegation_sha:delegationSha(DC)});
    assert.equal((await s.e.request(card,peer)).reason,'CARD_PENDING');
    during(()=>s.e.reject({request_id:card.request_id}));
    let r=await s.e.request(q(t),peer);
    assert.deepEqual([r.reason,r.outcome],['DENY_NON_OVERRIDABLE',want],JSON.stringify(r));

    const gid=await s.grant();
    const gq=()=>{const x=q(txt(),{grant_id:gid});delete x.proof;return x;};
    assert.equal((await s.e.request(gq(),peer)).outcome,'DELIVERED');
    during(()=>s.e.grantRevoke({grant_id:gid}));
    r=await s.e.request(gq(),peer);
    assert.deepEqual([r.reason,r.outcome],['GRANT_REVOKED',want],JSON.stringify(r));

    during(()=>s.store.delete(ds));
    r=await s.e.request(q(txt()),peer);
    assert.deepEqual([r.reason,r.outcome],['DELEGATION_MISSING',want],JSON.stringify(r));
    assert.equal(s.calls,2);
  });
}
