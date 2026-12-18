// S2 conformance harness (generic: knows no operation). Builds the common layer (src/actuate.mjs) around ONE registered actuator
// and its test fixture (test/actuator-fixtures/<op_kind>.mjs), and injects faults without touching the common layer:
//   - "kill" of the Broker at a point = the engine instance's key function starts failing (no journal line can be written from
//     then on) and the instance is abandoned; "restart" = a new instance on the same journal file and key;
//   - journal write failure = the HMAC of one line type fails (the line is not written);
//   - execute timeout / exception = a wrapper around the actuator's execute; verify failure = the counterparty is stopped.
import {mkdtempSync,chmodSync,readFileSync,existsSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHmac,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../../src/actuate.mjs';
import {delegationSha} from '../../src/delegation.mjs';
import {buildStatement} from '../../src/approval.mjs';
import {sha256} from '../../src/canon.mjs';
import {declaredBind,bindSha256,refundOfBind} from '../../src/actuate-approval.mjs';
/** what an owner-signed Guard card carries: for a declared bind its bind_sha256, and for a payment.refund bind also the signed
 *  refund_amount_minor / refund_currency (the bind's amount and upper-cased currency). With o = {kind, fx, text}: also the operation
 *  kind (op_kind), and, for a fixture whose Broker builds the shown body itself (fx.preview), that body as the preview text. */
export const proofFields=(bind,o=null)=>{const rf=bind?refundOfBind(bind):null;
  return {...(bind?{bind_sha256:bindSha256(bind)}:{}),...(rf?{refund_amount_minor:rf.amount_minor,refund_currency:rf.currency}:{}),
    ...(o&&o.kind?{op_kind:o.kind}:{}),...(o&&o.fx&&typeof o.fx.preview==='function'?{preview:{files:[],text:o&&'previewText' in o?o.previewText:o.fx.preview(o.text)}}:{})};};
/** proofFields for a fixture whose preview is asynchronous (its actuator resolves asynchronously): the preview is awaited first */
export const proofFieldsA=async(bind,o=null)=>proofFields(bind,o&&o.fx&&typeof o.fx.preview==='function'?{...o,previewText:await o.fx.preview(o.text)}:o);
export const HERE=dirname(fileURLToPath(import.meta.url));
export const UID=process.getuid();
export const RID=()=>randomBytes(16).toString('hex');
/** fixtures: test/actuator-fixtures/<op_kind>.mjs, or $CONFORMANCE_FIXTURE_DIR (self-test of the suite with a toy operation) */
export async function loadFixture(kind){
  const dir=process.env.CONFORMANCE_FIXTURE_DIR||join(HERE,'..','actuator-fixtures');const f=join(dir,kind+'.mjs');
  return existsSync(f)?import(pathToFileURL(f).href):null;
}
export const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(Buffer.from(bytes))}`;
export const fakeSign=(statement)=>`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(statement))}`;
/** the common delegation set, identical for every operation; only target and the fact name come from the fixture */
export function delegationSet(kind,fx,exp){
  const D=(o={})=>({v:1,delegator:'owner:conformance',agent:'agent:c1',op_kind:kind,target:fx.target,conditions:[{fact:fx.fact.name,cmp:'le',value:fx.fact.limit}],expires_at:exp,approval:'pre',...o});
  return {valid:D(),expired:D({expires_at:'2026-01-01T00:00:00Z'}),agent:D({agent:'agent:other'}),scope:D({target:{kind:fx.target.kind,id:fx.target.id+'-elsewhere'}}),
    violated:D({conditions:[{fact:fx.fact.name,cmp:'le',value:1}]}),unevaluable:D({conditions:[{fact:'no_such_fact',cmp:'eq',value:1}]}),card:D({approval:'card'})};
}
export const MATRIX_EXPECTED=['valid:ADMITTED:AUTHORIZED','expired:DENIED:DELEGATION_EXPIRED','agent:DENIED:DELEGATION_AGENT_MISMATCH','scope:DENIED:DELEGATION_TARGET_OUT_OF_SCOPE',
  'violated:DENIED:DELEGATION_CONDITION_VIOLATED','unevaluable:DENIED:DELEGATION_CONDITION_UNEVALUABLE','missing:DENIED:DELEGATION_MISSING','card:UNRESOLVED:CARD_PENDING'];
/** one Broker "life": engine + counterparty ctx over a journal dir. wrap: {mode:'hang'|'throw'|'kill_before_send'|'kill_after_send'} */
// S3: no guard-uid (refused when it equals the Broker uid, and this box has one uid): every request carries an owner-signed Guard
// statement for its own body (proofs:false = the agent calling actuate directly). clock: injected wall clock {t} (default real time).
export function life({kind,act,fx,cp,dir,key,dels,proofs=true,clock=null,exec=300,ttl=60000}){
  const state={killed:false,failType:null};
  const hmac=(raw,d)=>{if(state.killed)throw Error('BROKER_KILLED');if(state.failType&&d==='ajournal'&&raw.includes(`"type":"${state.failType}"`))throw Error('INJECTED_JOURNAL_WRITE_FAILURE');
    return createHmac('sha256',key).update(d+'\u0000'+raw).digest('hex');};
  const wrap={mode:null};
  const a={meta:act.meta,resolveTarget:act.resolveTarget,verify:act.verify,async execute(plan,k,ctx){
    if(wrap.mode==='hang')return new Promise(()=>{});
    if(wrap.mode==='throw')throw Error('actuator exploded');
    if(wrap.mode==='kill_before_send'){state.killed=true;return new Promise(()=>{});}
    const rc=await act.execute(plan,k,ctx);if(wrap.mode==='kill_after_send')state.killed=true;return rc;}};
  const ctx=cp.ctxFor(hmac,dir);
  const store=new Map(Object.values(dels).map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:new Map([[kind,a]]),ctxFor:()=>ctx,journalFile:join(dir,'actuator-journal.jsonl'),hmac,delegations:{get:(s)=>store.get(s)??null},
    agents:new Map([['agent:c1',new Set([UID])]]),...(clock?{now:()=>clock.t}:{}),verifier,approvalMode:'test',cardTtlMs:ttl,execTimeoutMs:exec});
  const exp=()=>(clock?clock.t:Date.now())+60000;
  const bindOf=async(args)=>{try{const rt=await act.resolveTarget({request_id:'proof',op_kind:kind,agent:'agent:c1',args},ctx);return declaredBind(rt&&rt.ok?rt.plan:null);}catch{return null;}};
  const withProof=async(req,text)=>{if(!proofs||req.proof)return req;const bind=await bindOf(req.args??fx.args(text));
    const st=guardStatement(fx.target.id,text,exp(),undefined,await proofFieldsA(bind,{kind,fx,text}));return {...req,proof:{statement:st,sig:fakeSign(st)}};};
  const ask=async(d,text,o={})=>e.request(await withProof({request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:d?delegationSha(d):undefined,args:o.args??fx.args(text),...o.extra},text),{uid:UID});
  return {e,state,wrap,ask,withProof,kill:()=>{state.killed=true;}};
}
export function newDir(base){const d=mkdtempSync(join(base,'j-'));chmodSync(d,0o700);return d;}
export function journalLines(dir){const f=join(dir,'actuator-journal.jsonl');return existsSync(f)?readFileSync(f,'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];}
/** an owner-signed Guard approval statement for (target, body) (what the Guard's card produces) */
export function guardStatement(targetId,text,exp=Date.now()+60000,issued=exp-60000,extra={}){
  return buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:targetId},purpose:{text:'p'},reasons:[],
    issued_at:new Date(issued).toISOString(),expires_at:new Date(exp).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},...extra}).bytes.toString('utf8');
}
