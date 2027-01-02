// One signed statement presented by concurrent requests runs once, whatever the actuator resolves.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import {publishes,publishedBy} from '../src/actuators/unsent.mjs';
import {CumulativeBudgetTracker} from '../src/security/velocity-budget.mjs';
import * as slack from '../src/actuators/slack-post.mjs';
import * as gpc from '../src/actuators/git-push-commits.mjs';
import {UID,RID,loadFixture,delegationSet,life,newDir,journalLines,guardStatement,fakeSign,proofFieldsA,verifier} from './conformance/harness.mjs';
import {sockDir} from './helpers/sock-dir.mjs';
import {brokerAsk,sshSign} from '../src/cli/guard-approve-cli.mjs';
import {NS} from '../src/approval.mjs';
import {statementBindField} from '../src/actuate-prepare.mjs';

const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'prc-'));
const stops=[];
test.after(async()=>{for(const s of stops)await s();rmSync(base,{recursive:true,force:true});});
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const show=(rs)=>JSON.stringify(rs.map((r)=>[r.verdict,r.outcome,r.reason]));
function once(rs){
  assert.equal(rs.filter((r)=>r.outcome==='DELIVERED').length,1,show(rs));
  assert.equal(rs.filter((r)=>r.reason==='IFC_PROOF_REUSED').length,rs.length-1,show(rs));
}

for(const [kind,act,sync] of [['slack.post',slack,true],['git.push_commits',gpc,false]]){
  test(kind+': concurrent requests with one signed statement run once',{timeout:60000},async()=>{
    const fx=await loadFixture(kind);const cp=await fx.counterparty(base,['ok','ok','ok','ok']);stops.push(cp.stop);
    const dels=delegationSet(kind,fx,new Date(Date.now()+3600000).toISOString());const dir=newDir(base);
    const L=life({kind,act,fx,cp,dir,key:randomBytes(32),dels,proofs:false,exec:20000});
    const text='race '+kind;const args=fx.args(text);
    const rt=act.resolveTarget({request_id:RID(),op_kind:kind,agent:'agent:c1',args},cp.ctxFor());
    assert.equal(typeof rt.then!=='function',sync);
    const plan=(await rt).plan;
    assert.equal(!!publishedBy(plan),!sync);
    const st=guardStatement(fx.target.id,text,undefined,undefined,await proofFieldsA(declaredBind(plan),{kind,fx,text}));
    const proof={statement:st,sig:fakeSign(st)};
    const rs=await Promise.all([0,1,2].map(()=>L.e.request({request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(dels.valid),args,proof},{uid:UID})));
    once(rs);
    assert.equal(cp.records(),1);
    assert.equal(journalLines(dir).filter((l)=>l.type==='consume').length,1);
  });
}

// a synchronous actuator that publishes content to scan, or an external v2 operation
function toy(o={}){
  const kind=o.kind??'http.request';const st={calls:0,scans:0,consumedAtScan:[]};let dir;
  const act={meta:{op_kind:kind,tool:'toy',target_kind:'v2x',exit:'EXIT-SEND-PARTNER',control:['target'],target_ns:['v2x:'],reversible:true,widens_authority:false,args:['target','text'],reconcile:{lookup:'attempt_key'}},
    ...(o.ownerSpec?{ownerSpec:o.ownerSpec}:{}),
    resolveTarget(req){const a=req.args;const plan={target_kind:'v2x',target_id:a.target,facts:{chars:a.text.length},body:{content:a.text},body_digest:sha(a.text),bind:{target:a.target,amount:1}};
      if(o.scan)publishes(plan,async(scan)=>{st.scans++;st.consumedAtScan.push(journalLines(dir).some((l)=>l.type==='consume'));scan('content',o.scan);});
      return {ok:true,plan};},
    async execute(plan,k){st.calls++;return {outcome:'DELIVERED',record_ref:k,claims:{}};},
    async verify(){return {reachable:true,found:true,observed:{},attempt_id_matched:true};}};
  dir=newDir(base);const key=randomBytes(32);
  const d={v:1,delegator:'owner:s',agent:'agent:c1',op_kind:kind,target:{kind:'v2x',id_pattern:'v2x:*'},conditions:[],expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([[kind,act]]),ctxFor:()=>({}),journalFile:join(dir,'actuator-journal.jsonl'),
    hmac:(raw,x)=>createHmac('sha256',key).update(x+'\0'+raw).digest('hex'),delegations:{get:(s)=>s===delegationSha(d)?d:null},
    agents:new Map([['agent:c1',new Set([UID])]]),verifier,approvalMode:'test',cardTtlMs:60000,execTimeoutMs:2000,...(o.engine??{})});
  const args={target:'v2x:a',text:'hello'};
  const q=()=>({request_id:RID(),agent:'agent:c1',op_kind:kind,delegation_sha:delegationSha(d),args});
  const sign=async()=>{const p=await e.prepare(q(),{uid:UID});assert.equal(p.verdict,'PREPARED',JSON.stringify(p));
    const st=guardStatement(p.target_id,p.content,undefined,undefined,{op_kind:kind,bind_sha256:p.bind_sha256,...(p.preview_sha256?{preview_sha256:p.preview_sha256}:{})});
    return {statement:st,sig:fakeSign(st)};};
  return {e,st,dir,q,sign,run:(proof)=>e.request({...q(),proof},{uid:UID})};
}

test('an external v2 operation that resolves synchronously runs one signed statement once',async()=>{
  const ownerSpec=Object.freeze({risk_class:'state_change',reversible:true,precondition_mode:'none',precondition_required:false,max_evidence_tier:'E3',settle_delay_s:0,
    pending_max_s:3600,reservation_review_after_s:3600,reconcile:{lookup:'attempt_key'},target_charset:'ascii'});
  const t=toy({kind:'toy.v2',ownerSpec});const proof=await t.sign();
  once(await Promise.all([t.run(proof),t.run(proof),t.run(proof)]));
  assert.equal(t.st.calls,1);
});

test('a scan of published content runs after the statement is consumed and before anything is charged',async()=>{
  const t=toy({scan:'plain content'});const proof=await t.sign();
  t.st.scans=0;t.st.consumedAtScan.length=0;
  once(await Promise.all([t.run(proof),t.run(proof),t.run(proof)]));
  assert.equal(t.st.calls,1);assert.equal(t.st.scans,1);assert.deepEqual(t.st.consumedAtScan,[true]);
});

test('a refused scan of published content charges no budget',async()=>{
  const secret='ghp_'+'A1b2C3d4E5f6G7h8I9j0K1l2';
  const budget=new CumulativeBudgetTracker({enabled:true,max_cumulative:100,window_s:3600,statePath:join(newDir(base),'budget.json'),strictState:true});
  const spent=()=>budget.checkAndRecord({principal:'uid:'+UID,scope:'http.request',field:'amount',amount:0,nowMs:Date.now(),record:false}).current_total;
  const o={scan:'plain content',engine:{budgetTracker:budget}};
  const t=toy(o);const proof=await t.sign();o.scan=secret;
  const r=await t.run(proof);
  assert.equal(r.reason,'DLP_SECRET_BLOCKED',JSON.stringify(r));assert.equal(t.st.calls,0);assert.equal(spent(),0);
  assert.equal(journalLines(t.dir).some((l)=>l.type==='begin'||l.type==='grant-use'),false);
  const u=toy({scan:'plain content',engine:{budgetTracker:budget}});
  assert.equal((await u.run(await u.sign())).outcome,'DELIVERED');assert.equal(spent(),1);
});

test('through guard up, concurrent git.push_commits requests with one signed statement push once',{timeout:120000},async()=>{
  const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');const B=sockDir('pr-',30);const ws=join(B,'ws');
  const ENV={PATH:process.env.PATH||'/usr/bin:/bin',HOME:B,TMPDIR:B,GUARD_NO_NATIVE_NOTIFY:'1',LANG:'C'};
  const guard=(...a)=>spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',env:ENV,timeout:40000});
  const ok=(...a)=>{const r=guard(...a);assert.equal(r.status,0,a.join(' ')+r.stderr+r.stdout);};
  stops.push(()=>{guard('down','--dir',ws);rmSync(B,{recursive:true,force:true});});
  ok('init','--dir',ws);ok('up','--dir',ws);
  const w=JSON.parse(readFileSync(join(ws,'guard.json'),'utf8'));
  const G={PATH:'/usr/bin:/bin',HOME:B,GIT_CONFIG_NOSYSTEM:'1',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid'};
  const git=(...a)=>{const r=spawnSync('/usr/bin/git',a,{encoding:'utf8',env:G});assert.equal(r.status,0,r.stderr);return r.stdout.trim();};
  const ref='refs/heads/feature/race';git('--git-dir='+w.sandbox,'update-ref',ref,'refs/heads/main');
  const c=join(B,'c');git('clone','-q',w.sandbox,c);const from=git('-C',c,'rev-parse','HEAD');
  writeFileSync(join(c,'race.txt'),'race\n');git('-C',c,'add','.');git('-C',c,'commit','-q','-m','race');
  const head=git('-C',c,'rev-parse','HEAD');git('-C',c,'update-ref','refs/heads/bdl',head);
  git('-C',c,'bundle','create','-q',join(B,'b'),'refs/heads/bdl','^'+from);
  const args={ref,new_sha:head,bundle:readFileSync(join(B,'b')).toString('base64')};
  const sock=join(ws,'run','broker.sock');
  const q=()=>({request_id:RID(),agent:'agent:local',op_kind:'git.push_commits',delegation_sha:w.delegation_sha,args});
  const first=q();const p=await brokerAsk(sock,{op:'actuate_prepare',...first},60000);assert.equal(p.verdict,'PREPARED',JSON.stringify(p));
  const field=statementBindField(p,{request_id:first.request_id,op_kind:'git.push_commits',target_id:p.target_id});
  const statement=guardStatement(p.target_id,p.content,Date.now()+120000,Date.now(),{op_kind:'git.push_commits',...field,reasons:['BROKER_OPERATION']});
  const proof={statement,sig:sshSign(join(ws,'owner','owner_ed25519'),NS.TEST,statement)};
  const rs=await Promise.all([0,1,2].map(()=>brokerAsk(sock,{op:'actuate',...q(),proof},60000)));
  once(rs);
  assert.equal(git('--git-dir='+w.sandbox,'rev-parse',ref),head);
  assert.equal(journalLines(join(ws,'broker')).filter((l)=>l.type==='consume').length,1);
  ok('down','--dir',ws);
});
