// 0.3.0-rc7: a failed request keeps a short, secret-free summary of the service's answer (src/actuators/response-summary.mjs): a message
// class from a fixed list ("other" when the message is not on it), and resource / field / code of errors[]; never raw text, never a
// token. Covered: the summary function, github.pr_create against a local fake answering 422 / 401 / 5xx with token-bearing bodies, the
// common layer (the failure record and the journal line carry only the re-checked summary), and the live end-to-end tool's brief()
// with http_status. Loopback only; nothing leaves this machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,chmodSync,readFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {summarizeError,cleanSummary,MESSAGE_CLASSES,SUMMARY_MAX,TOKEN_FORM} from '../src/actuators/response-summary.mjs';
import * as PRC from '../src/actuators/github-pr-create.mjs';
import {brief} from '../tools/live-e2e-brief.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {bindSha256} from '../src/actuate-approval.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'rsum-'));chmodSync(base,0o700);
const GH='ghp_'+'a'.repeat(36),PAT='github_pat_'+'B'.repeat(30),SL='xoxb-1234567890-'+'c'.repeat(12),TOKENS=[GH,PAT,SL];
const RAW='A pull request already exists for own:feature/x and the secret is '+GH;
const has=(o,s)=>JSON.stringify(o).includes(s);

test('summarizeError: known wordings map to a class; an unknown message is "other" and its text is dropped',()=>{
  for(const [m,c] of [['Validation Failed','validation_failed'],['validation failed','validation_failed'],['Not Found','not_found'],['Bad credentials','bad_credentials'],['Requires authentication','requires_authentication'],
    ['Resource not accessible by integration','resource_not_accessible'],['Resource not accessible by personal access token','resource_not_accessible'],['Forbidden','forbidden'],
    ['API rate limit exceeded for 203.0.113.9.','rate_limited'],['You have exceeded a secondary rate limit. Please wait.','rate_limited'],['Problems parsing JSON','bad_json'],
    ['Unprocessable Entity','unprocessable_entity'],['Server Error','server_error'],['Service Unavailable','service_unavailable']]){
    assert.deepEqual(summarizeError({message:m}),{message_class:c},m);}
  for(const m of [RAW,'Something nobody listed',' ','',undefined,null,42,{a:1},'Not Found and more','x'.repeat(1000)]){
    const s=summarizeError({message:m});assert.deepEqual(s,{message_class:'other'},String(m).slice(0,30));assert.ok(MESSAGE_CLASSES.includes(s.message_class));}
  assert.equal(summarizeError(null),null);assert.equal(summarizeError('Not Found'),null);assert.equal(summarizeError([{message:'Not Found'}]),null);assert.equal(summarizeError(undefined),null);
});

test('summarizeError: errors[] keeps only resource, field and code; plain identifiers only; at most 5; 40 characters at most',()=>{
  const s=summarizeError({message:'Validation Failed',documentation_url:'https://docs.github.com/x',errors:[
    {resource:'PullRequest',code:'custom',message:RAW,value:GH,field:'head'},
    {resource:'Issue',field:'title',code:'missing_field'},
    {resource:'a b',field:'x'.repeat(41),code:'<script>'},
    'plain string',null,{resource:'R6',code:'c6'},{resource:'R7',code:'c7'}]});
  assert.equal(s.message_class,'validation_failed');assert.equal(s.errors.length,5);
  assert.deepEqual(s.errors[0],{resource:'PullRequest',field:'head',code:'custom',message_class:'other'});assert.deepEqual(s.errors[1],{resource:'Issue',field:'title',code:'missing_field',message_class:null});
  assert.deepEqual(s.errors[2],{resource:null,field:null,code:null,message_class:null},'spaces, too long, markup: dropped');assert.deepEqual(s.errors[3],{resource:null,field:null,code:null,message_class:null});assert.deepEqual(s.errors[4],{resource:null,field:null,code:null,message_class:null});
  assert.deepEqual(Object.keys(s).sort(),['errors','message_class']);assert.ok(!has(s,'docs.github.com')&&!has(s,'already exists')&&!has(s,GH));
  assert.ok(JSON.stringify(s).length<=SUMMARY_MAX);
  assert.deepEqual(summarizeError({message:'Not Found',errors:'nope'}),{message_class:'not_found'});assert.deepEqual(summarizeError({errors:[]}),{message_class:'other'});
});

test('leak: no token form and no raw text survives, whichever field carries it; a summary is never longer than the cap',()=>{
  for(const tok of TOKENS){
    const dirty={message:'Bad credentials '+tok,documentation_url:tok,errors:[{resource:tok,field:'f_'+tok,code:tok,message:tok,value:tok},{resource:'ok',field:'ok',code:'ok_'+tok.slice(0,4)}],extra:tok};
    const s=summarizeError(dirty);const text=JSON.stringify(s);
    assert.ok(!text.includes(tok)&&!text.includes(tok.slice(5)),'no token');assert.ok(!TOKEN_FORM.test(text),'no token form: '+text);
    assert.equal(s.message_class,'other');assert.deepEqual(s.errors[0],{resource:null,field:null,code:null,message_class:'other'});}
  for(const x of ['github_pat_','ghp_','gho_','ghu_','ghs_','ghr_','xoxb-','xoxp-','xoxa-','GHP_']){assert.deepEqual(summarizeError({message:'Not Found',errors:[{resource:x+'abc',field:'f'+x,code:'c'}]}).errors,[{resource:null,field:null,code:'c'}].map((e)=>({...e,field:null,message_class:null})),x);}
  const big=summarizeError({message:'Validation Failed',errors:Array.from({length:50},(_,i)=>({resource:'R'+i,field:'f'.repeat(40),code:'c'.repeat(40)}))});assert.ok(JSON.stringify(big).length<=SUMMARY_MAX,JSON.stringify(big).length);
  assert.deepEqual(cleanSummary({message_class:'validation_failed',errors:[{resource:'PullRequest',code:'custom',field:GH,message:RAW}],resp:GH,x:1}),{message_class:'validation_failed',errors:[{resource:'PullRequest',field:null,code:'custom',message_class:null}]});
  assert.deepEqual(cleanSummary({message_class:GH}),{message_class:'other'});assert.deepEqual(cleanSummary({message_class:'not_a_class'}),{message_class:'other'});
  for(const bad of [null,undefined,'x',5,[],[{message_class:'not_found'}]])assert.equal(cleanSummary(bad),null);
});

// ---- github.pr_create against a local fake ----
const tok=join(base,'token');writeFileSync(tok,GH+'\n',{mode:0o600});chmodSync(tok,0o600);
let next=null;
const srv=createServer((req,res)=>{req.resume();req.on('end',()=>{const [st,b]=next??[404,'{}'];res.writeHead(st,{'content-type':'application/json'});res.end(b);});});
await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
test.after(()=>{srv.close();rmSync(base,{recursive:true,force:true});});
const cfg={api_base:'http://127.0.0.1:'+srv.address().port,token_path:tok,repos:['own/repo'],bases:['main'],head_patterns:['feature/*']};
const args={repo:'own/repo',head:'feature/x',base:'main',title:'A change',body:'Details.'};
const run=async(status,body)=>{next=[status,body];const rt=await PRC.resolveTarget({request_id:'x',op_kind:'github.pr_create',agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true);return PRC.execute(rt.plan,'k'.repeat(32),{config:cfg});};

test('github.pr_create 422: the failure keeps http_status and the summary; the raw message, the token and the documentation URL are not kept',async()=>{
  const body=JSON.stringify({message:'Validation Failed',errors:[{resource:'PullRequest',code:'custom',message:RAW}],documentation_url:'https://docs.github.com/rest/pulls/pulls#create-a-pull-request',echo:PAT});
  const x=await run(422,body);assert.deepEqual([x.outcome,x.code,x.record_ref],['NOT_SENT','GITHUB_PR_REFUSED',null]);
  assert.equal(x.detail.http_status,422);assert.deepEqual(x.detail.resp,{message_class:'validation_failed',errors:[{resource:'PullRequest',field:null,code:'custom',message_class:'other'}]});
  for(const s of [...TOKENS,'already exists','docs.github.com','echo'])assert.ok(!has(x,s),'not kept: '+s);
});
test('github.pr_create: 401, 404, 5xx and an unclear 2xx each keep their summary; a non-JSON body keeps only the status; a delivered PR keeps no summary',async()=>{
  const a=await run(401,JSON.stringify({message:'Bad credentials'}));assert.deepEqual([a.code,a.detail.http_status,a.detail.resp],['GITHUB_AUTH_FAILED',401,{message_class:'bad_credentials'}]);
  const b=await run(404,JSON.stringify({message:'Not Found'}));assert.deepEqual([b.code,b.detail.resp],['GITHUB_REFUSED',{message_class:'not_found'}]);
  const c=await run(502,'<html>Bad gateway '+GH+'</html>');assert.deepEqual([c.outcome,c.code,c.detail],['UNKNOWN','GITHUB_5XX',{http_status:502}]);assert.ok(!has(c,GH));
  const d=await run(500,JSON.stringify({message:'Server Error '+PAT}));assert.deepEqual(d.detail.resp,{message_class:'other'});assert.ok(!has(d,PAT));
  const e=await run(200,JSON.stringify({message:'Not Found'}));assert.deepEqual([e.outcome,e.code,e.detail.resp],['UNKNOWN','GITHUB_PR_ANSWER_UNCLEAR',{message_class:'not_found'}]);
  const f=await run(201,JSON.stringify({number:9,state:'open'}));assert.equal(f.outcome,'DELIVERED');assert.deepEqual(f.detail,{http_status:201,number:9});
});

// ---- the common layer ----
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const T0=Date.parse('2026-12-06T04:00:00Z');
const BIND=()=>({real_path:'/srv/x/counter:c1',pre_sha256:'a'.repeat(64)});
const proofFor=(text,to,bind)=>{const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:to},purpose:{text:'p'},reasons:[],
  issued_at:new Date(T0).toISOString(),expires_at:new Date(T0+86400000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text},bind_sha256:bindSha256(bind)}).bytes.toString('utf8');
  return {statement:st,sig:'FAKE:immune-guard-test-v1:test-approver@orimusu:'+sha(Buffer.from(st))};};
const verifier=async(bytes,sig,{namespace,principal})=>sig==='FAKE:'+namespace+':'+principal+':'+sha(bytes);
const toy=(ret)=>({meta:{op_kind:'http.request',tool:'toy_http',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],},
  resolveTarget(req){const a=req.args??{};const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t),bind:BIND()}};},
  async execute(){return ret;},async verify(){return {reachable:true,found:false,observed:{}};}});
async function ask(ret){const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const jf=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[{fact:'chars',cmp:'le',value:100}],expires_at:'2026-12-06T05:00:00Z',approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([['http.request',toy(ret)]]),ctxFor:()=>({}),journalFile:jf,hmac,delegations:{get:(s)=>s===delegationSha(d)?d:null},
    agents:new Map([['agent:a1',new Set([1000])]]),now:()=>T0,cardTtlMs:60000,approvalMode:'test',selfUid:4242,verifier});
  const r=await e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(d),args:{to:'counter:c1',text:'hello'},proof:proofFor('hello','counter:c1',BIND())},{uid:1000});
  return {r,journal:readFileSync(jf,'utf8')};}

test('common layer: the failure record and the journal "end" line carry the re-checked summary and the status; a dirty summary is cleaned, a delivered attempt carries none',async()=>{
  const dirty={message_class:'validation_failed',errors:[{resource:'PullRequest',code:'custom',field:GH,message:RAW},{resource:PAT,field:'head',code:'x'}],raw:RAW,documentation_url:SL};
  const {r,journal}=await ask({outcome:'NOT_SENT',record_ref:null,claims:{},code:'GITHUB_PR_REFUSED',detail:{http_status:422,resp:dirty}});
  assert.deepEqual([r.verdict,r.outcome,r.http_status],['ADMITTED','NOT_SENT',422]);
  assert.deepEqual(r.resp,{message_class:'validation_failed',errors:[{resource:'PullRequest',field:null,code:'custom',message_class:null},{resource:null,field:'head',code:'x',message_class:null}]});
  const end=journal.trim().split('\n').map((l)=>JSON.parse(l)).find((l)=>l.type==='end');
  assert.equal(end.http_status,422);assert.deepEqual(end.resp,r.resp);
  for(const s of [...TOKENS,'already exists','docs','documentation_url','raw'])assert.ok(!journal.includes(s)&&!has(r,s),'not kept: '+s);
  const bad=await ask({outcome:'NOT_SENT',record_ref:null,claims:{},code:'GITHUB_REFUSED',detail:{http_status:404,resp:'ghp_'+'z'.repeat(30)}});
  assert.equal(bad.r.resp,undefined);assert.ok(!bad.journal.includes('ghp_zzzz'));assert.ok(!JSON.parse(bad.journal.trim().split('\n').find((l)=>l.includes('"end"'))).resp);
  const ok=await ask({outcome:'DELIVERED',record_ref:'ref-1',claims:{},detail:{http_status:201,resp:{message_class:'not_found'}}});assert.equal(ok.r.resp,undefined);assert.ok(!ok.journal.includes('message_class'));
});

// ---- guard-live-e2e.mjs: brief() ----
test('live e2e brief(): a failed step names http_status (null when the Broker got no answer) and the summary; a delivered step has no brief; a dirty summary is cleaned',()=>{
  assert.equal(brief({ok:true,r:{}}),undefined);
  const b=brief({ok:false,step:'deliver',r:{verdict:'ADMITTED',outcome:'NOT_SENT',code:'GITHUB_PR_REFUSED',http_status:422,resp:{message_class:'validation_failed',errors:[{resource:'PullRequest',code:'custom',field:'head',message:RAW}]}}});
  assert.deepEqual(b,{step:'deliver',why:undefined,verdict:'ADMITTED',outcome:'NOT_SENT',reason:undefined,code:'GITHUB_PR_REFUSED',http_status:422,resp:{message_class:'validation_failed',errors:[{resource:'PullRequest',field:'head',code:'custom',message_class:null}]}});
  assert.ok(!has(b,'already exists')&&!has(b,GH));
  assert.equal(brief({ok:false,step:'prepare',r:{verdict:'DENIED',reason:'X'}}).http_status,null);assert.equal('resp' in brief({ok:false,step:'prepare',r:{http_status:'422',resp:GH}}),false);
  assert.equal(brief({ok:false,step:'prepare',r:{http_status:'422'}}).http_status,null,'only an integer counts');
});
