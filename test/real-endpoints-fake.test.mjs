// Real-endpoint mode of slack.post (Slack Bot API chat.postMessage), github.release and github.pr_create (GitHub REST), tested against a LOCAL HTTPS
// server on 127.0.0.1 with a throwaway self-signed certificate made inside the test directory. No request leaves this machine.
// Checked: the owner card is required (no signature -> nothing sent), the owner-signed card sends exactly one request with
// Authorization: Bearer <token>, the token never appears in an answer, the card or the journal, the certificate is really verified, and
// every config that names another host, plain http to a non-loopback host, a real host without real_endpoint:true, or a private CA for a
// real host is refused before any request (0 requests). The real hosts (https://slack.com, https://api.github.com) are only checked for
// config acceptance; nothing connects to them.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {mkdtempSync,rmSync,chmodSync,writeFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHmac,randomBytes} from 'node:crypto';
import * as SLACK from '../src/actuators/slack-post.mjs';
import * as GH from '../src/actuators/github-release.mjs';
import * as PRC from '../src/actuators/github-pr-create.mjs';
import {endpointOf} from '../src/actuators/api-endpoint.mjs';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {declaredBind} from '../src/actuate-approval.mjs';
import {createSshVerifier} from '../src/sshsig.mjs';
import {guardStatement,proofFields} from './conformance/harness.mjs';
import {makeCert} from './helpers/git-https-fake.mjs';
import {sshApprover} from './ssh-approver.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'rep-'));chmodSync(base,0o700);
const servers=[];test.after(()=>{for(const s of servers)s.close();rmSync(base,{recursive:true,force:true});});
const cert=makeCert(join(base,'cert'));
const AGENT=1000,HOST=2000;
/** a local HTTPS fake for both APIs. answer(req,body) may override; counts every request and every Authorization header */
async function fake({token,answer=null}){const n={requests:0,authOk:0,authBad:0,posts:0,gets:0};const recs=new Map();let id=5000;
  const srv=createServer({key:cert.key,cert:cert.cert},(req,res)=>{const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{n.requests++;
    const body=Buffer.concat(cs).toString('utf8');const send=(st,o,h={})=>{res.writeHead(st,{'content-type':'application/json',...h});res.end(JSON.stringify(o));};
    if(req.headers.authorization!=='Bearer '+token){n.authBad++;return send(401,{ok:false,error:'invalid_auth'});}
    n.authOk++;if(req.method==='POST')n.posts++;else n.gets++;
    if(answer){const a=answer(req,body);if(a)return send(a.status,a.body,a.headers);}
    const u=new URL(req.url,'https://127.0.0.1');
    if(req.method==='POST'&&u.pathname==='/api/chat.postMessage'){const j=JSON.parse(body);const ts=(1700000000+id++)+'.000100';recs.set(j.channel+'-'+ts,j.text);return send(200,{ok:true,channel:j.channel,ts});}
    if(req.method==='GET'&&u.pathname==='/api/conversations.history'){const t=recs.get(u.searchParams.get('channel')+'-'+u.searchParams.get('latest'));
      return send(200,t===undefined?{ok:true,messages:[]}:{ok:true,messages:[{ts:u.searchParams.get('latest'),text:t}]});}
    let m=/^\/repos\/([\w.-]+\/[\w.-]+)\/releases$/.exec(u.pathname);
    if(req.method==='POST'&&m){if(req.headers['x-github-api-version']!=='2022-11-28'||!req.headers['user-agent'])return send(400,{});const j=JSON.parse(body);const k=String(id++);
      recs.set(k,{repo:m[1],tag_name:j.tag_name,body:j.body});return send(201,{id:Number(k),tag_name:j.tag_name});}
    m=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls$/.exec(u.pathname);
    if(req.method==='POST'&&m){if(req.headers['x-github-api-version']!=='2022-11-28'||!req.headers['user-agent']||req.headers.accept!=='application/vnd.github+json')return send(400,{});const j=JSON.parse(body);
      if([...recs.values()].some((x)=>x&&x.pr&&x.repo===m[1]&&x.head===j.head))return send(422,{message:'A pull request already exists'});const k=String(id++);
      recs.set('pr'+k,{pr:true,repo:m[1],number:Number(k),head:j.head,base:j.base,title:j.title,body:j.body});return send(201,{number:Number(k),state:'open'});}
    m=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls\/(\d+)$/.exec(u.pathname);
    if(req.method==='GET'&&m){const r=recs.get('pr'+m[2]);return r&&r.repo===m[1]?send(200,{number:r.number,state:'open',title:r.title,body:r.body,head:{ref:r.head},base:{ref:r.base}}):send(404,{});}
    m=/^\/repos\/([\w.-]+\/[\w.-]+)\/releases\/(\d+)$/.exec(u.pathname);
    if(req.method==='GET'&&m){const r=recs.get(m[2]);return r&&r.repo===m[1]?send(200,{id:Number(m[2]),tag_name:r.tag_name,body:r.body}):send(404,{});}
    send(404,{});});});
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));servers.push(srv);return {port:srv.address().port,n,srv};}
function tokenFile(tok){const d=mkdtempSync(join(base,'tok-'));chmodSync(d,0o700);const p=join(d,'token');writeFileSync(p,tok+'\n',{mode:0o600});return p;}
const ap=sshApprover(base);
const verifier=createSshVerifier({mode:'test',allowedSigners:ap.cfg.allowed_signers,krl:ap.cfg.krl,sigDir:ap.cfg.sig_dir});
function engine(act,cfg,pattern){const kind=act.meta.op_kind;const dir=mkdtempSync(join(base,'j-'));chmodSync(dir,0o700);const key=randomBytes(32);const file=join(dir,'actuator-journal.jsonl');
  const d={v:1,delegator:'owner:t',agent:'agent:a1',op_kind:kind,target:{kind:act.meta.target_kind,id_pattern:pattern},conditions:[{fact:'chars',cmp:'le',value:10000}],
    expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  const e=createActuatorEngine({actuators:new Map([[kind,act]]),ctxFor:()=>({config:cfg}),journalFile:file,hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),
    delegations:{get:(s)=>s===delegationSha(d)?d:null},agents:new Map([['agent:a1',new Set([AGENT])]]),approvalMode:'test',guardHostUids:[HOST],guardUidEnabled:true,selfUid:4242,verifier});
  const ask=(args,proof)=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:kind,delegation_sha:delegationSha(d),args,...(proof?{proof}:{})},{uid:AGENT});
  const card=(args)=>{const rt=act.resolveTarget({request_id:'card',op_kind:kind,agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true,JSON.stringify(rt));
    const statement=guardStatement(rt.plan.target_id,rt.plan.body.content,undefined,undefined,{...proofFields(declaredBind(rt.plan)),op_kind:kind});
    return {statement,proof:{statement,sig:ap.sign(Buffer.from(statement))}};};
  return {ask,card,journal:()=>{try{return readFileSync(file,'utf8');}catch{return '';}}};}
const httpsCfg=(port,extra)=>({api_base:'https://127.0.0.1:'+port,test_only:true,test_ca_file:cert.caFile,...extra});

test('Slack Bot API over HTTPS: no owner signature sends nothing; the signed card sends exactly one chat.postMessage with the bearer token, read back; the token is in no answer, card or journal',async()=>{
  const token='xoxb-canary-'+randomBytes(12).toString('hex');const f=await fake({token});
  const cfg=httpsCfg(f.port,{token_path:tokenFile(token),channels:{'ops-alerts':'C0OPS0001'}});const E=engine(SLACK,cfg,'slack:*');
  const args={channel:'ops-alerts',text:'Deploy of build 42 finished'};
  const no=await E.ask(args);assert.deepEqual([no.verdict,no.reason],['DENIED','IFC_PROOF_REQUIRED']);assert.equal(f.n.requests,0,'nothing sent without the card');
  const {statement,proof}=E.card(args);
  const r=await E.ask(args,proof);assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.deepEqual([f.n.posts,f.n.authOk,f.n.authBad],[1,2,0],'one post + one read-back, both with the bearer token');
  const again=await E.ask(args,proof);assert.equal(again.verdict,'DENIED','a signed card is used once');assert.equal(f.n.posts,1);
  for(const [what,s] of [['answer',JSON.stringify([no,r,again])],['card',statement],['journal',E.journal()]])assert.ok(!s.includes(token)&&!s.includes(token.slice(5)),what+' carries no token');
});
test('Slack: an unknown channel, another host, plain http, a real host without real_endpoint, a private CA for a real host: refused before any request',async()=>{
  const token='xoxb-canary-'+randomBytes(12).toString('hex');const f=await fake({token});const tp=tokenFile(token);const chs={'ops-alerts':'C0OPS0001'};
  const rt=(cfg,args={channel:'ops-alerts',text:'hi'})=>SLACK.resolveTarget({request_id:'x',op_kind:'slack.post',agent:'agent:a1',args},{config:cfg});
  assert.equal(rt(httpsCfg(f.port,{token_path:tp,channels:chs}),{channel:'random',text:'hi'}).code,'SLACK_UNKNOWN_CHANNEL');
  for(const cfg of [{api_base:'https://evil.example',real_endpoint:true},{api_base:'http://slack.com',real_endpoint:true},{api_base:'https://slack.com'},
    {api_base:'https://slack.com',real_endpoint:true,test_only:true,test_ca_file:cert.caFile},{api_base:'https://slack.com:8443',real_endpoint:true},
    {api_base:'https://slack.com/api',real_endpoint:true},{api_base:'https://hooks.slack.com',real_endpoint:true},{api_base:'https://slack.com.evil.example',real_endpoint:true},
    {api_base:'https://user:pw@slack.com',real_endpoint:true},{api_base:'https://127.0.0.1:'+f.port,test_ca_file:cert.caFile},{api_base:'ftp://127.0.0.1:'+f.port}])
    assert.equal(rt({...cfg,token_path:tp,channels:chs}).code,'SLACK_NOT_READY',JSON.stringify(cfg));
  assert.equal(f.n.requests,0,'0 requests');
  // the real Slack origin is accepted only with real_endpoint:true and a bot token (config check only; nothing connects)
  assert.equal(rt({api_base:'https://slack.com',real_endpoint:true,token_path:tp,channels:chs}).ok,true);
  assert.equal(rt({api_base:'https://slack.com',real_endpoint:true,token_path:tokenFile('xoxp-user-'+randomBytes(8).toString('hex')),channels:chs}).code,'SLACK_NOT_READY','user token refused');
  assert.equal(endpointOf({api_base:'https://slack.com',real_endpoint:true},SLACK.REAL_ORIGIN).mode,'real');
});
test('Slack: the server certificate is verified (no private CA -> no request reaches the handler); ok:false and 429 are classified; a redirect is not followed',async()=>{
  const token='xoxb-canary-'+randomBytes(12).toString('hex');const tp=tokenFile(token);const chs={'ops-alerts':'C0OPS0001'};
  const plan=(cfg)=>SLACK.resolveTarget({request_id:'x',op_kind:'slack.post',agent:'agent:a1',args:{channel:'ops-alerts',text:'hi'}},{config:cfg}).plan;
  {const f=await fake({token});const cfg={api_base:'https://127.0.0.1:'+f.port,token_path:tp,channels:chs};
   const r=await SLACK.execute(plan(cfg),'k1',{config:cfg});assert.deepEqual([r.outcome,r.code],['UNKNOWN','SLACK_NO_ANSWER']);assert.equal(f.n.requests,0,'TLS refused before any HTTP request');}
  for(const [ans,code,extra] of [[{status:200,body:{ok:false,error:'not_in_channel'}},'SLACK_NOT_IN_CHANNEL',{slack_error:'not_in_channel'}],
    [{status:200,body:{ok:false,error:'channel_not_found'}},'SLACK_CHANNEL_NOT_FOUND',{}],[{status:200,body:{ok:false,error:'token_revoked'}},'SLACK_AUTH_FAILED',{}],
    [{status:200,body:{ok:false,error:'msg_too_long'}},'SLACK_API_ERROR',{slack_error:'msg_too_long'}],[{status:429,body:{ok:false},headers:{'retry-after':'7'}},'SLACK_RATE_LIMITED',{retry_after_s:7}],
    [{status:301,body:{},headers:{location:'https://127.0.0.1:1/x'}},'SLACK_REFUSED',{}]]){
    const f=await fake({token,answer:()=>ans});const cfg=httpsCfg(f.port,{token_path:tp,channels:chs});
    const r=await SLACK.execute(plan(cfg),'k2',{config:cfg});assert.deepEqual([r.outcome,r.code],['NOT_SENT',code],JSON.stringify(r));
    for(const [k,v] of Object.entries(extra))assert.equal(r.detail[k],v,k);assert.equal(f.n.requests,1,'one request, no retry, no redirect followed');
    assert.ok(!JSON.stringify(r).includes(token));}
});
test('GitHub release over HTTPS: card required, one signed POST with the bearer token and the API version header, read back; token never leaked; wrong repo / host refused with 0 requests',async()=>{
  const token='ghp_canary'+randomBytes(12).toString('hex');const f=await fake({token});const tp=tokenFile(token);
  const cfg=httpsCfg(f.port,{token_path:tp,repos:['acme/app']});const E=engine(GH,cfg,'github:*');
  const args={repo:'acme/app',tag:'v1.2.0',name:'1.2.0',notes:'Bug fixes'};
  const no=await E.ask(args);assert.deepEqual([no.verdict,no.reason],['DENIED','IFC_PROOF_REQUIRED']);assert.equal(f.n.requests,0);
  const {statement,proof}=E.card(args);const r=await E.ask(args,proof);assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.deepEqual([f.n.posts,f.n.authBad],[1,0]);
  for(const [what,s] of [['answer',JSON.stringify([no,r])],['card',statement],['journal',E.journal()]])assert.ok(!s.includes(token)&&!s.includes(token.slice(4)),what+' carries no token');
  const rt=(c,a=args)=>GH.resolveTarget({request_id:'x',op_kind:'github.release',agent:'agent:a1',args:a},{config:c});
  const n0=f.n.requests;
  assert.equal(rt(cfg,{...args,repo:'acme/other'}).code,'GITHUB_UNKNOWN_REPO');
  for(const c of [{api_base:'https://api.github.com'},{api_base:'https://evil.example',real_endpoint:true},{api_base:'http://api.github.com',real_endpoint:true},
    {api_base:'https://github.com',real_endpoint:true},{api_base:'https://api.github.com',real_endpoint:true,test_only:true,test_ca_file:cert.caFile},{api_base:'https://api.github.com:444',real_endpoint:true}])
    assert.equal(rt({...c,token_path:tp,repos:['acme/app']}).code,'GITHUB_NOT_READY',JSON.stringify(c));
  assert.equal(f.n.requests,n0,'0 requests');
  assert.equal(rt({api_base:'https://api.github.com',real_endpoint:true,token_path:tp,repos:['acme/app']}).ok,true,'real API origin accepted only with real_endpoint (config check only)');
  assert.equal(rt({api_base:'https://api.github.com',real_endpoint:true,token_path:tp,repos:['acme/../x']}).code,'GITHUB_NOT_READY');
  {const f2=await fake({token:'ghp_other'+randomBytes(8).toString('hex')});const c2=httpsCfg(f2.port,{token_path:tp,repos:['acme/app']});
   const r2=await GH.execute(rt(c2).plan,'k',{config:c2});assert.deepEqual([r2.outcome,r2.code],['NOT_SENT','GITHUB_AUTH_FAILED']);assert.ok(!JSON.stringify(r2).includes(token));}
});

test('GitHub pull request over HTTPS: card required, one signed POST /pulls with the bearer token and API headers, read back by number; token never leaked; refusals send nothing',async()=>{
  const token='ghp_canary'+randomBytes(12).toString('hex');const f=await fake({token});const tp=tokenFile(token);
  const cfg=httpsCfg(f.port,{token_path:tp,repos:['acme/app'],bases:['main'],head_patterns:['feature/*']});const E=engine(PRC,cfg,'github-pr:*');
  const args={repo:'acme/app',head:'feature/login',base:'main',title:'Add login page',body:'Adds the login page.\n\nTested locally.'};
  const no=await E.ask(args);assert.deepEqual([no.verdict,no.reason],['DENIED','IFC_PROOF_REQUIRED']);assert.equal(f.n.requests,0,'nothing sent without the card');
  const {statement,proof}=E.card(args);const r=await E.ask(args,proof);assert.deepEqual([r.verdict,r.outcome,r.verify],['ADMITTED','DELIVERED','MATCH'],JSON.stringify(r));
  assert.match(r.record_ref,/^pr-\d+-[0-9a-f]{12}$/);assert.deepEqual([f.n.posts,f.n.gets,f.n.authBad],[1,1,0],'one POST and one read-back, both authorized');
  const again=await E.ask(args,proof);assert.equal(again.verdict,'DENIED','a signed card is used once');assert.equal(f.n.posts,1);
  // a card signed for one title does not cover another title or another head
  const other=await E.ask({...args,title:'Add login page (changed)'},proof);assert.notEqual(other.verdict,'ADMITTED');
  const other2=await E.ask({...args,head:'feature/other'},proof);assert.notEqual(other2.verdict,'ADMITTED');assert.equal(f.n.posts,1);
  for(const [what,s] of [['answer',JSON.stringify([no,r,again,other,other2])],['card',statement],['journal',E.journal()]])assert.ok(!s.includes(token)&&!s.includes(token.slice(4)),what+' carries no token');
  const rt=(c,a=args)=>PRC.resolveTarget({request_id:'x',op_kind:'github.pr_create',agent:'agent:a1',args:a},{config:c});const n0=f.n.requests;
  for(const [a,code] of [[{...args,repo:'acme/other'},'GITHUB_UNKNOWN_REPO'],[{...args,base:'release/1'},'GITHUB_PR_BASE_NOT_ALLOWED'],[{...args,head:'main'},'GITHUB_PR_HEAD_NOT_ALLOWED'],
    [{...args,head:'hotfix/x'},'GITHUB_PR_HEAD_NOT_ALLOWED'],[{...args,head:'evil:feature/x'},'GITHUB_PR_HEAD_BAD'],[{...args,head:'feature/../main'},'GITHUB_PR_HEAD_BAD'],
    [{...args,title:''},'GITHUB_PR_TITLE_BAD'],[{...args,title:'a\u202Eb'},'GITHUB_PR_TITLE_BAD'],[{...args,title:'x'.repeat(257)},'GITHUB_PR_TITLE_BAD'],
    [{...args,body:'b'.repeat(65537)},'GITHUB_PR_BODY_TOO_LARGE'],[{...args,draft:true},'GITHUB_ARGS_BAD']])assert.equal(rt(cfg,a).code,code,JSON.stringify(a).slice(0,80));
  for(const c of [{api_base:'https://api.github.com'},{api_base:'https://evil.example',real_endpoint:true},{api_base:'http://api.github.com',real_endpoint:true},
    {api_base:'https://github.com',real_endpoint:true},{api_base:'https://api.github.com',real_endpoint:true,test_only:true,test_ca_file:cert.caFile},{api_base:'https://api.github.com:444',real_endpoint:true},
    {api_base:'https://api.github.com/repos',real_endpoint:true},{api_base:'https://127.0.0.1:'+f.port,test_ca_file:cert.caFile}])
    assert.equal(rt({...c,token_path:tp,repos:['acme/app']}).code,'GITHUB_NOT_READY',JSON.stringify(c));
  assert.equal(f.n.requests,n0,'0 requests for every refusal');
  assert.equal(rt({api_base:'https://api.github.com',real_endpoint:true,token_path:tp,repos:['acme/app'],head_patterns:['feature/*']}).ok,true,'real API origin accepted only with real_endpoint (config check only; nothing connects)');
  // a second pull request for the same head: 422 from the service, NOT_SENT, no retry; a wrong token: GITHUB_AUTH_FAILED
  const dup=await PRC.execute(rt(cfg).plan,'k-dup',{config:cfg});assert.deepEqual([dup.outcome,dup.code],['NOT_SENT','GITHUB_PR_REFUSED']);assert.ok(!JSON.stringify(dup).includes(token));
  {const f2=await fake({token:'ghp_other'+randomBytes(8).toString('hex')});const c2=httpsCfg(f2.port,{token_path:tp,repos:['acme/app'],head_patterns:['feature/*']});
   const r2=await PRC.execute(rt(c2).plan,'k',{config:c2});assert.deepEqual([r2.outcome,r2.code],['NOT_SENT','GITHUB_AUTH_FAILED']);assert.ok(!JSON.stringify(r2).includes(token));}
  // the certificate is verified: without the private CA nothing reaches the handler
  {const c3={api_base:'https://127.0.0.1:'+f.port,token_path:tp,repos:['acme/app'],head_patterns:['feature/*']};const n1=f.n.requests;
   const r3=await PRC.execute(rt(c3).plan,'k3',{config:c3});assert.deepEqual([r3.outcome,r3.code],['UNKNOWN','GITHUB_NO_ANSWER']);assert.equal(f.n.requests,n1);}
});
