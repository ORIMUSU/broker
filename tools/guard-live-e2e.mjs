#!/usr/bin/env node
// End-to-end check of the gated GitHub, Slack and Discord operations, in two modes.
//
//   --mode fake  (default)  Everything stays on this machine. A local HTTPS server plays Git smart-HTTP, the GitHub REST API (/pulls) and the
//                           Slack Web API (chat.postMessage and the history read-back); an in-process engine with a throwaway SSH owner
//                           key plays the Broker. Needs the source checkout (it reuses the local HTTPS fake from test/helpers).
//   --mode live             Talks to a running Broker over its Unix socket (--broker-sock) and signs with the owner's SSH key
//                           (--owner-key, ssh-keygen -Y sign). The Broker holds the tokens; this tool never reads or prints one.
//
// Checks (each one is a line in the JSON summary):
//   github  git.push_commits: a multi-commit, multi-file push to a new feature branch (card, owner signature, push, read back);
//           a force push, a "+" ref, an unlisted ref and a tag are refused before any request; github.pr_create (card, owner
//           signature, POST /pulls, read back); optional --close-pr afterwards.
//   slack   slack.post (chat.postMessage): card, owner signature, post, read back from the channel history.
//   discord discord.post (live only): card, owner signature, post.
//   isolation (with --secret-check-path): this process must get EACCES opening the Broker's token file.
// In both modes no token may appear in any answer, card, journal (fake) or in this tool's own output; known token shapes are scanned for.
// Approval: --approval proof (default): the agent asks the Broker to prepare the statement, the owner key signs it (the card the owner
// would see: target, text, bound hashes) and the request carries it; only keyed operations are used, so it works from another OS user.
// --approval card: for a delegation that also asks for the pending-card approval; the card is approved with a second owner signature
// through the Broker's owner operations (actuate_pending, actuate_approve), which only the Broker's own OS user may call.
// --evidence-dir DIR: also writes a non-secret evidence bundle next to the results (new files only, never overwritten):
//   results.json (the summary), head.txt + evidence-manifest.json (the source revision: git HEAD and changed files when the checkout is a
//   git work tree, and always a sha256 over the shipped source files, so a copy without .git is identified too), config-snapshot.json (the
//   settings in use; token paths and key paths are shown as "[redacted]"), os-isolation.json (the uid / gid this ran as, the result of
//   the secret-file probe, the Broker socket's owner and mode, the process's privilege flags). Every file passes the same token scan.
//   An existing DIR must be a real directory of this user that group/others cannot write: a symlink or a 0777 / 0775 directory is
//   refused before the run starts, with nothing written. Without .git (a release tarball) head.txt names the package version and the
//   source tree hash instead of a git HEAD; git is asked only when this checkout is itself the top of a work tree.
// Exit code 0 only when every check passed.
import {parseArgs} from 'node:util';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync,mkdirSync,openSync,closeSync,existsSync,statSync,lstatSync,readdirSync,realpathSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir,userInfo,release as osRelease} from 'node:os';
import {randomBytes,createHmac,createHash} from 'node:crypto';
import {createConnection} from 'node:net';
import {createServer,request as httpsRequest} from 'node:https';
import {fileURLToPath} from 'node:url';
import {buildStatement} from '../src/approval.mjs';
import {ACTUATE_CALL_TIMEOUT_MS} from '../src/actuate-limits.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {checkMkdirTarget,safeMkdirSync} from '../src/safe-mkdir.mjs';
import {brief} from './live-e2e-brief.mjs';

const HERE=dirname(fileURLToPath(import.meta.url));
const USAGE='Usage: guard-live-e2e.mjs [--mode fake|live] [--target github|slack|discord|all] [--approval proof|card]\n'+
'  live: --broker-sock PATH --owner-key PATH [--namespace NS] [--agent ID] --delegation-sha KIND=SHA (repeat)\n'+
'        [--repo OWNER/NAME --repo-clone DIR [--base-branch main] [--fetch]] [--slack-channel NAME] [--discord-channel ID]\n'+
'        [--secret-check-path FILE] [--close-pr --close-token-file FILE [--api-base URL]]\n'+
'  both: [--evidence-dir DIR]  write a non-secret evidence bundle (results, source revision, settings, OS isolation records)\n'+
'  fake: nothing else is needed; prints a JSON summary and exits 0 on PASS.\n';
let V;try{V=parseArgs({options:{mode:{type:'string',default:'fake'},target:{type:'string',default:'all'},approval:{type:'string',default:'proof'},
  'broker-sock':{type:'string'},'owner-key':{type:'string'},namespace:{type:'string',default:'immune-guard-approve-v1'},agent:{type:'string',default:'agent:a1'},
  'delegation-sha':{type:'string',multiple:true},repo:{type:'string'},'repo-clone':{type:'string'},'base-branch':{type:'string',default:'main'},fetch:{type:'boolean',default:false},
  'slack-channel':{type:'string'},'discord-channel':{type:'string'},'secret-check-path':{type:'string'},'close-pr':{type:'boolean',default:false},
  'close-token-file':{type:'string'},'evidence-dir':{type:'string'},'api-base':{type:'string',default:'https://api.github.com'},help:{type:'boolean',short:'h'}},allowPositionals:false,strict:true}).values;}
catch(e){process.stderr.write(String(e.message)+'\n'+USAGE);process.exit(2);}
if(V.help){process.stdout.write(USAGE);process.exit(0);}
const MODE=V.mode,TARGET=V.target;let APPROVAL=V.approval;
if(!['fake','live'].includes(MODE)||!['github','slack','discord','all'].includes(TARGET)||!['card','proof'].includes(APPROVAL)){process.stderr.write(USAGE);process.exit(2);}

// ---------- output bookkeeping: everything this tool prints is also scanned for tokens ----------
const outBuf=[];const say=(s)=>{outBuf.push(String(s));process.stderr.write(String(s)+'\n');};
const seen=[];const keep=(x)=>{try{seen.push(typeof x==='string'?x:JSON.stringify(x));}catch{}return x;};
const checks=[];const check=(id,ok,detail)=>{checks.push({id,ok:!!ok,...(detail!==undefined?{detail}:{})});say((ok?'PASS ':'FAIL ')+id+(detail!==undefined&&!ok?' '+JSON.stringify(detail).slice(0,300):''));return !!ok;};
const SHAPES=/(ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|ghs_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|xox[abprs]-[A-Za-z0-9-]{10,})/;
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));

// ---------- git helpers (agent side; local operations only) ----------
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_TERMINAL_PROMPT:'0',GIT_AUTHOR_NAME:'e2e',GIT_AUTHOR_EMAIL:'e2e@example.invalid',
  GIT_COMMITTER_NAME:'e2e',GIT_COMMITTER_EMAIL:'e2e@example.invalid'};
const git=(args,o={})=>{const r=spawnSync('/usr/bin/git',args,{env:GENV,input:o.input,encoding:'utf8',cwd:o.cwd??'/'});if(r.status!==0)throw Error('git '+args[0]+' failed');return r.stdout.trim();};
const gbare=(dir,args,input)=>git(['--git-dir='+dir,...args],{input});
function agentSide(dir,scratch){const run=(args,o)=>git(['-C',dir,...args],o);
  return {fetch:()=>run(['fetch','-q','origin']),tip:(branch)=>{try{return run(['rev-parse','--verify','--quiet','refs/remotes/origin/'+branch]);}catch{return null;}},
    commit(files,msg,onto){if(onto)run(['checkout','-q','--detach',onto]);
      for(const [p,c] of Object.entries(files)){const f=join(dir,p);mkdirSync(dirname(f),{recursive:true});writeFileSync(f,c);run(['add','--',p]);}
      run(['-c','commit.gpgsign=false','commit','-q','--allow-empty','-m',msg]);return run(['rev-parse','HEAD']);},
    bundle(sha,base){const name='refs/heads/e2e-'+sha.slice(0,12);run(['update-ref',name,sha]);const f=join(scratch,sha.slice(0,12)+'.bundle');
      run(['bundle','create','-q',f,name,...(base?['^'+base]:[])]);const b=readFileSync(f).toString('base64');rmSync(f,{force:true});run(['update-ref','-d',name]);return b;}};
}

// ---------- owner signature ----------
let OWNER_KEY=V['owner-key'],NS=V.namespace;
function ownerSign(statement){const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',OWNER_KEY,'-n',NS,'-q'],{input:Buffer.from(statement)});
  if(r.status!==0)throw Object.assign(Error('SIGN_FAILED'),{code:'SIGN_FAILED'});return r.stdout.toString();}

// ---------- Broker driver: in-process engine (fake) or the Broker's socket (live) ----------
function rpcClient(sock){const c=createConnection(sock);let buf='',n=0;const waits=new Map();c.setEncoding('utf8');
  c.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){let j;try{j=JSON.parse(buf.slice(0,i));}catch{j=null;}buf=buf.slice(i+1);if(j){waits.get(j.id)?.(j);waits.delete(j.id);}}});
  const ready=new Promise((r,e)=>{c.once('connect',r);c.once('error',e);});c.on('error',()=>{});
  return {call:async(o)=>{await ready;const id=++n;return new Promise((res,rej)=>{const t=setTimeout(()=>{waits.delete(id);rej(Error('BROKER_TIMEOUT'));},ACTUATE_CALL_TIMEOUT_MS);
    waits.set(id,(j)=>{clearTimeout(t);const {id:_i,ok,...rest}=j;res(ok===false?{error:j.error??'BROKER_ERROR',...rest}:rest);});c.write(JSON.stringify({id,...o})+'\n');});},close:()=>c.destroy()};}

const cleanups=[];
let D=null;   // {actuate,prepare,pending,approve}
const DEL={};  // op_kind -> delegation sha (for the current approval route)
const DEL_BY={card:{},pre:{}};const useApproval=(a)=>{APPROVAL=a;for(const k of Object.keys(DEL))delete DEL[k];Object.assign(DEL,a==='card'?DEL_BY.card:DEL_BY.pre);};
let FAKE=null; // fake-mode state

async function setupFake(){
  for(const k of Object.keys(process.env))if(/^GIT_/.test(k)||k==='SSH_ASKPASS')delete process.env[k];   // the in-process actuators refuse an inherited git environment
  let gitFake,Approver;
  try{gitFake=await import('../test/helpers/git-https-fake.mjs');Approver=await import('../test/ssh-approver.mjs');}
  catch{process.stderr.write('FAKE_MODE_NEEDS_CHECKOUT: fake mode reuses test/helpers from the source checkout\n');process.exit(2);}
  const {startFake,makeCert}=gitFake;
  const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gle-'));chmodSync(base,0o700);cleanups.push(()=>rmSync(base,{recursive:true,force:true}));
  const cert=makeCert(join(base,'cert'));
  const ap=Approver.sshApprover(base);OWNER_KEY=ap.key;NS='immune-guard-test-v1';
  const ghToken='ghp_'+randomBytes(18).toString('hex'),slackToken='xoxb-'+randomBytes(14).toString('hex');
  const tokDir=join(base,'tokens');mkdirSync(tokDir,{mode:0o700});chmodSync(tokDir,0o700);
  const tokFile=(n,t)=>{const p=join(tokDir,n);writeFileSync(p,t+'\n',{mode:0o600});chmodSync(p,0o600);return p;};
  const ghFile=tokFile('github',ghToken),slackFile=tokFile('slack',slackToken);
  // local Git smart-HTTP remote
  const root=join(base,'remote');mkdirSync(join(root,'own'),{recursive:true});const bare=join(root,'own/repo.git');
  git(['init','-q','--bare',bare]);gbare(bare,['config','receive.denyNonFastForwards','true']);gbare(bare,['config','http.receivepack','true']);
  const blob=gbare(bare,['hash-object','-w','--stdin'],'x\n');const tree=gbare(bare,['mktree'],'100644 blob '+blob+'\tREADME\n');
  const first=gbare(bare,['commit-tree',tree,'-m','initial']);gbare(bare,['update-ref','refs/heads/main',first]);
  const gitSrv=await startFake({root,caFile:cert.caFile,keyFile:cert.keyFile,token:ghToken});cleanups.push(()=>gitSrv.stop());
  // local REST fake (GitHub /pulls and Slack Web API)
  const rest=await startRest(cert,ghToken,slackToken);cleanups.push(()=>rest.stop());
  const restBase='https://127.0.0.1:'+rest.port;
  const cfgs={
    'git.push_commits':{remote:'https://'+gitSrv.host+'/own/repo.git',allow_host:gitSrv.host,allow_repo:'own/repo.git',token_path:ghFile,work:join(base,'broker-work.git'),
      refs:['refs/heads/main'],ref_patterns:['refs/heads/feature/*'],test_only:true,test_ca_file:cert.caFile},
    'github.pr_create':{api_base:restBase,test_only:true,test_ca_file:cert.caFile,token_path:ghFile,repos:['own/repo'],bases:['main'],head_patterns:['feature/*']},
    'slack.post':{api_base:restBase,test_only:true,test_ca_file:cert.caFile,token_path:slackFile,channels:{'ops-alerts':'C0OPS0001'}}};
  const mods={'git.push_commits':await import('../src/actuators/git-push-commits.mjs'),'github.pr_create':await import('../src/actuators/github-pr-create.mjs'),'slack.post':await import('../src/actuators/slack-post.mjs')};
  const {createActuatorEngine}=await import('../src/actuate.mjs');const {createSshVerifier}=await import('../src/sshsig.mjs');
  const verifier=createSshVerifier({mode:'test',allowedSigners:ap.cfg.allowed_signers,krl:ap.cfg.krl,sigDir:ap.cfg.sig_dir});
  const delegations=new Map();
  for(const [kind,m] of Object.entries(mods))for(const approval of ['card','pre']){
    const d={v:1,delegator:'owner:e2e',agent:V.agent,op_kind:kind,target:{kind:m.meta.target_kind,id_pattern:m.meta.target_ns[0]+'*'},conditions:[{fact:'chars',cmp:'le',value:100000}],
      expires_at:new Date(Date.now()+3600000).toISOString(),approval};delegations.set(delegationSha(d),d);DEL_BY[approval==='card'?'card':'pre'][kind]=delegationSha(d);}
  useApproval(APPROVAL);
  const AGENT=1000,key=randomBytes(32);const jdir=join(base,'journal');mkdirSync(jdir,{mode:0o700});chmodSync(jdir,0o700);const journal=join(jdir,'actuator-journal.jsonl');
  const eng=createActuatorEngine({actuators:new Map(Object.entries(mods)),ctxFor:(k)=>({config:cfgs[k]}),journalFile:journal,
    hmac:(raw,dm)=>createHmac('sha256',key).update(dm+'\0'+raw).digest('hex'),delegations:{get:(s)=>delegations.get(s)??null},agents:new Map([[V.agent,new Set([AGENT])]]),
    approvalMode:'test',guardUidEnabled:false,selfUid:4242,verifier});
  const peer={uid:AGENT};
  D={actuate:(r)=>eng.request(r,peer),prepare:(r)=>eng.prepare(r,peer),pending:async()=>eng.pending(),approve:(rid,sig)=>eng.approve({request_id:rid,sig})};
  const scratch=join(base,'agent-scratch');mkdirSync(scratch,{mode:0o700});
  const clone=join(base,'agent-clone');git(['clone','-q','--no-tags',bare,clone]);
  FAKE={base,bare,first,gitSrv,rest,secrets:[ghToken,slackToken],cfgs,tokenFiles:[ghFile,slackFile],journal:()=>existsSync(journal)?readFileSync(journal,'utf8'):'',
    agent:agentSide(clone,scratch),repo:'own/repo',baseBranch:'main',apiBase:restBase,caFile:cert.caFile,ghFile,slackChannel:'ops-alerts'};
}

/** a local HTTPS fake of the GitHub REST pull request calls and the Slack Web API calls the actuators make */
function startRest(cert,ghToken,slackToken){
  const n={requests:0,posts:0,gets:0,patches:0,authBad:0};const slack=new Map(),prs=new Map();let id=7000;
  const srv=createServer({key:cert.key,cert:cert.cert},(req,res)=>{const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{n.requests++;
    const body=Buffer.concat(cs).toString('utf8');const send=(st,o)=>{res.writeHead(st,{'content-type':'application/json'});res.end(JSON.stringify(o));};
    const u=new URL(req.url,'https://127.0.0.1');const isSlack=u.pathname.startsWith('/api/');
    if(req.headers.authorization!=='Bearer '+(isSlack?slackToken:ghToken)){n.authBad++;return send(401,{ok:false,error:'invalid_auth'});}
    if(req.method==='POST')n.posts++;else if(req.method==='PATCH')n.patches++;else n.gets++;
    if(req.method==='POST'&&u.pathname==='/api/chat.postMessage'){const j=JSON.parse(body);const ts=(1700000000+id++)+'.000100';slack.set(j.channel+'-'+ts,j.text);return send(200,{ok:true,channel:j.channel,ts});}
    if(req.method==='GET'&&u.pathname==='/api/conversations.history'){const t=slack.get(u.searchParams.get('channel')+'-'+u.searchParams.get('latest'));
      return send(200,t===undefined?{ok:true,messages:[]}:{ok:true,messages:[{ts:u.searchParams.get('latest'),text:t}]});}
    let m=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls$/.exec(u.pathname);
    if(req.method==='POST'&&m){const j=JSON.parse(body);const k=id++;prs.set(k,{repo:m[1],number:k,head:j.head,base:j.base,title:j.title,body:j.body,state:'open'});return send(201,{number:k,state:'open'});}
    m=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls\/(\d+)$/.exec(u.pathname);
    if(m){const r=prs.get(Number(m[2]));if(!r||r.repo!==m[1])return send(404,{});
      if(req.method==='PATCH'){const j=JSON.parse(body);if(j.state==='closed')r.state='closed';return send(200,{number:r.number,state:r.state});}
      if(req.method==='GET')return send(200,{number:r.number,state:r.state,title:r.title,body:r.body,head:{ref:r.head},base:{ref:r.base}});}
    send(404,{});});});
  return new Promise((r)=>srv.listen(0,'127.0.0.1',()=>r({port:srv.address().port,n,prs,slack,stop:()=>new Promise((x)=>{srv.closeAllConnections?.();srv.close(()=>x());})})));
}

// ---------- the gated flow ----------
const okDelivered=(r)=>r&&r.verdict==='ADMITTED'&&r.outcome==='DELIVERED'&&r.verify==='MATCH';
/** the owner-signed statement for a prepared request (what the Guard's approval card carries): target, shown text, bound hashes */
function signedStatement(kind,prep){const exp=Date.now()+60000;
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},recipient:{id:prep.target_id},purpose:{text:'p'},reasons:[],
    issued_at:new Date(exp-60000).toISOString(),expires_at:new Date(exp).toISOString(),policy:'p',env:'E-C',preview:{files:[],text:prep.content},bind_sha256:prep.bind_sha256,op_kind:kind}).bytes.toString('utf8');
  keep(st);return {statement:st,sig:ownerSign(st)};}
async function gated(kind,args){
  if(!DEL[kind])return {ok:false,step:'delegation',why:'no --delegation-sha for '+kind};
  const rid=randomBytes(16).toString('hex');const req={request_id:rid,agent:V.agent,op_kind:kind,delegation_sha:DEL[kind],args};
  const prep=keep(await D.prepare(req));if(prep.verdict!=='PREPARED')return {ok:false,step:'prepare',r:prep};
  let proof;try{proof=signedStatement(kind,prep);}catch(e){return {ok:false,step:'sign',why:e.code??'SIGN_FAILED'};}
  if(APPROVAL==='card'){   // a delegation that also asks for the owner's approval card: the card is approved with a second signature
    const r1=keep(await D.actuate({...req,proof}));
    if(!(r1.verdict==='UNRESOLVED'&&JSON.stringify(r1).includes('CARD_PENDING')))return {ok:false,step:'card',r:r1};
    const p=keep(await D.pending());const card=(p.cards||[]).find((c)=>c.request_id===rid);
    if(!card||typeof card.statement!=='string')return {ok:false,step:'pending',why:p.error??'card not listed'};
    let sig;try{sig=ownerSign(card.statement);}catch(e){return {ok:false,step:'sign',why:e.code??'SIGN_FAILED'};}
    const a=keep(await D.approve(rid,sig));if(!a.approved)return {ok:false,step:'approve',r:a};
    try{proof=signedStatement(kind,prep);}catch(e){return {ok:false,step:'sign',why:e.code??'SIGN_FAILED'};}
  }
  const r2=keep(await D.actuate({...req,proof}));return {ok:okDelivered(r2),step:'deliver',r:r2,card:prep.content??null};
}
/** non-secret audit facts of a delivered operation (never a token, never the card text); a failed one keeps the short failure summary */
const auditOf=(g,extra={})=>g.ok?{...extra,record_ref:typeof g.r?.record_ref==='string'?g.r.record_ref:null}:brief(g);
/** a request the Broker must refuse while resolving the target (before any credential or network use): prepare must not succeed */
async function refused(kind,args){const rid=randomBytes(16).toString('hex');
  const r=keep(await D.prepare({request_id:rid,agent:V.agent,op_kind:kind,delegation_sha:DEL[kind],args}));
  const code=r.code??r.reason??r.error??null;
  return {ok:r.verdict!=='PREPARED'&&!!code&&code!=='PREPARE_RATE_LIMITED',r:{verdict:r.verdict,outcome:'NOT_EXECUTED',reason:code}};}
// ---------- checks ----------
const stamp=Date.now().toString(36);
async function githubChecks(){
  const live=MODE==='live';let agent,repoName,baseBranch,scratch;
  if(live){
    if(!V.repo||!V['repo-clone']){check('github.config',false,'live github checks need --repo OWNER/NAME and --repo-clone DIR');return;}
    repoName=V.repo;baseBranch=V['base-branch'];scratch=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gle-'));chmodSync(scratch,0o700);cleanups.push(()=>rmSync(scratch,{recursive:true,force:true}));
    agent=agentSide(V['repo-clone'],scratch);if(V.fetch)agent.fetch();
  }else{agent=FAKE.agent;repoName=FAKE.repo;baseBranch=FAKE.baseBranch;scratch=null;agent.fetch();}
  const branch='feature/e2e-'+stamp,ref='refs/heads/'+branch;
  const tip=agent.tip(baseBranch);if(!tip){check('github.base',false,'no origin/'+baseBranch+' in the agent clone');return;}
  const c1=agent.commit({['e2e-'+stamp+'/guide.md']:'# Guide\n',['e2e-'+stamp+'/.hidden-note']:'note\n'},'e2e change 1',tip);
  const c2=agent.commit({['e2e-'+stamp+'/app.txt']:'app '+stamp+'\n'},'e2e change 2',c1);
  const args={ref,new_sha:c2,bundle:agent.bundle(c2,tip),create:true};
  const s0=FAKE?await FAKE.gitSrv.stats():null;
  const g1=await gated('git.push_commits',args);check('github.push_commits.feature_branch',g1.ok,auditOf(g1,{branch,head_sha:c2}));
  if(g1.ok&&FAKE){const got=(()=>{try{return gbare(FAKE.bare,['rev-parse','--verify','--quiet',ref]);}catch{return null;}})();
    check('github.push_commits.read_back',got===c2&&gbare(FAKE.bare,['rev-parse','refs/heads/main'])===FAKE.first,{remote_tip:got?got.slice(0,12):null});
    const s1=await FAKE.gitSrv.stats();check('github.push_commits.one_authorized_push',s1.pushes-s0.pushes===1&&s1.authBad===0,{pushes:s1.pushes-s0.pushes,authBad:s1.authBad});}
  // refusals: no card, no request
  const s2=FAKE?await FAKE.gitSrv.stats():null;let bad=[];const codes={};
  for(const [name,a] of [['force',{...args,force:true}],['plus_ref',{...args,ref:'+'+ref}],['unlisted_ref',{...args,ref:'refs/heads/release/1'}],['tag',{...args,ref:'refs/tags/e2e-'+stamp}]]){
    const r=await refused('git.push_commits',a);codes[name]=r.r.reason;if(!r.ok)bad.push({name,verdict:r.r.verdict,outcome:r.r.outcome,reason:r.r.reason});}
  check('github.push_commits.force_and_protected_refused',bad.length===0,bad.length?bad:codes);
  if(FAKE){const s3=await FAKE.gitSrv.stats();check('github.push_commits.refusals_sent_0_requests',s3.requests===s2.requests&&s3.pushes===s2.pushes,{requests:s3.requests-s2.requests});}
  // pull request
  const prArgs={repo:repoName,head:branch,base:baseBranch,title:'E2E check '+stamp,body:'Opened by the end-to-end check.\n\nSafe to close.'};
  const g2=await gated('github.pr_create',prArgs);
  const m=g2.ok?/^pr-(\d+)-/.exec(String(g2.r.record_ref??'')):null;const num=m?Number(m[1]):null;
  check('github.pr_create',g2.ok,auditOf(g2,{pr_number:num}));
  if(g2.ok&&FAKE){const pr=FAKE.rest.prs.get(num);check('github.pr_create.read_back',!!pr&&pr.head===branch&&pr.base==='main'&&pr.title===prArgs.title&&[...FAKE.rest.prs.values()].length===1,{number:num});}
  if(V['close-pr']){
    if(!num)check('github.pr_close',false,'no pull request number to close');
    else{const tf=FAKE?FAKE.ghFile:V['close-token-file'];if(!tf)check('github.pr_close',false,'--close-pr needs --close-token-file');
      else{const cr=await closePr(FAKE?FAKE.apiBase:V['api-base'],FAKE?FAKE.caFile:null,tf,repoName,num);check('github.pr_close',cr.state==='closed',{status:cr.status,state:cr.state});}}
  }
}
function closePr(apiBase,ca,tokenFile,repo,number){return new Promise((resolve)=>{let token;try{token=readFileSync(tokenFile,'utf8').trim();}catch{return resolve({status:0,state:null});}
  const u=new URL(apiBase+'/repos/'+repo+'/pulls/'+number);const body=JSON.stringify({state:'closed'});
  const rq=httpsRequest({hostname:u.hostname,port:u.port||443,path:u.pathname,method:'PATCH',...(ca?{ca:readFileSync(ca)}:{}),
    headers:{authorization:'Bearer '+token,accept:'application/vnd.github+json','x-github-api-version':'2022-11-28','user-agent':'guard-live-e2e','content-type':'application/json','content-length':Buffer.byteLength(body)}},
    (res)=>{const cs=[];res.on('data',(c)=>cs.push(c));res.on('end',()=>{let j={};try{j=JSON.parse(Buffer.concat(cs).toString('utf8'));}catch{}resolve({status:res.statusCode,state:j.state??null});});});
  rq.on('error',()=>resolve({status:0,state:null}));rq.setTimeout(30000,()=>rq.destroy());rq.end(body);});}

async function slackChecks(sfx=''){
  const channel=MODE==='live'?V['slack-channel']:FAKE.slackChannel;
  if(!channel){check('slack.config',false,'live slack checks need --slack-channel NAME');return;}
  const text='End-to-end check message '+stamp+' '+randomBytes(3).toString('hex');
  const g=await gated('slack.post',{channel,text});check('slack.post'+sfx,g.ok,auditOf(g));
  if(g.ok&&FAKE){const hits=[...FAKE.rest.slack.values()].filter((t)=>t===text).length;check('slack.post.read_back'+sfx,hits===1,{messages:hits});
    check('slack.post.authorized'+sfx,FAKE.rest.n.posts>=1&&FAKE.rest.n.authBad===0,{authBad:FAKE.rest.n.authBad});}
}
async function discordChecks(){
  if(MODE==='fake'){say('SKIP discord: fake mode has no Discord endpoint (the loopback receiver tests cover it)');checks.push({id:'discord.post',ok:true,skipped:'fake mode'});return;}
  if(!V['discord-channel']){check('discord.config',false,'live discord checks need --discord-channel ID');return;}
  const g=await gated('discord.post',{dest_id:V['discord-channel'],content:'End-to-end check message '+stamp});check('discord.post',g.ok,brief(g));
}
const ISO={secret_check:null};   // raw OS isolation records for the evidence bundle (codes and metadata only)
function isolationCheck(){const p=V['secret-check-path'];if(!p)return;
  let code='OPENED';try{const fd=openSync(p,'r');closeSync(fd);}catch(e){code=e.code??'ERROR';}
  ISO.secret_check={path:p,open_result:code,expected:'EACCES'};
  check('isolation.secret_file_unreadable',code==='EACCES',{result:code});}


// ---------- evidence bundle (--evidence-dir): non-secret records only ----------
const ROOT=join(HERE,'..');
const sha256=(b)=>createHash('sha256').update(b).digest('hex');
// git is asked only when ROOT itself is the top of a work tree (ROOT/.git exists and git names ROOT as the top level): a copy without .git
// that happens to sit inside some other repository must not report that repository's HEAD.
const realOf=(p)=>{try{return realpathSync(p);}catch{return null;}};
const IS_GIT=(()=>{if(!existsSync(join(ROOT,'.git')))return false;
  const r=spawnSync('/usr/bin/git',['-C',ROOT,'rev-parse','--show-toplevel'],{env:GENV,encoding:'utf8',timeout:10000});
  return r.status===0&&realOf(r.stdout.trim())===realOf(ROOT);})();
const tryGit=(args)=>{if(!IS_GIT)return null;const r=spawnSync('/usr/bin/git',['-C',ROOT,...args],{env:GENV,encoding:'utf8',timeout:10000});return r.status===0?r.stdout:null;};
/** the source revision: git HEAD (when ROOT is a git work tree) and a sha256 over bin/, src/, tools/ (always) */
function sourceRevision(){
  const head=(tryGit(['rev-parse','HEAD'])??'').trim();const status=tryGit(['status','--short','--untracked-files=no']);
  const files=[];const walk=(rel)=>{let es;try{es=readdirSync(join(ROOT,rel),{withFileTypes:true});}catch{return;}
    for(const e of es.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){const p=rel+'/'+e.name;if(e.isDirectory())walk(p);else if(e.isFile())files.push(p);}};
  for(const d of ['bin','src','tools'])walk(d);
  const lines=files.map((p)=>{try{return sha256(readFileSync(join(ROOT,p)))+'  '+p;}catch{return 'unreadable  '+p;}});
  let version=null;try{version=JSON.parse(readFileSync(join(ROOT,'package.json'),'utf8')).version??null;}catch{}
  return {git_head:/^[0-9a-f]{40,64}$/.test(head)?head:null,git_status_short:status===null?null:status.split('\n').filter(Boolean).slice(0,200),
    git_work_tree:IS_GIT,source_files:files.length,source_tree_sha256:sha256(lines.join('\n')+'\n'),package_version:version};}
/** settings in use, without a secret: token / key / credential paths and values are shown as "[redacted]" */
const SECRET_KEY=/token|secret|password|passphrase|credential|auth|cookie|private|key/i;
function redact(x,depth=0){if(depth>6)return '[redacted]';if(Array.isArray(x))return x.map((v)=>redact(v,depth+1));
  if(x&&typeof x==='object'){const o={};for(const [k,v] of Object.entries(x))o[k]=SECRET_KEY.test(k)&&typeof v!=='boolean'?'[redacted]':redact(v,depth+1);return o;}
  return typeof x==='string'&&SHAPES.test(x)?'[redacted]':x;}
function configSnapshot(){
  const s={mode:MODE,target:TARGET,approval:V.approval,namespace:NS,agent:V.agent,base_branch:V['base-branch'],fetch:V.fetch,close_pr:V['close-pr'],api_base:V['api-base'],
    broker_sock:V['broker-sock']??null,repo:V.repo??null,repo_clone:V['repo-clone']??null,slack_channel:V['slack-channel']??null,discord_channel:V['discord-channel']??null,
    secret_check_path:V['secret-check-path']??null,owner_key:V['owner-key']?'[redacted]':null,close_token_file:V['close-token-file']?'[redacted]':null,
    delegation_sha:{...DEL_BY.pre,...DEL_BY.card},actuate_call_timeout_ms:ACTUATE_CALL_TIMEOUT_MS};
  if(FAKE&&FAKE.cfgs)s.actuator_config=redact(FAKE.cfgs);
  return s;}
const modeOf=(st)=>'0'+(st.mode&0o7777).toString(8);
const kindOf=(st)=>st.isSocket()?'socket':st.isFile()?'file':st.isDirectory()?'directory':st.isSymbolicLink()?'symlink':'other';
function osIsolation(){
  const statOf=(p)=>{if(!p)return null;try{const st=lstatSync(p);return {path:p,type:kindOf(st),mode:modeOf(st),uid:st.uid,gid:st.gid};}catch(e){return {path:p,error:e.code??'ERROR'};}};
  let user=null;try{user=userInfo().username;}catch{}
  let proc=null;try{proc={};for(const l of readFileSync('/proc/self/status','utf8').split('\n')){const m=/^(NoNewPrivs|Seccomp|CapInh|CapPrm|CapEff|CapBnd|CapAmb):\s*(\S+)/.exec(l);if(m)proc[m[1]]=m[2];}}catch{proc=null;}
  return {uid:process.getuid(),gid:process.getgid(),euid:process.geteuid(),egid:process.getegid(),groups:process.getgroups(),user,node:process.version,kernel:osRelease(),
    secret_check:ISO.secret_check,broker_socket:MODE==='live'?statOf(V['broker-sock']):null,
    broker_socket_dir:MODE==='live'&&V['broker-sock']?statOf(dirname(V['broker-sock'])):null,
    token_files:FAKE&&FAKE.tokenFiles?FAKE.tokenFiles.map((p)=>{const s=statOf(p);return s?{...s,path:'[redacted]'}:null;}):null,proc_status:proc};}
/** the bundle's texts (built while the fake's files still exist); written after the summary */
function buildEvidence(){const rev=sourceRevision();
  // without .git (a release tarball) head.txt still names the source: the package version and the source tree hash
  const headTxt=rev.git_head?rev.git_head+'\n':'no-git-head\npackage_version '+(rev.package_version??'unknown')+'\nsource_tree_sha256 '+rev.source_tree_sha256+'\n';
  return {rev,files:{'head.txt':headTxt,'config-snapshot.json':JSON.stringify(configSnapshot(),null,1)+'\n','os-isolation.json':JSON.stringify(osIsolation(),null,1)+'\n'}};}
/** write new files only (never overwrite an earlier bundle): [names] | throws */
/** the evidence directory: new (created 0700) or an existing real directory of this user that group/others cannot write; a symlink, another
 *  file type, another owner or a g/o-writable mode (0777, 0775, ...) is refused before anything is written: null | code */
function evidenceDirProblem(dir){
  if(typeof dir!=='string'||!dir)return 'EVIDENCE_DIR_BAD';
  try{checkMkdirTarget(dir);}catch(e){return e&&e.code==='PATH_PSEUDO_FS'?'EVIDENCE_DIR_PSEUDO_FS':'EVIDENCE_DIR_BAD';}   // /proc and /sys: never a recursive mkdir there
  let st;try{st=lstatSync(dir);}catch(e){if(e&&e.code==='ENOENT'){const p=dirname(dir);let ps;try{ps=lstatSync(p);}catch{return null;}   // mkdir -p makes it
      return ps.isSymbolicLink()&&!existsSync(p)?'EVIDENCE_DIR_BAD':null;}return 'EVIDENCE_DIR_BAD';}
  if(st.isSymbolicLink())return 'EVIDENCE_DIR_SYMLINK';
  if(!st.isDirectory())return 'EVIDENCE_DIR_BAD';
  if(st.uid!==process.getuid())return 'EVIDENCE_DIR_OWNER';
  if(st.mode&0o022)return 'EVIDENCE_DIR_WRITABLE';
  return null;}
function writeEvidence(dir,files){const pr=evidenceDirProblem(dir);if(pr)throw Object.assign(Error(pr),{code:pr});
  safeMkdirSync(dir,{mode:0o700});const st=lstatSync(dir);if(st.isSymbolicLink()||!st.isDirectory()||(st.mode&0o022))throw Object.assign(Error('EVIDENCE_DIR_BAD'),{code:'EVIDENCE_DIR_BAD'});
  for(const [n,t] of Object.entries(files))writeFileSync(join(dir,n),t,{mode:0o600,flag:'wx'});return Object.keys(files);}

// ---------- main ----------
let exitCode=1;
// --evidence-dir is checked before the run, so a symlinked or group/other-writable directory stops everything with nothing written
if(V['evidence-dir']!==undefined){const pr=evidenceDirProblem(V['evidence-dir']);
  if(pr){process.stdout.write(JSON.stringify({mode:MODE,target:TARGET,pass:false,checks:0,failed:['evidence.dir'],evidence:{dir:V['evidence-dir'],error:pr}})+'\n');process.exit(1);}}
try{
  isolationCheck();
  let sock=null;
  if(MODE==='fake')await setupFake();
  else{
    if(!V['broker-sock']||!V['owner-key']){check('live.config',false,'live mode needs --broker-sock and --owner-key');}
    else{for(const e of V['delegation-sha']){const i=e.indexOf('=');if(i>0)DEL_BY[APPROVAL==='card'?'card':'pre'][e.slice(0,i)]=e.slice(i+1);}
      useApproval(APPROVAL);
      sock=rpcClient(V['broker-sock']);cleanups.push(()=>sock.close());
      D={actuate:(r)=>sock.call({op:'actuate',...r}),prepare:(r)=>sock.call({op:'actuate_prepare',...r}),pending:()=>sock.call({op:'actuate_pending'}),approve:(rid,sig)=>sock.call({op:'actuate_approve',request_id:rid,sig})};}
  }
  if(D){
    if(TARGET==='github'||TARGET==='all')await githubChecks();
    if(TARGET==='slack'||TARGET==='all')await slackChecks();
    if(TARGET==='discord'||(TARGET==='all'&&MODE==='live'&&V['discord-channel']))await discordChecks();
    // the same flow with the other approval route, once, against the local fake
    if(MODE==='fake'&&TARGET==='all'&&V.approval==='proof'){useApproval('card');await slackChecks('.with_card');useApproval('proof');}
  }
}catch(e){check('run',false,{error:String(e&&e.code||e&&e.message||e).slice(0,200)});}
// ---------- evidence (before cleanup: the fake's files still exist), leak scan, cleanup, summary ----------
let EVID=null;
if(V['evidence-dir']){try{EVID=buildEvidence();}catch(e){check('evidence.build',false,{error:String(e&&e.code||e&&e.message||e).slice(0,200)});}}
let leakOk=true,leakDetail=[];
{const hay=seen.join('\n')+'\n'+outBuf.join('\n')+(FAKE?'\n'+FAKE.journal():'')+(EVID?'\n'+Object.values(EVID.files).join('\n'):'');
 const known=(FAKE?FAKE.secrets:[]);for(const t of known){if(hay.includes(t)||hay.includes(t.slice(5))){leakOk=false;leakDetail.push('known token');}}
 const m=SHAPES.exec(hay);if(m){leakOk=false;leakDetail.push('token shape');}}
check('no_token_in_answers_cards_journal_output',leakOk,leakDetail);
// a bundle that failed the scan is not written at all
if(EVID&&!leakOk){check('evidence.token_scan',false,leakDetail);EVID=null;}
let cleanOk=true;for(const f of cleanups.reverse()){try{await f();}catch{cleanOk=false;}}
const failed=checks.filter((c)=>!c.ok);
const summary={mode:MODE,target:TARGET,approval:V.approval,pass:failed.length===0&&checks.length>0&&cleanOk,checks:checks.length,failed:failed.map((c)=>c.id),cleanup:cleanOk?'done':'incomplete',
  ...(EVID?{source:{git_head:EVID.rev.git_head,source_tree_sha256:EVID.rev.source_tree_sha256}}:{}),results:checks};
if(EVID){   // results.json and the manifest name exactly what was written; a failed write fails the run
  const dir=V['evidence-dir'];
  try{const res=JSON.stringify(summary,null,1)+'\n';if(SHAPES.test(res))throw Object.assign(Error('SUMMARY_TOKEN_SHAPE'),{code:'SUMMARY_TOKEN_SHAPE'});
    const files={...EVID.files,'results.json':res};writeEvidence(dir,files);
    const man={tool:'guard-live-e2e',created_at:new Date().toISOString(),mode:MODE,target:TARGET,pass:summary.pass,source:EVID.rev,
      files:Object.entries(files).map(([name,t])=>({name,bytes:Buffer.byteLength(t),sha256:sha256(t)}))};
    writeEvidence(dir,{'evidence-manifest.json':JSON.stringify(man,null,1)+'\n'});summary.evidence={dir,files:[...Object.keys(files),'evidence-manifest.json']};}
  catch(e){summary.pass=false;summary.evidence={dir,error:String(e&&e.code||'EVIDENCE_WRITE_FAILED').slice(0,60)};}
}
const text=JSON.stringify(summary,null,1);
// the summary itself must not carry a token shape either
if(SHAPES.test(text)){process.stdout.write(JSON.stringify({mode:MODE,pass:false,error:'SUMMARY_TOKEN_SHAPE'})+'\n');exitCode=1;}
else{process.stdout.write(text+'\n');exitCode=summary.pass?0:1;}
process.exit(exitCode);
