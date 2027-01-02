// Approval UX, owner side and Broker process: guard approve (interactive with piped input, batch, escaped display), guard grant statements,
// the owner-key grant verifier with real ssh-keygen, the notification hook process, the MCP shell exposing no way to issue a grant, and the
// real Broker (tools/guard-broker.mjs): grant budget kept across a Broker restart, batch approval and the hook over the owner socket.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,existsSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {PassThrough} from 'node:stream';
import {fileURLToPath} from 'node:url';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createActuatorEngine} from '../src/actuate.mjs';
import {delegationSha} from '../src/delegation.mjs';
import {buildBatchStatement} from '../src/actuate-approval.mjs';
import {buildGrantStatement,createGrantVerifier,GRANT_NS} from '../src/grant.mjs';
import {createNotifyHook} from '../src/notify-hook.mjs';
import {interactive,approveBatchOf,approveOne,renderCard,visible,grantStatementFor,ttlMs,cardRisk} from '../src/cli/guard-approve-cli.mjs';
import {KNOWN_GATED_TOOLS} from '../src/mcp/tool-table.mjs';
import {startMock,brokerDir,startBroker} from './rig.mjs';
import {sshApprover} from './ssh-approver.mjs';
import {guardStatement} from './conformance/harness.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'auxc-'));const kids=[];
test.after(()=>{for(const k of kids)try{k();}catch{}rmSync(base,{recursive:true,force:true});});
const key=randomBytes(32);const hmac=(raw,d)=>createHmac('sha256',key).update(d+'\0'+raw).digest('hex');
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const HOST=2000;
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
function toy(kind,ns='counter:'){let calls=0;return {meta:{op_kind:kind,tool:'toy',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],target_ns:[ns]},
  resolveTarget(req){const a=req.args??{};const t=String(a.text??'');return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{bytes:Buffer.byteLength(t)},body:{content:t},body_digest:sha(t),deny_key:sha(t)}};},
  async execute(plan,k){calls++;return {outcome:'DELIVERED',record_ref:k,claims:{}};},async verify(){return {reachable:true,found:false,observed:{}};},get calls(){return calls;}};}
const D=(op='http.request',ns='counter:')=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:op,target:{kind:'counter',id_pattern:ns+'*'},conditions:[],expires_at:'2099-01-01T00:00:00Z',approval:'pre'});
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
const fakeSign=(bytes,ns)=>`FAKE:${ns}:test-approver@orimusu:${sha(bytes)}`;
function engine(acts){const dir=mkdtempSync(join(base,'e-'));chmodSync(dir,0o700);const dels=[D(),D('mail.send','mail:')];const store=new Map(dels.map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:acts,ctxFor:()=>({}),journalFile:join(dir,'j.jsonl'),hmac,delegations:{get:(s)=>store.get(s)??null},agents:new Map([['agent:a1',new Set([1000])]]),
    cardTtlMs:600000,execTimeoutMs:200,approvalMode:'test',verifier,selfUid:4242,guardUidEnabled:true,guardHostUids:[HOST]});
  const card=async(op,to,text)=>{const rid=randomBytes(16).toString('hex');const r=await e.request({request_id:rid,agent:'agent:a1',op_kind:op,delegation_sha:delegationSha(op==='mail.send'?D('mail.send','mail:'):D()),args:{to,text}},{uid:HOST});assert.equal(r.reason,'CARD_PENDING');return rid;};
  const run=async(op,rid,to,text)=>e.request({request_id:rid,agent:'agent:a1',op_kind:op,delegation_sha:delegationSha(op==='mail.send'?D('mail.send','mail:'):D()),args:{to,text}},{uid:HOST});
  const ask=async(m)=>{try{switch(m.op){case 'actuate_pending':return {ok:true,...e.pending()};case 'actuate_approve':return {ok:true,...await e.approve(m)};
    case 'actuate_reject':return {ok:true,...e.reject(m)};case 'actuate_approve_batch':return {ok:true,...await e.approveBatch(m)};default:return {ok:false,error:'UNKNOWN_OP'};}}catch(err){return {ok:false,error:err.code};}};
  return {e,card,run,ask};}
const piped=(text)=>{const s=new PassThrough();s.end(text);return s;};

test('guard approve --interactive with piped input: approve / deny / skip, agent text shown with hidden characters escaped',async()=>{
  const A=toy('http.request');const X=engine(new Map([['http.request',A]]));
  const r1=await X.card('http.request','counter:a','pay \u202eredro\u202c now\u200b\u{e0041}\nsecond line');const r2=await X.card('http.request','counter:b','two');const r3=await X.card('http.request','counter:c','three');
  let out='';const t=await interactive({ask:X.ask,sign:fakeSign,ns:'immune-guard-test-v1',input:piped('a\nd\ns\n'),out:(s)=>{out+=s;}});
  assert.deepEqual([t.approved,t.denied,t.skipped,t.failed,t.quit],[1,1,1,0,false]);
  assert.ok(out.includes('\\u202e')&&out.includes('\\u200b')&&out.includes('\\u{e0041}')&&out.includes('\\n'),out);
  assert.ok(!/[\u202e\u202c\u200b]/u.test(out)&&!out.includes('\u{e0041}'),'no hidden character reaches the terminal');
  assert.ok(out.includes('[a]pprove / [d]eny / [s]kip / [q]uit')&&out.includes('risk normal'));
  assert.equal((await X.run('http.request',r1,'counter:a','pay \u202eredro\u202c now\u200b\u{e0041}\nsecond line')).outcome,'DELIVERED');
  assert.equal((await X.run('http.request',r2,'counter:b','two')).reason,'APPROVAL_REJECTED');
  assert.equal((await X.run('http.request',r3,'counter:c','three')).reason,'CARD_PENDING');assert.equal(A.calls,1);
});
test('guard approve --interactive: quit, end of input and unknown answers decide nothing more',async()=>{
  const X=engine(new Map([['http.request',toy('http.request')]]));await X.card('http.request','counter:a','1');await X.card('http.request','counter:b','2');
  let out='';const q=await interactive({ask:X.ask,sign:fakeSign,ns:'immune-guard-test-v1',input:piped('q\n'),out:(s)=>{out+=s;}});assert.deepEqual([q.approved,q.quit],[0,true]);
  const eoi=await interactive({ask:X.ask,sign:fakeSign,ns:'immune-guard-test-v1',input:piped(''),out:()=>{}});assert.deepEqual([eoi.approved,eoi.quit],[0,true]);
  const junk=await interactive({ask:X.ask,sign:fakeSign,ns:'immune-guard-test-v1',input:piped('yes\nok\nsure\nmaybe\nno\nnah\n'),out:()=>{}});assert.deepEqual([junk.approved,junk.denied,junk.skipped],[0,0,2]);
  assert.equal(X.e.pending().cards.length,2);
  const none=engine(new Map([['http.request',toy('http.request')]]));let o2='';await interactive({ask:none.ask,sign:fakeSign,ns:'x',input:piped('a\n'),out:(s)=>{o2+=s;}});assert.match(o2,/no cards waiting/);
  const badSign=await interactive({ask:X.ask,sign:()=>null,ns:'x',input:piped('a\nq\n'),out:()=>{}});assert.equal(badSign.failed,1);
});
test('guard approve --batch: one signature for cards of one kind; the owner tool refuses >10, mixed kinds and high risk before signing',async()=>{
  const A=toy('http.request');const X=engine(new Map([['http.request',A],['mail.send',toy('mail.send','mail:')]]));
  const ids=[];for(let i=0;i<3;i++)ids.push(await X.card('http.request','counter:x'+i,'m'+i));
  let signed=0;const sign=(b,ns)=>{signed++;return fakeSign(b,ns);};
  assert.deepEqual(await approveBatchOf({ask:X.ask,sign,ns:'immune-guard-test-v1'},ids),{ok:true,count:3});assert.equal(signed,1,'one signature');
  for(const [i,id] of ids.entries())assert.equal((await X.run('http.request',id,'counter:x'+i,'m'+i)).outcome,'DELIVERED');
  assert.equal((await approveBatchOf({ask:X.ask,sign,ns:'immune-guard-test-v1'},ids)).code,'BATCH_CARD_NOT_PENDING','replay');
  const m=await X.card('mail.send','mail:a','x');const h=await X.card('http.request','counter:y','y');
  assert.equal((await approveBatchOf({ask:X.ask,sign,ns:'immune-guard-test-v1'},[h,m])).code,'BATCH_MIXED_OPS');
  assert.equal((await approveBatchOf({ask:X.ask,sign,ns:'immune-guard-test-v1'},Array.from({length:11},()=>h))).code,'BATCH_TOO_LARGE');
  assert.equal((await approveBatchOf({ask:X.ask,sign,ns:'immune-guard-test-v1'},[h,h])).code,'BATCH_DUPLICATE');
  assert.equal(signed,1,'nothing signed for a refused batch');
  assert.equal(cardRisk('authority.grant','iam:x'),'high');assert.equal(cardRisk('git.push_commits','git-commits:refs/heads/main'),'high');assert.equal(cardRisk('slack.post','slack:bots'),'normal');
  assert.equal(visible('a\u2066b\tc'),'a\\u2066b\\tc');
  assert.equal((await approveOne({ask:X.ask,sign,ns:'immune-guard-test-v1'},X.e.pending().cards.find((c)=>c.request_id===h))).ok,true);
  assert.match(renderCard(X.e.pending().cards.find((c)=>c.request_id===m),0,1),/^\[1\/1\] card [0-9a-f]{32}  mail\.send  risk normal/);
});
test('guard grant issue: the statement the owner signs (bounded, canonical); authority-widening kinds refused before signing',()=>{
  const now=Date.parse('2026-12-14T01:00:00Z');const fp='SHA256:'+'C'.repeat(43);
  const g=grantStatementFor({op:'git.push_commits',target:'git-commits:refs/heads/feature/*',uses:'20',ttl:'2h','per-window':'3600:10'},{now,fingerprint:fp,agent:'agent:local'});
  assert.equal(g.ok,true);assert.ok(g.text.startsWith('IMMUNE-GUARD-GRANT-v1\n'));
  assert.deepEqual([g.grant.max_uses,g.grant.target_kind,g.grant.expires_at,g.grant.per_window.max,g.grant.agent],[20,'git_ref','2026-12-14T03:00:00.000Z',10,'agent:local']);
  assert.equal(buildGrantStatement(g.grant).toString('utf8'),g.text);
  for(const op of ['authority.grant','mcp.call','payment.refund','resource.delete'])assert.equal(grantStatementFor({op,target:'x:y',uses:'1'},{now,fingerprint:fp,agent:'a'}).code,'GRANT_FORBIDDEN_OP',op);
  assert.equal(grantStatementFor({op:'git.push_commits',target:'git-commits:refs/heads/x',uses:'1',ttl:'8d'},{now,fingerprint:fp,agent:'a'}).code,'GUARD_USAGE');
  assert.equal(grantStatementFor({op:'git.push_commits',target:'git-commits:refs/heads/x',uses:'0'},{now,fingerprint:fp,agent:'a'}).code,'GUARD_USAGE');
  assert.deepEqual([ttlMs('30m'),ttlMs('2h'),ttlMs('7d'),ttlMs('8d'),ttlMs('2x')],[1800000,7200000,604800000,null,null]);
});
test('grant verifier: only the owner key in owner_signers, only the grant namespace (real ssh-keygen)',async()=>{
  const d=mkdtempSync(join(base,'gk-'));const k=(n)=>{const f=join(d,n);assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','t','-f',f]).status,0);return f;};
  const owner=k('owner'),other=k('other');const pub=readFileSync(owner+'.pub','utf8').split(' ').slice(0,2).join(' ');
  writeFileSync(join(d,'grant_signers'),'owner@guard.local namespaces="'+GRANT_NS+'" '+pub+'\n');spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(d,'krl')]);
  const v=createGrantVerifier({ownerSigners:join(d,'grant_signers'),krl:join(d,'krl'),principal:'owner@guard.local',sigDir:d});
  const bytes=Buffer.from('IMMUNE-GUARD-GRANT-v1\n{"x":1}\n');const sign=(key,ns)=>spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n',ns,'-q'],{input:bytes}).stdout.toString();
  assert.equal(await v(bytes,sign(owner,GRANT_NS)),true);
  assert.equal(await v(bytes,sign(other,GRANT_NS)),false,'a key that is not the owner\'s');
  assert.equal(await v(bytes,sign(owner,'immune-guard-test-v1')),false,'another namespace');
  assert.equal(await v(Buffer.from('changed'),sign(owner,GRANT_NS)),false);
  assert.equal(v.fingerprints.size,1);
  writeFileSync(join(d,'wide_signers'),'owner@guard.local namespaces="'+GRANT_NS+',immune-guard-approve-v1" '+pub+'\n');
  assert.throws(()=>createGrantVerifier({ownerSigners:join(d,'wide_signers'),krl:join(d,'krl'),principal:'owner@guard.local'}),/GRANT_SIGNERS_BAD/);
  assert.throws(()=>createGrantVerifier({ownerSigners:join(d,'grant_signers'),krl:join(d,'krl'),principal:'someone@else'}),/GRANT_SIGNERS_BAD/);
  assert.throws(()=>createGrantVerifier({ownerSigners:join(d,'nope'),krl:join(d,'krl'),principal:'owner@guard.local'}),/GRANT_CONFIG_MISSING/);
});
test('notification hook process: one JSON line of metadata on stdin, nothing else; a bad command refuses the start',async()=>{
  const d=mkdtempSync(join(base,'nh-'));const outF=join(d,'got.jsonl');const sh=join(d,'hook.sh');
  writeFileSync(sh,'#!/bin/sh\nexec /bin/cat >> '+outF+'\n',{mode:0o755});chmodSync(sh,0o755);
  const hook=createNotifyHook({command:sh,timeout_ms:2000});
  hook({event:'card',card_id:'b'.repeat(32),op:'slack.post',target:'slack:bots',risk:'normal',expires_at:'2026-12-14T01:10:00.000Z',preview:'secret text',statement:'IMMUNE',token:'xoxb-1'});
  for(let i=0;i<100&&!(existsSync(outF)&&readFileSync(outF,'utf8').endsWith('\n'));i++)await sleep(20);
  const got=readFileSync(outF,'utf8').trim().split('\n').map((l)=>JSON.parse(l));
  assert.deepEqual(got,[{event:'card',op:'slack.post',target:'slack:bots',risk:'normal',card_id:'b'.repeat(32),expires_at:'2026-12-14T01:10:00.000Z'}]);
  assert.ok(!readFileSync(outF,'utf8').includes('secret')&&!readFileSync(outF,'utf8').includes('xoxb'));
  writeFileSync(join(d,'ww.sh'),'#!/bin/sh\n',{mode:0o777});chmodSync(join(d,'ww.sh'),0o777);
  assert.throws(()=>createNotifyHook({command:join(d,'ww.sh')}),/NOTIFY_COMMAND_BAD/,'group/other writable');
  assert.throws(()=>createNotifyHook({command:'hook.sh'}),/NOTIFY_CONFIG_BAD/);assert.throws(()=>createNotifyHook({command:sh,extra:1}),/NOTIFY_CONFIG_BAD/);
});
test('the MCP shell cannot issue a grant: no MCP tool, no grant operation in its code, grant operations are owner-only in the Broker',()=>{
  assert.ok(!KNOWN_GATED_TOOLS.some((t)=>/grant_(issue|add|revoke|list)|issue_grant|guard_grant|delegat/.test(t)),KNOWN_GATED_TOOLS.join(','));
  const mcpDir=join(ROOT,'src','mcp');
  for(const f of readdirSync(mcpDir).filter((n)=>n.endsWith('.mjs'))){const t=readFileSync(join(mcpDir,f),'utf8');
    for(const bad of ['actuate_grant','grantAdd','immune-guard-grant-v1','IMMUNE-GUARD-GRANT','actuate_approve_batch'])assert.ok(!t.includes(bad),f+' mentions '+bad);}
  const b=readFileSync(join(ROOT,'tools','guard-broker.mjs'),'utf8');
  const set=(name)=>{const m=new RegExp('const '+name+'=new Set\\(\\[([^\\]]*)\\]\\)').exec(b);return m[1];};
  for(const op of ['actuate_grant_add','actuate_grant_list','actuate_grant_revoke','actuate_approve_batch']){assert.ok(set('OWNER_OPS').includes("'"+op+"'"),op);assert.ok(!set('KEYED_OPS').includes("'"+op+"'"),op);}
});
// ---- the real Broker process
function rpc(sock){const c=createConnection(sock);let buf='',n=0;const waits=new Map();c.setEncoding('utf8');
  c.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const j=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);waits.get(j.id)?.(j);waits.delete(j.id);}});
  const ready=new Promise((r,e)=>{c.once('connect',r);c.once('error',e);});
  return {call:async(o)=>{await ready;const id=++n;return new Promise((r)=>{waits.set(id,r);c.write(JSON.stringify({id,...o})+'\n');});},close:()=>c.destroy()};}
test('real Broker: grant budget across a restart, batch approval with one SSH signature, notification hook with metadata only',{timeout:120000},async()=>{
  const ap=sshApprover(base);const UID=process.getuid();
  const m=await startMock(base);kids.push(m.stop);const d=brokerDir(base,{port:m.port});
  const pub=readFileSync(ap.key+'.pub','utf8').split(' ').slice(0,2).join(' ');
  const fp='SHA256:'+createHash('sha256').update(Buffer.from(pub.split(' ')[1],'base64')).digest('base64').replace(/=+$/,'');
  writeFileSync(join(ap.A,'grant_signers'),'owner@guard.local namespaces="'+GRANT_NS+'" '+pub+'\n');
  const nd=mkdtempSync(join(base,'hook-'));const hookOut=join(nd,'notified.jsonl');writeFileSync(join(nd,'h.sh'),'#!/bin/sh\nexec /bin/cat >> '+hookOut+'\n',{mode:0o755});chmodSync(join(nd,'h.sh'),0o755);
  const EXP=new Date(Date.now()+3600000).toISOString();
  const DP={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},conditions:[],expires_at:EXP,approval:'pre'};
  const DC={...DP,approval:'card'};
  const cfg=JSON.parse(readFileSync(join(d,'guard-broker.json'),'utf8'));
  Object.assign(cfg,{delegations_path:join(d,'delegations.json'),agents:{'agent:a1':[UID]},actuators:{'discord.post':{}},approval:ap.cfg,
    grants:{owner_signers:join(ap.A,'grant_signers'),krl:ap.cfg.krl,principal:'owner@guard.local',sig_dir:ap.A},notify:{command:join(nd,'h.sh')}});
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});writeFileSync(join(d,'delegations.json'),JSON.stringify([DP,DC]),{mode:0o600});
  const start=async()=>{const r=mkdtempSync(join(base,'r-'));chmodSync(r,0o700);const sock=join(r,'b.sock');const b=await startBroker(base,d,sock,join(r,'b.ready'));kids.push(()=>b.child.kill('SIGKILL'));return {b,sock,cl:rpc(sock)};};
  let B=await start();
  const now=Date.now();const G={grant_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',target_kind:'discord_dest',target_pattern:'discord:trial',max_uses:2,
    issued_at:new Date(now).toISOString(),expires_at:new Date(now+3600000).toISOString(),issuer_fingerprint:fp};
  const st=buildGrantStatement(G).toString('utf8');
  assert.equal((await B.cl.call({op:'actuate_grant_add',statement:st,sig:ap.sign(Buffer.from(st),'immune-guard-test-v1')})).error,'GRANT_BAD_SIGNATURE','a card-namespace signature is not a grant');
  const reg=await B.cl.call({op:'actuate_grant_add',statement:st,sig:ap.sign(Buffer.from(st),GRANT_NS)});assert.equal(reg.ok&&reg.registered,true,JSON.stringify(reg));
  const use=(cl,n)=>cl.call({op:'actuate',request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(DP),args:{dest_id:'discord:trial',content:'Grant run '+n+'.'},grant_id:G.grant_id});
  for(const n of [1,2]){const r=await use(B.cl,n);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));}
  assert.equal((await use(B.cl,3)).reason,'GRANT_BUDGET_EXHAUSTED');
  B.cl.close();B.b.child.kill('SIGTERM');await B.b.exited;
  B=await start();
  assert.equal((await use(B.cl,4)).reason,'GRANT_BUDGET_EXHAUSTED','the budget does not come back after a restart');
  const gl=await B.cl.call({op:'actuate_grant_list'});assert.deepEqual(gl.grants.map((g)=>[g.uses,g.remaining,g.state]),[[2,0,'exhausted']]);
  // two owner cards (owner-card delegation, Guard statements signed by the owner key), then ONE batch signature
  const ask=(rid,text)=>{const s=guardStatement('discord:trial',text);return B.cl.call({op:'actuate',request_id:rid,agent:'agent:a1',op_kind:'discord.post',delegation_sha:delegationSha(DC),args:{dest_id:'discord:trial',content:text},proof:{statement:s,sig:ap.sign(Buffer.from(s))}});};
  const ids=[randomBytes(16).toString('hex'),randomBytes(16).toString('hex')];const texts=['Batch one secret 4829.','Batch two.'];
  for(const [i,id] of ids.entries())assert.equal((await ask(id,texts[i])).reason,'CARD_PENDING');
  const pend=await B.cl.call({op:'actuate_pending'});const cs=ids.map((id)=>pend.cards.find((c)=>c.request_id===id));
  const bytes=buildBatchStatement({op_kind:'discord.post',cards:cs.map((c)=>({request_id:c.request_id,statement_sha256:sha(Buffer.from(c.statement))}))});
  const okB=await B.cl.call({op:'actuate_approve_batch',request_ids:ids,sig:ap.sign(bytes)});assert.deepEqual([okB.ok,okB.approved,okB.count],[true,true,2],JSON.stringify(okB));
  for(const [i,id] of ids.entries()){const r=await ask(id,texts[i]);assert.deepEqual([r.verdict,r.outcome],['ADMITTED','DELIVERED'],JSON.stringify(r));}
  // the hook saw both grant runs and both cards: metadata only
  for(let i=0;i<150&&!(existsSync(hookOut)&&readFileSync(hookOut,'utf8').trim().split('\n').length>=4);i++)await sleep(20);
  const raw=readFileSync(hookOut,'utf8');const all=raw.trim().split('\n').map((l)=>JSON.parse(l));const ev=all.filter((x)=>x.event==='card');
  const gu=all.filter((x)=>x.event==='grant_use');assert.deepEqual(gu.map((x)=>[x.op,x.target,x.grant_id,x.uses,x.max_uses]),[['discord.post','discord:trial',G.grant_id,1,2],['discord.post','discord:trial',G.grant_id,2,2]]);
  for(const x of gu)assert.deepEqual(Object.keys(x).sort(),['event','grant_id','max_uses','op','risk','target','uses']);assert.equal(all.length,4);
  assert.deepEqual(ev.map((x)=>[x.event,x.op,x.target,x.risk]),[['card','discord.post','discord:trial','normal'],['card','discord.post','discord:trial','normal']]);
  assert.deepEqual(ev.map((x)=>x.card_id).sort(),[...ids].sort());
  for(const x of ev)assert.deepEqual(Object.keys(x).sort(),['card_id','event','expires_at','op','risk','target']);
  assert.ok(!raw.includes('secret')&&!raw.includes('Batch'),'no message text');
  const j=readFileSync(join(d,'actuator-journal.jsonl'),'utf8');assert.ok(!j.includes('secret 4829')&&!j.includes('BEGIN SSH SIGNATURE'));
  B.cl.close();B.b.child.kill('SIGTERM');await B.b.exited;
  // format otlp: the same event as one OTLP/JSON log record
  writeFileSync(hookOut,'');writeFileSync(join(d,'guard-broker.json'),JSON.stringify({...cfg,notify:{command:join(nd,'h.sh'),format:'otlp'}}),{mode:0o600});
  B=await start();
  const oid=randomBytes(16).toString('hex');assert.equal((await ask(oid,'OTLP card.')).reason,'CARD_PENDING');
  for(let i=0;i<150&&!readFileSync(hookOut,'utf8').endsWith('\n');i++)await sleep(20);
  const rec=JSON.parse(readFileSync(hookOut,'utf8')).resourceLogs[0].scopeLogs[0].logRecords[0];
  const attrs=Object.fromEntries(rec.attributes.map((a)=>[a.key,a.value.stringValue]));
  assert.deepEqual([rec.body.stringValue,attrs['orimusu.card_id'],attrs['orimusu.op'],attrs['orimusu.target']],['card',oid,'discord.post','discord:trial']);
  B.cl.close();B.b.child.kill('SIGTERM');await B.b.exited;
});
