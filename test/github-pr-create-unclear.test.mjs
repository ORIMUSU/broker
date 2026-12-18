// github.pr_create: a success status (2xx) whose answer has no readable pull request number (no number, not a positive integer, a
// body that is not JSON, or any 2xx other than 201) is UNKNOWN GITHUB_PR_ANSWER_UNCLEAR, never NOT_SENT: the server accepted the
// request and may have opened the pull request. 201 with a number stays DELIVERED; a refusal stays NOT_SENT. Loopback HTTP only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,chmodSync} from 'node:fs';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import * as PRC from '../src/actuators/github-pr-create.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'prc-'));chmodSync(base,0o700);
const token='ghp_'+'c'.repeat(36);const tok=join(base,'token');writeFileSync(tok,token+'\n',{mode:0o600});chmodSync(tok,0o600);
let next=null;let posts=0;
const srv=createServer((req,res)=>{const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{if(req.method==='POST')posts++;
  const [status,body]=next??[404,'{}'];res.writeHead(status,{'content-type':'application/json'});res.end(body);});});
await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
test.after(()=>{srv.close();rmSync(base,{recursive:true,force:true});});
const cfg={api_base:'http://127.0.0.1:'+srv.address().port,token_path:tok,repos:['own/repo'],bases:['main'],head_patterns:['feature/*']};
const args={repo:'own/repo',head:'feature/x',base:'main',title:'A change',body:'Details.'};
const run=async(status,body)=>{next=[status,body];const rt=await PRC.resolveTarget({request_id:'x',op_kind:'github.pr_create',agent:'agent:a1',args},{config:cfg});
  assert.equal(rt.ok,true,JSON.stringify(rt));return PRC.execute(rt.plan,'k'.repeat(32),{config:cfg});};

test('2xx without a readable pull request number: UNKNOWN GITHUB_PR_ANSWER_UNCLEAR (the pull request may exist), never NOT_SENT',async()=>{
  const cases=[[201,'{}'],[201,'{"number":0}'],[201,'{"number":-3}'],[201,'{"number":"7"}'],[201,'{"number":7.5}'],[201,'{"number":null}'],[201,'not json'],[201,''],
    [200,'{"number":5}'],[200,'{}'],[202,'{"number":6}'],[204,'']];
  for(const [st,body] of cases){const p0=posts;const x=await run(st,body);
    assert.deepEqual([x.outcome,x.code,x.record_ref],['UNKNOWN','GITHUB_PR_ANSWER_UNCLEAR',null],st+' '+body+' '+JSON.stringify(x));
    assert.equal(x.detail.http_status,st);assert.equal(posts-p0,1,'one request');assert.ok(!JSON.stringify(x).includes(token));}
});
test('unchanged: 201 with a number is DELIVERED; 4xx is NOT_SENT; 5xx is UNKNOWN GITHUB_5XX',async()=>{
  const ok=await run(201,'{"number":42,"state":"open"}');assert.equal(ok.outcome,'DELIVERED');assert.match(ok.record_ref,/^pr-42-[0-9a-f]{12}$/);
  assert.deepEqual([(await run(422,'{"message":"exists"}')).outcome,(await run(422,'{}')).code],['NOT_SENT','GITHUB_PR_REFUSED']);
  assert.deepEqual([(await run(401,'{}')).code,(await run(403,'{}')).code,(await run(404,'{}')).code],['GITHUB_AUTH_FAILED','GITHUB_AUTH_FAILED','GITHUB_REFUSED']);
  const e=await run(502,'{}');assert.deepEqual([e.outcome,e.code],['UNKNOWN','GITHUB_5XX']);
});
