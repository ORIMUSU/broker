// 0.3.0-rc8 (findings of the rc7 verification): M-7 the memory write scan is complete or the write is refused (depth, size and node
// limits, scan stops); M-6 the response summary names four more refusal wordings; L-15 more credential forms (40-digit hex, AWS key id,
// folded look-alikes) and the actuator's own token erased by exact comparison; L-16 the notice-prefix check after NFKC / lower-casing /
// removing zero-width characters; L-18 the test runner sets TMPDIR itself. Unit level and the runner only; the gate sessions are in
// mcp-memory-ops.test.mjs. Loopback fake only; everything under $TMPDIR.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,copyFileSync,symlinkSync,chmodSync,realpathSync,existsSync} from 'node:fs';
import {createServer} from 'node:http';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {summarizeError,cleanSummary,TOKEN_FORM,MESSAGE_CLASSES,SUMMARY_MAX} from '../src/actuators/response-summary.mjs';
import * as PRC from '../src/actuators/github-pr-create.mjs';
import {scanWrite,flagged,SCAN_LIMITS,NOTICE_PREFIX,fold,foldNotice} from '../src/mcp/memory-ops.mjs';
import {isKnownCode,hintFor} from '../src/mcp/hints.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'rc8-'));chmodSync(base,0o700);
// (the clean-up hook is registered at the end of the file: this file awaits at the top level, and a hook registered earlier can run before the tests that follow the await)
const GH='ghp_'+'a'.repeat(36);
const HEX40=randomBytes(20).toString('hex'),AKIA='AKIA'+'IOSFODNN7EXAMPL'.padEnd(16,'E').slice(0,16),ASIA='ASIA'+'Y34FZKBOKMUTVV7A';
const has=(o,s)=>JSON.stringify(o).includes(s);

// ---------------- M-6 ----------------
test('M-6: the four wordings of a refused pull request are classes of their own, as the top-level message and as an errors[] entry\'s message',()=>{
  const W=[['not all refs are readable','not_all_refs_readable'],['Not all refs are readable.','not_all_refs_readable'],
    ['A pull request already exists for own:feature/x.','already_exists'],['a pull request already exists for own:feature/y','already_exists'],['Reference already exists','already_exists'],
    ['No commits between main and feature/x','no_commits_between'],['no commits between main and feature/x','no_commits_between'],
    ['head invalid','invalid_head_base'],['Base does not exist','invalid_head_base'],['Head branch is invalid','invalid_head_base'],['Invalid base','invalid_head_base'],['The head ref must be a branch','invalid_head_base']];
  for(const [m,c] of W){
    assert.ok(MESSAGE_CLASSES.includes(c));
    assert.deepEqual(summarizeError({message:m}),{message_class:c},'top-level: '+m);
    assert.deepEqual(summarizeError({message:'Validation Failed',errors:[{resource:'PullRequest',code:'custom',message:m}]}),
      {message_class:'validation_failed',errors:[{resource:'PullRequest',field:null,code:'custom',message_class:c}]},'entry: '+m);}
  for(const c of ['not_all_refs_readable','already_exists','no_commits_between','invalid_head_base'])assert.ok(MESSAGE_CLASSES.includes(c),c);
});
test('M-6: a head or base entry with code "invalid" is invalid_head_base even without a message; near misses and unknown wordings stay "other" (the text is not kept)',()=>{
  for(const f of ['head','base'])assert.deepEqual(summarizeError({message:'Validation Failed',errors:[{resource:'PullRequest',field:f,code:'invalid'}]}).errors,[{resource:'PullRequest',field:f,code:'invalid',message_class:'invalid_head_base'}]);
  assert.deepEqual(summarizeError({message:'Validation Failed',errors:[{resource:'PullRequest',field:'title',code:'invalid'}]}).errors,[{resource:'PullRequest',field:'title',code:'invalid',message_class:null}]);
  for(const m of ['not all refs are readable by anyone','pull request already exists','headless','no commit between main and x','the base is great','A pull request already exists for '+GH]){
    const s=summarizeError({message:'Validation Failed',errors:[{message:m}]});assert.ok(['other','already_exists'].includes(s.errors[0].message_class),m);
    assert.ok(!has(s,'headless')&&!has(s,'great')&&!has(s,GH));}
  assert.equal(summarizeError({errors:[{message:'A pull request already exists for '+GH}]}).errors[0].message_class,'other','a wording that carries a token is not classed');
  assert.deepEqual(cleanSummary({message_class:'already_exists',errors:[{resource:'PullRequest',message_class:'not_all_refs_readable'},{message_class:'made_up'},{message_class:GH}]}),
    {message_class:'already_exists',errors:[{resource:'PullRequest',field:null,code:null,message_class:'not_all_refs_readable'},{resource:null,field:null,code:null,message_class:null},{resource:null,field:null,code:null,message_class:null}]});
  assert.ok(JSON.stringify(summarizeError({message:'Validation Failed',errors:Array.from({length:9},()=>({resource:'PullRequest',field:'head',code:'invalid',message:'head invalid'}))})).length<=SUMMARY_MAX);
});

// ---------------- L-15 ----------------
test('L-15 summary: a 40-digit hex string and an AWS key id are token forms (dropped); neighbours that are not them are kept',()=>{
  for(const v of [HEX40,HEX40.toUpperCase(),AKIA,ASIA]){assert.ok(TOKEN_FORM.test(v),v);
    const s=summarizeError({message:'Not Found',errors:[{resource:v,field:v,code:v,message:v}]});assert.deepEqual(s.errors,[{resource:null,field:null,code:null,message_class:'other'}]);assert.ok(!has(s,v));}
  for(const v of [HEX40.slice(1),HEX40+'a','AKIA'+'A'.repeat(15),'akia'+'a'.repeat(16),'AKIA'+'A'.repeat(17)])
    assert.equal(summarizeError({message:'Not Found',errors:[{code:v}]}).errors[0].code,v.length<=40?v:null,'not a token form: '+v);
  assert.equal(summarizeError({message:'Not Found',errors:[{code:'x'+HEX40}]}).errors[0].code,null,'cut to 40: too long, dropped');
  assert.deepEqual(summarizeError({message:'Bad credentials '+HEX40}),{message_class:'other'});
  assert.deepEqual(cleanSummary({message_class:'not_found',errors:[{code:AKIA},{field:HEX40}]}).errors,[{resource:null,field:null,code:null,message_class:null},{resource:null,field:null,code:null,message_class:null}]);
});
test('L-15 summary: an identifier equal to (or containing) the actuator\'s own token is erased; the comparison needs {secrets} and records nothing of it; short values are ignored',()=>{
  const TK='plain-secret-value-0123456789';
  const j={message:'Validation Failed',errors:[{resource:'PullRequest',field:TK,code:'x_'+TK},{resource:'PullRequest',field:'head',code:'custom',message:'A pull request already exists for '+TK}]};
  const without=summarizeError(j);assert.equal(without.errors[0].field,TK,'without the secret the plain identifier is kept (it is not a token form)');
  const s=summarizeError(j,{secrets:[TK]});assert.deepEqual(s.errors,[{resource:'PullRequest',field:null,code:null,message_class:null},{resource:'PullRequest',field:'head',code:'custom',message_class:'other'}]);
  assert.ok(!has(s,TK)&&!has(s,'plain-secret'));
  assert.deepEqual(cleanSummary({message_class:'not_found',errors:[{field:TK,code:'ok'}]},{secrets:[TK]}).errors,[{resource:null,field:null,code:'ok',message_class:null}]);
  assert.equal(summarizeError({message:'Not Found',errors:[{code:'abc'}]},{secrets:['abc']}).errors[0].code,'abc','under 4 characters: not compared');
  assert.equal(summarizeError({message:'Not Found',errors:[{code:'abcd'}]},{secrets:['abcd']}).errors[0].code,null);
  assert.equal(summarizeError({message:'Not Found'},{secrets:[null,undefined,5,{}]}).message_class,'not_found');
});
const tok=join(base,'token');writeFileSync(tok,'plain-secret-value-0123456789\n',{mode:0o600});chmodSync(tok,0o600);
let next=null;
const srv=createServer((req,res)=>{req.resume();req.on('end',()=>{const [st,b]=next;res.writeHead(st,{'content-type':'application/json'});res.end(b);});});
await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
const cfg={api_base:'http://127.0.0.1:'+srv.address().port,token_path:tok,repos:['own/repo'],bases:['main'],head_patterns:['feature/*']};
const args={repo:'own/repo',head:'feature/x',base:'main',title:'A change',body:'Details.'};
test('L-15 github.pr_create: an answer that echoes the actuator\'s own (non-standard) token loses that value in the failure record; the four new wordings arrive as classes',async()=>{
  const run=async(status,body)=>{next=[status,body];const rt=await PRC.resolveTarget({request_id:'x',op_kind:'github.pr_create',agent:'agent:a1',args},{config:cfg});assert.equal(rt.ok,true,JSON.stringify(rt));return PRC.execute(rt.plan,'k'.repeat(32),{config:cfg});};
  const x=await run(422,JSON.stringify({message:'Validation Failed',errors:[{resource:'PullRequest',field:'plain-secret-value-0123456789',code:'custom',message:'No commits between main and feature/x'}]}));
  assert.deepEqual(x.detail.resp,{message_class:'validation_failed',errors:[{resource:'PullRequest',field:null,code:'custom',message_class:'no_commits_between'}]});assert.ok(!has(x,'plain-secret'));
  const y=await run(422,JSON.stringify({message:'Validation Failed',errors:[{resource:'PullRequest',field:'head',code:'invalid'},{resource:'PullRequest',code:'custom',message:'not all refs are readable'}]}));
  assert.deepEqual(y.detail.resp.errors.map((e)=>e.message_class),['invalid_head_base','not_all_refs_readable']);
  const z=await run(422,JSON.stringify({message:'Validation Failed',errors:[{resource:'PullRequest',code:'custom',message:'A pull request already exists for own:feature/x.'}]}));
  assert.equal(z.detail.resp.errors[0].message_class,'already_exists');
});

// ---------------- M-7 / L-15 / L-16 (scanWrite) ----------------
const nest=(levels,leaf,kind='obj')=>{let v=leaf;for(let i=0;i<levels;i++)v=kind==='arr'?[v]:{d:v};return v;};
test('M-7: SCAN_LIMITS are 64 levels, 100000 values, 4 MiB; a token at exactly 64 levels is found, at 65 and at 70 the scan is incomplete (nothing found, flagged)',()=>{
  assert.deepEqual({...SCAN_LIMITS},{depth:64,nodes:100000,chars:4*1024*1024});
  for(const kind of ['obj','arr']){
    const at64=scanWrite(nest(64,GH,kind));assert.deepEqual(at64.secret,['github_token'],kind+' 64: scanned');assert.equal(at64.scan_incomplete,undefined);
    const ok64=scanWrite(nest(64,'plain note',kind));assert.equal(ok64.scan_incomplete,undefined);assert.equal(flagged(ok64),false);
    for(const L of [65,70,1000]){const f=scanWrite(nest(L,GH,kind));assert.equal(f.scan_incomplete,'depth',kind+' '+L);assert.deepEqual(f.secret,[],'the deep token is not seen: the write must be refused for the incomplete scan');assert.equal(flagged(f),true);}
    assert.equal(scanWrite(nest(65,'plain note',kind)).scan_incomplete,'depth','also when the content is harmless');}
  assert.deepEqual(scanWrite(nest(63,{[GH]:1})).secret,['github_token'],'a key at level 64 is scanned');
  assert.equal(scanWrite({a:[{b:[{c:{d:[GH]}}]}]}).scan_incomplete,undefined,'ordinary nesting is complete');
  assert.equal(scanWrite({a:nest(70,GH),b:'x'},{secret_scan:'off'}).scan_incomplete,'depth','secret_scan off: no refusal in the gate, but flagged');
  assert.equal(scanWrite('just a string').scan_incomplete,undefined);assert.equal(scanWrite(null).scan_incomplete,undefined);assert.equal(scanWrite({n:1,b:true,z:null}).scan_incomplete,undefined);
});
test('M-7: a scan that stops early (value count, characters, an error while walking) is incomplete too; the limits can be lowered for the check',()=>{
  const lim=SCAN_LIMITS.nodes;
  assert.equal(scanWrite({a:Array.from({length:10},()=>'x')},{limits:{nodes:10}}).scan_incomplete,'nodes','11 values (the object, ten strings) are more than 10');
  assert.equal(scanWrite({a:Array.from({length:8},()=>'x')},{limits:{nodes:10}}).scan_incomplete,undefined,'10 values: exactly the limit');
  assert.equal(scanWrite({a:'x'.repeat(50)},{limits:{chars:50}}).scan_incomplete,'chars','a key and a text together are more than 50');
  assert.equal(scanWrite({a:'x'.repeat(49)},{limits:{chars:50}}).scan_incomplete,undefined,'exactly the limit');
  assert.equal(scanWrite({[GH]:'x'},{limits:{chars:5}}).scan_incomplete,'chars','a long key counts');
  const hostile=new Proxy({},{ownKeys(){throw Error('boom');}});assert.equal(scanWrite(hostile).scan_incomplete,'error');assert.equal(flagged(scanWrite(hostile)),true);
  assert.equal(scanWrite({a:Array.from({length:lim},()=>'x')}).scan_incomplete,'nodes','the real limit: 100000 values plus the object');
  assert.equal(scanWrite(Array.from({length:lim-1},()=>'x')).scan_incomplete,undefined,'array of 99999 strings + itself = 100000');
});
test('L-15 memory: a 40-digit hex string and an AWS key id are credential patterns; look-alikes with invisible or full-width characters are found; near misses and short commit ids are not',()=>{
  assert.deepEqual(scanWrite({t:'sha '+HEX40+' here'}).secret,['hex40_token']);assert.deepEqual(scanWrite({t:HEX40.toUpperCase()}).secret,['hex40_token']);
  assert.deepEqual(scanWrite({t:'key '+AKIA}).secret,['aws_key_id']);assert.deepEqual(scanWrite({[ASIA]:1}).secret,['aws_key_id']);
  assert.deepEqual(scanWrite({t:HEX40},{secret_scan:'off'}).secret,[]);
  for(const ok of [HEX40.slice(0,39),HEX40+'0',HEX40.slice(0,7),'AKIA'+'A'.repeat(15),'AKIA'+'A'.repeat(17),'akia'+'a'.repeat(16),'xAKIA'+'A'.repeat(16)])assert.deepEqual(scanWrite({t:ok}).secret,[],ok);
  assert.deepEqual(scanWrite({t:'g\u200bhp_'+'Z'.repeat(20)}).secret,['github_token'],'zero-width space inside');
  assert.deepEqual(scanWrite({t:'ｇｈｐ_'+'Z'.repeat(20)}).secret,['github_token'],'full-width letters');
  assert.deepEqual(scanWrite({t:'xo\u00adxb-12345678-abc'}).secret,['slack_bot_token'],'soft hyphen inside');
  assert.deepEqual(scanWrite({t:'AK\u2060IA'+'IOSFODNN7EXAMPLE'}).secret,['aws_key_id']);
  assert.deepEqual(scanWrite({t:'has s3cr3t-v\u200balue inside'},{secrets:['s3cr3t-value']}).secret,['upstream_secret'],'the upstream\'s own secret with an invisible character');
  assert.equal(fold('a\u200bb\ufeffc'),'abc');assert.equal(fold('ＡＢ'),'AB');
});
test('L-16: the notice prefix is found after NFKC, lower-casing, removing zero-width characters and collapsing white space',()=>{
  const forms=[NOTICE_PREFIX,NOTICE_PREFIX.toLowerCase(),NOTICE_PREFIX.toUpperCase(),'［ＩＭＭＵＮＥ Ｇｕａｒｄ ｍｅｍｏｒｙ ｎｏｔｉｃｅ］','[IMMUNE\u200b Guard memory notice]','[IM\u200dMUNE Guard memory no\ufefftice]',
    '[IMMUNE\u00a0Guard memory notice]','[IMMUNE  Guard\tmemory\nnotice]','[IMMUNE Guard me\u00admory notice]','[IMMUNE\u2060 Guard memory notice]','\u200b[IMMUNE Guard memory notice]\u200b'];
  for(const v of forms){assert.equal(scanWrite({t:'before '+v+' after'}).notice_spoof,true,JSON.stringify(v));assert.equal(scanWrite({[v]:1}).notice_spoof,true,'as a key: '+JSON.stringify(v));assert.equal(flagged(scanWrite({t:v})),true);}
  for(const v of ['IMMUNE Guard memory notice','[IMMUNE Guard memory]','memory notice','[Guard memory notice]','a note about the immune system'])assert.equal(scanWrite({t:v}).notice_spoof,false,v);
  assert.equal(foldNotice('[ＩＭＭＵＮＥ\u200b  Guard]'),'[immune guard]');
});
test('hints: MCP_MEMORY_SCAN_INCOMPLETE has its own entry and the secret hint names the new forms',()=>{
  assert.equal(isKnownCode('MCP_MEMORY_SCAN_INCOMPLETE'),true);assert.doesNotMatch(hintFor('MCP_MEMORY_SCAN_INCOMPLETE').cause,/generic MCP gate refused/);
  assert.match(hintFor('MCP_MEMORY_SCAN_INCOMPLETE').cause,/64 nesting levels/);assert.match(hintFor('MCP_MEMORY_SECRET_REFUSED').cause,/40-digit hex/);
});

// ---------------- L-18 ----------------
test('L-18: tools/run-tests.mjs sets TMPDIR to <checkout>/.tmp-run itself, whatever the caller had; it stops (exit 2) when that directory cannot be used',()=>{
  const mk=(name)=>{const d=join(base,name);mkdirSync(join(d,'tools'),{recursive:true});mkdirSync(join(d,'test'));copyFileSync(join(ROOT,'tools','run-tests.mjs'),join(d,'tools','run-tests.mjs'));
    writeFileSync(join(d,'test','seen.test.mjs'),"import test from 'node:test';import {writeFileSync} from 'node:fs';test('seen',()=>{writeFileSync('seen.txt',String(process.env.TMPDIR));});\n");return d;};
  const run=(d,env)=>spawnSync(process.execPath,[join(d,'tools','run-tests.mjs'),'--suite','core'],{cwd:d,encoding:'utf8',env:{PATH:process.env.PATH,...env}});
  const a=mk('r-a');let r=run(a,{TMPDIR:'/nonexistent-elsewhere'});assert.equal(r.status,0,r.stdout+r.stderr);assert.equal(readFileSync(join(a,'seen.txt'),'utf8'),join(realpathSync(a),'.tmp-run'));
  const b=mk('r-b');r=run(b,{});assert.equal(r.status,0,r.stdout+r.stderr);assert.equal(readFileSync(join(b,'seen.txt'),'utf8'),join(realpathSync(b),'.tmp-run'),'no TMPDIR given');
  const c=mk('r-c');const out=join(base,'elsewhere');mkdirSync(out);symlinkSync(out,join(c,'.tmp-run'));r=run(c,{});assert.equal(r.status,2);assert.match(r.stderr,/cannot use .*\.tmp-run as TMPDIR/);assert.equal(existsSync(join(c,'seen.txt')),false,'no test ran');
  const d=mk('r-d');writeFileSync(join(d,'.tmp-run'),'a file, not a directory');r=run(d,{});assert.equal(r.status,2);assert.match(r.stderr,/cannot use/);assert.equal(existsSync(join(d,'seen.txt')),false);
  const e=mk('r-e');mkdirSync(join(e,'.tmp-run'));chmodSync(join(e,'.tmp-run'),0o500);r=run(e,{});
  if(process.getuid&&process.getuid()!==0){assert.equal(r.status,2,'not writable');assert.match(r.stderr,/cannot use/);}chmodSync(join(e,'.tmp-run'),0o700);
});
test.after(()=>{srv.close();rmSync(base,{recursive:true,force:true});});
