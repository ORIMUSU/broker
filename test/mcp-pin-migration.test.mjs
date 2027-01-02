// Migration from an earlier version (0.7.0-rc1): guard pin mcp keeps the owner's decisions of an earlier version's signed MCP pin
// when that pin's signature verifies against the trusted owner key and the tool definition hash is unchanged; a changed definition
// becomes DENY with a reason naming the tool and the hash change; a pin whose signature fails is not replaced (fail closed);
// --decide decides a tool again. Everything runs under $TMPDIR; nothing touches the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');const FS=join(ROOT,'test','fixtures','mcp-upstream-fs.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'pm-'));
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const ENV={PATH:process.env.PATH,HOME:base,LANG:'C'};
const owner=join(base,'owner');mkdirSync(owner,{mode:0o700});const KEY=join(owner,'id_ed25519');
assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','owner','-f',KEY]).status,0);
let n=0;
const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:base});
/** a workspace whose MCP pin looks like one 0.7.0-rc1 wrote: v2 format, no policy_format, signed by the owner key */
function earlierWorkspace(){const b=join(base,'w'+(++n));mkdirSync(b);const D=join(b,'ws'),root=join(b,'root'),state=join(b,'state');mkdirSync(root);mkdirSync(state);
  const cf=join(b,'mcp.json');writeFileSync(cf,JSON.stringify({mcpServers:{fs:{command:process.execPath,args:[FS,'--root',root,'--state',state]}}}));
  assert.equal(guard('mcp','wrap-config','--config',cf,'--dir',D,'--owner-key',KEY).status,0);
  const gf=join(D,'mcp-gate','gate.json');const g=JSON.parse(readFileSync(gf,'utf8'));g.classes={'*':'DENY'};writeFileSync(gf,JSON.stringify(g,null,2));
  const p=guard('pin','mcp','--dir',D,'--decide','fs/fs_write=APPROVE');assert.equal(p.status,0,p.stderr);
  const pf=join(D,'mcp-gate','pin.json');const m=JSON.parse(readFileSync(pf,'utf8'));
  for(const e of Object.values(m.servers))delete e.policy_format;delete m.generation;
  writeFileSync(pf,JSON.stringify(m,null,2)+'\n');
  const sg=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n','immune-guard-mcp-pin-v1','-q'],{input:readFileSync(pf)});assert.equal(sg.status,0);writeFileSync(pf+'.sig',sg.stdout);
  const pin=()=>JSON.parse(readFileSync(pf,'utf8'));
  assert.equal(pin().servers.fs.decisions.fs_write,'APPROVE');
  return {D,state,pf,pin,rug:()=>writeFileSync(join(state,'rug-pull'),'')};}

test('migration re-sign: a decision of an earlier version\'s signed pin is kept when the tool definition hash is unchanged',()=>{
  const w=earlierWorkspace();
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'APPROVE');
  assert.equal(w.pin().servers.fs.policy_format,'immune-guard-pin-policy-v2');
  assert.match(r.stdout,/kept fs\/fs_write = APPROVE/);
});

test('migration re-sign: a tool whose definition hash changed becomes DENY, and the reason names the tool and the hash change',()=>{
  const w=earlierWorkspace();w.rug();
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'DENY');
  assert.match(r.stdout,/DENY fs\/fs_write: the tool definition hash changed \(before [0-9a-f]{16}\.\.\., now [0-9a-f]{16}\.\.\.\)/);
});

test('migration re-sign: a pin whose signature does not verify against the trusted owner key is not replaced',()=>{
  const w=earlierWorkspace();
  const sig=readFileSync(w.pf+'.sig','utf8').split('\n');sig[3]='A'+sig[3].slice(1);writeFileSync(w.pf+'.sig',sig.join('\n'));
  const before=readFileSync(w.pf);
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,2,r.stdout+r.stderr);
  assert.match(r.stderr,/MCP_PIN_SIGNATURE_INVALID/);assert.match(r.stderr,/does not verify against the trusted owner key/);
  assert.ok(before.equals(readFileSync(w.pf)),'the pin file is unchanged');
});

test('migration re-sign: --decide decides a kept or denied tool again',()=>{
  const w=earlierWorkspace();
  assert.equal(guard('pin','mcp','--dir',w.D).status,0);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'APPROVE');
  const r=guard('pin','mcp','--dir',w.D,'--decide','fs/fs_write=LOGGED');assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'LOGGED');
  const c=earlierWorkspace();c.rug();
  assert.equal(guard('pin','mcp','--dir',c.D).status,0);assert.equal(c.pin().servers.fs.decisions.fs_write,'DENY');
  const r2=guard('pin','mcp','--dir',c.D,'--decide','fs/fs_write=APPROVE');assert.equal(r2.status,0,r2.stderr);
  assert.equal(c.pin().servers.fs.decisions.fs_write,'APPROVE');
});

// M-S3RF-01: the migration re-sign also compares the policy hash recorded in the earlier pin with the current policy of that server.
const resign=(w,pf)=>{const sg=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',KEY,'-n','immune-guard-mcp-pin-v1','-q'],{input:readFileSync(pf)});assert.equal(sg.status,0);writeFileSync(pf+'.sig',sg.stdout);};
function policyWorkspace(){const w=earlierWorkspace();const gf=join(w.D,'mcp-gate','gate.json');
  const g=JSON.parse(readFileSync(gf,'utf8'));g.classes={'*':'DENY','fs/fs_write':'APPROVE'};
  g.arg_rules={'fs/fs_write':{forbidden_keys:['content'],rules:[{id:'path-deny',action:'DENY',when:{path:{prefix:'secret'}}}]}};
  writeFileSync(gf,JSON.stringify(g,null,2)+'\n');
  const p=guard('pin','mcp','--dir',w.D,'--decide','fs/fs_write=APPROVE');assert.equal(p.status,0,p.stderr);
  const m=JSON.parse(readFileSync(w.pf,'utf8'));for(const e of Object.values(m.servers))delete e.policy_format;delete m.generation;
  writeFileSync(w.pf,JSON.stringify(m,null,2)+'\n');resign(w,w.pf);
  assert.equal(typeof w.pin().servers.fs.policy_sha256,'string');
  const edit=(fn)=>{const x=JSON.parse(readFileSync(gf,'utf8'));fn(x);writeFileSync(gf,JSON.stringify(x,null,2)+'\n');};
  return {...w,gf,edit};}

test('migration re-sign: a loosened argument rule is not kept as APPROVE; the tool becomes DENY and the policy change is printed',()=>{
  const w=policyWorkspace();
  w.edit((g)=>{g.arg_rules['fs/fs_write'].forbidden_keys=[];g.arg_rules['fs/fs_write'].rules[0].action='LOGGED';});
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'DENY');
  assert.equal(w.pin().servers.fs.policy_format,'immune-guard-pin-policy-v2');
  assert.match(r.stdout,/DENY fs\/fs_write: the policy this pin protected changed/);
  assert.doesNotMatch(r.stdout,/kept fs\/fs_write = APPROVE/);
  assert.match(r.stdout,/policy changes for fs since the earlier pin/);
  assert.match(r.stdout,/arg_rules\.fs\/fs_write\.rules: changed .*"action":"DENY".* -> .*"action":"LOGGED"/);
  assert.match(r.stdout,/forbidden_keys/);
  assert.doesNotMatch(r.stdout,/the earlier policy is not kept/);
});

test('migration re-sign: a loosened classification is not kept as APPROVE',()=>{
  const w=policyWorkspace();
  w.edit((g)=>{g.classes['fs/fs_write']='ALLOW';});
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'DENY');
  assert.match(r.stdout,/DENY fs\/fs_write: the policy this pin protected changed/);
});

test('migration re-sign: the same rules written with a different key order are not a policy change',()=>{
  const w=policyWorkspace();
  w.edit((g)=>{const a=g.arg_rules['fs/fs_write'];const rule=a.rules[0];
    g.arg_rules={'fs/fs_write':{rules:[{when:rule.when,action:rule.action,id:rule.id}],forbidden_keys:a.forbidden_keys}};
    g.classes={'fs/fs_write':'APPROVE','*':'DENY'};});
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'APPROVE');
  assert.match(r.stdout,/kept fs\/fs_write = APPROVE/);
});

test('migration re-sign: an earlier pin without a policy hash keeps no decision',()=>{
  const w=policyWorkspace();
  const m=w.pin();delete m.servers.fs.policy_sha256;writeFileSync(w.pf,JSON.stringify(m,null,2)+'\n');resign(w,w.pf);
  const r=guard('pin','mcp','--dir',w.D);assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'DENY');
  assert.match(r.stdout,/DENY fs\/fs_write: the earlier pin records no policy hash/);
  assert.match(r.stdout,/decide again with guard pin mcp --decide fs\/fs_write=LEVEL/);
});

test('migration re-sign: after a policy change made the tool DENY, --decide decides it again',()=>{
  const w=policyWorkspace();
  w.edit((g)=>{g.arg_rules['fs/fs_write'].forbidden_keys=[];g.arg_rules['fs/fs_write'].rules[0].action='LOGGED';});
  assert.equal(guard('pin','mcp','--dir',w.D).status,0);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'DENY');
  const r=guard('pin','mcp','--dir',w.D,'--decide','fs/fs_write=APPROVE');assert.equal(r.status,0,r.stderr);
  assert.equal(w.pin().servers.fs.decisions.fs_write,'APPROVE');
});
