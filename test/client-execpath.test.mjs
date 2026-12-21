// guard init client snippets name the absolute Node binary (process.execPath) as "command", so MCP clients started from a macOS GUI
// (Cursor.app, Claude Desktop) that do not inherit a shell PATH can still launch guard-mcp. Workspaces live under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,chmodSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from './rig.mjs';

const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'execp-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const guard=(...a)=>spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',env:{...process.env,TMPDIR:base}});

for(const [client,file] of [['cursor','cursor-mcp.json'],['generic','mcp-client.json']]){
  test('guard init --client '+client+' writes "command" = process.execPath (absolute) in client/'+file,()=>{
    const d=join(base,'ws-'+client);
    const r=guard('init','--dir',d,'--client',client);assert.equal(r.status,0,r.stderr);
    const cfg=JSON.parse(readFileSync(join(d,'client',file),'utf8')).mcpServers['orimusu-broker'];
    assert.equal(cfg.command,process.execPath);
    assert.equal(isAbsolute(cfg.command),true);
    assert.notEqual(cfg.command,'node');
    assert.deepEqual(cfg.args,[join(ROOT,'bin','guard-mcp.mjs'),join(d,'mcp','guard-mcp.json')]);
  });
}

test('guard init --client claude writes the absolute process.execPath in client/claude-code.txt',()=>{
  const d=join(base,'ws-claude');
  const r=guard('init','--dir',d,'--client','claude');assert.equal(r.status,0,r.stderr);
  const txt=readFileSync(join(d,'client','claude-code.txt'),'utf8');
  const line=txt.split('\n').find((l)=>l.startsWith('claude mcp add orimusu-broker -- '));
  assert.ok(line,'claude mcp add line present: '+txt);
  const cmd=line.slice('claude mcp add orimusu-broker -- '.length).split(' ')[0];
  assert.equal(cmd,JSON.stringify(process.execPath));
  assert.equal(isAbsolute(process.execPath),true);
  assert.ok(line.includes(JSON.stringify(join(ROOT,'bin','guard-mcp.mjs'))));
});
