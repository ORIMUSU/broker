// The commands guard mcp wrap-config prints carry the --dir it used, so pasting them works from a workspace that is not the default one.
// Everything under TMPDIR (= .tmp-run); HOME and XDG_STATE_HOME point there too, so the default workspace is never a real one.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,chmodSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');const GUARD=join(ROOT,'bin','guard.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gd-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const ENV={PATH:process.env.PATH,HOME:base,XDG_STATE_HOME:join(base,'state'),LANG:'C',TMPDIR:base};
const guard=(...a)=>spawnSync(process.execPath,[GUARD,...a],{encoding:'utf8',env:ENV,cwd:base,stdio:['ignore','pipe','pipe']});
const ws=join(base,'guard-ws');
const cf=join(base,'client','mcp.json');mkdirSync(dirname(cf));
const ORIGINAL=JSON.stringify({mcpServers:{fs:{command:process.execPath,args:[join(ROOT,'test','fixtures','mcp-upstream-fs.mjs')]}}},null,1)+'\n';
writeFileSync(cf,ORIGINAL);
test('wrap-config prints unwrap-config and pin commands with the --dir it used; the printed unwrap command restores the file',()=>{
  const i=guard('init','--dir',ws);assert.equal(i.status,0,i.stderr);
  const w=guard('mcp','wrap-config','--config',cf,'--dir',ws);assert.equal(w.status,0,w.stderr+w.stdout);
  assert.ok(w.stdout.includes('guard mcp unwrap-config --config '+cf+' --dir '+ws+' '),w.stdout);
  assert.ok(w.stdout.includes('guard pin mcp --dir '+ws),w.stdout);
  // a second wrap names the full unwrap command too
  const again=guard('mcp','wrap-config','--config',cf,'--dir',ws);assert.equal(again.status,2);assert.ok(again.stderr.includes('unwrap-config --config '+cf+' --dir '+ws),again.stderr);
  // without --dir the default workspace has no backup: the message says to pass the --dir wrap-config used
  const miss=guard('mcp','unwrap-config','--config',cf);assert.equal(miss.status,2);assert.match(miss.stderr,/GUARD_MCP_BACKUP_MISSING/);assert.match(miss.stderr,/same --dir that guard mcp wrap-config used/);
  // the printed command, pasted as is
  const line=w.stdout.split('\n').find((l)=>l.includes('guard mcp unwrap-config'));const m=/guard mcp unwrap-config (.*?)  restores it/.exec(line);assert.ok(m,line);
  const u=guard('mcp','unwrap-config',...m[1].split(' '));assert.equal(u.status,0,u.stderr+u.stdout);assert.equal(readFileSync(cf,'utf8'),ORIGINAL);
});
test('a workspace path with a space is printed as one quoted shell word',()=>{
  const ws2=join(base,'my ws');const cf2=join(base,'client','two.json');writeFileSync(cf2,ORIGINAL);
  assert.equal(guard('init','--dir',ws2).status,0);
  const w=guard('mcp','wrap-config','--config',cf2,'--dir',ws2);assert.equal(w.status,0,w.stderr);
  assert.ok(w.stdout.includes("--dir '"+ws2+"'"),w.stdout);
});
