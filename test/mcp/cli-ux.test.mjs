// Human-facing command lines: bin/guard-mcp.mjs (--help / -h, --version / -v, no argument, unknown option, --explain: case, unknown code,
// no code, M8_RECEIVER_* before M8_), bin/mcp-shell-admin.mjs (--help / --version, hints) and tools/guard-approve-mcp.mjs (unreachable socket).
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {SERVER_NAME,SERVER_VERSION} from '../../src/mcp/tool-table.mjs';
import {hintFor,isKnownCode,knownCodeList} from '../../src/mcp/hints.mjs';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..','..');
const BIN=join(ROOT,'bin','guard-mcp.mjs');
const PKG_VERSION=JSON.parse(readFileSync(join(ROOT,'package.json'),'utf8')).version;
const env={...process.env};delete env.IMMUNE_MCP_HINTS;
const run=(args)=>spawnSync(process.execPath,[BIN,...args],{encoding:'utf8',env,timeout:15000});
test('--help and -h print the usage on stdout and exit 0 (never read as a config path)',()=>{
  for(const a of ['--help','-h']){const r=run([a]);assert.equal(r.status,0,a);assert.equal(r.stderr,'',a);assert.match(r.stdout,/^usage: guard-mcp <absolute path of the config file>/);assert.match(r.stdout,/--explain <CODE>/);assert.match(r.stdout,/--version/);assert.doesNotMatch(r.stdout+r.stderr,/STARTUP_CONFIG_PATH_NOT_ABSOLUTE/);}
});
test('--version and -v print the server version and exit 0',()=>{
  for(const a of ['--version','-v']){const r=run([a]);assert.equal(r.status,0,a);assert.equal(r.stderr,'');assert.equal(r.stdout,`${SERVER_NAME} ${SERVER_VERSION} (package ${PKG_VERSION})\n`);}
});
test('no argument: LAUNCH_USAGE first, then one line with the cause and where to look; exit 2',()=>{
  const r=run([]);assert.equal(r.status,2);assert.equal(r.stdout,'');const l=r.stderr.split('\n');
  assert.equal(l[0],'LAUNCH_USAGE');assert.match(l[1],/^no config path given: .*--help.*--explain LAUNCH_USAGE/);assert.equal(l[2],'');assert.equal(l.length,3);
});
test('an unknown option is a usage error, not a config path',()=>{
  const r=run(['--bogus']);assert.equal(r.status,2);assert.equal(r.stdout,'');assert.match(r.stderr,/^LAUNCH_USAGE\nunknown option: /);assert.doesNotMatch(r.stderr,/STARTUP_CONFIG/);
});
test('--explain: known code exits 0 with cause and next step; lowercase is accepted',()=>{
  for(const c of ['LAUNCH_USAGE','launch_usage',' Launch_Usage ']){const r=run(['--explain',c]);assert.equal(r.status,0,c);assert.match(r.stdout,/^LAUNCH_USAGE\ncause: .+\nnext step: .+\n$/,c);assert.equal(r.stderr,'');}
  const a=run(['--explain','ARGS_UNKNOWN_FIELD']);assert.equal(a.status,0);assert.match(a.stdout,/input schema/);
});
test('--explain: an unknown code exits 2 and lists the known codes; a missing code is a usage error',()=>{
  const r=run(['--explain','NO_SUCH_CODE']);assert.equal(r.status,2);assert.equal(r.stdout,'');assert.match(r.stderr,/^unknown code: NO_SUCH_CODE\nknown codes: .*LAUNCH_USAGE.*WIRING_S4_PIN_MISMATCH/);assert.match(r.stderr,/MCP-QUICKSTART\.md, section 8/);
  const w=run(['--explain','../etc/passwd']);assert.equal(w.status,2);assert.match(w.stderr,/unknown code: \(not a code\)/,'input that is not a code is never echoed');
  const m=run(['--explain']);assert.equal(m.status,2);assert.equal(m.stdout,'');assert.match(m.stderr,/^usage: guard-mcp --explain <CODE>\nknown codes: .*LAUNCH_USAGE.*M8_RECEIVER_\*/);assert.match(m.stderr,/section 8/);
});
test('hints: known codes have their own entry; the list expands groups',()=>{
  assert.equal(isKnownCode('STARTUP_LOCK_HELD'),true);assert.equal(isKnownCode('NO_SUCH_CODE'),false);assert.equal(isKnownCode('launch_usage'),false,'the bin uppercases; the module takes codes only');
  const l=knownCodeList();assert.ok(l.includes('STARTUP_CONFIG_SYMLINK'));assert.ok(l.includes('WIRING_*'));assert.ok(l.every((x)=>/^[A-Z][A-Z0-9_]*\*?$/.test(x)),l.join(','));
  assert.ok(hintFor('NO_SUCH_CODE'),'the generic fallback still exists for the refusal hint lines');
});
test('--explain M8_RECEIVER_*: the approval receiver (section 11), not the block / nonce store; generic M8_ codes keep the store hint',()=>{
  for(const c of ['M8_RECEIVER_JOURNAL_FAILED','M8_RECEIVER_SOCKET_UNSAFE','m8_receiver_expired','M8_RECEIVER_REPLAY','M8_RECEIVER_BINDING_MISMATCH','M8_RECEIVER_BAD_REQUEST','M8_RECEIVER_LISTEN_FAILED']){
    const r=run(['--explain',c]);assert.equal(r.status,0,c);assert.equal(r.stderr,'',c);
    assert.match(r.stdout,/^M8_RECEIVER_[A-Z_]+\ncause: the approval receiver /,c);assert.match(r.stdout,/section 11 "Approval receiver for production"/,c);
    assert.doesNotMatch(r.stdout,/block \/ nonce store|owner-clear/,c);}
  const g=run(['--explain','M8_BLOCK_STORE_CORRUPT']);assert.equal(g.status,0);assert.match(g.stdout,/block \/ nonce store/);assert.doesNotMatch(g.stdout,/approval receiver/);
  assert.deepEqual(hintFor('M8_RECEIVER_SOCKET_UNSAFE'),hintFor('M8_RECEIVER_JOURNAL_FAILED'));
  const l=knownCodeList();assert.ok(l.indexOf('M8_RECEIVER_*')>=0&&l.indexOf('M8_RECEIVER_*')<l.indexOf('M8_*'),'the receiver entry comes first');
});
test('hints name the real doc headings and commands (section 6 "Config file", section 11, mcp-pin tool-list)',()=>{
  const doc=readFileSync(join(ROOT,'docs','MCP-QUICKSTART.md'),'utf8');
  assert.match(doc,/^## 6\. Config file$/m);assert.match(doc,/^## 8\. Errors and fixes$/m);assert.match(doc,/^## 11\. Approval receiver for production/m);
  assert.match(doc,/^guard pin tool-list /m);assert.doesNotMatch(doc,/fix the named field/);
  for(const c of ['STARTUP_CONFIG_UNKNOWN_KEY','STARTUP_CONFIG_MISSING_FIELD','STARTUP_CONFIG_UNREADABLE']){const h=hintFor(c);assert.match(h.next,/section 6 "Config file"/,c);assert.doesNotMatch(h.next,/Config reference/,c);}
  const t=hintFor('TOOL_TABLE_PIN_MISMATCH');assert.match(t.next,/guard pin tool-list/);assert.doesNotMatch(t.next,/node -e/);
  const u=hintFor('STARTUP_UNKNOWN_TOOL');for(const n of ['slack_post','resource_delete','authority_grant'])assert.match(u.next,new RegExp(n));
});
test('mcp-shell-admin: --help / -h / --version / -v exit 0; a bad command line keeps the one-code-line contract, with hints on request',()=>{
  const ADMIN=join(ROOT,'bin','mcp-shell-admin.mjs');const a=(args,e=env)=>spawnSync(process.execPath,[ADMIN,...args],{encoding:'utf8',env:e,timeout:15000});
  for(const h of ['--help','-h']){const r=a([h]);assert.equal(r.status,0,h);assert.equal(r.stderr,'');assert.match(r.stdout,/^usage: mcp-shell-admin <command>/);for(const c of ['release-stale-lock','store-usage','owner-clear'])assert.match(r.stdout,new RegExp(c));}
  for(const v of ['--version','-v']){const r=a([v]);assert.equal(r.status,0,v);assert.equal(r.stdout,`mcp-shell-admin ${SERVER_VERSION} (package ${PKG_VERSION})\n`);}
  for(const args of [[],['nope'],['--bogus']]){const r=a(args);assert.deepEqual([r.status,r.stdout,r.stderr],[2,'','ADMIN_USAGE\n'],JSON.stringify(args));}
  const r=a([],{...env,IMMUNE_MCP_HINTS:'1'});assert.equal(r.status,2);assert.equal(r.stdout,'');
  assert.match(r.stderr,/^ADMIN_USAGE\ncause: mcp-shell-admin got no command.*\nnext step: run mcp-shell-admin --help/);
  const x=run(['--explain','ADMIN_USAGE']);assert.equal(x.status,0);assert.match(x.stdout,/mcp-shell-admin --help/);
});
test('guard-approve-mcp: an unreachable socket gives the same message for list, show, approve and deny (exit 1)',()=>{
  const AP=join(ROOT,'tools','guard-approve-mcp.mjs');const S=join(ROOT,'.tmp-run','no-such-dir-cli-ux','approve.sock');const P='p_'+'0'.repeat(32);
  const outs=[['list','--socket',S],['list','--socket',S,'--json'],['show','--socket',S,'--pending-id',P],['deny','--socket',S,'--pending-id',P],['approve','--socket',S,'--pending-id',P,'--key','/nonexistent/key','--confirm','x']]
    .map((args)=>{const r=spawnSync(process.execPath,[AP,...args],{encoding:'utf8',env,timeout:15000});assert.equal(r.status,1,args.join(' '));assert.equal(r.stdout,'');return r.stderr;});
  for(const e of outs)assert.equal(e,outs[0]);
  assert.equal(outs[0],'guard-approve-mcp: the receiver did not answer (RECEIVER_UNREACHABLE).\nNext step: check that guard-mcp is running with approval_receiver and that --socket is its socket_path.\n');
});
