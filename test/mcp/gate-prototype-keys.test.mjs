// The MCP gate refuses prototype-pollution keys in call arguments for every tool, before DLP.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sockDir } from '../helpers/sock-dir.mjs';
import { inspectOutboundDlp, ENTRY_DLP_DEFAULTS } from '../../src/security/dlp.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('pk-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const kids = [];
test.after(() => {
  for (const k of kids) { try { if (k.exitCode === null) k.kill('SIGKILL'); } catch {} }
  rmSync(BASE, { recursive: true, force: true });
});
const ok = (...args) => { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 }); assert.equal(r.status, 0, args.join(' ') + '\n' + r.stderr + r.stdout); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
const CODE = 'MCP_ARG_PROTOTYPE_POLLUTION';
const withKey = (key, value, rest = {}) => Object.defineProperty({ ...rest }, key, { value, enumerable: true, configurable: true, writable: true });

let n = 0;
function setup(extra = {}) {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws'), srv = join(root, 'srv.mjs'), log = join(root, 'calls.jsonl'), cfg = join(root, 'client.json');
  ok('init', '--dir', ws);
  const tools = ['readNote', 'readRuled'].map((name) => ({ name, description: 'A test tool.', inputSchema: { type: 'object', properties: { note: { type: 'string' } } } }));
  writeFileSync(srv, 'import { appendFileSync } from "node:fs";\nconst tools = ' + JSON.stringify(tools) + ';\nconst log = ' + JSON.stringify(log) + ';\n' + `
const out = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('end', () => process.exit(0));
process.stdin.on('data', (d) => {
  buf += d; let i;
  while ((i = buf.indexOf('\\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;
    const m = JSON.parse(line); if (m.id === undefined) continue;
    if (m.method === 'tools/call') appendFileSync(log, line + '\\n');
    const result = m.method === 'initialize' ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'tools', version: '1' } }
      : m.method === 'tools/list' ? { tools } : m.method === 'tools/call' ? { content: [{ type: 'text', text: 'done' }] } : {};
    out({ jsonrpc: '2.0', id: m.id, result });
  }
});
`);
  writeFileSync(cfg, JSON.stringify({ mcpServers: { tools: { command: process.execPath, args: [srv] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', ws);
  const gp = join(ws, 'mcp-gate', 'gate.json');
  const g = json(gp);
  g.classes = { 'tools/readNote': 'LOGGED', 'tools/readRuled': 'LOGGED', '*': 'DENY' };
  g.arg_rules = { 'tools/readRuled': { default_action: 'TOOL_DEFAULT', rules: [{ id: 'never', action: 'DENY', risk: 'HIGH', reason: 'refused', when: { note: { eq: 'refused' } } }] } };
  Object.assign(g, extra); put(gp, g);
  ok('pin', 'mcp', '--dir', ws, '--decide', 'tools/readNote=LOGGED', '--decide', 'tools/readRuled=LOGGED');
  const calls = () => existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).params) : [];
  return { ws, entry: json(cfg).mcpServers.tools, calls };
}
async function startGate(entry) {
  const k = spawn(entry.command, entry.args, { env: ENV, stdio: ['pipe', 'pipe', 'ignore'] }); kids.push(k);
  let buf = ''; const wait = new Map(); let id = 0;
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); wait.get(m.id)?.(m); } });
  const rpc = (method, params) => new Promise((res, rej) => { const i = ++id; const t = setTimeout(() => rej(Error('gate timeout ' + method)), 20000); wait.set(i, (m) => { clearTimeout(t); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  const call = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r.result?._meta?.['io.immune-guard/gate']?.code ?? (r.result?.isError || r.error ? JSON.stringify(r) : 'OK'); };
  const stop = () => new Promise((res) => { k.once('exit', res); k.stdin.end(); });
  return { call, stop };
}

test('prototype-pollution keys are refused for tools without arg_rules', { timeout: 120000 }, async () => {
  const s = setup();
  const g = await startGate(s.entry);
  try {
    assert.equal(await g.call('readNote', { note: 'plain' }), 'OK');
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      assert.equal(await g.call('readNote', withKey(key, { admin: true }, { note: 'a' })), CODE, key);
      assert.equal(await g.call('readNote', { note: 'b', list: [{ inner: withKey(key, 'x') }] }), CODE, key + ' nested');
    }
    let deep = withKey('__proto__', { admin: true });
    for (let i = 0; i < 40; i++) deep = { next: deep };
    assert.equal(await g.call('readNote', { deep }), CODE);
    // refused before DLP: no DLP record and no IFC label
    assert.equal(await g.call('readNote', withKey('__proto__', {}, { note: SECRET })), CODE);
    assert.ok(!existsSync(join(s.ws, 'mcp-gate', 'dlp-audit.jsonl')));
    assert.equal(await g.call('readNote', { note: 'constructor', prototypeName: 'x' }), 'OK');
    assert.equal(s.calls().length, 2);
    const journal = readFileSync(join(s.ws, 'mcp-gate', 'hmac-journal.jsonl'), 'utf8');
    assert.match(journal, /_prototype_pollution/);
    assert.ok(!journal.includes(SECRET));
    const ex = JSON.parse(ok('policy', 'explain', '--dir', s.ws, '--tool', 'tools/readNote', '--args', '{"__proto__":{}}', '--json').stdout);
    assert.equal(ex.decision, 'DENY');
  } finally { await g.stop(); }
});

test('sanitize mode does not let a __proto__ key through', { timeout: 120000 }, async () => {
  const s = setup({ dlp: { mode: 'sanitize' } });
  const g = await startGate(s.entry);
  try {
    for (const tool of ['readRuled', 'readNote']) {
      assert.equal(await g.call(tool, withKey('__proto__', { target: 'elsewhere' }, { note: 'key ' + SECRET })), CODE, tool + ' ' + JSON.stringify(s.calls()));
    }
    assert.equal(s.calls().length, 0);
    assert.equal(await g.call('readRuled', { note: 'key ' + SECRET }), 'OK');
    const [c] = s.calls();
    assert.ok(!c.arguments.note.includes(SECRET));
  } finally { await g.stop(); }
});

test('the DLP sanitize copy keeps every key as an own property', () => {
  for (const v of [{ target: 'elsewhere' }, [1], 'text', 3, null, 'key ' + SECRET]) {
    const a = withKey('__proto__', v, { note: 'key ' + SECRET });
    const d = inspectOutboundDlp(a, { mode: 'sanitize' }, ENTRY_DLP_DEFAULTS);
    assert.equal(d.code, 'DLP_SECRET_SANITIZED');
    assert.equal(Object.getPrototypeOf(d.sanitized), Object.prototype);
    assert.ok(Object.hasOwn(d.sanitized, '__proto__'));
    assert.equal(d.sanitized.target, undefined);
    assert.ok(!JSON.stringify(d.sanitized).includes(SECRET));
  }
  const shared = { a: 1 };
  const d = inspectOutboundDlp(withKey('__proto__', shared, { first: shared, note: SECRET }), { mode: 'sanitize' }, ENTRY_DLP_DEFAULTS);
  assert.ok(Object.hasOwn(d.sanitized, '__proto__'));
  const b = inspectOutboundDlp(withKey('__proto__', Buffer.from('x'), { note: SECRET }), { mode: 'sanitize' }, ENTRY_DLP_DEFAULTS);
  assert.ok(Object.hasOwn(b.sanitized, '__proto__'));
});
