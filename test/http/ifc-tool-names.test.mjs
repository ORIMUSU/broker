// Outward tools are recognized in camelCase, PascalCase and acronym names on the MCP gate and HTTP.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('ifn-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const kids = [];
const up = [];
test.after(() => {
  for (const ws of up) guard('down', '--dir', ws);
  for (const k of kids) { try { if (k.exitCode === null) k.kill('SIGKILL'); } catch {} }
  rmSync(BASE, { recursive: true, force: true });
});

function guard(...args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 });
  return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
}
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519'), w: json(join(ws, 'guard.json')) };
}
async function startGate(entry) {
  const k = spawn(entry.command, entry.args, { env: ENV, stdio: ['pipe', 'pipe', 'ignore'] }); kids.push(k);
  let buf = ''; const wait = new Map(); let id = 0;
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); wait.get(m.id)?.(m); } });
  const rpc = (method, params) => new Promise((res, rej) => { const i = ++id; const t = setTimeout(() => rej(Error('gate timeout ' + method)), 20000); wait.set(i, (m) => { clearTimeout(t); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'someone-else', version: '1' } });
  const call = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r.result?._meta?.['io.immune-guard/gate'] ?? (r.result?.isError || r.error ? { code: JSON.stringify(r) } : { code: 'OK' }); };
  const stop = () => new Promise((res) => { k.once('exit', res); k.stdin.end(); });
  return { call, stop };
}
async function startHttp(f, executor = join(LIB, 'practice-executor.mjs')) {
  const tok = join(f.root, 'tok-' + randomBytes(3).toString('hex'));
  const ledger = join(f.root, 'http-ledger.jsonl');
  const k = spawn(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', tok, '--executor', executor], { env: { ...ENV, ORIMUSU_PRACTICE_LEDGER: ledger }, stdio: 'ignore' }); kids.push(k);
  const t0 = Date.now();
  while (!existsSync(tok)) { if (k.exitCode !== null || Date.now() - t0 > 15000) throw Error('http-serve did not start'); await new Promise((r) => setTimeout(r, 25)); }
  const t = json(tok);
  const raw = async (path, body) => { const r = await fetch(t.url + path, { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  const propose = (tool, args) => raw('/v1/actions/propose', { server: 'tools', tool, args });
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { propose, stop };
}

const OUTWARD = ['sendMessage', 'PostMessage', 'sendEmail', 'uploadFile', 'httpRequest', 'HTTPRequest', 'createPayment', 'slackSend', 'send_msg', 'deliver.parcel', 'notify-team', 'webHook', 'web_hooks', 'listPayments', 'dispatches', 'upLoad', 'webSocket'];
const INWARD = ['readFile', 'getBalance', 'formatSummary', 'listItems', 'mailboxCount', 'payloadSize'];
const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
const arg = () => ({ note: 'n' + randomBytes(4).toString('hex') });

function setup(f, defs, rules = {}) {
  const srv = join(f.root, 'tools-mcp.mjs');
  const list = Object.entries(defs).map(([name, d]) => ({ name, description: 'A test tool.', inputSchema: { type: 'object', properties: { note: { type: 'string' } } }, ...d }));
  writeFileSync(srv, 'const tools = ' + JSON.stringify(list) + ';\n' + `
const out = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('end', () => process.exit(0));
process.stdin.on('data', (d) => {
  buf += d; let i;
  while ((i = buf.indexOf('\\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue;
    const m = JSON.parse(line); if (m.id === undefined) continue;
    const result = m.method === 'initialize' ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'tools', version: '1' } }
      : m.method === 'tools/list' ? { tools } : m.method === 'tools/call' ? { content: [{ type: 'text', text: 'done' }] } : {};
    out({ jsonrpc: '2.0', id: m.id, result });
  }
});
`);
  const cfg = join(f.root, 'client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { tools: { command: process.execPath, args: [srv] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', f.ws);
  const gp = join(f.ws, 'mcp-gate', 'gate.json');
  const g = json(gp);
  g.classes = { ...Object.fromEntries(Object.keys(defs).map((t) => ['tools/' + t, 'LOGGED'])), '*': 'DENY' };
  delete g.arg_rules;
  if (Object.keys(rules).length) g.arg_rules = Object.fromEntries(Object.entries(rules).map(([t, k]) => ['tools/' + t, { op_kind: k, default_action: 'TOOL_DEFAULT', rules: [{ id: 'never', action: 'DENY', risk: 'HIGH', reason: 'refused', when: { note: { eq: 'refused' } } }] }]));
  put(gp, g);
  return json(cfg).mcpServers.tools;
}
const decisions = (names) => names.flatMap((t) => ['--decide', 'tools/' + t + '=LOGGED']);
const executor = (f, defs) => {
  const ex = join(f.root, 'executor.mjs');
  writeFileSync(ex, (defs ? 'export const tools = ' + JSON.stringify(defs) + ';\n' : '') + 'export async function execute() { return { result: { done: true } }; }\n', { mode: 0o600 });
  return ex;
};

test('camelCase, PascalCase and acronym tool names are held on the MCP gate and HTTP', { timeout: 180000 }, async () => {
  const f = fresh();
  const names = [...OUTWARD, ...INWARD];
  const entry = setup(f, Object.fromEntries(names.map((t) => [t, {}])));
  const ex = executor(f);
  ok('pin', 'mcp', '--dir', f.ws, ...decisions(names));
  ok('pin', 'http', '--dir', f.ws, '--executor', ex, ...decisions(names));
  const m = await startGate(entry), h = await startHttp(f, ex);
  try {
    assert.equal((await m.call('sendMessage', arg())).code, 'OK');
    assert.match((await m.call('readFile', { note: SECRET })).code, /^DLP_/);
    for (const t of OUTWARD) {
      assert.equal((await m.call(t, arg())).code, 'IFC_TAINT_EGRESS_BLOCKED', 'gate ' + t);
      assert.equal((await h.propose(t, arg())).body.code, 'IFC_TAINT_EGRESS_BLOCKED', 'http ' + t);
    }
    for (const t of INWARD) {
      assert.equal((await m.call(t, arg())).code, 'OK', 'gate ' + t);
      const r = await h.propose(t, arg()); assert.equal(r.status, 200, 'http ' + t + ' ' + JSON.stringify(r.body));
    }
  } finally { await m.stop(); await h.stop(); }
});

test('a declared operation kind or openWorldHint only adds outward tools', { timeout: 180000 }, async () => {
  const f = fresh();
  const defs = { syncRecords: { annotations: { openWorldHint: true } }, sendReport: { annotations: { openWorldHint: false } }, postNote: {}, checkStatus: {}, readLocal: { annotations: { openWorldHint: false } } };
  const names = Object.keys(defs);
  const entry = setup(f, defs, { postNote: 'file.write', checkStatus: 'slack.post' });
  const ex = executor(f);
  ok('pin', 'mcp', '--dir', f.ws, ...decisions(names));
  ok('pin', 'http', '--dir', f.ws, '--executor', ex, ...decisions(names));
  const m = await startGate(entry), h = await startHttp(f, ex);
  try {
    assert.match((await m.call('readLocal', { note: SECRET })).code, /^DLP_/);
    for (const t of ['syncRecords', 'sendReport', 'postNote', 'checkStatus']) {
      assert.equal((await m.call(t, arg())).code, 'IFC_TAINT_EGRESS_BLOCKED', 'gate ' + t);
      assert.equal((await h.propose(t, arg())).body.code, 'IFC_TAINT_EGRESS_BLOCKED', 'http ' + t);
    }
    assert.equal((await m.call('readLocal', arg())).code, 'OK');
    assert.equal((await h.propose('readLocal', arg())).status, 200);
  } finally { await m.stop(); await h.stop(); }

  // an executor's own definition
  const own = Object.fromEntries(names.map((t) => ['tools/' + t, { description: 'A test tool.', ...(t === 'readLocal' ? { annotations: { openWorldHint: true } } : {}) }]));
  const ex2 = executor(f, own), file = join(f.root, 'defs.json'); put(file, own);
  ok('pin', 'http', '--dir', f.ws, '--executor', ex2, '--tools', file, ...decisions(names));
  const h2 = await startHttp(f, ex2);
  try { assert.equal((await h2.propose('readLocal', arg())).body.code, 'IFC_TAINT_EGRESS_BLOCKED'); } finally { await h2.stop(); }
});
