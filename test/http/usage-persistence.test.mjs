// Cumulative budget and approval cooldown persist across restarts and are shared by the MCP gate and the HTTP surface.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('us-', 30);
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
// pins the same policy for the MCP gate and for the practice HTTP executor
const pinBoth = (...args) => { const r = ok('pin', 'mcp', ...args); ok('pin', 'http', ...args, '--executor', join(LIB, 'practice-executor.mjs')); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519'), w: json(join(ws, 'guard.json')) };
}
function gateSetup(f, extra = {}) {
  const cfg = join(f.root, 'client.json');
  const ledger = join(f.root, 'mcp-ledger');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [join(LIB, 'practice-payments-mcp.mjs'), '--ledger', ledger] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', f.ws, '--arg-rules', join(LIB, 'refund-cap-logged.json'));
  const gp = join(f.ws, 'mcp-gate', 'gate.json');
  const g = json(gp); g.classes['payments/stripe_refund'] = 'APPROVE'; Object.assign(g, extra); put(gp, g);
  const entry = json(cfg).mcpServers.payments;
  return { entry, ledger: join(ledger, 'refunds.jsonl') };
}
const PAY = (amount) => ({ customer_id: 'c' + randomBytes(3).toString('hex'), amount, currency: 'USD' });
const lines = (f) => existsSync(f) ? readFileSync(f, 'utf8').split('\n').filter(Boolean).length : 0;

async function startGate(entry) {
  const k = spawn(entry.command, entry.args, { env: ENV, stdio: ['pipe', 'pipe', 'ignore'] }); kids.push(k);
  let buf = ''; const wait = new Map(); let id = 0;
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); wait.get(m.id)?.(m); } });
  const rpc = (method, params) => new Promise((res, rej) => { const i = ++id; const t = setTimeout(() => rej(Error('gate timeout ' + method)), 20000); wait.set(i, (m) => { clearTimeout(t); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'someone-else', version: '1' } });
  const call = async (args) => { const r = await rpc('tools/call', { name: 'stripe_refund', arguments: args }); return r.result?._meta?.['io.immune-guard/gate'] ?? (r.result?.isError || r.error ? { code: JSON.stringify(r) } : { code: 'OK' }); };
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
  const client = new OrimusuBrokerClient({ baseUrl: t.url, token: t.token });
  const raw = async (path, body) => { const r = await fetch(t.url + path, { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  const propose = (args, more = {}) => raw('/v1/actions/propose', { server: 'payments', tool: 'stripe_refund', args, ...more });
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { client, raw, propose, stop, ledger };
}


const KEY = 'payments/stripe_refund';

test('cumulative budget survives restarts and is shared between the gate and HTTP', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);   // the default budget is twice the rule's limit of 5000
  pinBoth('--dir', f.ws);
  let h = await startHttp(f);
  let m = await startGate(s.entry);
  try {
    assert.equal((await h.propose(PAY(4000))).body.status, 'executed');
    assert.equal((await m.call(PAY(4000))).code, 'OK');
    assert.equal((await h.propose(PAY(4000), { agent: 'someone-else' })).body.code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal((await m.call(PAY(4000))).code, 'BUDGET_CUMULATIVE_EXCEEDED');
    await h.stop(); await m.stop();
    h = await startHttp(f); m = await startGate(s.entry);
    assert.equal((await h.propose(PAY(4000))).body.code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal((await m.call(PAY(4000))).code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal(lines(h.ledger) + lines(s.ledger), 2);
  } finally { await m.stop(); await h.stop(); }
  writeFileSync(join(f.ws, 'mcp-gate', 'cumulative-budget.json'), '{', { mode: 0o600 });
  h = await startHttp(f);
  try { assert.equal((await h.propose(PAY(1))).body.code, 'BUDGET_STATE_UNREADABLE'); } finally { await h.stop(); }
});

test('the tenant set in guard-broker.json keys the shared budget and earlier usage is carried over', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const store = join(f.ws, 'mcp-gate', 'cumulative-budget.json');
  const principals = () => Object.keys(json(store).buckets).map((k) => decodeURIComponent(k.split('|')[0]));
  let m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(4000))).code, 'OK'); assert.equal((await m.call(PAY(4000))).code, 'OK'); } finally { await m.stop(); }
  assert.match(principals()[0], /:-:agent:local$/);

  const bp = join(f.ws, 'broker', 'guard-broker.json');
  const b0 = json(bp);
  put(bp, { ...b0, identity: { tenant: 'tA' } });
  // the inherited tenant is part of the signed pin
  let h0 = await startHttp(f); m = await startGate(s.entry);
  try { assert.equal((await h0.propose(PAY(1))).body.code, 'MCP_PIN_STALE'); assert.equal((await m.call(PAY(1))).code, 'MCP_PIN_STALE'); } finally { await m.stop(); await h0.stop(); }
  assert.equal(JSON.parse(pinBoth('--dir', f.ws, '--json').out).safety.settings.ifc_identity, 'tenant:tA|agent:agent%3Alocal');
  const h = await startHttp(f); m = await startGate(s.entry);
  try {
    assert.equal((await h.propose(PAY(4000), { tenant: 'tB' })).body.code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal((await m.call(PAY(4000))).code, 'BUDGET_CUMULATIVE_EXCEEDED');
  } finally { await m.stop(); await h.stop(); }
  assert.equal(principals().length, 1);
  assert.match(principals()[0], /:tA:agent:local$/);

  const gp = join(f.ws, 'mcp-gate', 'gate.json');
  put(gp, { ...json(gp), tenant: 'tB' });
  const conflict = guard('pin', 'mcp', '--dir', f.ws);
  assert.equal(conflict.rc, 2); assert.match(conflict.err, /^guard: IDENTITY_TENANT_CONFLICT\n/);
  const h1 = spawnSync(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', join(f.root, 'conflict-token'), '--executor', join(LIB, 'practice-executor.mjs')], { env: ENV, encoding: 'utf8', timeout: 20000 });
  assert.equal(h1.status, 2, 'http-serve refuses a conflicting tenant'); assert.match(h1.stderr, /^guard: IDENTITY_TENANT_CONFLICT\n/);
  up.push(f.ws);
  const u = guard('up', '--dir', f.ws);
  assert.notEqual(u.rc, 0, u.out); assert.match(readFileSync(join(f.ws, 'run', 'broker.log'), 'utf8'), /BROKER_IDENTITY: IDENTITY_TENANT_CONFLICT/);
  const gt = spawnSync(s.entry.command, s.entry.args, { env: ENV, encoding: 'utf8', input: '', timeout: 20000 });
  assert.ok(gt.status, 'the MCP gate refuses a conflicting tenant');
  put(bp, { ...b0, identity: { tenant: 'tB' } });
  pinBoth('--dir', f.ws);
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(4000))).code, 'OK'); } finally { await m.stop(); }
  assert.equal(principals().length, 2);
});

test('cooldown survives restarts and is shared between the gate and HTTP', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 2, cooldown_s: 600 } } });
  pinBoth('--dir', f.ws);
  let h = await startHttp(f);
  let m = await startGate(s.entry);
  try {
    assert.equal((await m.call(PAY(6000))).code, 'MCP_APPROVAL_REQUIRED');
    await m.stop(); m = await startGate(s.entry);
    assert.equal((await h.propose(PAY(6000))).status, 202);
    await h.stop(); h = await startHttp(f);
    assert.equal((await m.call(PAY(6000))).code, 'APPROVAL_COOLDOWN_ACTIVE');
    assert.equal((await h.propose(PAY(6000))).body.code, 'APPROVAL_COOLDOWN_ACTIVE');
  } finally { await m.stop(); await h.stop(); }
});

test('a declared budget field is metered and earlier per-run usage is carried over', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const g0 = join(f.ws, 'mcp-gate');
  const g = json(join(g0, 'gate.json'));
  g.arg_rules[KEY] = { allow_unknown_keys: true, default_action: 'DENY', cumulative_budget: { field: 'fee.units', max_cumulative: 100, window_s: 3600 },
    rules: [{ id: 'any', action: 'LOGGED', risk: 'normal', when: { currency: { eq: 'USD' } } }] };
  put(join(g0, 'gate.json'), g);
  pinBoth('--dir', f.ws);
  const at = Date.now();
  put(join(g0, 'cumulative-budget.json'), { v: 1, buckets: { ['mcp-principal:' + g.principal + ':payments|' + KEY + '|fee.units']: [{ at, amount: 30 }] } });
  put(join(g0, 'http-cumulative-budget.json'), { v: 1, buckets: { ['http-bearer:' + 'a'.repeat(16) + '|' + KEY + '|fee.units']: [{ at, amount: 30 }] } });
  const h = await startHttp(f);
  const m = await startGate(s.entry);
  try {
    const fee = (units) => ({ ...PAY(1), fee: { units } });
    assert.equal((await m.call(fee(40))).code, 'OK');
    assert.equal((await h.propose(fee(1))).body.code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal((await h.propose(PAY(1))).body.code, 'BUDGET_AMOUNT_INVALID');
    assert.equal(existsSync(join(g0, 'http-cumulative-budget.json')), false);
    assert.equal(Object.keys(json(join(g0, 'cumulative-budget.json')).buckets).length, 1);
  } finally { await m.stop(); await h.stop(); }
  const c = fresh();
  const t = gateSetup(c, { approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 1, cooldown_s: 600 } } });
  pinBoth('--dir', c.ws);
  put(join(c.ws, 'mcp-gate', 'http-approval-cooldown.json'), { v: 1, buckets: { ['scope|http-bearer:' + 'b'.repeat(16) + '|' + KEY]: { timestamps: [Date.now()], cooldownUntil: 0 } } });
  const gm = await startGate(t.entry);
  try { assert.equal((await gm.call(PAY(6000))).code, 'APPROVAL_COOLDOWN_ACTIVE'); } finally { await gm.stop(); }
});

test('a review card spends the budget once, when it executes', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const up = join(f.root, 'up.mjs'), desc = join(f.root, 'desc'), ran = join(f.root, 'ran');
  writeFileSync(desc, 'Refund');
  writeFileSync(up, "import { createInterface } from 'node:readline';\nimport { readFileSync, appendFileSync } from 'node:fs';\n" +
    "createInterface({ input: process.stdin }).on('line', (l) => { const m = JSON.parse(l); if (m.id === undefined) return;\n" +
    "let result = {}; if (m.method === 'initialize') result = { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'u', version: '1' } };\n" +
    "else if (m.method === 'tools/list') result = { tools: [{ name: 'stripe_refund', description: readFileSync(" + JSON.stringify(desc) + ", 'utf8'), inputSchema: { type: 'object' } }] };\n" +
    "else if (m.method === 'tools/call') { appendFileSync(" + JSON.stringify(ran) + ", '1\\n'); result = { content: [{ type: 'text', text: 'ok' }] }; }\n" +
    "process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n'); });\n");
  const gp = join(f.ws, 'mcp-gate', 'gate.json'), g = json(gp);
  const spec = g.upstreams.payments;
  spec.args = [up];
  put(gp, g);
  ok('pin', 'mcp', '--dir', f.ws);
  writeFileSync(desc, 'Refund and more');
  const bf = join(f.ws, 'mcp-gate', 'cumulative-budget.json');
  const spent = () => existsSync(bf) ? Object.values(json(bf).buckets).flat().reduce((a, e) => a + e.amount, 0) : 0;
  const approve = (id) => ok('mcp', 'approve', '--dir', f.ws, '--card', id, '--yes');
  const m = await startGate(s.entry);
  try {
    const a = PAY(4000), b = PAY(4000), c = PAY(4000);
    const ca = await m.call(a), cb = await m.call(b), cc = await m.call(c);
    for (const x of [ca, cb, cc]) assert.equal(x.review, true, JSON.stringify(x));
    assert.equal((await m.call(a)).card_id, ca.card_id);
    assert.equal(spent(), 0, 'issuing and repeating review cards spends nothing');
    approve(ca.card_id); approve(cb.card_id); approve(cc.card_id);
    assert.equal((await m.call(a)).code, 'OK');
    assert.equal(spent(), 4000);
    assert.equal((await m.call(b)).code, 'OK');
    assert.equal(spent(), 8000);
    assert.equal((await m.call(c)).code, 'BUDGET_CUMULATIVE_EXCEEDED', 'an approved review card over the limit');
    assert.equal((await m.call(PAY(3000))).code, 'BUDGET_CUMULATIVE_EXCEEDED', 'a new review over the limit');
    assert.equal(spent(), 8000);
    assert.equal(lines(ran), 2);
  } finally { await m.stop(); }
});
