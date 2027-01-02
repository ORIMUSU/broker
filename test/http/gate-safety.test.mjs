// guard-broker.json gate_safety turns on the optional protections of the MCP gate and the HTTP surface, under the signed pin.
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
const BASE = sockDir('gs-', 30);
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
const bc = (ws) => join(ws, 'broker', 'guard-broker.json');
const gp = (ws) => join(ws, 'mcp-gate', 'gate.json');
const broker = (ws, extra) => {
  const c = json(bc(ws));
  for (const k of ['dlp', 'approval_ux', 'cumulative_budget', 'gate_safety']) delete c[k];
  put(bc(ws), { ...c, ...extra });
};
const MAIL = (amount) => ({ ...PAY(amount), reason: 'write to someone@example.com' });
const SECRET = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8';
async function both(f, s, fn) {
  const m = await startGate(s.entry), h = await startHttp(f);
  try { await fn(m, h); } finally { await m.stop(); await h.stop(); }
}
const code = async (h, args) => { const r = await h.propose(args); return r.body.code ?? r.body.status; };
const clear = (ws) => ok('ifc', 'clear', '--dir', ws);

test('PII checks from gate_safety cover the MCP gate and HTTP and are pinned', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const before = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.equal(before.safety.settings.gate_safety_in_force, undefined);
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(MAIL(10))).code, 'OK');
    assert.equal(await code(h, MAIL(10)), 'executed');
  });
  broker(f.ws, { gate_safety: { dlp: { check_pii: true } } });
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'MCP_PIN_STALE');
    assert.equal(await code(h, PAY(10)), 'MCP_PIN_STALE');
  });
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.deepEqual(pinned.safety.settings.gate_safety_in_force, { dlp: { check_pii: true } });
  const ex = JSON.parse(ok('policy', 'explain', '--dir', f.ws, '--tool', KEY, '--args', JSON.stringify(MAIL(10)), '--json').out);
  assert.equal(ex.decision, 'DENY');
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(MAIL(10))).code, 'DLP_PII_BLOCKED');
    clear(f.ws);
    assert.equal(await code(h, MAIL(10)), 'DLP_PII_BLOCKED');
  });
});

test('sanitize from gate_safety redacts what the MCP gate and HTTP forward, and leaves actuate blocking', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  broker(f.ws, { gate_safety: { dlp: { mode: 'sanitize' } } });
  ok('up', '--dir', f.ws); ok('down', '--dir', f.ws);
  pinBoth('--dir', f.ws);
  const leaky = () => ({ ...PAY(10), reason: 'key ' + SECRET });
  let hl;
  await both(f, s, async (m, h) => {
    hl = h.ledger;
    assert.equal((await m.call(leaky())).code, 'OK');
    clear(f.ws);
    assert.equal(await code(h, leaky()), 'executed');
  });
  for (const l of [s.ledger, hl]) {
    const t = readFileSync(l, 'utf8');
    assert.ok(!t.includes(SECRET));
  }
  assert.match(readFileSync(s.ledger, 'utf8'), /REDACTED/);
  const rows = readFileSync(join(f.ws, 'mcp-gate', 'dlp-audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(rows.map((r) => r.action), ['sanitized', 'sanitized']);
});

test('cooldown and after-hours from gate_safety hold on the MCP gate and HTTP', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  broker(f.ws, { gate_safety: { approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 1, cooldown_s: 600 } } } });
  pinBoth('--dir', f.ws);
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(6000))).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal(await code(h, PAY(6000)), 'APPROVAL_COOLDOWN_ACTIVE');
    assert.equal((await m.call(PAY(6000))).code, 'APPROVAL_COOLDOWN_ACTIVE');
  });
  broker(f.ws, { gate_safety: { approval_ux: { after_hours: { enabled: true, allowed_days: [] } } } });
  pinBoth('--dir', f.ws);
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(6000))).code, 'APPROVAL_AFTER_HOURS_LOCKED');
    assert.equal(await code(h, PAY(6000)), 'APPROVAL_AFTER_HOURS_LOCKED');
  });
});

test('minimization from gate_safety runs allowed operations without a card, within allowed hours', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { arg_rules: { [KEY]: { op_kind: 'file.move', default_action: 'APPROVE', rules: [{ id: 'any', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1 } } }] } } });
  pinBoth('--dir', f.ws, '--decide', KEY + '=APPROVE');
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await h.propose(PAY(10))).status, 202);
  });
  const minimization = { enabled: true, max_risk: 'normal', max_auto_per_session: 1 };
  broker(f.ws, { gate_safety: { approval_ux: { minimization } } });
  pinBoth('--dir', f.ws, '--decide', KEY + '=APPROVE');
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'OK');
    assert.equal((await m.call(PAY(10))).code, 'MCP_APPROVAL_REQUIRED');
    const r = await h.propose(PAY(10));
    assert.equal(r.body.minimized, true, JSON.stringify(r.body));
    assert.equal((await h.propose(PAY(10))).status, 202);
  });
  broker(f.ws, { gate_safety: { approval_ux: { minimization, after_hours: { enabled: true, allowed_days: [] } } } });
  pinBoth('--dir', f.ws, '--decide', KEY + '=APPROVE');
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'APPROVAL_AFTER_HOURS_LOCKED');
    assert.equal(await code(h, PAY(10)), 'APPROVAL_AFTER_HOURS_LOCKED');
  });
});

test('witness paths and the shared budget from gate_safety are kept by the MCP gate and HTTP', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const wit = join(f.root, 'wit'); mkdirSync(wit, { mode: 0o700 });
  const w = { dlp: join(wit, 'd.json'), cd: join(wit, 'c.json'), bud: join(wit, 'b.json') };
  broker(f.ws, { gate_safety: {
    dlp: { witness_path: w.dlp },
    approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 5, cooldown_s: 600, witness_path: w.cd } },
    cumulative_budget: { enabled: true, max_cumulative: 1500, window_s: 3600, witness_path: w.bud },
  } });
  pinBoth('--dir', f.ws);
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(1000))).code, 'OK');
    assert.equal(await code(h, PAY(1000)), 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal((await m.call(PAY(6000))).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal(await code(h, { ...PAY(1), reason: SECRET }), 'DLP_SECRET_BLOCKED');
  });
  for (const p of Object.values(w)) assert.ok(existsSync(p), p);
  clear(f.ws);
  const g = join(f.ws, 'mcp-gate');
  rmSync(join(g, 'cumulative-budget.json'));
  rmSync(join(g, 'approval-cooldown.json'));
  rmSync(join(g, 'dlp-audit.jsonl'));
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(1))).code, 'BUDGET_STATE_TAMPERED');
    assert.equal(await code(h, PAY(6000)), 'COOLDOWN_STATE_TAMPERED');
    assert.equal((await m.call({ ...PAY(1), reason: SECRET })).code, 'DLP_AUDIT_INTEGRITY_VIOLATION');
  });
  clear(f.ws);
  const ev = guard('evidence', 'export', '--dir', f.ws, '--out', join(f.root, 'ev'));
  assert.notEqual(ev.rc, 0, ev.out);
  assert.match(ev.err + ev.out, /EVIDENCE_JOURNAL_BAD/);
});

test('gate_safety that conflicts with gate.json or reuses a witness path is refused everywhere', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { dlp: { mode: 'block' } });
  broker(f.ws, { gate_safety: { dlp: { mode: 'sanitize' } } });
  const p = guard('pin', 'mcp', '--dir', f.ws);
  assert.equal(p.rc, 2); assert.match(p.err, /^guard: SAFETY_CONFIG_CONFLICT\n/);
  const hs = guard('http-serve', '--dir', f.ws, '--token-file', join(f.root, 't'), '--executor', join(LIB, 'practice-executor.mjs'));
  assert.equal(hs.rc, 2); assert.match(hs.err, /^guard: SAFETY_CONFIG_CONFLICT\n/);
  const gt = spawnSync(s.entry.command, s.entry.args, { env: ENV, encoding: 'utf8', input: '', timeout: 20000 });
  assert.ok(gt.status); assert.match(gt.stderr, /SAFETY_CONFIG_CONFLICT/);
  up.push(f.ws);
  const u = guard('up', '--dir', f.ws);
  assert.notEqual(u.rc, 0, u.out);
  assert.match(readFileSync(join(f.ws, 'run', 'broker.log'), 'utf8'), /SAFETY_CONFIG_CONFLICT/);
  const t = guard('try', '--dir', f.ws, '--yes');
  assert.equal(t.rc, 2); assert.match(t.err, /^guard: SAFETY_CONFIG_CONFLICT\n/);

  const same = join(f.root, 'w.json');
  broker(f.ws, { dlp: { witness_path: same }, gate_safety: { dlp: { witness_path: same } } });
  const v = guard('up', '--dir', f.ws);
  assert.notEqual(v.rc, 0);
  assert.match(readFileSync(join(f.ws, 'run', 'broker.log'), 'utf8').trim().split('\n').pop(), /BROKER_SAFETY_CONFIG_BAD: witness_path shared/);
  broker(f.ws, { gate_safety: { approval_ux: { minimization: { enabled: true, max_risk: 'high' } } } });
  assert.match(guard('pin', 'mcp', '--dir', f.ws).err, /BROKER_SAFETY_CONFIG_BAD/);

  broker(f.ws, { gate_safety: { dlp: { mode: 'block', check_pii: true } } });
  pinBoth('--dir', f.ws);
  assert.deepEqual(json(gp(f.ws)).dlp, { mode: 'block' });
});

test('a pin that records gate_safety does not hold once guard-broker.json is unreadable or gone', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  broker(f.ws, { gate_safety: { dlp: { check_pii: true } } });
  pinBoth('--dir', f.ws);
  const keep = readFileSync(bc(f.ws));
  const refused = () => {
    const gt = spawnSync(s.entry.command, s.entry.args, { env: ENV, encoding: 'utf8', input: '', timeout: 20000 });
    assert.ok(gt.status); assert.match(gt.stderr, /IFC_CONFIG_BAD|ANCHOR_CONFIG_BAD|ANCHOR_CONFIG_UNREADABLE/);
    const hs = guard('http-serve', '--dir', f.ws, '--token-file', join(f.root, 't2'), '--executor', join(LIB, 'practice-executor.mjs'));
    assert.notEqual(hs.rc, 0); assert.match(hs.err + hs.out, /IFC_CONFIG_BAD|ANCHOR_CONFIG_BAD|ANCHOR_CONFIG_UNREADABLE/);
  };
  chmodSync(bc(f.ws), 0o000); refused(); chmodSync(bc(f.ws), 0o600);
  writeFileSync(bc(f.ws), '{'); refused(); writeFileSync(bc(f.ws), keep);
  // where another OS user hides the file, entries run without it, as when it is absent
  rmSync(bc(f.ws));
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'MCP_PIN_STALE');
    assert.equal(await code(h, PAY(10)), 'MCP_PIN_STALE');
  });
  writeFileSync(bc(f.ws), keep, { mode: 0o600 });
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(10))).code, 'OK');
    assert.equal(await code(h, PAY(10)), 'executed');
  });
});

test('policy drafts and enforce leave out what gate_safety supplies', { timeout: 90000 }, () => {
  const f = fresh();
  gateSetup(f);
  const log = join(ROOT, 'examples', 'sample-shadow.jsonl');
  broker(f.ws, { gate_safety: { dlp: { mode: 'sanitize', check_pii: false }, approval_ux: { cooldown: { enabled: false }, minimization: { enabled: true, max_risk: 'normal' } } } });
  const plainDraft = JSON.parse(ok('policy', 'draft', '--from', log, '--json').out).draft;
  assert.equal(plainDraft.dlp.mode, 'block');
  assert.equal(plainDraft.dlp.check_pii, false);
  assert.equal(plainDraft.approval_ux.cooldown.enabled, false);
  const d = JSON.parse(ok('policy', 'draft', '--from', log, '--dir', f.ws, '--json').out).draft;
  assert.deepEqual(d.dlp, { enabled: true, check_secrets: true });
  assert.equal(d.approval_ux.cooldown, undefined);
  assert.equal(d.approval_ux.minimization, undefined);
  assert.ok(d.approval_ux.after_hours);
  assert.deepEqual(d._draft_summary.from_broker, ['dlp.mode', 'dlp.check_pii', 'approval_ux.cooldown', 'approval_ux.minimization']);
  const file = join(f.root, 'draft.json');
  put(file, { ...plainDraft, approval_ux: { ...plainDraft.approval_ux, cooldown: { enabled: true, max_requests: 2 } } });
  const no = guard('policy', 'enforce', '--draft', file, '--dir', f.ws);
  assert.notEqual(no.rc, 0); assert.match(no.err + no.out, /SAFETY_CONFIG_CONFLICT/); assert.doesNotMatch(no.err, /GUARD_INTERNAL_ERROR/);
  const earlier = { ...plainDraft, dlp: { ...plainDraft.dlp, check_pii: true }, approval_ux: { ...plainDraft.approval_ux, cooldown: { ...plainDraft.approval_ux.cooldown, enabled: true } } };
  for (const x of [plainDraft, d, earlier]) {
    put(file, x);
    const r = JSON.parse(ok('policy', 'enforce', '--draft', file, '--dir', f.ws, '--json').out);
    assert.deepEqual(r.from_broker, d._draft_summary.from_broker);
    const g = json(gp(f.ws));
    assert.deepEqual(g.dlp, { enabled: true, check_secrets: true });
    assert.equal(g.approval_ux.cooldown, undefined);
  }
  pinBoth('--dir', f.ws);
});

test('an executed minimized call is charged once and stays within the cumulative budget', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, {
    arg_rules: { [KEY]: { op_kind: 'file.move', default_action: 'APPROVE', rules: [{ id: 'small', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1, lte: 1000 } } }] } },
    approval_ux: { minimization: { enabled: true, max_risk: 'normal', max_auto_per_session: 3 } },
  });
  pinBoth('--dir', f.ws, '--decide', KEY + '=APPROVE');
  const spent = () => Object.values(json(join(f.ws, 'mcp-gate', 'cumulative-budget.json')).buckets).flat().map((e) => e.amount);
  await both(f, s, async (m, h) => {
    const a = PAY(600);
    assert.equal((await m.call(a)).code, 'OK');
    assert.deepEqual(spent(), [600]);
    assert.equal((await h.propose(PAY(500), { idempotency_key: 'min-1' })).body.minimized, true);
    assert.notEqual((await h.propose(PAY(500), { idempotency_key: 'min-1' })).body.minimized, true);
    assert.deepEqual(spent(), [600, 500]);
    assert.equal((await m.call(PAY(1000))).code, 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal(await code(h, PAY(1000)), 'BUDGET_CUMULATIVE_EXCEEDED');
    assert.equal(await code(h, PAY(900)), 'executed');
    assert.deepEqual(spent(), [600, 500, 900]);
    assert.equal([lines(s.ledger), lines(h.ledger)].join(), '1,2');
  });
});
