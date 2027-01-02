// HTTP: approval cards carry sanitized arguments, and a failed minimized execution is journaled.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { sshSign, NS_PIN } from '../../src/mcp/gate-core.mjs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('hs-', 30);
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
  const g = json(gp); g.classes['payments/stripe_refund'] = 'LOGGED'; delete g.arg_rules; Object.assign(g, extra); put(gp, g);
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
const approve = (ws, id) => ok('mcp', 'approve', '--dir', ws, '--card', id, '--yes');


const KEY = 'payments/stripe_refund';
const decide = (ws, level) => pinBoth('--dir', ws, '--decide', KEY + '=' + level);
const execute = (h, id) => h.raw('/v1/approvals/' + id + '/execute', {});
const journal = (ws) => readFileSync(join(ws, 'mcp-gate', 'hmac-journal.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
test('HTTP cards, journal and execution use the DLP-sanitized arguments', { timeout: 90000 }, async () => {
  const f = fresh();
  gateSetup(f, { dlp: { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: false } });
  decide(f.ws, 'APPROVE');
  const secret = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8';
  const h = await startHttp(f);
  try {
    const p = await h.propose({ ...PAY(100), note: 'key ' + secret });
    assert.equal(p.status, 202, JSON.stringify(p.body));
    const file = join(f.ws, 'mcp-gate', 'cards', p.body.card_id + '.json');
    assert.ok(!readFileSync(file, 'utf8').includes(secret));
    const card = json(file);
    assert.equal(card.args_sha256, p.body.args_sha256);
    approve(f.ws, p.body.card_id);
    const r = await h.raw('/v1/approvals/' + p.body.card_id + '/execute', { expected_args_sha256: p.body.args_sha256 });
    assert.equal(r.body.status, 'executed', JSON.stringify(r.body));
    assert.ok(!readFileSync(h.ledger, 'utf8').includes(secret));
    const raw = readFileSync(join(f.ws, 'mcp-gate', 'hmac-journal.jsonl'), 'utf8');
    assert.ok(!raw.includes(secret));
    assert.ok(journal(f.ws).every((x) => x.args_sha256 === card.args_sha256));
  } finally { await h.stop(); }

  // a card issued while DLP was off is not executed once DLP is on, as the DLP setting is pinned
  ok('ifc', 'clear', '--dir', f.ws);
  const gp = join(f.ws, 'mcp-gate', 'gate.json'), g = json(gp);
  put(gp, { ...g, dlp: { enabled: false } });
  decide(f.ws, 'APPROVE');
  const off = await startHttp(f);
  let id;
  try { id = (await off.propose({ ...PAY(200), note: 'key ' + secret })).body.card_id; } finally { await off.stop(); }
  approve(f.ws, id);
  put(gp, g);
  decide(f.ws, 'APPROVE');
  const on = await startHttp(f);
  try {
    const r = await execute(on, id);
    assert.deepEqual([r.status, r.body.code], [403, 'MCP_PIN_STALE'], JSON.stringify(r.body));
    assert.equal(lines(on.ledger), 1);
    assert.equal(journal(f.ws).at(-1).reason, 'MCP_PIN_STALE');
  } finally { await on.stop(); }
});

test('a failed minimized HTTP execution is journaled', { timeout: 90000 }, async () => {
  const f = fresh();
  gateSetup(f, {
    arg_rules: { [KEY]: { op_kind: 'file.move', default_action: 'APPROVE', rules: [{ id: 'any', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1 } } }] } },
    approval_ux: { minimization: { enabled: true, max_risk: 'normal', max_auto_per_session: 5 } },
  });
  decide(f.ws, 'APPROVE');
  const ex = join(f.root, 'failing.mjs');
  writeFileSync(ex, 'export async function execute() { throw Object.assign(new Error("nope"), { code: "UPSTREAM_DOWN" }); }\n');
  ok('pin', 'http', '--dir', f.ws, '--executor', ex, '--decide', KEY + '=APPROVE');
  const h = await startHttp(f, ex);
  try {
    const r = await h.propose(PAY(100));
    assert.deepEqual([r.status, r.body.code], [502, 'UPSTREAM_DOWN'], JSON.stringify(r.body));
    const [i, o] = journal(f.ws).slice(-2);
    assert.equal(i.phase, 'intent');
    assert.deepEqual([o.intent_seq, o.decision, o.outcome, o.reason], [i.seq, 'LOGGED', 'error', 'UPSTREAM_DOWN']);
  } finally { await h.stop(); }
});
