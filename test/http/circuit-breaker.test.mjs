// An open circuit breaker on the HTTP surface refuses before the budget, a grant, a card or an idempotency key is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { CIRCUIT_FAILURES } from '../../src/security/circuit-breaker.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { sshSign } from '../../src/mcp/gate-core.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('hc-', 30);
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

async function startHttp(f, executor = join(LIB, 'practice-executor.mjs')) {
  const tok = join(f.root, 'tok-' + randomBytes(3).toString('hex'));
  const ledger = join(f.root, 'http-ledger.jsonl');
  const k = spawn(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', tok, '--executor', executor], { env: { ...ENV, ORIMUSU_PRACTICE_LEDGER: ledger }, stdio: 'ignore' }); kids.push(k);
  const t0 = Date.now();
  while (!existsSync(tok)) { if (k.exitCode !== null || Date.now() - t0 > 15000) throw Error('http-serve did not start'); await new Promise((r) => setTimeout(r, 25)); }
  const t = json(tok);
  const raw = async (path, body) => { const r = await fetch(t.url + path, { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  const propose = (args, more = {}) => raw('/v1/actions/propose', { server: 'payments', tool: 'stripe_refund', args, ...more });
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { raw, propose, stop, ledger, t };
}
test('an open HTTP circuit breaker refuses before charging anything', { timeout: 120000 }, async () => {
  const KEY = 'payments/stripe_refund';
  const f = fresh();
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  gateSetup(f, { arg_rules: { [KEY]: { ...rule, cumulative_budget: { field: 'amount', max_cumulative: 1000000, window_s: 3600 } } } });
  const gp = join(f.ws, 'mcp-gate');
  const down = join(f.root, 'down'), calls = join(f.root, 'calls');
  const ex = join(f.root, 'executor.mjs');
  writeFileSync(ex, "import { appendFileSync, existsSync } from 'node:fs';\n" +
    'export async function execute() { appendFileSync(' + JSON.stringify(calls) + ", 'x\\n'); if (existsSync(" + JSON.stringify(down) + ")) throw new Error('service down'); return { result: { ok: true } }; }\n", { mode: 0o600 });
  ok('pin', 'mcp', '--dir', f.ws);
  ok('pin', 'http', '--dir', f.ws, '--executor', ex);
  const h = await startHttp(f, ex);
  try {
    const budget = join(gp, 'cumulative-budget.json');
    assert.equal((await h.propose(PAY(10), { idempotency_key: 'used-1' })).body.status, 'executed');
    const card = await h.propose(PAY(5500));
    assert.equal(card.status, 202, JSON.stringify(card.body));
    const cid = card.body.card_id;
    ok('mcp', 'approve', '--dir', f.ws, '--card', cid, '--yes');
    const key = json(join(gp, 'gate.json')).owner_key ?? f.key;
    mkdirSync(join(gp, 'grants'), { mode: 0o700, recursive: true });
    const id = 'c1b2c3d4e5f60718293a4b5c6d7e8f90';
    const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', key + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
    const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'cb-test', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 8, allow_high_risk: true,
      budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 60000, max_per_op: 6000 }, issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600000).toISOString(), issuer_fingerprint: fp });
    writeFileSync(join(gp, 'grants', id + '.grant'), bytes, { mode: 0o600 });
    writeFileSync(join(gp, 'grants', id + '.grant.sig'), sshSign(key, GRANT_V2_NS, bytes), { mode: 0o600 });
    const usage = join(gp, 'grant-usage', id + '.jsonl');
    assert.equal((await h.propose(PAY(5500))).body.decision, 'GRANT');

    writeFileSync(down, '');
    for (let i = 0; i < CIRCUIT_FAILURES; i++) assert.equal((await h.propose(PAY(10))).status, 502);
    const before = { calls: lines(calls), budget: readFileSync(budget, 'utf8'), usage: readFileSync(usage, 'utf8') };
    const auto = await h.propose(PAY(10), { idempotency_key: 'fresh-1' });
    assert.equal(auto.status, 503);
    assert.deepEqual([auto.body.code, auto.body.executed, auto.body.retry_after_s], ['CIRCUIT_BREAKER_OPEN', false, 60]);
    assert.equal((await h.propose(PAY(5500))).body.code, 'CIRCUIT_BREAKER_OPEN');
    const ex1 = await h.raw('/v1/approvals/' + cid + '/execute', {});
    assert.deepEqual([ex1.status, ex1.body.code], [503, 'CIRCUIT_BREAKER_OPEN']);
    assert.equal(readFileSync(budget, 'utf8'), before.budget, 'budget untouched');
    assert.equal(readFileSync(usage, 'utf8'), before.usage, 'grant untouched');
    assert.equal(existsSync(join(gp, 'spent', cid)), false, 'card untouched');
    assert.equal(lines(calls), before.calls);
    const used = { customer_id: 'x', amount: 10, currency: 'USD' };
    assert.equal((await h.propose(used, { idempotency_key: 'used-1' })).status, 409, 'a used key is still reported');
  } finally { await h.stop(); }
  rmSync(down);
  const h2 = await startHttp(f, ex);
  try {
    assert.equal((await h2.propose(PAY(10), { idempotency_key: 'fresh-1' })).body.status, 'executed', 'the refused request did not use its key');
  } finally { await h2.stop(); }
});
