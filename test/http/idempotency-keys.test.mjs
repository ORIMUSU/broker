// Caller-chosen idempotency keys run an action at most once on the MCP gate and on HTTP.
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
const BASE = sockDir('hb-', 30);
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
  const meta = async (args, _meta) => { const r = await rpc('tools/call', { name: 'stripe_refund', arguments: args, _meta }); return r.result?._meta?.['io.immune-guard/gate'] ?? (r.result?.isError || r.error ? { code: JSON.stringify(r) } : { code: 'OK' }); };
  const keyed = (args, key) => meta(args, { 'io.immune-guard/idempotency_key': key });
  return { call, keyed, meta, stop };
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
  return { client, raw, propose, stop, ledger, t };
}
const approve = (ws, id) => ok('mcp', 'approve', '--dir', ws, '--card', id, '--yes');


const KEY = 'payments/stripe_refund';
const decide = (ws, level) => pinBoth('--dir', ws, '--decide', KEY + '=' + level);
const execute = (h, id) => h.raw('/v1/approvals/' + id + '/execute', {});
const journal = (ws) => readFileSync(join(ws, 'mcp-gate', 'hmac-journal.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));

import { readdirSync } from 'node:fs';
const store = (ws) => join(ws, 'mcp-gate', 'idempotency');
const act = (args, idempotencyKey) => ({ server: 'payments', tool: 'stripe_refund', args, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });

test('the MCP gate runs a keyed call once, across restarts', { timeout: 90000 }, async () => {
  const f = fresh(); const s = gateSetup(f); decide(f.ws, 'LOGGED');
  let m = await startGate(s.entry);
  const a = PAY(100);
  for (const bad of ['', 'has space', 7, 'x'.repeat(129)]) assert.equal((await m.keyed(a, bad)).code, 'IDEMPOTENCY_KEY_BAD');
  assert.equal(lines(s.ledger), 0);
  assert.equal((await m.keyed(a, 'order-1')).code, 'OK');
  assert.equal((await m.keyed(a, 'order-1')).code, 'IDEMPOTENCY_KEY_USED');
  assert.equal((await m.keyed(PAY(101), 'order-1')).code, 'IDEMPOTENCY_KEY_CONFLICT');
  await m.stop();
  m = await startGate(s.entry);
  assert.equal((await m.keyed(a, 'order-1')).code, 'IDEMPOTENCY_KEY_USED');
  const h = await startHttp(f);
  assert.equal((await h.propose(a, { idempotency_key: 'order-1' })).body.code, 'IDEMPOTENCY_KEY_USED', 'HTTP shares the keys');
  await h.stop();
  assert.equal(lines(s.ledger), 1);
  const rec = join(store(f.ws), readdirSync(store(f.ws))[0]);
  assert.ok(!readFileSync(rec, 'utf8').includes('order-1'));
  writeFileSync(rec, '{');
  assert.equal((await m.keyed(a, 'order-1')).code, 'IDEMPOTENCY_STORE_UNREADABLE');
  assert.equal((await m.call(a)).code, 'OK', 'unkeyed calls are unchanged');
  await m.stop();
});

test('a gate approval card runs once with the key it was issued for', { timeout: 90000 }, async () => {
  const f = fresh(); const s = gateSetup(f); decide(f.ws, 'APPROVE');
  const m = await startGate(s.entry);
  const a = PAY(200);
  const c = await m.keyed(a, 'order-2');
  assert.equal(c.code, 'MCP_APPROVAL_REQUIRED');
  assert.equal((await m.keyed(a, 'order-2')).card_id, c.card_id);
  approve(f.ws, c.card_id);
  const other = await m.call(a);
  assert.equal(other.code, 'MCP_APPROVAL_REQUIRED');
  assert.notEqual(other.card_id, c.card_id);
  assert.equal((await m.keyed(a, 'order-2')).code, 'OK');
  assert.equal((await m.keyed(a, 'order-2')).code, 'IDEMPOTENCY_KEY_USED');
  assert.equal(lines(s.ledger), 1);
  await m.stop();
});

for (const level of ['ALLOW', 'LOGGED']) test('HTTP runs a keyed ' + level + ' action once through the SDKs', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f, { classes: { '*': 'DENY', [KEY]: level } }); decide(f.ws, level);
  let h = await startHttp(f);
  const a = PAY(100);
  await assert.rejects(h.client.proposeAction(act(a, '')), { code: 'IDEMPOTENCY_KEY_BAD' });
  const hdr = await fetch(h.t.url + '/v1/actions/propose', { method: 'POST', headers: { Authorization: 'Bearer ' + h.t.token, 'Content-Type': 'application/json', 'Idempotency-Key': 'k' }, body: JSON.stringify(act(a)) });
  assert.equal((await hdr.json()).code, 'IDEMPOTENCY_KEY_BAD');
  const both = await Promise.all([h.propose(a, { idempotency_key: 'pay-1' }), h.propose(a, { idempotency_key: 'pay-1' })]);
  assert.deepEqual(both.map((r) => r.body.status).sort(), ['denied', 'executed']);
  await h.stop();
  h = await startHttp(f);
  await assert.rejects(h.client.runGuardedAction(act(a, 'pay-1')), { code: 'IDEMPOTENCY_KEY_USED' });
  await assert.rejects(h.client.proposeAction(act(PAY(5), 'pay-1')), { code: 'IDEMPOTENCY_KEY_CONFLICT' });
  assert.equal((await h.client.runGuardedAction(act(a, 'pay-2'))).status, 'executed');
  const py = ['import os, sys, json', 'sys.path.insert(0, os.environ["ROOT"])', 'from sdk.python.orimusu_broker import OrimusuBrokerClient, BrokerConflictError',
    'c = OrimusuBrokerClient(os.environ["URL"], os.environ["TOK"])', 'a = json.loads(os.environ["ARGS"])',
    'r = c.propose_action("payments", "stripe_refund", a, idempotency_key="py-1")', 'assert r["status"] == "executed", r',
    'try:', '    c.run_guarded_action("payments", "stripe_refund", a, idempotency_key="py-1")', '    raise SystemExit("ran twice")',
    'except BrokerConflictError as e:', '    assert e.code == "IDEMPOTENCY_KEY_USED", e.code'].join('\n');
  const k = spawn('python3', ['-B', '-c', py], { env: { ...ENV, ROOT, URL: h.t.url, TOK: h.t.token, ARGS: JSON.stringify(PAY(9)) }, stdio: ['ignore', 'ignore', 'inherit'] });
  assert.equal(await new Promise((r) => k.once('exit', r)), 0);
  assert.equal(lines(h.ledger), 3);
  await h.stop();
});

test('an HTTP approval card takes the key it was proposed with', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f); decide(f.ws, 'APPROVE');
  const h = await startHttp(f);
  const a = PAY(300);
  const c1 = await h.client.proposeAction(act(a, 'card-1'));
  const c2 = await h.client.proposeAction(act(a, 'card-1'));
  assert.equal(c2.status, 'pending_approval');
  assert.notEqual(c1.card_id, c2.card_id);
  approve(f.ws, c1.card_id); approve(f.ws, c2.card_id);
  assert.equal((await h.raw('/v1/approvals/' + c1.card_id + '/execute', { idempotency_key: 'other' })).body.code, 'IDEMPOTENCY_KEY_MISMATCH');
  assert.equal((await h.client.executeApproved(c1.card_id)).status, 'executed');
  const r = await execute(h, c2.card_id);
  assert.equal(r.status, 409); assert.equal(r.body.code, 'IDEMPOTENCY_KEY_USED');
  assert.equal((await h.client.getApproval(c2.card_id)).state, 'approved', 'the refused card was not spent');
  await assert.rejects(h.client.proposeAction(act(a, 'card-1')), { code: 'IDEMPOTENCY_KEY_USED' });
  assert.equal(lines(h.ledger), 1);
  await h.stop();
});

test('shadow mode does not take a key', { timeout: 60000 }, async () => {
  const f = fresh(); const s = gateSetup(f, { mode: 'shadow' }); decide(f.ws, 'LOGGED');
  const m = await startGate(s.entry), h = await startHttp(f);
  const a = PAY(1);
  for (let i = 0; i < 2; i++) {
    assert.equal((await m.keyed(a, 'sh')).code, 'MCP_SHADOW_OBSERVED');
    assert.equal((await h.propose(a, { idempotency_key: 'sh' })).body.code, 'HTTP_SHADOW_OBSERVED');
  }
  assert.equal(existsSync(store(f.ws)), false);
  await m.stop(); await h.stop();
});

import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';

test('grant-authorized actions use the key once and a reuse consumes no grant', { timeout: 90000 }, async () => {
  const f = fresh();
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  const s = gateSetup(f, { arg_rules: { [KEY]: rule } });
  pinBoth('--dir', f.ws);
  const gp = join(f.ws, 'mcp-gate');
  const key = json(join(gp, 'gate.json')).owner_key ?? f.key;
  mkdirSync(join(gp, 'grants'), { mode: 0o700, recursive: true });
  const id = 'b1b2c3d4e5f60718293a4b5c6d7e8f90';
  const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', key + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
  const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'idem-test', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 8, allow_high_risk: true,
    budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 60000, max_per_op: 6000 }, issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600000).toISOString(), issuer_fingerprint: fp });
  writeFileSync(join(gp, 'grants', id + '.grant'), bytes, { mode: 0o600 });
  writeFileSync(join(gp, 'grants', id + '.grant.sig'), sshSign(key, GRANT_V2_NS, bytes), { mode: 0o600 });
  const usage = join(gp, 'grant-usage', id + '.jsonl');
  const h = await startHttp(f);
  const a = PAY(5500);
  assert.equal((await h.propose(a, { idempotency_key: 'g-1' })).body.decision, 'GRANT');
  assert.equal((await h.propose(a, { idempotency_key: 'g-1' })).body.code, 'IDEMPOTENCY_KEY_USED');
  assert.equal(lines(usage), 1);
  await h.stop();
  const m = await startGate(s.entry);
  const b = PAY(5500);
  assert.equal((await m.keyed(b, 'g-2')).code, 'OK');
  assert.equal(journal(f.ws).at(-1).decision, 'GRANT_V2');
  assert.equal((await m.keyed(b, 'g-2')).code, 'IDEMPOTENCY_KEY_USED');
  assert.equal(lines(usage), 2);
  const h2 = await startHttp(f), m2 = await startGate(s.entry);
  for (let i = 0; i < 3; i++) {
    const c = PAY(5500), key = 'g-race-' + i;
    const [x, y, z] = await Promise.all([m.keyed(c, key), h2.propose(c, { idempotency_key: key }), m2.keyed(c, key)]);
    const won = [x.code === 'OK', y.body.status === 'executed', z.code === 'OK'].filter(Boolean).length;
    assert.equal(won, 1, JSON.stringify([x, y.body, z]));
    assert.equal(lines(usage), 3 + i, 'only the winner spends the grant');
  }
  // a grant that cannot be recorded closes the intent it had
  const keep = readFileSync(usage);
  chmodSync(usage, 0o400);
  const c = PAY(5500);
  const hf = await h2.propose(c, { idempotency_key: 'g-fail' });
  assert.equal(hf.body.code, 'GRANT_USAGE_WRITE_FAILED', JSON.stringify(hf.body));
  assert.equal((await m2.keyed(c, 'g-fail-2')).code, 'GRANT_USAGE_WRITE_FAILED');
  chmodSync(usage, 0o600);
  assert.deepEqual(readFileSync(usage), keep);
  const rows = journal(f.ws).filter((r) => r.outcome === 'not_sent' || r.outcome === 'NOT_SENT');
  assert.equal(rows.length, 2);
  for (const r of rows) assert.equal(journal(f.ws).find((x) => x.seq === r.intent_seq).phase, 'intent');
  await h2.stop(); await m2.stop();
  await m.stop();
});

test('a minimized approval keeps the key used after a failure', { timeout: 90000 }, async () => {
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
  const a = PAY(100);
  assert.equal((await h.propose(a, { idempotency_key: 'm-1' })).body.code, 'UPSTREAM_DOWN');
  assert.equal((await h.propose(a, { idempotency_key: 'm-1' })).body.code, 'IDEMPOTENCY_KEY_USED');
  await h.stop();
});

test('concurrent calls with one key spend the cumulative budget once', { timeout: 90000 }, async () => {
  const f = fresh();
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  const s = gateSetup(f, { arg_rules: { [KEY]: rule } });
  pinBoth('--dir', f.ws);
  const gates = [await startGate(s.entry), await startGate(s.entry)];
  const https = [await startHttp(f), await startHttp(f)];
  const spent = () => Object.values(json(join(f.ws, 'mcp-gate', 'cumulative-budget.json')).buckets).flat().map((e) => e.amount);
  const want = [];
  try {
    for (let i = 0; i < 4; i++) {
      const a = PAY(21 + i), key = 'race-' + i;
      const out = await Promise.all([...gates.map((m) => m.keyed(a, key).then((r) => r.code)), ...https.map((h) => h.propose(a, { idempotency_key: key }).then((r) => r.body.status === 'executed' ? 'OK' : r.body.code))]);
      assert.deepEqual(out.sort(), ['IDEMPOTENCY_KEY_USED', 'IDEMPOTENCY_KEY_USED', 'IDEMPOTENCY_KEY_USED', 'OK']);
      want.push(a.amount);
      assert.deepEqual(spent(), want);
    }
    assert.equal(lines(s.ledger) + lines(https[0].ledger), 4);
  } finally { for (const x of [...gates, ...https]) await x.stop(); }
});

test('one idempotency key name is used and differing values are refused', { timeout: 90000 }, async () => {
  const NEW = 'io.immune-guard/idempotency_key', OLD = 'io.immune-guard/idempotency-key';
  const f = fresh(); const s = gateSetup(f); decide(f.ws, 'LOGGED');
  const m = await startGate(s.entry), h = await startHttp(f);
  try {
    const a = PAY(10);
    assert.equal((await m.meta(a, { [NEW]: 'one', [OLD]: 'two' })).code, 'IDEMPOTENCY_KEY_MISMATCH');
    assert.equal((await m.meta(a, { [NEW]: 'one', [OLD]: 'one' })).code, 'OK');
    assert.equal((await m.meta(a, { [OLD]: 'one' })).code, 'IDEMPOTENCY_KEY_USED', 'the earlier name is not dropped');
    const b = PAY(11);
    const x = await h.propose(b, { idempotency_key: 'p', [NEW]: 'q' });
    assert.equal(x.status, 400); assert.equal(x.body.code, 'IDEMPOTENCY_KEY_MISMATCH');
    const y = await fetch(h.t.url + '/v1/actions/propose', { method: 'POST', headers: { Authorization: 'Bearer ' + h.t.token, 'Content-Type': 'application/json', 'Idempotency-Key': 'q' }, body: JSON.stringify({ server: 'payments', tool: 'stripe_refund', args: b, idempotency_key: 'p' }) });
    assert.equal((await y.json()).code, 'IDEMPOTENCY_KEY_MISMATCH');
    assert.equal((await h.propose(b, { [NEW]: 'p' })).body.status, 'executed');
    assert.equal((await h.propose(b, { idempotency_key: 'p' })).body.code, 'IDEMPOTENCY_KEY_USED');
    decide(f.ws, 'APPROVE');
    const c = (await h.propose(PAY(12), { idempotency_key: 'card' })).body;
    approve(f.ws, c.card_id);
    assert.equal((await h.raw('/v1/approvals/' + c.card_id + '/execute', { idempotency_key: 'card', idempotencyKey: 'else' })).body.code, 'IDEMPOTENCY_KEY_MISMATCH');
    assert.equal(lines(s.ledger) + lines(h.ledger), 2);
  } finally { await m.stop(); await h.stop(); }
});
