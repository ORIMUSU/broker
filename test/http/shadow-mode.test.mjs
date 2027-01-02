// Shadow mode only observes, the same way on the MCP gate and on HTTP.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { readdirSync, existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { sshSign, NS_PIN } from '../../src/mcp/gate-core.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('sm-', 30);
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
const gateCfg = (ws) => join(ws, 'mcp-gate', 'gate.json');
const mode = (ws, m) => put(gateCfg(ws), { ...json(gateCfg(ws)), mode: m });
const both = async (f, s, fn) => { const m = await startGate(s.entry), h = await startHttp(f); try { await fn(m, h); } finally { await m.stop(); await h.stop(); } return h; };

test('shadow mode executes nothing on either entry, whatever the level', { timeout: 120000 }, async () => {
  for (const level of ['ALLOW', 'LOGGED', 'APPROVE']) {
    const f = fresh();
    const s = gateSetup(f, { mode: 'shadow', classes: { '*': 'DENY', [KEY]: level } });
    decide(f.ws, level);
    const h = await both(f, s, async (m, h) => {
      const g = await m.call(PAY(100));
      assert.deepEqual([g.code, g.would_decide], ['MCP_SHADOW_OBSERVED', level], JSON.stringify(g));
      const r = (await h.propose(PAY(100))).body;
      assert.deepEqual([r.code, r.would_decide], ['HTTP_SHADOW_OBSERVED', level], JSON.stringify(r));
    });
    assert.deepEqual([lines(s.ledger), lines(h.ledger)], [0, 0]);
    assert.deepEqual(journal(f.ws).map((x) => [x.decision, x.would_decide]), [['OBSERVED', level], ['OBSERVED', level]]);
    const cards = join(f.ws, 'mcp-gate', 'cards');
    assert.equal(existsSync(cards) ? readdirSync(cards).length : 0, 0);
  }
});

test('shadow mode consumes no grant and no budget and still refuses what policy denies', { timeout: 90000 }, async () => {
  const f = fresh();
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  rule.cumulative_budget = { field: 'amount', max_cumulative: 150, window_s: 3600 };
  const s = gateSetup(f, { mode: 'shadow', arg_rules: { [KEY]: rule } });
  pinBoth('--dir', f.ws);
  const gp = join(f.ws, 'mcp-gate');
  const key = json(gateCfg(f.ws)).owner_key ?? f.key;
  mkdirSync(join(gp, 'grants'), { mode: 0o700, recursive: true });
  const id = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', key + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
  const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'shadow-test', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 1, allow_high_risk: true,
    budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 6000, max_per_op: 6000 }, issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600000).toISOString(), issuer_fingerprint: fp });
  writeFileSync(join(gp, 'grants', id + '.grant'), bytes, { mode: 0o600 });
  writeFileSync(join(gp, 'grants', id + '.grant.sig'), sshSign(key, GRANT_V2_NS, bytes), { mode: 0o600 });
  const usage = join(gp, 'grant-usage', id + '.jsonl');

  await both(f, s, async (m, h) => {
    for (let i = 0; i < 3; i++) {
      assert.equal((await m.call(PAY(100))).code, 'MCP_SHADOW_OBSERVED');
      assert.equal((await h.propose(PAY(100))).body.code, 'HTTP_SHADOW_OBSERVED');
    }
    const g = await m.call(PAY(5500));
    assert.deepEqual([g.code, g.would_decide], ['MCP_SHADOW_OBSERVED', 'APPROVE'], JSON.stringify(g));
    const r = (await h.propose(PAY(5500))).body;
    assert.deepEqual([r.code, r.would_decide], ['HTTP_SHADOW_OBSERVED', 'APPROVE'], JSON.stringify(r));
    assert.notEqual((await m.call(PAY(0))).code, 'MCP_SHADOW_OBSERVED');
    assert.equal((await h.propose(PAY(0))).status, 403);
  });
  assert.equal(lines(usage), 0);
  assert.equal(lines(s.ledger), 0);

  mode(f.ws, 'enforce');
  pinBoth('--dir', f.ws);
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(PAY(100))).code, 'OK', 'no budget was used in shadow mode');
    assert.equal((await h.propose(PAY(5500))).body.decision, 'GRANT', 'the grant is still whole');
  });
  assert.equal(lines(usage), 1);
});

test('a card approved in enforce mode is not executed in shadow mode, and an unknown mode is refused', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  decide(f.ws, 'APPROVE');
  const ga = PAY(100);
  let gid, hid;
  await both(f, s, async (m, h) => { gid = (await m.call(ga)).card_id; hid = (await h.propose(PAY(200))).body.card_id; });
  approve(f.ws, gid); approve(f.ws, hid);
  mode(f.ws, 'shadow');
  decide(f.ws, 'APPROVE');
  const h0 = await both(f, s, async (m, h) => {
    assert.equal((await m.call(ga)).code, 'MCP_SHADOW_OBSERVED');
    const r = await execute(h, hid);
    assert.deepEqual([r.status, r.body.code], [403, 'MCP_PIN_STALE'], JSON.stringify(r.body));
  });
  assert.deepEqual([lines(s.ledger), lines(h0.ledger)], [0, 0]);
  mode(f.ws, 'Shadow');
  const bad = spawnSync(s.entry.command, s.entry.args, { encoding: 'utf8', env: ENV, input: '', timeout: 20000 });
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /MCP_GATE_CONFIG_BAD/);
  mode(f.ws, 'enforce');
  decide(f.ws, 'APPROVE');
  await both(f, s, async (m, h) => {
    assert.equal((await m.call(ga)).code, 'OK');
    assert.equal((await execute(h, hid)).body.status, 'executed');
  });
});
