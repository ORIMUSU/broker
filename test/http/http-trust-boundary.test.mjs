// The HTTP surface through guard http-serve: owner-signed pin, cards bound to the entry that issued them, read-back source.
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

test('HTTP proposals need the owner-signed pin and follow its decision', { timeout: 90000 }, async () => {
  const f = fresh();
  gateSetup(f);
  let h = await startHttp(f);
  try {
    const none = await h.propose(PAY(100));
    assert.deepEqual([none.status, none.body.code], [403, 'MCP_TOOL_NOT_PINNED'], JSON.stringify(none.body));
    assert.equal(journal(f.ws).at(-1).reason, 'MCP_TOOL_NOT_PINNED');
    assert.equal(lines(h.ledger), 0);

    pinBoth('--dir', f.ws);
    assert.equal((await h.propose(PAY(100))).body.decision, 'LOGGED');

    decide(f.ws, 'APPROVE');
    assert.equal((await h.propose(PAY(100))).status, 202, 'the stricter signed decision applies');
    { // a signed pin that leaves the tool undecided, as after a changed definition
      const pp = join(f.ws, 'mcp-gate', 'http-pin.json'), doc = json(pp);
      doc.servers.payments.decisions.stripe_refund = 'UNDECIDED';
      const bytes = Buffer.from(JSON.stringify(doc));
      writeFileSync(pp, bytes); writeFileSync(pp + '.sig', sshSign(f.key, NS_PIN, bytes), { mode: 0o600 });
    }
    assert.equal((await h.propose(PAY(100))).body.code, 'HTTP_TOOL_UNDECIDED');
    decide(f.ws, 'DENY');
    assert.equal((await h.propose(PAY(100))).body.code, 'MCP_TOOL_DENIED');

    decide(f.ws, 'LOGGED');
    const pin = join(f.ws, 'mcp-gate', 'http-pin.json'), saved = readFileSync(pin, 'utf8');
    writeFileSync(pin, saved.replace('"LOGGED"', '"ALLOW"'));
    assert.equal((await h.propose(PAY(100))).body.code, 'MCP_PIN_SIGNATURE_INVALID');
    writeFileSync(pin, saved);
    assert.equal(lines(h.ledger), 1);
  } finally { await h.stop(); }

  const gp = join(f.ws, 'mcp-gate', 'gate.json'), g = json(gp);
  g.classes[KEY] = 'ALLOW'; put(gp, g);
  h = await startHttp(f);
  try {
    assert.equal((await h.propose(PAY(100))).body.code, 'MCP_PIN_STALE');
    assert.equal(lines(h.ledger), 1);
  } finally { await h.stop(); }
});

test('an approval card runs only on the entry that issued it and under the same signed policy', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  decide(f.ws, 'APPROVE');
  let h = await startHttp(f);
  const m = await startGate(s.entry);
  try {
    const viaGate = PAY(200);
    const gc = await m.call(viaGate);
    assert.equal(gc.code, 'MCP_APPROVAL_REQUIRED', JSON.stringify(gc));
    approve(f.ws, gc.card_id);
    const stolen = await execute(h, gc.card_id);
    assert.deepEqual([stolen.status, stolen.body.code], [404, 'CARD_NOT_FOUND']);
    assert.equal(lines(h.ledger), 0);
    assert.equal((await m.call(viaGate)).code, 'OK');

    const viaHttp = PAY(300);
    const hc = (await h.propose(viaHttp)).body;
    assert.equal(json(join(f.ws, 'mcp-gate', 'cards', hc.card_id + '.json')).issued_by, 'http');
    const seen = await m.call(viaHttp);
    assert.equal(seen.code, 'MCP_APPROVAL_REQUIRED');
    assert.notEqual(seen.card_id, hc.card_id);
    approve(f.ws, hc.card_id);
    const notGate = await m.call(viaHttp);
    assert.equal(notGate.code, 'MCP_APPROVAL_REQUIRED', JSON.stringify(notGate));
    assert.equal(lines(s.ledger), 1);
    const ran = await execute(h, hc.card_id);
    assert.equal(ran.body.status, 'executed', JSON.stringify(ran.body));

    const later = (await h.propose(PAY(400))).body;
    approve(f.ws, later.card_id);
    decide(f.ws, 'DENY');
    assert.equal((await execute(h, later.card_id)).body.code, 'MCP_TOOL_DENIED');
    decide(f.ws, 'APPROVE');
    await h.stop();
    const gp = join(f.ws, 'mcp-gate', 'gate.json'), g = json(gp);
    g.classes['payments/other'] = 'DENY'; put(gp, g);
    decide(f.ws, 'APPROVE');
    h = await startHttp(f);
    assert.equal((await execute(h, later.card_id)).body.code, 'MCP_PIN_STALE');
    assert.equal(lines(h.ledger), 1);
  } finally { await m.stop(); await h.stop(); }
});

test('read-back names its source and an executor cannot override the read-back hook', { timeout: 90000 }, async () => {
  const f = fresh();
  gateSetup(f);
  pinBoth('--dir', f.ws);
  const mod = (name, body) => { const p = join(f.root, name + '.mjs'); writeFileSync(p, body); return p; };
  const claim = 'export async function execute() { return { result: { ok: true }, readback: { status: "MATCH", source: "readback_hook" } }; }\n';
  const cases = [
    [join(LIB, 'practice-executor.mjs'), 'MATCH', 'readback_hook'],
    [mod('self', claim), 'MATCH', 'executor'],
    [mod('both', claim + 'export async function readback() { return { status: "MISMATCH", source: "executor" }; }\n'), 'MISMATCH', 'readback_hook'],
    [mod('none', 'export async function execute() { return { result: {} }; }\n'), 'UNVERIFIED', 'none'],
  ];
  for (const [ex, status, source] of cases) {
    ok('pin', 'http', '--dir', f.ws, '--executor', ex, '--accept-changed');
    const h = await startHttp(f, ex);
    try {
      const r = await h.propose(PAY(100));
      assert.deepEqual([r.body.readback?.status, r.body.readback?.source], [status, source], JSON.stringify(r.body));
      assert.equal(journal(f.ws).at(-1).readback_source, source);
    } finally { await h.stop(); }
  }
});
