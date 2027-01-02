// HTTP overload is refused before admission, and the slots come back once requests end.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { connect } from 'node:net';
import { MAX_IN_FLIGHT } from '../../src/security/backpressure.mjs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('ho-', 30);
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
  const client = new OrimusuBrokerClient({ baseUrl: t.url, token: t.token });
  const raw = async (path, body) => { const r = await fetch(t.url + path, { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  const propose = (args, more = {}) => raw('/v1/actions/propose', { server: 'payments', tool: 'stripe_refund', args, ...more });
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { client, raw, propose, stop, ledger, t };
}
test('HTTP refuses requests beyond the in-flight limit without executing them and recovers', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f);
  pinBoth('--dir', f.ws, '--decide', 'payments/stripe_refund=LOGGED');
  const h = await startHttp(f);
  const held = [];
  try {
    assert.equal((await h.propose(PAY(10))).body.status, 'executed');
    assert.equal(lines(h.ledger), 1);
    for (let i = 0; i < MAX_IN_FLIGHT; i++) {
      const s = connect(h.t.port, '127.0.0.1'); s.on('error', () => {}); s.resume(); held.push(s);
      await new Promise((r) => s.once('connect', r));
      s.write('POST /v1/actions/propose HTTP/1.1\r\nHost: 127.0.0.1:' + h.t.port + '\r\nAuthorization: Bearer ' + h.t.token + '\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
    }
    let r;
    for (let i = 0; i < 100; i++) {
      r = await fetch(h.t.url + '/v1/grants', { headers: { Authorization: 'Bearer ' + h.t.token } });
      await r.text();
      if (r.status === 503) break;
      await new Promise((res) => setTimeout(res, 20));
    }
    assert.equal(r.status, 503);
    const over = await h.propose(PAY(11));
    assert.equal(over.body.code, 'HTTP_OVERLOADED');
    assert.equal(over.body.executed, false);
    assert.equal(lines(h.ledger), 1, 'nothing executed while overloaded');
    assert.equal((await fetch(h.t.url + '/v1/health', { headers: { Authorization: 'Bearer ' + h.t.token } })).status, 200);
    assert.equal((await fetch(h.t.url + '/v1/grants')).status, 401, 'authentication is still checked first');
    for (const s of held.splice(0)) s.destroy();
    let back;
    for (let i = 0; i < 100; i++) {
      back = await fetch(h.t.url + '/v1/grants', { headers: { Authorization: 'Bearer ' + h.t.token } });
      await back.text();
      if (back.status === 200) break;
      await new Promise((res) => setTimeout(res, 20));
    }
    assert.equal(back.status, 200);
    assert.equal((await h.propose(PAY(12))).body.status, 'executed');
    assert.equal(lines(h.ledger), 2);
  } finally { for (const s of held) s.destroy(); await h.stop(); }
});
