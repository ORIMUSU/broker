// A denial record that cannot be read stops the call instead of counting as no denial.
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

import { readdirSync, symlinkSync, renameSync } from 'node:fs';
const den = (ws) => join(ws, 'mcp-gate', 'denied');
const target = (ws) => join(den(ws), 'targets', readdirSync(join(den(ws), 'targets')).find((x) => x.endsWith('.json')));
const spoil = (file) => writeFileSync(file, '{"code":', { mode: 0o600 });

test('the MCP gate refuses when a denial record cannot be read', { timeout: 90000 }, async () => {
  const f = fresh(); const s = gateSetup(f); decide(f.ws, 'APPROVE');
  const m = await startGate(s.entry);
  const a = PAY(100), b = PAY(200);
  const c1 = await m.call(a);
  ok('mcp', 'deny', '--dir', f.ws, '--card', c1.card_id, '--yes');
  assert.notEqual((await m.call(a)).code, 'OK');
  const t = target(f.ws), good = readFileSync(t);
  spoil(t);
  assert.equal((await m.call(a)).code, 'MCP_DENIAL_UNREADABLE');
  writeFileSync(t, 'null');
  assert.equal((await m.call(a)).code, 'MCP_DENIAL_UNREADABLE');
  rmSync(t); symlinkSync(join(f.root, 'nowhere'), t);
  assert.equal((await m.call(a)).code, 'MCP_DENIAL_UNREADABLE');
  rmSync(t); writeFileSync(t, good, { mode: 0o600 });
  const c2 = await m.call(b); approve(f.ws, c2.card_id);
  spoil(join(den(f.ws), c2.card_id));
  assert.equal((await m.call(b)).code, 'MCP_DENIAL_UNREADABLE');
  assert.match(ok('mcp', 'cards', '--dir', f.ws).out, /unreadable/);
  rmSync(join(den(f.ws), c2.card_id));
  const moved = den(f.ws) + '.x'; renameSync(den(f.ws), moved); symlinkSync(join(f.root, 'gone'), den(f.ws));
  assert.equal((await m.call(b)).code, 'MCP_DENIAL_UNREADABLE');
  rmSync(den(f.ws)); renameSync(moved, den(f.ws));
  assert.equal(lines(s.ledger), 0);
  assert.equal((await m.call(b)).code, 'OK');
  await m.stop();
});

test('HTTP refuses when a denial record cannot be read', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f); decide(f.ws, 'APPROVE');
  const h = await startHttp(f);
  const a = PAY(100), b = PAY(200);
  const c1 = (await h.propose(a)).body;
  ok('mcp', 'deny', '--dir', f.ws, '--card', c1.card_id, '--yes');
  const t = target(f.ws), good = readFileSync(t);
  spoil(t);
  const r = await h.propose(a);
  assert.equal(r.status, 503); assert.equal(r.body.code, 'MCP_DENIAL_UNREADABLE');
  await assert.rejects(h.client.listDenies(), { code: 'MCP_DENIAL_UNREADABLE' });
  writeFileSync(t, good);
  assert.equal((await h.client.listDenies()).length, 1);
  const c2 = (await h.propose(b)).body; approve(f.ws, c2.card_id);
  writeFileSync(join(den(f.ws), c2.card_id), 'null', { mode: 0o600 });
  assert.equal((await execute(h, c2.card_id)).body.code, 'MCP_DENIAL_UNREADABLE');
  await assert.rejects(h.client.getApproval(c2.card_id), { code: 'MCP_DENIAL_UNREADABLE' });
  assert.notEqual(guard('mcp', 'approve', '--dir', f.ws, '--card', c2.card_id, '--yes').rc, 0);
  assert.equal(lines(h.ledger), 0);
  await h.stop();
});

test('denial records written by the CLI are read whole while they are written', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f); decide(f.ws, 'APPROVE');
  const h = await startHttp(f);
  const ids = [];
  const a = PAY(100);
  for (let i = 0; i < 4; i++) ids.push((await h.propose(i < 2 ? a : PAY(100 + i))).body.card_id);
  assert.equal(new Set(ids).size, 4);
  const writers = ids.map((id) => new Promise((res) => { const k = spawn(process.execPath, [BIN, 'mcp', 'deny', '--dir', f.ws, '--card', id, '--yes'], { env: ENV, stdio: 'ignore' }); kids.push(k); k.once('exit', res); }));
  let done = false; const all = Promise.all(writers).finally(() => { done = true; });
  while (!done) {
    await h.client.listDenies();
    for (const id of ids) assert.ok(['pending', 'denied'].includes((await h.client.getApproval(id)).state));
  }
  assert.deepEqual(await all, [0, 0, 0, 0]);
  assert.deepEqual(readdirSync(den(f.ws)).sort(), [...ids, 'targets'].sort());
  assert.equal(readdirSync(join(den(f.ws), 'targets')).length, 3);
  assert.equal((await h.client.listDenies()).length, 3);
  await h.stop();
});
