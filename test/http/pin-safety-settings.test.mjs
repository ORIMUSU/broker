// The owner-signed pin covers the safety settings of gate.json on the MCP gate and on HTTP.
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
const BASE = sockDir('ps-', 30);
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
const gc = (ws) => join(ws, 'mcp-gate', 'gate.json');
async function calls(f, s) {
  const m = await startGate(s.entry), h = await startHttp(f);
  try { return [(await m.call(PAY(100))).code, (await h.propose(PAY(100))).body.code ?? 'OK']; } finally { await m.stop(); await h.stop(); }
}
const STALE = ['MCP_PIN_STALE', 'MCP_PIN_STALE'];

test('changing a safety setting of gate.json invalidates the pin', { timeout: 180000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { dlp: { enabled: true, mode: 'block', check_secrets: true, check_pii: true } });
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  const orig = json(gc(f.ws));
  assert.deepEqual(await calls(f, s), ['OK', 'OK']);
  const changes = {
    dlp: false,
    mode: 'shadow',
    ifc: { enabled: false },
    approval_ux: { cooldown: { enabled: false } },
    cumulative_budget: { enabled: false },
    output_fence: false,
    runtime_monitor: { enabled: false },
    kill_switch_required: false,
    card_ttl_s: 86400,
    call_timeout_ms: 600000,
    tenant: 'other-tenant',
    agent: 'agent:other',
    some_future_setting: true,
  };
  for (const [k, v] of Object.entries(changes)) {
    put(gc(f.ws), { ...orig, [k]: v });
    assert.deepEqual(await calls(f, s), STALE, k);
  }
  assert.equal(pinned.safety.settings.dlp.check_pii, true);
  put(gc(f.ws), orig);
  const gj = join(f.ws, 'guard.json'), g0 = readFileSync(gj, 'utf8');
  put(gj, { ...JSON.parse(g0), agent: 'agent:elsewhere' });
  assert.deepEqual(await calls(f, s), STALE, 'the agent inherited from guard.json');
  writeFileSync(gj, g0);
  assert.deepEqual(await calls(f, s), ['OK', 'OK']);
  assert.equal(lines(s.ledger), 2);

  put(gc(f.ws), { ...orig, tenant: 'team-a' });
  const shown = pinBoth('--dir', f.ws).out;
  assert.match(shown, /tenant: "team-a"/);
  assert.deepEqual(await calls(f, s), ['OK', 'OK']);
});

test('grant.amount_path and grant.unit are pinned', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { arg_rules: json(join(LIB, 'refund-cap-logged.json')) });
  pinBoth('--dir', f.ws);
  const orig = json(gc(f.ws));
  assert.deepEqual(await calls(f, s), ['OK', 'OK']);
  for (const [k, v] of [['amount_path', 'currency'], ['unit', 'JPY']]) {
    const g = structuredClone(orig); g.arg_rules[KEY].grant[k] = v; put(gc(f.ws), g);
    assert.deepEqual(await calls(f, s), STALE, k);
  }
});

test('an earlier pin without safety settings is refused until it is signed again, and older cards are not reused', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  decide(f.ws, 'APPROVE');
  const args = PAY(100);
  let m = await startGate(s.entry), h = await startHttp(f), gid, hid;
  try { gid = (await m.call(args)).card_id; hid = (await h.propose(PAY(200))).body.card_id; } finally { await m.stop(); await h.stop(); }
  approve(f.ws, gid); approve(f.ws, hid);
  const orig = json(gc(f.ws));
  put(gc(f.ws), { ...orig, output_fence: false });
  decide(f.ws, 'APPROVE');
  m = await startGate(s.entry); h = await startHttp(f);
  try {
    const g = await m.call(args);
    assert.equal(g.code, 'MCP_APPROVAL_REQUIRED', JSON.stringify(g));
    assert.notEqual(g.card_id, gid);
    assert.equal((await execute(h, hid)).body.code, 'MCP_PIN_STALE');
  } finally { await m.stop(); await h.stop(); }

  put(gc(f.ws), orig);
  for (const name of ['pin.json', 'http-pin.json']) {
    const pinFile = join(f.ws, 'mcp-gate', name);
    const doc = json(pinFile);
    delete doc.servers.payments.policy_format;
    const bytes = Buffer.from(JSON.stringify(doc, null, 2) + '\n');
    writeFileSync(pinFile, bytes);
    writeFileSync(pinFile + '.sig', sshSign(orig.owner_key ?? f.key, NS_PIN, bytes));
  }
  assert.deepEqual(await calls(f, s), STALE);
  decide(f.ws, 'LOGGED');
  assert.deepEqual(await calls(f, s), ['OK', 'OK']);
});

test('the kill switch store and required flag in force are pinned', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.equal(pinned.safety.settings.kill_switch_in_force, undefined, 'the default workspace keeps its digest');
  const bp = join(f.ws, 'broker', 'guard-broker.json'), b = json(bp);
  put(bp, { ...b, kill_switch: { ...b.kill_switch, required: false } });
  assert.deepEqual(await calls(f, s), STALE, 'required');
  const ks = join(f.root, 'ks'); mkdirSync(ks, { mode: 0o700 });
  ok('kill-switch', 'init', '--dir', ks, '--owner-pub', f.key + '.pub');
  put(bp, { ...b, kill_switch: { ...b.kill_switch, dir: join(ks, 'kill-switch') } });
  assert.deepEqual(await calls(f, s), STALE, 'store');
  put(bp, { ...b, kill_switch: { ...b.kill_switch, required: false } });
  const again = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.deepEqual(again.safety.settings.kill_switch_in_force, { dir: './kill-switch', required: false });
  put(bp, b);
  assert.deepEqual(await calls(f, s), STALE);
});
