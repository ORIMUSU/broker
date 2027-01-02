// Every signer of a gate or HTTP card checks the kill switch, denials and the issuing pin before signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { sockDir } from './helpers/sock-dir.mjs';
import { brokerAsk, sshSign } from '../src/cli/guard-approve-cli.mjs';
import { guardStatement } from './conformance/harness.mjs';
import { NS } from '../src/approval.mjs';
import { delegationSha } from '../src/delegation.mjs';
import { buildReleaseStatement, signReleaseEd25519, KILL_SWITCH_RELEASE_NS, initKillSwitch, engageKillSwitch, verifyKillSwitchIntegrity } from '../src/security/kill-switch.mjs';
import { OrimusuBrokerClient } from '../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('ks-', 30);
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
function engage(ws, scope, target) {
  return JSON.parse(ok('kill-switch', 'engage', '--dir', ws, '--scope', scope, ...(target ? ['--target', target] : []), '--json').out);
}
function release(ws, scope, target, seq, key, extra = []) {
  const nonce = randomBytes(16).toString('hex'), issued_at = new Date().toISOString(), reason = 'done';
  const stmt = buildReleaseStatement({ scope, target: target ?? '*', seq, nonce, reason, issued_at });
  const s = spawnSync('/usr/bin/ssh-keygen', ['-Y', 'sign', '-f', key, '-n', KILL_SWITCH_RELEASE_NS, '-q'], { input: stmt });
  assert.equal(s.status, 0);
  const f = join(BASE, 'sig-' + nonce); writeFileSync(f, s.stdout, { mode: 0o600 });
  return guard('kill-switch', 'release', '--dir', ws, '--scope', scope, ...(target ? ['--target', target] : []), '--seq', String(seq), '--nonce', nonce, '--issued-at', issued_at, '--reason', reason, '--sig', f, ...extra, '--json');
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
async function startHttp(f) {
  const tok = join(f.root, 'tok-' + randomBytes(3).toString('hex'));
  const ledger = join(f.root, 'http-ledger.jsonl');
  const k = spawn(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', tok, '--executor', join(LIB, 'practice-executor.mjs')], { env: { ...ENV, ORIMUSU_PRACTICE_LEDGER: ledger }, stdio: 'ignore' }); kids.push(k);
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
async function startWeb(ws) {
  const k = spawn(process.execPath, [BIN, 'approve', '--web', '--dir', ws, '--no-native-notify'], { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k);
  let out = ''; k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { out += d; });
  const t0 = Date.now(); let m;
  while (!(m = /(http:\/\/127\.0\.0\.1:\d+)\/#token=([0-9a-fA-F]+)/.exec(out))) { if (k.exitCode !== null || Date.now() - t0 > 15000) throw Error('web approve did not start ' + out); await new Promise((r) => setTimeout(r, 25)); }
  const [, origin, token] = m;
  const call = async (path, body) => { const r = await fetch(origin + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + token, Origin: origin, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json() }; };
  const approveId = async (pid) => {
    const c = (await call('/api/cards')).body.cards.find((x) => x.pending_id === pid);
    assert.ok(c, 'card listed in the web UI');
    return call('/api/approve', { source: c.source, pending_id: c.pending_id, expected_statement_sha256: c.statement_sha256, ...(c.confirmToken ? { confirm_phrase: c.confirmToken } : {}) });
  };
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { call, approveId, stop };
}
const sign = (key, ns, text) => { const r = spawnSync('/usr/bin/ssh-keygen', ['-Y', 'sign', '-f', key, '-n', ns], { input: text, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); return r.stdout; };
async function startRemote(f, ...more) {
  const tok = join(f.root, 'remote-' + randomBytes(3).toString('hex'));
  const k = spawn(process.execPath, [BIN, 'remote-approve', '--dir', f.ws, '--token-file', tok, '--json', ...more], { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k);
  let out = '', err = '';
  k.stderr.on('data', (d) => { err += d; });
  const info = await new Promise((res, rej) => {
    k.stdout.on('data', (d) => { out += d; if (out.includes('\n')) res(JSON.parse(out.split('\n')[0])); });
    k.once('exit', () => rej(Error('remote-approve exited ' + err)));
  });
  const t = readFileSync(tok, 'utf8').trim();
  const call = async (path, body) => { const r = await fetch(info.url + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + t, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json() }; };
  const get = (id) => call('/v1/approvals/' + id);
  const submit = (id, c, key = f.key) => call('/v1/approvals/' + id + '/submit-signature', { signature: sign(key, c.namespace, c.exact_statement), statement_sha256: c.statement_sha256, challenge_nonce: c.challenge_nonce });
  const stop = () => new Promise((res) => { k.once('exit', res); k.kill('SIGTERM'); });
  return { info, get, submit, stop };
}
const execute = (h, id) => h.raw('/v1/approvals/' + id + '/execute', {});
import { PassThrough } from 'node:stream';
import { runWatchLoop } from '../tools/guard-approve-mcp.mjs';
import { highRiskConfirmToken } from '../src/approval-card-format.mjs';
import { gatePaths, readCard, recordDeniedTarget } from '../src/mcp/generic-gate.mjs';

const sigOf = (ws, id) => join(ws, 'mcp-gate', 'cards', id + '.sig');
async function watch(f, id) {
  const stdin = new PassThrough(); let out = '', err = '';
  const done = runWatchLoop({ socket: join(f.ws, 'run', 'approve.sock'), key: f.key, dir: f.ws, gateDir: f.ws, stdin, out: (s) => { out += s; }, err: (s) => { err += s; }, isTTY: true, pollMs: 50, attachSignals: false });
  const until = async (fn) => { const t0 = Date.now(); while (!fn()) { if (Date.now() - t0 > 10000) throw Error(out + err); await new Promise((r) => setTimeout(r, 20)); } };
  await until(() => out.includes('quit > '));
  stdin.write((out.includes('HIGH RISK') ? highRiskConfirmToken(id) : 'y') + '\n');
  await until(() => existsSync(sigOf(f.ws, id)) || err.includes('cannot be approved'));
  stdin.write('q\n');
  await done;
  return err;
}

test('CLI, web and watch refuse to sign a card under the kill switch, a target denial or a stale pin', { timeout: 150000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const m = await startGate(s.entry), h = await startHttp(f), web = await startWeb(f.ws);
  try {
    const id = (await m.call(PAY(7500))).card_id;
    const e = engage(f.ws, 'global');
    assert.match(guard('mcp', 'approve', '--dir', f.ws, '--card', id, '--yes').err, /KILL_SWITCH_ACTIVE/);
    assert.equal((await web.approveId(id)).body.code, 'KILL_SWITCH_ACTIVE');
    assert.match(await watch(f, id), /KILL_SWITCH_ACTIVE/);
    assert.equal(existsSync(sigOf(f.ws, id)), false);
    assert.equal(release(f.ws, 'global', null, e.seq, f.key).rc, 0);
    approve(f.ws, id);

    const w1 = (await h.propose(PAY(7600))).body.card_id;
    assert.equal((await web.approveId(w1)).body.status, 'approved');
    const w2 = (await m.call(PAY(7700))).card_id;
    await watch(f, w2);
    assert.equal(existsSync(sigOf(f.ws, w2)), true);

    const P = gatePaths(f.ws);
    const d = (await m.call(PAY(7800))).card_id;
    recordDeniedTarget(P, { ...readCard(P, d), card_id: 'f'.repeat(32) }, 'earlier', { user: 'test' });
    assert.match(guard('mcp', 'approve', '--dir', f.ws, '--card', d, '--yes').err, /OWNER_DENIED/);
    assert.equal((await web.approveId(d)).body.code, 'OWNER_DENIED');

    const st = (await h.propose(PAY(7900))).body.card_id;
    const gp = join(f.ws, 'mcp-gate', 'gate.json'); const g = json(gp); g.classes['payments/other'] = 'DENY'; put(gp, g);
    pinBoth('--dir', f.ws);
    assert.match(guard('mcp', 'approve', '--dir', f.ws, '--card', st, '--yes').err, /MCP_PIN_STALE/);
    assert.equal((await web.approveId(st)).body.code, 'MCP_PIN_STALE');
    for (const x of [d, st]) assert.equal(existsSync(sigOf(f.ws, x)), false);
  } finally { await web.stop(); await h.stop(); await m.stop(); }
});

test('an HTTP-only pin approves through the CLI, web and watch', { timeout: 120000 }, async () => {
  const f = fresh();
  ok('pin', 'http', '--dir', f.ws, '--executor', join(LIB, 'practice-executor.mjs'), '--class', 'payments/stripe_refund=APPROVE');
  const h = await startHttp(f), web = await startWeb(f.ws);
  try {
    const a = (await h.propose(PAY(10))).body.card_id; approve(f.ws, a);
    const b = (await h.propose(PAY(11))).body.card_id; assert.equal((await web.approveId(b)).body.status, 'approved');
    const c = (await h.propose(PAY(12))).body.card_id; await watch(f, c);
    for (const id of [a, b, c]) assert.equal((await execute(h, id)).body.status, 'executed');
  } finally { await web.stop(); await h.stop(); }
});

test('remote approval does not record an approval under the kill switch', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { remote_approval: { enabled: true } });
  pinBoth('--dir', f.ws);
  const m = await startGate(s.entry), r = await startRemote(f);
  try {
    const args = PAY(7500), id = (await m.call(args)).card_id;
    const c = (await r.get(id)).body;
    const e = engage(f.ws, 'global');
    assert.equal((await r.submit(id, c)).body.code, 'KILL_SWITCH_ACTIVE');
    assert.equal(existsSync(join(f.ws, 'mcp-gate', 'cards', id + '.remote.sig')), false);
    assert.equal(release(f.ws, 'global', null, e.seq, f.key).rc, 0);
    assert.equal((await r.submit(id, c)).status, 200);
    assert.equal((await m.call(args)).code, 'OK');
  } finally { await r.stop(); await m.stop(); }
});
