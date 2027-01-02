// Remote approvals that the MCP gate and HTTP accept, and the pins guard remote-approve checks.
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
const BASE = sockDir('rx-', 30);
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
const gpath = (ws) => join(ws, 'mcp-gate', 'gate.json');
const cards = (ws, n) => join(ws, 'mcp-gate', 'cards', n);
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

test('remote approval is recorded only until remote_approval is pinned on', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const sg = join(f.root, 'team');
  writeFileSync(sg, 'owner@guard.local ' + readFileSync(f.key + '.pub', 'utf8'));
  const m = await startGate(s.entry), r = await startRemote(f, '--allowed-signers', sg);
  try {
    assert.equal(r.info.executable, false);
    const a = PAY(6000);
    const id = (await m.call(a)).card_id;
    const c = (await r.get(id)).body;
    const other = join(f.root, 'other');
    spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]);
    assert.equal((await r.submit(id, c, other)).body.code, 'UNREGISTERED_KEY');
    assert.equal((await r.submit(id, c)).status, 200);
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal(lines(s.ledger), 0);
  } finally { await r.stop(); await m.stop(); }
});

test('with remote_approval the MCP gate and HTTP run a card the owner signed remotely, once', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { remote_approval: { enabled: true } });
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.deepEqual(pinned.safety.settings.remote_approval, { enabled: true });
  const m = await startGate(s.entry), h = await startHttp(f), r = await startRemote(f);
  const other = join(f.root, 'other');
  spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]);
  try {
    assert.equal(r.info.executable, true);
    const a = PAY(6000);
    const id = (await m.call(a)).card_id;
    const c = (await r.get(id)).body;
    assert.equal(c.namespace, 'immune-guard-mcp-call-v1');
    assert.ok(c.exact_statement.includes(JSON.stringify(json(cards(f.ws, id + '.json')).preview)));
    assert.equal((await r.submit(id, c, other)).status, 403);
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    const ok1 = await r.submit(id, c);
    assert.equal(ok1.status, 200, JSON.stringify(ok1.body));
    assert.equal(ok1.body.executable, true);
    assert.equal(ok1.body.challenge_nonce, undefined);
    assert.equal((await m.call(a)).code, 'OK');
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal(lines(s.ledger), 1);

    const hid = (await h.propose(PAY(6000))).body.card_id;
    const hc = (await r.get(hid)).body;
    assert.equal((await r.submit(hid, hc)).status, 200);
    assert.equal((await execute(h, hid)).body.status, 'executed');
    assert.equal((await execute(h, hid)).body.code, 'CARD_ALREADY_USED');

    // a recorded approval without a valid owner signature over this very card runs nothing
    const forged = (await h.propose(PAY(6000))).body.card_id;
    writeFileSync(cards(f.ws, forged + '.remote-approved.json'), readFileSync(cards(f.ws, hid + '.remote-approved.json')), { mode: 0o600 });
    writeFileSync(cards(f.ws, forged + '.remote.sig'), readFileSync(cards(f.ws, hid + '.remote.sig')), { mode: 0o600 });
    assert.equal((await execute(h, forged)).body.code, 'CARD_SIGNATURE_INVALID');
  } finally { await r.stop(); await h.stop(); await m.stop(); }
  const alt = join(f.root, 'alt_signers');
  writeFileSync(alt, 'someone@team ' + readFileSync(other + '.pub', 'utf8'));
  assert.match(guard('remote-approve', '--dir', f.ws, '--allowed-signers', alt).err, /REMOTE_SIGNERS_MISMATCH/);
});

test('a revoked owner key no longer runs a remotely approved card', { timeout: 90000 }, async () => {
  const f = fresh();
  const rd = join(f.root, 'rv'); mkdirSync(rd, { mode: 0o700 });
  const rev = join(rd, 'revoked'); writeFileSync(rev, '', { mode: 0o600 });
  const s = gateSetup(f, { remote_approval: { enabled: true, revoked_fingerprints: rev } });
  pinBoth('--dir', f.ws);
  const m = await startGate(s.entry), h = await startHttp(f), r = await startRemote(f);
  try {
    const a = PAY(6000);
    const id = (await m.call(a)).card_id, hid = (await h.propose(PAY(6000))).body.card_id;
    for (const x of [id, hid]) assert.equal((await r.submit(x, (await r.get(x)).body)).status, 200);
    chmodSync(rd, 0o777);
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED', 'a revocation file in a folder others can change is not trusted');
    chmodSync(rd, 0o700);
    const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', f.key + '.pub'], { encoding: 'utf8' }).stdout.split(' ')[1];
    writeFileSync(rev, fp + '\n');
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await execute(h, hid)).body.code, 'CARD_SIGNATURE_INVALID');
  } finally { await r.stop(); await h.stop(); await m.stop(); }
});

test('guard remote-approve refuses cards whose pin is stale or rolled back behind the anchor', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { remote_approval: { enabled: true } });
  const wd = join(f.root, 'w'); mkdirSync(wd, { mode: 0o700 });
  const wk = join(wd, 'wk'); writeFileSync(wk, randomBytes(32), { mode: 0o600 });
  const bc = join(f.ws, 'broker', 'guard-broker.json');
  put(bc, { ...json(bc), anchor: { require: 'high_risk', witness: { dir: wd, key_path: wk } } });
  pinBoth('--dir', f.ws);
  const g = join(f.ws, 'mcp-gate');
  const { readdirSync } = await import('node:fs');
  const pins = readdirSync(g).filter((n) => /^(http-)?pin\.json(\.sig)?$/.test(n));
  const snap = () => { const x = pins.map((n) => [n, readFileSync(join(g, n))]); return () => { for (const [n, b] of x) writeFileSync(join(g, n), b, { mode: 0o600 }); }; };
  const old = snap();
  pinBoth('--dir', f.ws);
  const now = snap();
  const m = await startGate(s.entry), h = await startHttp(f), r = await startRemote(f);
  let id, hid;
  try {
    id = (await m.call(PAY(6000))).card_id;
    hid = (await h.propose(PAY(6000))).body.card_id;
    const c = await r.get(id), hc = await r.get(hid);
    assert.equal(c.status, 200, JSON.stringify(c.body));
    assert.equal(hc.status, 200, JSON.stringify(hc.body));
    old();
    assert.equal((await r.get(id)).body.code, 'MCP_PIN_ROLLED_BACK');
    assert.equal((await r.submit(id, c.body)).body.code, 'MCP_PIN_ROLLED_BACK');
    assert.equal((await r.submit(hid, hc.body)).body.code, 'MCP_PIN_ROLLED_BACK');
    assert.match(guard('remote-approve', '--dir', f.ws).err, /MCP_PIN_ROLLED_BACK/);
    now();
    assert.equal((await r.submit(id, c.body)).status, 200);
  } finally { await r.stop(); await h.stop(); await m.stop(); }
  put(gpath(f.ws), { ...json(gpath(f.ws)), remote_approval: { enabled: false } });
  const r2 = await startRemote(f);
  try { assert.equal((await r2.get(hid)).body.code, 'MCP_PIN_STALE'); } finally { await r2.stop(); }
});

test('local and remote approvals share a namespace but cannot stand in for each other', { timeout: 120000 }, async () => {
  const { cardBytes, gatePaths, loadGateConfig } = await import('../../src/mcp/generic-gate.mjs');
  const { remoteCardStatement, remoteCardApproved } = await import('../../src/mcp/remote-card.mjs');
  const f = fresh();
  const s = gateSetup(f, { remote_approval: { enabled: true } });
  const P = gatePaths(f.ws);
  pinBoth('--dir', f.ws);
  const put2 = (id, ext, data) => writeFileSync(cards(f.ws, id + ext), data, { mode: 0o600 });
  const remoteRec = (id, c) => put2(id, '.remote-approved.json', JSON.stringify({ card_id: id, challenge_nonce: c.challenge_nonce, challenge_expires_at: c.challenge_expires_at, statement_sha256: c.statement_sha256 }));
  const both = async (fn) => {
    const m = await startGate(s.entry), h = await startHttp(f), r = await startRemote(f);
    try { await fn(m, h, r); } finally { await r.stop(); await h.stop(); await m.stop(); }
    assert.equal([lines(s.ledger), lines(h.ledger)].join(), '0,0');
  };
  const held = [];
  await both(async (m, h) => {
    const a = PAY(6000), id = (await m.call(a)).card_id, hid = (await h.propose(PAY(6000))).body.card_id;
    for (const x of [id, hid]) {
      const card = json(cards(f.ws, x + '.json'));
      const local = cardBytes(card);
      const remote = remoteCardStatement(card, 'a'.repeat(64), card.expires_at);
      assert.equal(local[0], '{'.charCodeAt(0));
      assert.ok(remote.statement.startsWith('IMMUNE-REMOTE-APPROVE-v2\n{'));
      const c = { challenge_nonce: 'a'.repeat(64), challenge_expires_at: card.expires_at, statement_sha256: remote.statement_sha256 };
      const rs = sign(f.key, 'immune-guard-mcp-call-v1', remote.bytes);
      held.push({ x, c, rs });
      if (x === id) {
        // a remote signature left as the local one
        put2(x, '.sig', rs);
      } else {
        // a local signature left as the remote one
        remoteRec(x, c); put2(x, '.remote.sig', sign(f.key, 'immune-guard-mcp-call-v1', local));
      }
    }
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await execute(h, hid)).body.code, 'CARD_SIGNATURE_INVALID');
    rmSync(cards(f.ws, id + '.sig')); rmSync(cards(f.ws, hid + '.remote-approved.json')); rmSync(cards(f.ws, hid + '.remote.sig'));
    const [g, w] = held;
    remoteRec(id, g.c); put2(id, '.remote.sig', sign(f.key, 'immune-guard-mcp-call-v1', cardBytes(json(cards(f.ws, id + '.json')))));
    put2(hid, '.sig', w.rs);
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await execute(h, hid)).body.code, 'CARD_SIGNATURE_INVALID');
    for (const { x, rs } of held) {
      rmSync(cards(f.ws, x + '.sig'), { force: true });
      put2(x, '.remote.sig', rs);
    }
    remoteRec(hid, w.c);
    const cfg = loadGateConfig(f.ws);
    for (const { x } of held) assert.equal(remoteCardApproved(P, cfg, json(cards(f.ws, x + '.json'))), true);
  });
  put(gpath(f.ws), { ...json(gpath(f.ws)), remote_approval: { enabled: false } });
  pinBoth('--dir', f.ws);
  for (const { x, rs } of held) { put2(x, '.sig', rs); assert.equal(remoteCardApproved(P, loadGateConfig(f.ws), json(cards(f.ws, x + '.json'))), null); }
  await both(async (m, h, r) => {
    assert.equal(r.info.executable, false);
    const a = PAY(6000), id = (await m.call(a)).card_id, hid = (await h.propose(PAY(6000))).body.card_id;
    for (const x of [id, hid]) {
      const card = json(cards(f.ws, x + '.json'));
      const remote = remoteCardStatement(card, 'b'.repeat(64), card.expires_at);
      const rs = sign(f.key, 'immune-guard-mcp-call-v1', remote.bytes);
      remoteRec(x, { challenge_nonce: 'b'.repeat(64), challenge_expires_at: card.expires_at, statement_sha256: remote.statement_sha256 });
      put2(x, '.remote.sig', rs);
    }
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await execute(h, hid)).body.code, 'CARD_NOT_APPROVED');
    for (const x of [id, hid]) put2(x, '.sig', readFileSync(cards(f.ws, x + '.remote.sig')));
    assert.equal((await m.call(a)).code, 'MCP_APPROVAL_REQUIRED');
    assert.equal((await execute(h, hid)).body.code, 'CARD_SIGNATURE_INVALID');
  });
});
