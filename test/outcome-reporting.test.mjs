// Outcomes of Broker operations reach the shell, the approval views and guard approve --list; charter expiry; browser launch.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as netServer } from 'node:net';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { sockDir } from './helpers/sock-dir.mjs';
import { askReceiver } from '../tools/guard-approve-mcp.mjs';
import { mapApproveResult } from '../src/mcp/outcome-map.mjs';
import { brokerAsk, sshSign } from '../src/cli/guard-approve-cli.mjs';
import { startWebApproveServer } from '../src/web-approve-server.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('oc-', 24);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const OP = 'http.request';
const kids = [], up = [], closers = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
test.after(async () => {
  for (const k of kids) if (k.exitCode === null && k.signalCode === null) k.kill('SIGKILL');
  for (const ws of up) spawnSync(process.execPath, [BIN, 'down', '--dir', ws], { env: ENV, timeout: 20000 });
  for (const c of closers) await c();
  rmSync(BASE, { recursive: true, force: true });
});
const run = (script, args, env = ENV) => new Promise((res) => {
  const k = spawn(process.execPath, [script, ...args], { env }); let out = '', err = '';
  k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { err += d; });
  k.on('close', (rc) => res({ rc, out, err }));
});
const ok = async (...args) => { const r = await run(BIN, args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o), { mode: 0o600 }); chmodSync(f, 0o600); };
let n = 0;
async function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  await ok('init', '--dir', ws);
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519') };
}
async function startShell(ws) {
  const k = spawn(process.execPath, [join(ROOT, 'bin', 'guard-mcp.mjs'), join(ws, 'mcp', 'guard-mcp.json')], { env: ENV, stdio: ['pipe', 'pipe', 'pipe'] }); kids.push(k);
  let buf = '', err = ''; const wait = new Map(); let id = 0;
  k.stderr.on('data', (d) => { err += d; });
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { const m = JSON.parse(l); wait.get(m.id)?.(m); } } });
  const rpc = (method, params) => new Promise((res, rej) => { const i = ++id; const t = setTimeout(() => rej(Error('mcp timeout ' + method + ' ' + err)), 25000); wait.set(i, (m) => { clearTimeout(t); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'ks', version: '1' } });
  k.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const tool = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r.result?.structuredContent ?? r; };
  const stop = () => new Promise((res) => { k.once('exit', res); k.stdin.end(); k.kill('SIGTERM'); });
  return { tool, stop };
}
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
const sock = (ws) => join(ws, 'run', 'approve.sock');
const cliApprove = (ws, key, pid) => run(join(ROOT, 'tools', 'guard-approve-mcp.mjs'), ['approve', '--socket', sock(ws), '--pending-id', pid, '--key', key, '--confirm', 'http:hook', '--dir', ws]);

async function counterparty() {
  const st = { mode: 'ok' }; const recs = new Map();
  const srv = createServer((q, s) => {
    let b = ''; q.on('data', (d) => { b += d; });
    q.on('end', () => {
      const send = (c, o) => { s.writeHead(c, { 'content-type': 'application/json' }); s.end(JSON.stringify(o)); };
      if (q.method === 'POST') {
        if (st.mode === 'unknown') return send(503, {});
        if (st.mode === 'refuse') return send(403, {});
        const id = 'r' + randomBytes(4).toString('hex');
        recs.set(id, st.mode === 'tamper' ? 'tampered' : JSON.parse(b).text);
        return send(200, { id });
      }
      const id = q.url.split('/').pop();
      return recs.has(id) ? send(200, { id, text: recs.get(id) }) : send(404, {});
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  closers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(r); }));
  return { st, recs, url: 'http://127.0.0.1:' + srv.address().port + '/hook' };
}
async function withHook(f, cp) {
  await ok('add', OP, '--dir', f.ws, '--target', 'http:hook');
  const tok = join(f.ws, 'broker', 'hook.tok'); writeFileSync(tok, 'tok_value_123\n', { mode: 0o600 });
  put(join(f.ws, 'broker', 'actuator-config', OP + '.json'), { endpoints: { hook: cp.url }, token_path: tok });
  await ok('up', '--dir', f.ws); up.push(f.ws);
}
const ask = async (m, text) => { const r = await m.tool('http_request', { endpoint: 'hook', text }); assert.equal(r.status, 'pending_approval', JSON.stringify(r)); return r.pending_id; };
const status = (m, pid) => m.tool('guard_status', { pending_id: pid });

test('read-back, attempt_ref and failure reasons reach the shell, CLI, web UI and approve --list', { timeout: 150000 }, async () => {
  const f = await fresh(); const cp = await counterparty(); await withHook(f, cp);
  const m = await startShell(f.ws); const web = await startWeb(f.ws);
  const store = () => readFileSync(join(f.ws, 'mcp', 'state', 'block-store.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  try {
    // MATCH
    let pid = await ask(m, 'one');
    let r = await cliApprove(f.ws, f.key, pid);
    assert.equal(r.rc, 0, r.err + r.out); assert.match(r.out, /read-back MATCH/);
    let s = await status(m, pid);
    assert.equal(s.status, 'executed'); assert.equal(s.verification, 'MATCH'); assert.match(s.attempt_ref, /^[0-9a-f]{12}$/);
    assert.ok(store().some((x) => x.attempt_ref === s.attempt_ref && x.status === 'executed'), 'block store keeps the attempt_ref');
    assert.deepEqual(JSON.parse((await ok('approve', '--list', '--json', '--dir', f.ws)).out).attempts, []);

    // MISMATCH through CLI and web UI
    cp.st.mode = 'tamper';
    pid = await ask(m, 'two');
    r = await cliApprove(f.ws, f.key, pid);
    assert.equal(r.rc, 1); assert.match(r.out, /READ-BACK MISMATCH/); assert.match(r.err, /did not confirm/);
    s = await status(m, pid);
    assert.equal(s.verification, 'MISMATCH'); assert.match(s.message, /did NOT confirm/);
    pid = await ask(m, 'three');
    let w = await web.approveId(pid);
    assert.equal(w.body.verification, 'MISMATCH', JSON.stringify(w.body)); assert.equal(w.body.attention, true); assert.match(w.body.attempt_ref, /^[0-9a-f]{12}$/);
    const listed = JSON.parse((await ok('approve', '--list', '--json', '--dir', f.ws)).out).attempts;
    assert.deepEqual(listed.map((a) => [a.attempt_ref, a.state, a.verification, a.reason]), [[s.attempt_ref, 'UNVERIFIED', 'MISMATCH', 'READBACK_MISMATCH'], [w.body.attempt_ref, 'UNVERIFIED', 'MISMATCH', 'READBACK_MISMATCH']]);
    assert.match((await ok('approve', '--list', '--dir', f.ws)).out, new RegExp(s.attempt_ref + '.*READ-BACK MISMATCH'));

    // unknown stays unknown
    cp.st.mode = 'unknown';
    pid = await ask(m, 'four');
    w = await web.approveId(pid);
    assert.equal(w.body.ok, false); assert.equal(w.body.status, 'unknown'); assert.equal(w.body.code, 'HTTP_5XX'); assert.match(w.body.message, /OUTCOME UNKNOWN/);
    s = await status(m, pid);
    assert.equal(s.status, 'unknown'); assert.equal(s.attempt_ref, w.body.attempt_ref);
    assert.ok(store().some((x) => x.cause === 'OUTCOME_UNKNOWN'));
    assert.match((await ok('approve', '--list', '--dir', f.ws)).out, new RegExp(w.body.attempt_ref + '.*OUTCOME UNKNOWN.*HTTP_5XX'));
    const recent = (await web.call('/api/cards')).body.recent_decisions;
    assert.equal(recent[0].outcome.status, 'unknown'); assert.equal(recent[1].outcome.verification, 'MISMATCH');

    // a counterparty refusal is a definite refusal
    cp.st.mode = 'refuse';
    pid = await ask(m, 'five');
    w = await web.approveId(pid);
    assert.deepEqual([w.body.status, w.body.code], ['refused', 'HTTP_REFUSED']);

    // the kill switch: definite refusal, no unknown block
    cp.st.mode = 'ok';
    const p1 = await ask(m, 'six'), p2 = await ask(m, 'seven'), p3 = await ask(m, 'eight');
    const live = (await askReceiver(sock(f.ws), { v: 1, op: 'list' })).cards.find((c) => c.pending_id === p3);
    const before = cp.recs.size, blocks = store().filter((x) => x.cause === 'OUTCOME_UNKNOWN').length;
    await ok('kill-switch', 'engage', '--dir', f.ws, '--scope', 'global', '--json');
    r = await cliApprove(f.ws, f.key, p1);
    assert.equal(r.rc, 1); assert.match(r.err, /Refused, not run \[KILL_SWITCH_ACTIVE\]/);
    s = await status(m, p1);
    assert.deepEqual([s.status, s.code], ['refused', 'KILL_SWITCH_ACTIVE']);
    w = await web.approveId(p2);
    assert.deepEqual([w.status, w.body.status, w.body.code], [400, 'refused', 'KILL_SWITCH_ACTIVE']);
    assert.equal(cp.recs.size, before);
    assert.equal(store().filter((x) => x.cause === 'OUTCOME_UNKNOWN').length, blocks);
    assert.ok(store().some((x) => x.status === 'refused' && x.code === 'KILL_SWITCH_ACTIVE'));

    // a refusal for a request_id that did run is not called unsent
    const rows = readFileSync(join(f.ws, 'broker', 'actuator-journal.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const ran = rows.find((x) => x.type === 'begin').attempt_id;
    const del = json(join(f.ws, 'mcp', 'guard-mcp.json')).guard_wiring.host_options.delegations[OP];
    const proof = { statement: live.statement, sig: sshSign(f.key, 'immune-guard-test-v1', Buffer.from(live.statement)) };
    const again = await brokerAsk(join(f.ws, 'run', 'broker.sock'), { op: 'actuate', request_id: ran, agent: 'agent:local', op_kind: OP, delegation_sha: del, args: { endpoint: 'hook', text: 'eight' }, proof });
    assert.equal(again.reason, 'KILL_SWITCH_ACTIVE', JSON.stringify(again)); assert.equal(again.not_sent, undefined);
    const fresh1 = await brokerAsk(join(f.ws, 'run', 'broker.sock'), { op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: OP, delegation_sha: del, args: { endpoint: 'hook', text: 'eight' }, proof });
    assert.equal(fresh1.not_sent, true, JSON.stringify(fresh1));
  } finally { await web.stop(); await m.stop(); await ok('down', '--dir', f.ws); }
});

test('only a Broker-confirmed refusal leaves unknown', () => {
  const base = { decision: 'DENY', reasons: ['SINK_FAILED'], detail: 'KILL_SWITCH_ACTIVE', broker: true, not_sent: true };
  assert.deepEqual([mapApproveResult(base).status, mapApproveResult(base).code], ['refused', 'KILL_SWITCH_ACTIVE']);
  for (const x of [{ not_sent: false }, { broker: undefined }, { detail: 'free text' }, { reasons: ['EXPIRED', 'SINK_FAILED'] }, { detail: 'UNKNOWN_DELIVERY' }]) {
    assert.equal(mapApproveResult({ ...base, ...x }).status, 'unknown', JSON.stringify(x));
  }
});

test('the charter expiry is checked on every call', { timeout: 90000 }, async () => {
  const f = await fresh(); const cp = await counterparty(); await withHook(f, cp);
  const cd = join(f.ws, 'charter'), tf = join(cd, 'tasks', 'local.json');
  const t = json(tf);
  const end = Date.now() + 5000;
  t.structured['charter.expires_at'] = new Date(end).toISOString();
  writeFileSync(tf, JSON.stringify(t));
  writeFileSync(join(cd, 'MANIFEST.json'), JSON.stringify({ files: [{ path: 'tasks/local.json', sha256: createHash('sha256').update(readFileSync(tf)).digest('hex') }] }));
  for (const extra of [[], ['--local']]) assert.equal((await run(join(ROOT, 'tools', 'guard-charter.mjs'), ['sign', '--dir', cd, '--key', f.key, ...extra])).rc, 0);
  const m = await startShell(f.ws);
  try {
    const pid = await ask(m, 'before');
    await sleep(Math.max(0, end - Date.now()) + 200);
    const late = await m.tool('http_request', { endpoint: 'hook', text: 'after' });
    assert.deepEqual([late.status, late.code], ['refused', 'CHARTER_EXPIRED']);
    const r = await cliApprove(f.ws, f.key, pid);
    assert.equal(r.rc, 1); assert.match(r.err, /CHARTER_EXPIRED/);
    assert.equal(cp.recs.size, 0);
    const s = await status(m, pid);
    assert.deepEqual([s.status, s.code], ['refused', 'CHARTER_EXPIRED']);
  } finally { await m.stop(); await ok('down', '--dir', f.ws); }
});

test('a lost approval answer is shown as unknown in the web UI', { timeout: 60000 }, async () => {
  const f = await fresh(); const cp = await counterparty(); await withHook(f, cp);
  const m = await startShell(f.ws);
  const proxy = join(BASE, 'px.s');
  const srv = netServer((c) => { let b = ''; c.on('data', async (d) => { b += d; if (!b.includes('\n')) return; const q = JSON.parse(b); if (q.op === 'approve') { c.destroy(); return; } c.end(JSON.stringify(await askReceiver(sock(f.ws), q)) + '\n'); }); });
  await new Promise((r) => srv.listen(proxy, r));
  const web = await startWebApproveServer({ socket: proxy, key: f.key, dir: f.ws, ns: 'immune-guard-test-v1', noNativeNotify: true, pollIntervalMs: 0 });
  const origin = 'http://127.0.0.1:' + web.port;
  const call = (p, body) => fetch(origin + p, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + web.token, Origin: origin, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }).then(async (r) => ({ status: r.status, body: await r.json() }));
  try {
    const pid = await ask(m, 'lost');
    const c = (await call('/api/cards')).body.cards.find((x) => x.pending_id === pid);
    const r = await call('/api/approve', { source: c.source, pending_id: pid, expected_statement_sha256: c.statement_sha256, confirm_phrase: c.confirmToken });
    assert.equal(r.body.status, 'unknown', JSON.stringify(r.body)); assert.match(r.body.message, /OUTCOME UNKNOWN/);
  } finally { await web.close(); srv.close(); await m.stop(); await ok('down', '--dir', f.ws); }
});

test('--open launches an owner-only file with a single-use bootstrap code', { timeout: 60000 }, async () => {
  const f = await fresh();
  const bin = join(f.root, 'fakebin'); mkdirSync(bin);
  const argv = join(f.root, 'argv');
  writeFileSync(join(bin, process.platform === 'darwin' ? 'open' : 'xdg-open'), '#!/bin/sh\nprintf "%s\\n" "$@" > ' + argv + '\n', { mode: 0o755 });
  const start = async () => {
    rmSync(argv, { force: true });
    const k = spawn(process.execPath, [BIN, 'approve', '--web', '--open', '--dir', f.ws, '--no-native-notify'], { env: { ...ENV, PATH: bin + ':' + ENV.PATH } }); kids.push(k);
    let out = ''; k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { out += d; });
    for (let i = 0; i < 400 && !(existsSync(argv) && readFileSync(argv, 'utf8').endsWith('\n')); i++) { if (k.exitCode !== null) break; await sleep(25); }
    assert.ok(existsSync(argv), out);
    const [, origin, token] = /(http:\/\/127\.0\.0\.1:\d+)\/#token=([0-9a-f]+)/.exec(out);
    const arg = readFileSync(argv, 'utf8').trim();
    assert.ok(!arg.includes(token) && !arg.includes('#'), arg);
    assert.equal(dirname(arg), f.ws); assert.equal(statSync(arg).mode & 0o777, 0o600);
    const html = readFileSync(arg, 'utf8');
    assert.ok(!html.includes(token));
    const code = /#bootstrap=([0-9a-f]{64})/.exec(html)[1];
    assert.ok(!arg.includes(code));
    return { origin, token, arg, code, stop: () => new Promise((r) => { k.once('exit', r); k.kill('SIGTERM'); }) };
  };
  let s = await start();
  const swap = (code, o = s.origin) => fetch(s.origin + '/api/bootstrap', { method: 'POST', headers: { Authorization: 'Bearer ' + code, Origin: o } }).then(async (r) => ({ status: r.status, body: await r.json() }));
  assert.equal((await swap(s.code, 'http://evil.invalid')).status, 403);
  assert.equal((await swap('0'.repeat(64))).status, 401);
  assert.equal((await fetch(s.origin + '/api/bootstrap')).status, 405);
  const got = await swap(s.code);
  assert.equal(got.body.token, s.token);
  assert.equal(existsSync(s.arg), false);
  assert.equal((await swap(s.code)).status, 401);
  assert.equal((await fetch(s.origin + '/api/cards', { headers: { Authorization: 'Bearer ' + got.body.token } })).status, 200);
  await s.stop();
  s = await start();
  await s.stop();
  assert.equal(existsSync(s.arg), false, 'removed on shutdown');

  let t = Date.now();
  const web = await startWebApproveServer({ key: f.key, dir: f.ws, gateDir: f.ws, noNativeNotify: true, pollIntervalMs: 0, now: () => t });
  try {
    const file = web.launchFile(); const code = /#bootstrap=([0-9a-f]{64})/.exec(readFileSync(file, 'utf8'))[1];
    t += 61000;
    const o = 'http://127.0.0.1:' + web.port;
    assert.equal((await fetch(o + '/api/bootstrap', { method: 'POST', headers: { Authorization: 'Bearer ' + code, Origin: o } })).status, 401);
    assert.equal(existsSync(file), false);
  } finally { await web.close(); }
});
