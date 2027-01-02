// One information-flow store shared by actuate, the MCP gate and HTTP.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHmac } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { createActuatorEngine } from '../../src/actuate.mjs';
import * as refund from '../../src/actuators/payment-refund.mjs';
import { loadFixture, delegationSet, guardStatement, fakeSign, verifier } from '../conformance/harness.mjs';
import { delegationSha } from '../../src/delegation.mjs';
import { statementBindField } from '../../src/actuate-prepare.mjs';
import { IfcStore, ifcIdentity, workspaceIfc, IFC_RELEASE_META, parseIfcConfig } from '../../src/security/ifc-taint.mjs';
import { isLabel, label } from '../../src/labels.mjs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('ifc-', 30);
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
  const call = async (args, meta) => { const r = await rpc('tools/call', { name: 'stripe_refund', arguments: args, ...(meta ? { _meta: meta } : {}) }); return r.result?._meta?.['io.immune-guard/gate'] ?? (r.result?.isError || r.error ? { code: JSON.stringify(r) } : { code: 'OK' }); };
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
const decide = (ws, level) => pinBoth('--dir', ws, '--decide', 'payments/stripe_refund=' + level);
const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
const status = (ws) => JSON.parse(ok('ifc', 'status', '--dir', ws, '--json').out);
const release = (ws, ...a) => JSON.parse(ok('ifc', 'release', '--dir', ws, '--json', ...a).out).declass_grant_id;

async function actuate(f, fn) {
  const fx = await loadFixture('payment.refund');
  const bd = join(f.ws, 'broker'), agent = f.w.agent, uid = process.getuid();
  const cp = await fx.counterparty(f.root, ['ok', 'ok', 'ok']);
  const d = { ...delegationSet('payment.refund', fx, new Date(Date.now() + 3600e3).toISOString()).valid, agent };
  const e = createActuatorEngine({ dir: bd, journalFile: join(bd, 'test-journal.jsonl'), hmac: (raw, x) => createHmac('sha256', 'k'.repeat(32)).update(x + ':' + raw).digest('hex'),
    delegations: { get: (k) => k === delegationSha(d) ? d : null }, agents: new Map([[agent, new Set([uid])]]), actuators: new Map([['payment.refund', refund]]),
    ctxFor: () => cp.ctxFor(), verifier, approvalMode: 'test', ifc: json(join(bd, 'guard-broker.json')).ifc });
  const req = (text, more = {}) => ({ request_id: randomBytes(16).toString('hex'), op_kind: 'payment.refund', agent, args: fx.args(text), delegation_sha: delegationSha(d), ...more });
  const signed = async (q) => {
    const p = await e.prepare(q, { uid });
    assert.ok(p.target_id, JSON.stringify(p));
    const st = guardStatement(p.target_id, p.content, undefined, undefined, { op_kind: 'payment.refund', ...statementBindField(p, { request_id: q.request_id, op_kind: 'payment.refund', target_id: fx.target.id }) });
    return { ...q, proof: { statement: st, sig: fakeSign(st) } };
  };
  try { await fn({ e, req, signed, peer: { uid }, cp }); } finally { await cp.stop(); }
}

test('a finding on one entry holds on all three, and only an owner-signed release lets one send through', { timeout: 180000 }, async () => {
  const f = fresh(), s = gateSetup(f);
  decide(f.ws, 'LOGGED');
  assert.equal(workspaceIfc(f.ws).storeDir, join(f.ws, 'ifc'));
  assert.equal(workspaceIfc(join(f.ws, 'broker')).storeDir, join(f.ws, 'ifc'));
  const m = await startGate(s.entry), h = await startHttp(f);
  try {
    assert.equal((await m.call(PAY(100))).code, 'OK');
    assert.equal((await h.propose(PAY(100))).status, 200);
    assert.deepEqual(status(f.ws).held, {});
    assert.match((await m.call({ ...PAY(100), customer_id: SECRET })).code, /^DLP_/);
    assert.deepEqual(Object.keys(status(f.ws).held), [ifcIdentity(undefined, f.w.agent)]);
    assert.equal((await m.call(PAY(100))).code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal((await h.propose(PAY(100), { session_id: 'fresh' })).body.code, 'IFC_TAINT_EGRESS_BLOCKED');

    const r1 = release(f.ws, '--scope', 'payments/stripe_refund');
    assert.equal((await m.call(PAY(100), { [IFC_RELEASE_META]: r1 })).code, 'OK');
    assert.equal((await h.propose(PAY(100), { declass_grant_id: r1 })).body.code, 'IFC_RELEASE_USED');
    const r2 = release(f.ws, '--scope', 'payments/*');
    assert.equal((await h.propose(PAY(100), { declass_grant_id: r2 })).status, 200);

    const other = join(f.root, 'other');
    assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]).status, 0);
    const bad = guard('ifc', 'release', '--dir', f.ws, '--scope', '*', '--key', other);
    assert.match(bad.err + bad.out, /IFC_RELEASE_SIGNATURE_BAD/);

    await actuate(f, async ({ e, req, signed, peer, cp }) => {
      assert.equal((await e.request(req('a'), peer)).reason, 'IFC_TAINT_EGRESS_BLOCKED');
      assert.equal((await e.prepare(req('a'), peer)).reason, 'IFC_TAINT_EGRESS_BLOCKED');
      const r3 = release(f.ws, '--scope', 'payment.refund');
      const out = await e.request(await signed(req('b', { declass_grant_id: r3 })), peer);
      assert.equal(out.outcome, 'DELIVERED', JSON.stringify(out));
      assert.equal((await e.request(req('c', { declass_grant_id: r3 }), peer)).reason, 'IFC_RELEASE_USED');
      assert.equal(cp.records(), 1);
      ok('ifc', 'clear', '--dir', f.ws);
      assert.deepEqual(status(f.ws).held, {});
      const q = await signed(req('d'));
      assert.equal((await e.request({ ...q, session_id: 'x' }, peer)).reason, 'REQUEST_FIELD_UNKNOWN');
      assert.match((await e.request({ ...req('e'), args: { ...req('e').args, note: SECRET } }, peer)).reason, /^DLP_/);
      assert.equal((await m.call(PAY(100))).code, 'IFC_TAINT_EGRESS_BLOCKED');
    });
  } finally { await m.stop(); await h.stop(); }
});

test('an approved HTTP card is checked when it runs', { timeout: 120000 }, async () => {
  const f = fresh(); gateSetup(f); decide(f.ws, 'APPROVE');
  const h = await startHttp(f);
  try {
    const id = (await h.propose(PAY(100))).body.card_id;
    approve(f.ws, id);
    new IfcStore(join(f.ws, 'ifc'), {}).observe({ id: ifcIdentity(undefined, f.w.agent) }, ['SECRET'], 'x');
    assert.equal((await h.raw('/v1/approvals/' + id + '/execute', {})).body.code, 'IFC_TAINT_EGRESS_BLOCKED');
    const r = await h.raw('/v1/approvals/' + id + '/execute', { declass_grant_id: release(f.ws, '--scope', 'payments/stripe_refund') });
    assert.equal(r.status, 200, JSON.stringify(r.body));
  } finally { await h.stop(); }
});

test('settings of both configurations combine and are pinned', { timeout: 120000 }, async () => {
  const f = fresh(), s = gateSetup(f, { ifc: { ttl_s: 120, sensitive_tools: ['payments/stripe_refund'] } });
  const bp = join(f.ws, 'broker', 'guard-broker.json'), b = json(bp);
  put(bp, { ...b, ifc: { ttl_s: 600, untrusted_tools: ['web/read'] }, identity: { tenant: 'acme' } });
  const w = workspaceIfc(f.ws);
  assert.equal(w.config.ttl_ms, 600000);
  assert.deepEqual([...w.config.sensitive_tools, ...w.config.untrusted_tools], ['payments/stripe_refund', 'web/read']);
  assert.deepEqual(workspaceIfc(join(f.ws, 'broker')).config, w.config);
  decide(f.ws, 'LOGGED');
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.equal(pinned.safety.settings.ifc_in_force.ttl_ms, 600000);
  let m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(100))).code, 'OK'); assert.equal((await m.call(PAY(100))).code, 'IFC_TAINT_EGRESS_BLOCKED'); } finally { await m.stop(); }
  assert.deepEqual(Object.keys(status(f.ws).held), [ifcIdentity('acme', f.w.agent)]);
  put(bp, { ...b, ifc: { enabled: false, ttl_s: 60 } });
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(100))).code, 'MCP_PIN_STALE'); } finally { await m.stop(); }
});

test('the store location and the release key are pinned', { timeout: 120000 }, async () => {
  const f = fresh(), s = gateSetup(f);
  const pinned = JSON.parse(pinBoth('--dir', f.ws, '--decide', 'payments/stripe_refund=LOGGED', '--json').out);
  assert.equal(pinned.safety.settings.ifc_store, undefined);
  assert.equal(pinned.safety.settings.ifc_release_owner, undefined);
  const gj = join(f.ws, 'guard.json');
  put(gj, { ...f.w, profile: 'strict' });
  assert.equal(workspaceIfc(f.ws).storeDir, join(f.ws, 'broker', 'ifc'));
  let m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(100))).code, 'MCP_PIN_STALE'); } finally { await m.stop(); }
  put(gj, f.w);
  const other = join(f.root, 'other');
  assert.equal(spawnSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]).status, 0);
  const ks = join(f.root, 'ks'); mkdirSync(ks, { mode: 0o700 });
  ok('kill-switch', 'init', '--dir', ks, '--owner-pub', other + '.pub');
  const bp = join(f.ws, 'broker', 'guard-broker.json'), b = json(bp);
  put(bp, { ...b, kill_switch: { ...b.kill_switch, dir: join(ks, 'kill-switch') } });
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(100))).code, 'MCP_PIN_STALE'); } finally { await m.stop(); }
  const c = guard('ifc', 'clear', '--dir', f.ws, '--key', other);
  assert.notEqual(c.rc, 0); assert.match(c.err + c.out, /MCP_PIN_STALE/);
  const again = JSON.parse(pinBoth('--dir', f.ws, '--json').out);
  assert.match(again.safety.settings.ifc_release_owner, /^ssh-ed25519 /);
  ok('ifc', 'clear', '--dir', f.ws, '--key', other);
});

test('expiry, output inspection and labels', () => {
  const who = { id: ifcIdentity('t', 'a') }, q = { op_kind: 'mail.send' };
  const st = new IfcStore(null, { ttl_s: 60 });
  st.observeOutput(who, { server: 's', tool: 'read' }, { content: [{ type: 'text', text: 'order 12 shipped to a@example.org, call +81 3 1234 5678, id 550e8400-e29b-41d4-a716-446655440000' }] }, 1000);
  assert.equal(st.check(who, q, null, { now: 1000 }), null);
  st.observeOutput(who, { server: 's', tool: 'read' }, { content: [{ type: 'text', text: 'token ' + SECRET }] }, 1000);
  assert.equal(st.check(who, q, null, { now: 60000 }).code, 'IFC_TAINT_EGRESS_BLOCKED');
  assert.equal(st.check(who, q, null, { now: 61000 }), null);
  const forever = new IfcStore(null, { ttl_s: 'unbounded' });
  forever.observe(who, ['SECRET'], 'x', 1000);
  assert.equal(forever.check(who, q, null, { now: 1e13 }).until, null);
  assert.equal(parseIfcConfig({ enabled: true }).ttl_ms, null);
  assert.equal(parseIfcConfig(undefined).ttl_ms, 3600000);
  assert.throws(() => parseIfcConfig({ ttl_s: 0 }));
  for (const k of ['toString', '__proto__', 'constructor']) { assert.equal(isLabel({ c: k, i: 'low' }), false); assert.throws(() => label('public', k)); }
});

test('a sanitized call that creates the label passes once; later sends are held', { timeout: 120000 }, async () => {
  const f = fresh(), s = gateSetup(f, { dlp: { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: false } });
  decide(f.ws, 'LOGGED');
  const leak = { ...PAY(100), customer_id: SECRET };
  const m = await startGate(s.entry), h = await startHttp(f);
  try {
    assert.equal((await m.call(leak)).code, 'OK');
    assert.equal(Object.keys(status(f.ws).held).length, 1);
    assert.equal((await m.call(leak)).code, 'IFC_TAINT_EGRESS_BLOCKED');
    ok('ifc', 'clear', '--dir', f.ws);
    assert.equal((await h.propose(leak)).status, 200);
    assert.equal((await h.propose(leak)).body.code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal((await m.call(PAY(100))).code, 'IFC_TAINT_EGRESS_BLOCKED');
  } finally { await m.stop(); await h.stop(); }
  const st = new IfcStore(null, {}), who = { id: ifcIdentity('t', 'a') }, q = { op_kind: 'mail.send' };
  const san = { mode: 'sanitize', findings: [{ kind: 'secret', category: 'github_token' }] };
  st.observeDlp(who, san, 'a', 1000, 'c1'); st.observeDlp(who, san, 'a', 1001, 'c1');
  assert.equal(st.check(who, q, null, { now: 1002, pass: 'c1', commit: true }), null);
  st.observeDlp(who, san, 'a', 1003, 'c2');
  assert.equal(st.check(who, q, null, { now: 1004, pass: 'c2' }).code, 'IFC_TAINT_EGRESS_BLOCKED');
});

test('an --auto release is used by the Broker without an id and nowhere else', { timeout: 120000 }, async () => {
  const f = fresh(); gateSetup(f); decide(f.ws, 'LOGGED');
  new IfcStore(join(f.ws, 'ifc'), {}).observe({ id: ifcIdentity(undefined, f.w.agent) }, ['SECRET'], 'x');
  assert.notEqual(guard('ifc', 'release', '--dir', f.ws, '--scope', '*', '--auto').rc, 0);
  const id = release(f.ws, '--scope', 'payment.refund', '--auto');
  await actuate(f, async ({ e, req, signed, peer, cp }) => {
    const q = req('one');
    assert.equal((await e.prepare(q, peer)).verdict, 'PREPARED');
    const out = await e.request(await signed(q), peer);
    assert.equal(out.outcome, 'DELIVERED', JSON.stringify(out));
    assert.equal((await e.request(req('two'), peer)).reason, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal((await e.request(req('three', { declass_grant_id: id }), peer)).reason, 'IFC_RELEASE_USED');
    assert.equal(cp.records(), 1);
  });
  release(f.ws, '--scope', 'stripe_refund', '--auto');
  const h = await startHttp(f);
  try { assert.equal((await h.propose(PAY(100))).body.code, 'IFC_TAINT_EGRESS_BLOCKED'); } finally { await h.stop(); }
});
