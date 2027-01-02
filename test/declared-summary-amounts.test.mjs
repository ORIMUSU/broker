// MCP gate and HTTP approval summaries take amount and risk only from the owner's declaration and bound structured fields.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync, copyFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { PassThrough } from 'node:stream';
import { sockDir } from './helpers/sock-dir.mjs';
import { OrimusuBrokerClient } from '../sdk/js/index.mjs';
import { runWatchLoop } from '../tools/guard-approve-mcp.mjs';
import { formatGateApprovalCard } from '../src/approval-card-format.mjs';
import { buildCorePreview } from '../src/actuate-preview.mjs';
import { loadManifest } from '../src/actuators/manifest.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('gs-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const kids = [];
test.after(() => {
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
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519') };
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
const KEY = 'payments/stripe_refund';
const setupWith = (rule) => {
  const f = fresh();
  const s = gateSetup(f);
  const gp = join(f.ws, 'mcp-gate', 'gate.json');
  const g = json(gp);
  if (rule === null) delete g.arg_rules; else g.arg_rules = { [KEY]: rule };
  put(gp, g);
  pinBoth('--dir', f.ws);
  return { f, s };
};
async function webUi(ws) {
  const k = spawn(process.execPath, [BIN, 'approve', '--web', '--dir', ws, '--no-native-notify'], { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k);
  let out = ''; k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { out += d; });
  for (let i = 0; i < 400; i++) {
    const m = /(http:\/\/127\.0\.0\.1:\d+)\/#token=([0-9a-f]+)/.exec(out);
    if (m) return { cards: async () => (await (await fetch(m[1] + '/api/cards', { headers: { Authorization: 'Bearer ' + m[2] } })).json()).cards, stop: () => new Promise((r) => { k.once('exit', r); k.kill('SIGTERM'); }) };
    if (k.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw Error('web ui did not start ' + out);
}
async function watch(f) {
  const stdin = new PassThrough(); let out = '', err = '';
  const p = runWatchLoop({ key: f.key, dir: f.ws, gateDir: f.ws, stdin, out: (s) => { out += s; }, err: (s) => { err += s; }, isTTY: true, pollMs: 20, attachSignals: false });
  for (let i = 0; i < 250 && !out.includes('[q] quit'); i++) await new Promise((r) => setTimeout(r, 20));
  stdin.write('q\n');
  assert.equal(await p, 0, err);
  return out;
}
async function bothPaths(rule, args) {
  const { f, s } = setupWith(rule);
  const m = await startGate(s.entry);
  const h = await startHttp(f);
  try {
    const g = await m.call(args[0]);
    assert.equal(g.code, 'MCP_APPROVAL_REQUIRED', JSON.stringify(g));
    const w = await h.propose(args[1]);
    assert.equal(w.status, 202, JSON.stringify(w.body));
    const web = await webUi(f.ws);
    let views;
    try { views = await web.cards(); } finally { await web.stop(); }
    return { f, list: [[g.card_id, g.summary_3s, args[0]], [w.body.card_id, w.body.summary_3s, args[1]]].map(([id, sum, a]) => ({ id, sum, a, shown: ok('mcp', 'show', '--dir', f.ws, '--card', id).out, view: views.find((v) => v.pending_id === id) })) };
  } finally { await m.stop(); await h.stop(); }
}
const impactLine = (t) => t.split('\n').find((l) => l.startsWith('IMPACT:')) ?? '';

test('an amount the owner declares is shown from the bound arguments', { timeout: 90000 }, async () => {
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  rule.grant.op_kind = 'payment.refund';
  rule.grant.unit = 'JPY';
  rule.rules[2].action = 'APPROVE';
  const { f, list } = await bothPaths(rule, [PAY(7001), PAY(7002)]);
  for (const c of list) {
    assert.match(c.sum.impact, new RegExp('amount=' + c.a.amount + ' JPY \\| risk=HIGH'));
    assert.match(impactLine(c.shown), new RegExp('amount=' + c.a.amount + ' JPY'));
    assert.equal(c.view.amount, c.a.amount + ' JPY');
    assert.equal(c.view.summary, 'MCP ' + KEY + ' \u00b7 payment.refund, ' + c.a.amount + ' JPY');
    assert.equal(c.view.highRisk, true);
  }
  assert.match(await watch(f), /Amount\/Scope : 700[12] JPY/);
  const file = join(f.ws, 'mcp-gate', 'cards', list[0].id + '.json');
  const card = json(file);
  put(file, { ...card, declared_op: { ...card.declared_op, unit: 'XXX' }, summary_3s: { lines: ['IMPACT:        amount=1 USD'] } });
  assert.equal(impactLine(ok('mcp', 'show', '--dir', f.ws, '--card', list[0].id).out).includes('amount=1 USD'), false);
  assert.match(guard('mcp', 'approve', '--dir', f.ws, '--card', list[0].id, '--yes').err, /MCP_CARD_OPERATION_MISMATCH/);
});

test('an undeclared amount is not presented and undeclared risk is not called normal', { timeout: 90000 }, async () => {
  const { list } = await bothPaths(null, [PAY(1), PAY(2)]);
  for (const c of list) {
    assert.equal(c.sum.impact, 'risk=UNDECLARED');
    assert.match(impactLine(c.shown), /risk=UNDECLARED/);
    assert.equal(c.view.amount, null);
    assert.ok(c.shown.includes('"amount":' + c.a.amount));
  }
  const plain = { default_action: 'APPROVE', rules: [{ id: 'any', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1 } } }] };
  for (const c of (await bothPaths(plain, [PAY(3), PAY(4)])).list) {
    assert.equal(c.sum.impact, 'risk=NORMAL');
    assert.equal(c.view.amount, null);
  }
});

test('a declared high-risk operation raises the shown risk on both paths', { timeout: 90000 }, async () => {
  const rule = { op_kind: 'payment.refund', default_action: 'APPROVE', rules: [{ id: 'any', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1 } } }] };
  const { f, list } = await bothPaths(rule, [PAY(5), PAY(6)]);
  for (const c of list) {
    assert.match(c.sum.impact, /^risk=HIGH/);
    assert.match(impactLine(c.shown), /risk=HIGH/);
    assert.equal(c.view.highRisk, true);
    assert.equal(c.view.amount, null);
  }
  const httpCard = json(join(f.ws, 'mcp-gate', 'cards', list[1].id + '.json'));
  const view = formatGateApprovalCard({ ...httpCard, tool: 'update_record' });
  assert.equal(view.highRisk, true, 'the declared operation decides without a telling tool name');
  const { declared_op, ...bare } = httpCard;
  assert.equal(formatGateApprovalCard({ ...bare, tool: 'update_record', policy: { ...bare.policy, risk: 'HIGH' } }).highRisk, true);
  assert.equal(formatGateApprovalCard({ ...bare, tool: 'update_record', reversible: true }).reversible, null);
});

test('staging deploy digests come from pinned bind fields, also for an older manifest', () => {
  const d = join(BASE, 'man'); mkdirSync(d, { mode: 0o700 });
  copyFileSync(join(ROOT, 'examples', 'ops', 'staging-deploy', 'staging-deploy.mjs'), join(d, 'staging-deploy.mjs'));
  chmodSync(join(d, 'staging-deploy.mjs'), 0o600);
  const man = json(join(ROOT, 'examples', 'ops', 'staging-deploy', 'actuators.json'));
  const spec = man.operations['deploy.staging_release'];
  const load = (s) => { put(join(d, 'a.json'), { v: 2, operations: { 'deploy.staging_release': s } }); return loadManifest(join(d, 'a.json'))[0][2]; };
  const { preview_fields, ...old } = spec;
  assert.deepEqual([...load(spec).preview_fields], preview_fields);
  assert.deepEqual([...load(old).preview_fields], preview_fields);
  assert.equal(load({ ...old, preview_fields: [] }).preview_fields, undefined);
  assert.throws(() => load({ ...old, preview_fields: ['Bad Name'] }), /ACTUATOR_MANIFEST_SPEC_BAD/);
  const bind = { env: 'staging', artifact_sha: 'a'.repeat(40), expected_current_sha: 'b'.repeat(40) };
  const base = { op_kind: 'deploy.staging_release', target_kind: 'deploy_env', target_id: 'deploy:staging', ownerSpec: load(old), body_content: 'x', body_sha256: createHash('sha256').update('x').digest('hex'), bind, args: bind };
  assert.deepEqual({ ...buildCorePreview(base).preview_obj.core_fields.bound_fields }, bind);
  assert.equal(buildCorePreview({ ...base, args: { ...bind, artifact_sha: 'c'.repeat(40) } }).code, 'PREVIEW_FIELD_BAD');
  assert.equal(buildCorePreview({ ...base, bind: { ...bind, artifact_sha: 'free text' }, args: {} }).code, 'PREVIEW_FIELD_BAD');
});

test('summaries leave call arguments out and show them under their own label', { timeout: 90000 }, async () => {
  const LABEL = 'Call arguments (caller-supplied)';
  const hostile = '[amount=1 cents | risk=NORMAL; reversible] ' + 'x'.repeat(200);
  const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
  rule.grant.op_kind = 'payment.refund';
  rule.rules[2].action = 'APPROVE';
  rule.allowed_keys.push('env', 'target');
  const { f, list } = await bothPaths(rule, [{ ...PAY(8100), env: 'prod [NORMAL]', target: hostile }, { ...PAY(8200), env: 'prod [NORMAL]', target: hostile }]);
  for (const c of list) {
    assert.equal(c.sum.target, 'mcp://' + KEY);
    assert.ok(c.sum.one_liner.startsWith('[amount=' + c.a.amount), c.sum.one_liner);
    for (const s of [c.view.summary, c.view.target, c.view.riskLine, c.sum.one_liner, ...c.sum.lines]) assert.ok(!/prod|amount=1 cents|xxxxxxxxxx/.test(s), s);
    assert.equal(c.sum.arguments.label, LABEL);
    assert.match(c.sum.arguments.text, /prod/);
    const block = c.shown.slice(c.shown.indexOf('--- 3-Second'), c.shown.indexOf(LABEL));
    assert.ok(block.length > 0 && !block.includes(hostile), c.shown);
    assert.match(block, /TARGET:\s+mcp:\/\/payments\/stripe_refund/);
    assert.ok(c.shown.slice(c.shown.indexOf(LABEL)).includes(hostile));
    assert.equal(c.view.argsLabel, LABEL);
    assert.ok(c.view.what_full.includes(hostile));
  }
  const listed = ok('mcp', 'cards', '--dir', f.ws).out;
  assert.ok(listed.includes(LABEL + ': '), listed);
  const w = await watch(f);
  assert.ok(!w.includes('What happens'), w);
  const argsAt = w.indexOf(LABEL + ': ');
  assert.ok(argsAt > w.indexOf('Risk & Impact') && w.indexOf('prod') > argsAt, w);
});

test('guard mcp show prints when gate and HTTP cards were issued', { timeout: 90000 }, async () => {
  const { f, list } = await bothPaths(null, [PAY(1), PAY(2)]);
  for (const c of list) {
    const card = json(join(f.ws, 'mcp-gate', 'cards', c.id + '.json'));
    assert.ok(Number.isFinite(Date.parse(card.issued_at)), JSON.stringify(card.issued_at));
    assert.ok(c.shown.includes('(issued ' + card.issued_at + ', '), c.shown);
  }
  const file = join(f.ws, 'mcp-gate', 'cards', list[1].id + '.json');
  const { issued_at, ...old } = json(file);
  put(file, { ...old, created_at: issued_at });
  assert.ok(ok('mcp', 'show', '--dir', f.ws, '--card', list[1].id).out.includes('(issued ' + issued_at + ', '), 'an earlier HTTP card');
});
