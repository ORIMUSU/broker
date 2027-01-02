// Actuate safety settings from broker/guard-broker.json, through guard up, the MCP shell and guard try.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync, statSync } from 'node:fs';
import { atomicWriteFsync, withProcessLock } from '../src/security/process-lock.mjs';
import { writeWitnessAnchor, readWitnessAnchor } from '../src/security/witness-anchor.mjs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from './helpers/sock-dir.mjs';
import { brokerAsk, sshSign } from '../src/cli/guard-approve-cli.mjs';
import { guardStatement } from './conformance/harness.mjs';
import { NS } from '../src/approval.mjs';
import { delegationSha } from '../src/delegation.mjs';
import { statementBindField } from '../src/actuate-prepare.mjs';
import { verifyDlpAuditIntegrity } from '../src/security/dlp.mjs';
import * as refund from './actuator-fixtures/payment.refund.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('bs-', 30);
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
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519'), w: json(join(ws, 'guard.json')) };
}
function bundleArgs(root, bare, ref) {
  const G = { PATH: '/usr/bin:/bin', HOME: root, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid' };
  const git = (...a) => { const r = spawnSync('/usr/bin/git', a, { encoding: 'utf8', env: G }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
  const tag = randomBytes(4).toString('hex');
  const c = join(root, 'c' + tag);
  git('clone', '-q', bare, c);
  const tip = git('-C', c, 'rev-parse', 'HEAD');
  writeFileSync(join(c, 'f' + tag), tag);
  git('-C', c, 'add', '.'); git('-C', c, 'commit', '-q', '-m', tag);
  const head = git('-C', c, 'rev-parse', 'HEAD');
  const b = join(root, 'b' + tag);
  git('-C', c, 'update-ref', 'refs/heads/bdl', head);
  git('-C', c, 'bundle', 'create', '-q', b, 'refs/heads/bdl', '^' + tip);
  return { ref, new_sha: head, bundle: readFileSync(b).toString('base64') };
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
const tipOf = (bare, ref = 'refs/heads/main') => spawnSync('/usr/bin/git', ['--git-dir=' + bare, 'rev-parse', ref], { encoding: 'utf8' }).stdout.trim();
const cliApprove = (ws, key, pid, target = 'git-commits:refs/heads/main') => spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-approve-mcp.mjs'), 'approve', '--socket', join(ws, 'run', 'approve.sock'), '--pending-id', pid, '--key', key, '--confirm', target], { encoding: 'utf8', env: ENV, timeout: 40000 });

const stops = [];
test.after(async () => { for (const s of stops) await s(); });

const cfgFile = (ws) => join(ws, 'broker', 'guard-broker.json');
const configure = (ws, extra) => { const c = json(cfgFile(ws)); for (const k of ['dlp', 'approval_ux', 'cumulative_budget', 'gate_safety']) delete c[k]; put(cfgFile(ws), { ...c, ...extra }); };
const start = (ws) => { ok('up', '--dir', ws); if (!up.includes(ws)) up.push(ws); };
const restart = (ws, extra) => { ok('down', '--dir', ws); configure(ws, extra); start(ws); };
const sock = (ws) => join(ws, 'run', 'broker.sock');
const rid = () => randomBytes(16).toString('hex');

async function refundWs() {
  const f = fresh();
  ok('add', 'payment.refund', '--dir', f.ws, '--target', refund.target.id);
  const d = join(f.root, 'mock'); mkdirSync(d, { mode: 0o700 });
  const cp = await refund.counterparty(d, Array(20).fill('ok')); stops.push(() => cp.stop());
  put(join(f.ws, 'broker', 'actuator-config', 'payment.refund.json'), cp.ctxFor().config);
  const del = json(join(f.ws, 'broker', 'delegations.json')).find((x) => x.op_kind === 'payment.refund');
  const req = (op_kind, args, delegation) => ({ request_id: rid(), agent: 'agent:local', op_kind, delegation_sha: delegation, args });
  const prepare = (q) => brokerAsk(sock(f.ws), { op: 'actuate_prepare', ...q }, 20000);
  const run = (q) => brokerAsk(sock(f.ws), { op: 'actuate', ...q }, 20000);
  const signed = async (q, final = true) => {
    const p = await prepare(q);
    assert.equal(p.verdict, 'PREPARED', JSON.stringify(p));
    const field = statementBindField(p, { request_id: q.request_id, op_kind: q.op_kind, target_id: p.target_id });
    const statement = guardStatement(p.target_id, p.content, Date.now() + 120000, Date.now(), { op_kind: q.op_kind, ...field, ...(final ? { reasons: ['BROKER_OPERATION'] } : {}) });
    return { ...q, proof: { statement, sig: sshSign(f.key, NS.TEST, statement) } };
  };
  const pay = (note) => req('payment.refund', refund.args(note), delegationSha(del));
  const push = (ref) => {
    spawnSync('/usr/bin/git', ['--git-dir=' + f.w.sandbox, 'update-ref', ref, tipOf(f.w.sandbox)]);
    return req('git.push_commits', bundleArgs(f.root, f.w.sandbox, ref), f.w.delegation_sha);
  };
  return { ...f, cp, pay, push, prepare, run, signed };
}

test('DLP findings are audited by default and PII checking comes from guard-broker.json', { timeout: 90000 }, async () => {
  const f = await refundWs();
  start(f.ws);
  const audit = join(f.ws, 'broker', 'dlp-audit.jsonl');
  assert.equal(existsSync(audit), false);
  const tok = 'ghp_' + 'A'.repeat(36);
  assert.equal((await f.run(f.pay('leak ' + tok))).reason, 'DLP_SECRET_BLOCKED');
  assert.equal((await f.prepare(f.pay('leak again ' + tok))).reason, 'DLP_SECRET_BLOCKED');
  const rows = readFileSync(audit, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => r.surface === 'actuate' && r.op_kind === 'payment.refund' && r.code === 'DLP_SECRET_BLOCKED'));
  assert.ok(!readFileSync(audit, 'utf8').includes(tok));
  assert.equal(verifyDlpAuditIntegrity(audit).ok, true);
  assert.equal((await f.prepare(f.pay('write to someone@example.com'))).reason, 'IFC_TAINT_EGRESS_BLOCKED');
  ok('ifc', 'clear', '--dir', f.ws);
  assert.equal((await f.prepare(f.pay('write to someone@example.com'))).verdict, 'PREPARED');

  restart(f.ws, { dlp: { check_pii: true } });
  assert.equal((await f.run(f.pay('write to someone@example.com'))).reason, 'DLP_PII_BLOCKED');
  const m = await startShell(f.ws);
  try {
    const r = await m.tool('payment_refund', refund.args('mail someone@example.com'));
    assert.match(JSON.stringify(r), /DLP_PII_BLOCKED/);
  } finally { await m.stop(); }
  assert.equal(readFileSync(audit, 'utf8').trim().split('\n').length, 4);
  const shellCall = async () => { const s2 = await startShell(f.ws); try { return JSON.stringify(await s2.tool('payment_refund', refund.args('clean'))); } finally { await s2.stop(); } };
  assert.match(await shellCall(), /IFC_TAINT_EGRESS_BLOCKED/);
  ok('ifc', 'release', '--dir', f.ws, '--scope', 'payment.refund', '--auto');
  assert.doesNotMatch(await shellCall(), /IFC_TAINT_EGRESS_BLOCKED/);
  ok('down', '--dir', f.ws);
});

test('cumulative budget counts executed amounts once and survives a restart', { timeout: 120000 }, async () => {
  const f = await refundWs();
  configure(f.ws, { cumulative_budget: { enabled: true, max_cumulative: 2500, window_s: 3600 } });
  start(f.ws);
  assert.equal((await f.run(f.pay('no proof'))).reason, 'IFC_PROOF_REQUIRED');
  const card = await f.signed(f.pay('first'), false);
  assert.equal((await f.run(card)).reason, 'CARD_PENDING');
  assert.equal((await f.run(card)).reason, 'CARD_PENDING');
  ok('approve', '--dir', f.ws, card.request_id);
  const done = await f.run(card);
  assert.equal(done.outcome, 'DELIVERED', JSON.stringify(done));
  assert.equal((await f.run(card)).duplicate, true);

  const second = await f.signed(f.pay('second'));
  const third = await f.signed(f.pay('third'));
  assert.equal((await f.run(second)).outcome, 'DELIVERED');
  const over = await f.run(third);
  assert.equal(over.reason, 'BUDGET_CUMULATIVE_EXCEEDED', JSON.stringify(over));
  assert.equal(over.current_total, 2400);
  assert.equal((await f.prepare(f.pay('fourth'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');
  const m = await startShell(f.ws);
  try { assert.match(JSON.stringify(await m.tool('payment_refund', refund.args('fifth'))), /BUDGET_CUMULATIVE_EXCEEDED/); } finally { await m.stop(); }

  ok('down', '--dir', f.ws); start(f.ws);
  assert.equal((await f.prepare(f.pay('sixth'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');
  ok('down', '--dir', f.ws);
  writeFileSync(join(f.ws, 'broker', 'actuate-cumulative-budget.json'), 'not json', { mode: 0o600 });
  start(f.ws);
  assert.equal((await f.prepare(f.pay('seventh'))).reason, 'BUDGET_STATE_UNREADABLE');
  assert.equal(f.cp.records(), 2);
  ok('down', '--dir', f.ws);
});

test('a configured tenant keeps its own cumulative budget across actuate and actuate_prepare', { timeout: 120000 }, async () => {
  const f = await refundWs();
  const budget = { cumulative_budget: { enabled: true, max_cumulative: 1500, window_s: 3600 } };
  const dp = join(f.ws, 'broker', 'delegations.json');
  const dels = json(dp), mine = dels.find((x) => x.op_kind === 'payment.refund'), theirs = { ...mine, agent: 'agent:other' };
  put(dp, [...dels, theirs]);
  const c = json(cfgFile(f.ws));
  put(cfgFile(f.ws), { ...c, agents: { ...c.agents, 'agent:other': [process.getuid()] } });
  const other = (note) => ({ ...f.pay(note), agent: 'agent:other', delegation_sha: delegationSha(theirs) });
  const store = join(f.ws, 'broker', 'actuate-cumulative-budget.json');

  // without a tenant: per peer uid
  configure(f.ws, budget); start(f.ws);
  assert.equal((await f.run(await f.signed(f.pay('before')))).outcome, 'DELIVERED');
  assert.equal((await f.prepare(other('shared uid'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');

  // spending kept under that uid still counts once a tenant is set
  restart(f.ws, { ...budget, identity: { agent_tenants: { 'agent:local': 'tA', 'agent:other': 'tB' } } });
  assert.equal((await f.prepare(f.pay('carried'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');
  ok('down', '--dir', f.ws); rmSync(store); start(f.ws);

  const a1 = await f.signed(f.pay('a1')), a2 = await f.signed(f.pay('a2'));
  assert.equal((await f.run(a1)).outcome, 'DELIVERED');
  const over = await f.run(a2);
  assert.equal(over.reason, 'BUDGET_CUMULATIVE_EXCEEDED', JSON.stringify(over));
  assert.equal(over.current_total, 1200);
  assert.equal((await f.prepare(f.pay('a3'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');
  const b1 = await f.run(await f.signed(other('b1')));
  assert.equal(b1.outcome, 'DELIVERED', JSON.stringify(b1));
  assert.deepEqual(Object.keys(json(store).buckets).map((k) => k.split('|')[0]).sort(), ['tenant:tA', 'tenant:tB']);

  // one tenant for both agents: one budget
  restart(f.ws, { ...budget, identity: { tenant: 'tA' } });
  assert.equal((await f.prepare(other('same tenant'))).reason, 'BUDGET_CUMULATIVE_EXCEEDED');
  ok('down', '--dir', f.ws);
});

test('guard grant issue --parent signs a grant that stays within its parent', { timeout: 90000 }, async () => {
  const f = await refundWs();
  start(f.ws);
  const issue = (target, uses, ...more) => guard('grant', 'issue', '--dir', f.ws, '--op', 'git.push_commits', '--target', 'git-commits:refs/heads/' + target, '--uses', uses, '--json', ...more);
  const p = issue('feature/*', '3', '--ttl', '1h');
  assert.equal(p.rc, 0, p.err + p.out);
  const pid = JSON.parse(p.out).grant_id;
  const c = issue('feature/a', '1', '--parent', pid);
  assert.equal(c.rc, 0, c.err + c.out);
  const cid = JSON.parse(c.out);
  assert.equal(cid.parent_grant_id, pid);
  const wide = issue('feature/b', '4', '--parent', pid);
  assert.notEqual(wide.rc, 0); assert.match(wide.err + wide.out, /GRANT_CHAIN_WIDENS/);
  const run = (dsha) => f.run({ ...f.push('refs/heads/feature/a'), ...(dsha ? { delegation_sha: dsha } : {}), grant_id: cid.grant_id });
  const dp = join(f.ws, 'broker', 'delegations.json'), dels = json(dp), root = dels.find((x) => delegationSha(x) === f.w.delegation_sha);
  const narrowed = { ...root, delegator: root.agent, parent: delegationSha(root) };
  put(dp, [...dels, narrowed]);
  const r = await run(delegationSha(narrowed));
  assert.equal(r.outcome, 'DELIVERED', JSON.stringify(r));
  const list = JSON.parse(ok('grant', 'list', '--dir', f.ws, '--json').out).grants;
  assert.equal(list.find((g) => g.grant_id === pid).uses, 1);
  ok('down', '--dir', f.ws);
});

test('cooldown counts each authorized request once, also through the MCP shell', { timeout: 120000 }, async () => {
  const f = await refundWs();
  configure(f.ws, { approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 1, cooldown_s: 600 } } });
  start(f.ws);
  const ref = 'refs/heads/feature/cd';
  const q = f.push(ref);
  const other = 'refs/heads/feature/cd2', later = f.push(other).args;   // the per-operation limit also holds across targets
  const m = await startShell(f.ws);
  try {
    const c1 = await m.tool('git_push_commits', q.args);
    assert.equal(c1.status, 'pending_approval', JSON.stringify(c1));
    const c2 = await m.tool('git_push_commits', later);
    assert.equal(c2.status, 'pending_approval', JSON.stringify(c2));
    const r1 = cliApprove(f.ws, f.key, c1.pending_id, 'git-commits:' + ref);
    assert.equal(r1.status, 0, r1.stderr + r1.stdout);
    assert.notEqual(cliApprove(f.ws, f.key, c2.pending_id, 'git-commits:' + other).status, 0);
    const s = await m.tool('guard_status', { pending_id: c2.pending_id });
    assert.deepEqual([s.status, s.code], ['refused', 'APPROVAL_COOLDOWN_ACTIVE'], JSON.stringify(s));
    assert.equal(tipOf(f.w.sandbox, ref), q.args.new_sha);
    assert.equal(tipOf(f.w.sandbox, other), tipOf(f.w.sandbox));
  } finally { await m.stop(); }

  const card = await f.signed(f.pay('cool'), false);
  assert.equal((await f.run(card)).reason, 'CARD_PENDING');
  assert.equal((await f.run(card)).reason, 'CARD_PENDING');
  ok('approve', '--dir', f.ws, card.request_id);
  assert.equal((await f.run(card)).outcome, 'DELIVERED');
  const next = await f.run(await f.signed(f.pay('cooler')));
  assert.equal(next.reason, 'APPROVAL_COOLDOWN_ACTIVE', JSON.stringify(next));
  ok('down', '--dir', f.ws);
});

test('after-hours lock uses the operation risk on every actuate entry', { timeout: 120000 }, async () => {
  const f = await refundWs();
  configure(f.ws, { approval_ux: { after_hours: { enabled: true, allowed_days: [], min_risk: 'high' } } });
  start(f.ws);
  assert.equal((await f.run(f.pay('late'))).reason, 'APPROVAL_AFTER_HOURS_LOCKED');
  assert.equal((await f.prepare(f.pay('late'))).reason, 'APPROVAL_AFTER_HOURS_LOCKED');
  const normal = await f.run(await f.signed(f.push('refs/heads/feature/night')));
  assert.equal(normal.outcome, 'DELIVERED', JSON.stringify(normal));
  const main = { ...f.push('refs/heads/feature/unused'), args: bundleArgs(f.root, f.w.sandbox, 'refs/heads/main') };
  assert.equal((await f.prepare(main)).reason, 'APPROVAL_AFTER_HOURS_LOCKED');
  const m = await startShell(f.ws);
  try { assert.match(JSON.stringify(await m.tool('payment_refund', refund.args('late shell'))), /APPROVAL_AFTER_HOURS_LOCKED/); } finally { await m.stop(); }
  ok('down', '--dir', f.ws);
  const t = guard('try', '--dir', f.ws, '--yes');
  assert.notEqual(t.rc, 0); assert.match(t.err, /APPROVAL_AFTER_HOURS_LOCKED/);

  configure(f.ws, { approval_ux: { after_hours: { enabled: true, allowed_days: [] } } });
  start(f.ws);
  assert.equal((await f.prepare(f.push('refs/heads/feature/late'))).reason, 'APPROVAL_AFTER_HOURS_LOCKED');
  ok('down', '--dir', f.ws);
});

test('unknown or unsafe safety settings stop the Broker and guard try', { timeout: 120000 }, async () => {
  const { ws } = fresh();
  const badConfigs = [
    { cumulative_budget: { enabled: true, max_cumulative: 10, field: 'amount' } },
    { cumulative_budget: { enabled: true } },
    { dlp: { mode: 'off' } },
    { dlp: { mode: 'sanitize' } },
    { gate_safety: { dlp: { mode: 'off' } } },
    { approval_ux: { minimization: { enabled: true } } },
    { approval_ux: { after_hours: { enabled: true, allowed_start_hour: '9' } } },
    { approval_ux: { cooldown: { enabled: true, max_requests: 0 } } },
  ];
  for (const c of badConfigs) {
    configure(ws, c);
    const r = guard('up', '--dir', ws);
    if (r.rc === 0) up.push(ws);
    assert.notEqual(r.rc, 0, JSON.stringify(c));
    assert.match(readFileSync(join(ws, 'run', 'broker.log'), 'utf8').trim().split('\n').pop(), /BROKER_SAFETY_CONFIG_BAD/);
  }
  const t = guard('try', '--dir', ws, '--yes');
  assert.notEqual(t.rc, 0); assert.match(t.err, /BROKER_SAFETY_CONFIG_BAD/);
});

test('witness paths from guard-broker.json guard the actuate DLP audit, cooldown and budget', { timeout: 120000 }, async () => {
  const f = await refundWs();
  const w = (n) => join(f.root, 'wit', 'new', n + '.json');
  configure(f.ws, {
    dlp: { witness_path: w('d') },
    approval_ux: { cooldown: { enabled: true, window_s: 600, max_requests: 10, cooldown_s: 600, witness_path: w('c') } },
    cumulative_budget: { enabled: true, max_cumulative: 100000, window_s: 3600, witness_path: w('b') },
  });
  start(f.ws);
  const done = await f.run(await f.signed(f.pay('watched')));
  assert.equal(done.outcome, 'DELIVERED', JSON.stringify(done));
  const tok = 'ghp_' + 'A'.repeat(36);
  assert.equal((await f.run(f.pay('leak ' + tok))).reason, 'DLP_SECRET_BLOCKED');
  for (const n of ['d', 'c', 'b']) assert.ok(existsSync(w(n)), n);
  for (const d of [join(f.root, 'wit'), join(f.root, 'wit', 'new')]) assert.equal(statSync(d).mode & 0o777, 0o700);
  ok('ifc', 'clear', '--dir', f.ws);
  ok('down', '--dir', f.ws);
  for (const file of ['dlp-audit.jsonl', 'actuate-cooldown.json', 'actuate-cumulative-budget.json']) rmSync(join(f.ws, 'broker', file));
  start(f.ws);
  assert.equal((await f.prepare(f.pay('gone budget'))).reason, 'BUDGET_STATE_TAMPERED');
  const push = await f.run(await f.signed(f.push('refs/heads/feature/watched')));
  assert.equal(push.reason, 'COOLDOWN_STATE_TAMPERED', JSON.stringify(push));
  assert.equal((await f.run(f.pay('leak again ' + tok))).reason, 'DLP_AUDIT_INTEGRITY_VIOLATION');
  ok('down', '--dir', f.ws);
});

test('gate_safety sanitize and minimization leave actuate as it is', { timeout: 90000 }, async () => {
  const f = await refundWs();
  configure(f.ws, { gate_safety: { dlp: { mode: 'sanitize', check_pii: true }, approval_ux: { minimization: { enabled: true } } } });
  start(f.ws);
  assert.equal((await f.prepare(f.pay('mail someone@example.com'))).verdict, 'PREPARED');
  const card = await f.run(await f.signed(f.pay('unmin'), false));
  assert.equal(card.reason, 'CARD_PENDING', JSON.stringify(card));
  assert.equal((await f.run(f.pay('leak ghp_' + 'A'.repeat(36)))).reason, 'DLP_SECRET_BLOCKED');
  ok('down', '--dir', f.ws);
});

test('state, lock and witness files create missing directories under the Broker umask', () => {
  const old = process.umask(0o177);
  try {
    const at = (n) => join(BASE, 'umask-' + n, 'a', 'b');
    atomicWriteFsync(join(at('s'), 's.json'), '{}');
    assert.equal(withProcessLock(join(at('l'), 'l.lock'), () => 1), 1);
    writeWitnessAnchor(join(at('w'), 'w.json'), { state_sha256: 'x' });
    assert.equal(readWitnessAnchor(join(at('w'), 'w.json')).ok, true);
    for (const n of ['s', 'l', 'w']) for (const d of [at(n), dirname(at(n))]) assert.equal(statSync(d).mode & 0o777, 0o700);
  } finally { process.umask(old); }
});
