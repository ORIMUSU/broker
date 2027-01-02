// Kill switch through the normal entry points: guard up / try (actuate), guard kill-switch, guard mcp serve, guard http-serve and the SDK.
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
import { createServer } from 'node:http';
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
const actuate = (ws, w, extra = {}) => brokerAsk(join(ws, 'run', 'broker.sock'), { op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: 'git.push_commits', delegation_sha: w.delegation_sha, args: { ref: 'refs/heads/main' }, ...extra }, 20000);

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

test('guard up actuate and guard try stop under the workspace kill switch', { timeout: 120000 }, async () => {
  const { root, ws, key, w } = fresh();
  ok('up', '--dir', ws); up.push(ws);
  const g = JSON.parse(ok('grant', 'issue', '--dir', ws, '--op', 'git.push_commits', '--target', 'git-commits:refs/heads/feature/*', '--uses', '3', '--ttl', '1h', '--json').out);
  const main0 = spawnSync('/usr/bin/git', ['--git-dir=' + w.sandbox, 'rev-parse', 'refs/heads/main'], { encoding: 'utf8' }).stdout.trim();
  for (const r of ['one', 'two']) spawnSync('/usr/bin/git', ['--git-dir=' + w.sandbox, 'update-ref', 'refs/heads/feature/' + r, main0]);
  const a1 = bundleArgs(root, w.sandbox, 'refs/heads/feature/one');
  const r1 = await actuate(ws, w, { grant_id: g.grant_id, args: a1 });
  assert.equal(r1.outcome, 'DELIVERED', JSON.stringify(r1));

  const e = engage(ws, 'global');
  const a2 = bundleArgs(root, w.sandbox, 'refs/heads/feature/two');
  const r2 = await actuate(ws, w, { grant_id: g.grant_id, args: a2 });
  assert.equal(r2.reason, 'KILL_SWITCH_ACTIVE', JSON.stringify(r2));
  const tip = spawnSync('/usr/bin/git', ['--git-dir=' + w.sandbox, 'rev-parse', '--verify', '-q', 'refs/heads/feature/two'], { encoding: 'utf8' });
  assert.equal(tip.stdout.trim(), main0, 'nothing was pushed');
  const sock = join(ws, 'run', 'broker.sock');
  const p = await brokerAsk(sock, { op: 'actuate_prepare', request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: 'git.push_commits', delegation_sha: w.delegation_sha, args: a2 });
  assert.equal(p.reason, 'KILL_SWITCH_ACTIVE', JSON.stringify(p));
  const g2 = guard('grant', 'issue', '--dir', ws, '--op', 'git.push_commits', '--target', 'git-commits:refs/heads/feature/*', '--uses', '1', '--ttl', '1h', '--json');
  assert.notEqual(g2.rc, 0); assert.match(g2.err + g2.out, /KILL_SWITCH_ACTIVE/);
  const t = guard('try', '--dir', ws, '--yes');
  assert.notEqual(t.rc, 0); assert.match(t.err, /KILL_SWITCH_ACTIVE/);

  const rel = release(ws, 'global', null, e.seq, key);
  assert.equal(rel.rc, 0, rel.err);
  const r3 = await actuate(ws, w, { grant_id: g.grant_id, args: a2 });
  assert.equal(r3.outcome, 'DELIVERED', JSON.stringify(r3));
  ok('down', '--dir', ws);
});

test('workspaces created before the kill switch was wired are honoured and can be migrated', { timeout: 90000 }, async () => {
  const { ws, key, w } = fresh();
  const cf = join(ws, 'broker', 'guard-broker.json');
  const c = json(cf); delete c.kill_switch; put(cf, c);
  rmSync(join(ws, 'kill-switch'), { recursive: true });
  initKillSwitch(join(ws, 'kill-switch'));   // the state an earlier version left behind: no pinned owner
  const e = engageKillSwitch(join(ws, 'kill-switch'), { scope: 'global' });
  ok('up', '--dir', ws); up.push(ws);
  assert.equal((await actuate(ws, w)).reason, 'KILL_SWITCH_ACTIVE');
  const r = release(ws, 'global', null, e.seq, key);
  assert.match(r.err, /KILL_SWITCH_OWNER_NOT_PINNED/);
  ok('kill-switch', 'init', '--dir', ws);
  const st = JSON.parse(ok('kill-switch', 'status', '--dir', ws, '--json').out);
  assert.equal(st.owner_pinned, true);
  assert.equal(release(ws, 'global', null, st.seq, key).rc, 0);
  assert.notEqual((await actuate(ws, w)).reason, 'KILL_SWITCH_ACTIVE');
  ok('down', '--dir', ws);
});

test('guard kill-switch release accepts only the owner key pinned at initialization', { timeout: 60000 }, () => {
  const { root, ws, key } = fresh();
  const e = engage(ws, 'global');
  const other = join(root, 'other');
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]).status, 0);
  const r = release(ws, 'global', null, e.seq, other);
  assert.notEqual(r.rc, 0); assert.match(r.err, /KILL_SWITCH_RELEASE_SIGNATURE_INVALID/);
  const kp = generateKeyPairSync('ed25519');
  const pub = join(root, 'kp.pem'); writeFileSync(pub, kp.publicKey.export({ type: 'spki', format: 'pem' }));
  const nonce = randomBytes(16).toString('hex'), issued_at = new Date().toISOString();
  const sig = signReleaseEd25519(buildReleaseStatement({ scope: 'global', target: '*', seq: e.seq, nonce, reason: 'owner-verified release', issued_at }), kp.privateKey);
  const r2 = guard('kill-switch', 'release', '--dir', ws, '--scope', 'global', '--seq', String(e.seq), '--nonce', nonce, '--issued-at', issued_at, '--sig-b64', sig, '--owner-pub', pub);
  assert.notEqual(r2.rc, 0); assert.match(r2.err, /KILL_SWITCH_RELEASE_KEY_NOT_ACCEPTED/);
  const r3 = guard('kill-switch', 'init', '--dir', ws, '--owner-pub', other + '.pub');
  assert.notEqual(r3.rc, 0); assert.match(r3.err, /KILL_SWITCH_OWNER_PINNED/);
  assert.match(guard('kill-switch', 'init', '--dir', ws).err, /KILL_SWITCH_OWNER_PINNED/);
  assert.equal(JSON.parse(ok('kill-switch', 'status', '--dir', ws, '--json').out).active.length, 1);
  assert.equal(release(ws, 'global', null, e.seq, key).rc, 0);

  // a new standalone directory takes the given key once
  const solo = join(root, 'solo'); mkdirSync(solo, { mode: 0o700 });
  assert.match(guard('kill-switch', 'init', '--dir', solo).err, /KILL_SWITCH_OWNER_REQUIRED/);
  ok('kill-switch', 'init', '--dir', solo, '--owner-pub', other + '.pub');
  assert.match(guard('kill-switch', 'init', '--dir', solo, '--owner-pub', pub).err, /KILL_SWITCH_OWNER_PINNED/);
  const s = engage(solo, 'global');
  engage(solo, 'tool', 'x.y');   // a later state change keeps the pin
  const st = JSON.parse(ok('kill-switch', 'status', '--dir', solo, '--json').out);
  assert.ok(st.seq > s.seq && st.owner_pinned);
  assert.equal(release(solo, 'global', null, st.seq, other).rc, 0);
  assert.match(guard('kill-switch', 'init', '--dir', solo, '--owner-pub', pub).err, /KILL_SWITCH_OWNER_PINNED/);

  // existing unpinned standalone state does not take a caller key
  const legacy = join(root, 'legacy'); mkdirSync(legacy, { mode: 0o700 });
  const le = engage(legacy, 'global');
  assert.match(guard('kill-switch', 'init', '--dir', legacy, '--owner-pub', other + '.pub').err, /KILL_SWITCH_OWNER_REQUIRED/);
  assert.equal(JSON.parse(ok('kill-switch', 'status', '--dir', legacy, '--json').out).owner_pinned, false);
  assert.match(release(legacy, 'global', null, le.seq, other).err, /KILL_SWITCH_OWNER_NOT_PINNED/);
});

test('kill-switch init pins only the recorded owner of a workspace, Broker or gate directory', { timeout: 60000 }, () => {
  const { root, ws, key } = fresh();
  const ks = join(ws, 'kill-switch');
  const pubOf = (k) => readFileSync(k + '.pub', 'utf8').trim().split(/\s+/).slice(0, 2).join(' ');
  const other = join(root, 'other');
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]).status, 0);
  const pinned = (d) => verifyKillSwitchIntegrity(d, { requireInitialized: true }).state.owner?.key;

  // before any state
  rmSync(ks, { recursive: true });
  assert.match(guard('kill-switch', 'init', '--dir', ws, '--owner-pub', other + '.pub').err, /KILL_SWITCH_OWNER_MISMATCH/);
  assert.equal(existsSync(ks), false);
  engage(ws, 'global');   // the first engage records the workspace owner by itself
  assert.equal(pinned(ks), pubOf(key));

  // existing unpinned state
  rmSync(ks, { recursive: true });
  const e = engageKillSwitch(ks, { scope: 'global' });
  assert.match(guard('kill-switch', 'init', '--dir', ws, '--owner-pub', other + '.pub').err, /KILL_SWITCH_OWNER_MISMATCH/);
  assert.match(guard('kill-switch', 'init', '--dir', join(ws, 'broker'), '--owner-pub', other + '.pub').err, /KILL_SWITCH_OWNER_MISMATCH/);
  const cs = join(ws, 'owner', 'charter_signers'), saved = readFileSync(cs, 'utf8');
  writeFileSync(cs, saved.replace(pubOf(key), pubOf(other)));   // a swapped signer list is not a new owner
  assert.match(guard('kill-switch', 'init', '--dir', ws).err, /KILL_SWITCH_OWNER_BAD/);
  assert.equal(pinned(ks), undefined);
  writeFileSync(cs, saved);
  ok('kill-switch', 'init', '--dir', ws, '--owner-pub', key + '.pub');
  assert.equal(pinned(ks), pubOf(key));
  assert.equal(release(ws, 'global', null, e.seq + 1, key).rc, 0);

  // Broker directory on its own
  const b = join(root, 'solo-broker'); mkdirSync(b, { mode: 0o700 });
  put(join(b, 'guard-broker.json'), { approval: json(join(ws, 'broker', 'guard-broker.json')).approval });
  assert.match(guard('kill-switch', 'init', '--dir', b, '--owner-pub', other + '.pub').err, /KILL_SWITCH_OWNER_MISMATCH/);
  ok('kill-switch', 'init', '--dir', b);
  assert.equal(pinned(join(b, 'kill-switch')), pubOf(key));

  // gate directory on its own
  const g = join(root, 'gate'); mkdirSync(g, { mode: 0o700 });
  const cfg = join(root, 'g.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [join(LIB, 'practice-payments-mcp.mjs'), '--ledger', join(root, 'gl')] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', g, '--owner-key', other);
  assert.match(guard('kill-switch', 'init', '--dir', g, '--owner-pub', key + '.pub').err, /KILL_SWITCH_OWNER_MISMATCH/);
  engage(g, 'global');
  assert.equal(pinned(join(g, 'kill-switch')), pubOf(other));
});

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

test('http-serve and the MCP gate check the kill switch before an approved card is spent', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const h = await startHttp(f);
  const m = await startGate(s.entry);
  try {
    const p = await h.propose(PAY(7500));
    assert.equal(p.status, 202, JSON.stringify(p.body));
    const id = p.body.card_id; approve(f.ws, id);
    const ga = PAY(7600);
    const c1 = await m.call(ga);
    assert.equal(c1.code, 'MCP_APPROVAL_REQUIRED'); approve(f.ws, c1.card_id);

    const e = engage(f.ws, 'global');
    await assert.rejects(() => h.client.executeApproved(id), (err) => err.code === 'KILL_SWITCH_ACTIVE' || /KILL_SWITCH_ACTIVE/.test(String(err.message) + JSON.stringify(err)));
    assert.equal(existsSync(join(f.ws, 'mcp-gate', 'spent', id)), false, 'the card is not spent');
    assert.equal((await m.call(ga)).code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await m.call(PAY(100))).code, 'KILL_SWITCH_ACTIVE');
    assert.equal(existsSync(join(f.ws, 'mcp-gate', 'spent', c1.card_id)), false);
    assert.equal(lines(h.ledger) + lines(s.ledger), 0);

    assert.equal(release(f.ws, 'global', null, e.seq, f.key).rc, 0);
    const done = await h.client.executeApproved(id);
    assert.equal(done.status, 'executed');
    assert.equal((await m.call(ga)).code, 'OK');
  } finally { await h.stop(); await m.stop(); }
});

test('tenant and agent kill switches use the identity configured on the server', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  // no tenant configured: a tenant stop cannot be walked around by leaving the tenant out
  ok('up', '--dir', f.ws); up.push(f.ws);
  let e = engage(f.ws, 'tenant', 'tA');
  assert.equal((await actuate(f.ws, f.w)).reason, 'KILL_SWITCH_ACTIVE');
  let h = await startHttp(f); let m = await startGate(s.entry);
  try {
    await assert.rejects(() => h.client.proposeAction({ server: 'payments', tool: 'stripe_refund', args: PAY(100) }), (err) => /KILL_SWITCH_ACTIVE/.test(String(err.code) + String(err.message)));
    assert.equal((await h.propose(PAY(100), { tenant: 'tB', agent: 'nobody' })).body.code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await m.call(PAY(100))).code, 'KILL_SWITCH_ACTIVE');
    assert.equal(release(f.ws, 'tenant', 'tA', e.seq, f.key).rc, 0);
    e = engage(f.ws, 'agent', 'agent:local');   // the workspace's own agent
    assert.equal((await h.propose(PAY(100), { agent: 'nobody' })).body.code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await m.call(PAY(100))).code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await actuate(f.ws, f.w, { agent: 'agent:other' })).reason, 'KILL_SWITCH_ACTIVE');
    assert.equal(release(f.ws, 'agent', 'agent:local', e.seq, f.key).rc, 0);
  } finally { await h.stop(); await m.stop(); ok('down', '--dir', f.ws); }

  // tenant configured in guard-broker.json applies to every entry: only that tenant's stop applies
  const bp = join(f.ws, 'broker', 'guard-broker.json'); put(bp, { ...json(bp), identity: { agent_tenants: { 'agent:local': 'tB' } } });
  pinBoth('--dir', f.ws);
  ok('up', '--dir', f.ws);
  h = await startHttp(f); m = await startGate(s.entry);
  try {
    engage(f.ws, 'tenant', 'tA');
    assert.equal((await h.propose(PAY(100))).status, 200);
    assert.equal((await m.call(PAY(100))).code, 'OK');
    assert.notEqual((await actuate(f.ws, f.w)).reason, 'KILL_SWITCH_ACTIVE');
    engage(f.ws, 'tenant', 'tB');
    assert.equal((await h.propose(PAY(100), { tenant: 'tC' })).body.code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await m.call(PAY(100))).code, 'KILL_SWITCH_ACTIVE');
    assert.equal((await actuate(f.ws, f.w)).reason, 'KILL_SWITCH_ACTIVE');
  } finally { await h.stop(); await m.stop(); ok('down', '--dir', f.ws); }
});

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
const tipOf = (bare, ref = 'refs/heads/main') => spawnSync('/usr/bin/git', ['--git-dir=' + bare, 'rev-parse', ref], { encoding: 'utf8' }).stdout.trim();
const cliApprove = (ws, key, pid, target = 'git-commits:refs/heads/main') => spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-approve-mcp.mjs'), 'approve', '--socket', join(ws, 'run', 'approve.sock'), '--pending-id', pid, '--key', key, '--confirm', target], { encoding: 'utf8', env: ENV, timeout: 40000 });

test('guard up with the MCP shell and the web approval UI stops under the kill switch', { timeout: 120000 }, async () => {
  const { root, ws, key, w } = fresh();
  ok('up', '--dir', ws); up.push(ws);
  const m = await startShell(ws);
  const web = await startWeb(ws);
  const main = 'refs/heads/main', t0 = tipOf(w.sandbox);
  const ask = (args) => m.tool('git_push_commits', args);
  try {
    const a = bundleArgs(root, w.sandbox, main), b = bundleArgs(root, w.sandbox, main);
    // an approval without the kill switch works through the CLI path too
    const okr = 'refs/heads/feature/ok';
    spawnSync('/usr/bin/git', ['--git-dir=' + w.sandbox, 'update-ref', okr, t0]);
    const z = bundleArgs(root, w.sandbox, okr), cz = await ask(z);
    const r0 = cliApprove(ws, key, cz.pending_id, 'git-commits:' + okr);
    assert.equal(r0.status, 0, r0.stderr);
    assert.equal(tipOf(w.sandbox, okr), z.new_sha);
    const ca = await ask(a), cb = await ask(b);
    assert.equal(ca.status, 'pending_approval', JSON.stringify(ca));
    assert.equal(cb.status, 'pending_approval', JSON.stringify(cb));

    const e = engage(ws, 'global');
    const blocked = await ask(bundleArgs(root, w.sandbox, main));
    assert.notEqual(blocked.status, 'pending_approval');
    assert.match(JSON.stringify(blocked), /KILL_SWITCH_ACTIVE/);
    const r1 = cliApprove(ws, key, ca.pending_id);
    assert.notEqual(r1.status, 0, r1.stdout);
    const r2 = await web.approveId(cb.pending_id);
    assert.equal(r2.body.ok, false, JSON.stringify(r2.body));
    for (const c of [ca, cb]) {
      const s = await m.tool('guard_status', { pending_id: c.pending_id });
      assert.deepEqual([s.status, s.code], ['refused', 'KILL_SWITCH_ACTIVE'], JSON.stringify(s));
    }
    assert.equal(tipOf(w.sandbox), t0, 'nothing was pushed');

    assert.equal(release(ws, 'global', null, e.seq, key).rc, 0);
    const c = bundleArgs(root, w.sandbox, main);
    const cc = await ask(c);
    assert.equal(cc.status, 'pending_approval', JSON.stringify(cc));
    const r3 = await web.approveId(cc.pending_id);
    assert.equal(r3.body.status, 'executed', JSON.stringify(r3.body));
    assert.equal(tipOf(w.sandbox), c.new_sha);
  } finally { await web.stop(); await m.stop(); ok('down', '--dir', ws); }
});

test('batch approval and webhook_send of the running Broker stop under the kill switch', { timeout: 90000 }, async () => {
  const { root, ws, key, w } = fresh();
  const base = join(ws, 'broker');
  const df = join(base, 'delegations.json'), ds = json(df);
  const card = { ...ds[0], approval: 'card' }; put(df, [...ds, card]);
  const url = join(base, 'hook.url'); writeFileSync(url, 'http://127.0.0.1:9/api/webhooks/123456/abcdefghij\n', { mode: 0o600 });
  const cf = join(base, 'guard-broker.json');
  put(cf, { ...json(cf), webhook: { dest_id: 'discord:test', url_path: url, mode: 'observe', trial_expires_at: new Date(Date.now() + 3600e3).toISOString(), test_loopback_only: true } });
  const t0 = tipOf(w.sandbox);
  for (const r of ['one', 'two']) spawnSync('/usr/bin/git', ['--git-dir=' + w.sandbox, 'update-ref', 'refs/heads/feature/' + r, t0]);
  ok('up', '--dir', ws); up.push(ws);
  const sock = join(ws, 'run', 'broker.sock');
  const reqs = [];
  for (const r of ['one', 'two']) {
    const q = { request_id: randomBytes(16).toString('hex'), delegation_sha: delegationSha(card), args: bundleArgs(root, w.sandbox, 'refs/heads/feature/' + r) };
    const p = await brokerAsk(sock, { op: 'actuate_prepare', agent: 'agent:local', op_kind: 'git.push_commits', ...q }, 20000);
    assert.equal(p.verdict, 'PREPARED', JSON.stringify(p));
    const statement = guardStatement(p.target_id, p.content, Date.now() + 120000, Date.now(), { op_kind: 'git.push_commits', bind_sha256: p.bind_sha256 });
    q.proof = { statement, sig: sshSign(key, NS.TEST, statement) };
    const x = await actuate(ws, w, q);
    assert.equal(x.reason, 'CARD_PENDING', JSON.stringify(x));
    reqs.push(q);
  }
  const ids = reqs.map((q) => q.request_id).join(',');
  const hook = () => brokerAsk(sock, { op: 'webhook_send', dest_id: 'discord:test', content: 'hello', attempt_id: randomBytes(16).toString('hex') });

  const e = engage(ws, 'global');
  const no = guard('approve', '--dir', ws, '--batch', ids);
  assert.notEqual(no.rc, 0); assert.match(no.out + no.err, /KILL_SWITCH_ACTIVE/);
  const h1 = await hook();
  assert.deepEqual([h1.outcome, h1.code], ['NOT_SENT', 'KILL_SWITCH_ACTIVE'], JSON.stringify(h1));
  assert.equal((await actuate(ws, w, reqs[0])).reason, 'KILL_SWITCH_ACTIVE');
  assert.equal(tipOf(w.sandbox, 'refs/heads/feature/one'), t0);

  assert.equal(release(ws, 'global', null, e.seq, key).rc, 0);
  ok('approve', '--dir', ws, '--batch', ids);
  for (const q of reqs) assert.equal((await actuate(ws, w, q)).outcome, 'DELIVERED');
  assert.equal((await hook()).outcome, 'OBSERVED');
  ok('down', '--dir', ws);
});


test('the broker directory addresses the workspace kill switch and every entry shares it', { timeout: 150000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const b = join(f.ws, 'broker'), old = join(b, 'kill-switch'), ks = join(f.ws, 'kill-switch');
  const status = (d) => JSON.parse(guard('kill-switch', 'status', '--dir', d, '--json').out);
  const each = async (code) => {
    ok('up', '--dir', f.ws); up.push(f.ws);
    const h = await startHttp(f), m = await startGate(s.entry);
    try {
      const a = await actuate(f.ws, f.w), hp = await h.propose(PAY(100)), mp = await m.call(PAY(100));
      if (code === null) {
        assert.ok(!String(a.reason).startsWith('KILL_SWITCH'), JSON.stringify(a));
        assert.equal(hp.status, 200, JSON.stringify(hp.body));
        assert.equal(mp.code, 'OK');
        return;
      }
      const tt = guard('try', '--dir', f.ws, '--yes');
      assert.equal(a.reason, code, JSON.stringify(a));
      assert.equal(hp.body.code, code, JSON.stringify(hp.body));
      assert.equal(mp.code, code);
      assert.notEqual(tt.rc, 0); assert.match(tt.err, new RegExp(code));
    } finally { await h.stop(); await m.stop(); ok('down', '--dir', f.ws); }
  };

  const e = engage(b, 'global');
  assert.equal(existsSync(old), false, 'no separate store under broker/');
  assert.equal(status(f.ws).active.length, 1);
  assert.equal(status(b).seq, e.seq);
  await each('KILL_SWITCH_ACTIVE');
  assert.equal(release(b, 'global', null, e.seq, f.key).rc, 0);

  // required: true from guard init reaches the gate and HTTP too
  rmSync(ks, { recursive: true });
  assert.equal(status(f.ws).code, 'KILL_SWITCH_STATE_CORRUPT');
  assert.notEqual(guard('kill-switch', 'verify', '--dir', b).rc, 0);
  await each('KILL_SWITCH_STATE_CORRUPT');
  ok('kill-switch', 'init', '--dir', b);
  assert.equal(existsSync(ks), true);
  assert.equal(existsSync(old), false);

  // a store an earlier version left under broker/ still stops every entry and can be released
  engageKillSwitch(old, { scope: 'global' });
  const st = status(f.ws);
  assert.equal(st.active.length, 1);
  assert.equal(st.active[0].store, old);
  engageKillSwitch(old, { scope: 'tool', target: 'payments/stripe_refund' });
  await each('KILL_SWITCH_ACTIVE');
  const pinned = JSON.parse(ok('kill-switch', 'init', '--dir', b, '--store', old, '--json').out);
  assert.equal(pinned.dir, old);
  assert.match(release(f.ws, 'global', null, pinned.seq, f.key, ['--store', join(f.root, 'else')]).err, /KILL_SWITCH_STORE_UNKNOWN/);
  assert.match(release(f.ws, 'global', null, pinned.seq, f.key).err, /KILL_SWITCH_/);
  const cur = () => status(f.ws).stores.find((x) => x.store === old).seq;
  assert.equal(cur(), pinned.seq);
  assert.ok(ok('kill-switch', 'status', '--dir', f.ws).out.includes('further store --store ' + old + ': current seq=' + pinned.seq + ','));
  const t = release(f.ws, 'tool', 'payments/stripe_refund', cur(), f.key, ['--store', old]);
  assert.equal(t.rc, 0, t.err);
  assert.ok(cur() > pinned.seq);
  const r = release(f.ws, 'global', null, cur(), f.key, ['--store', old]);
  assert.equal(r.rc, 0, r.err);
  assert.match(ok('kill-switch', 'status', '--dir', f.ws).out, /further store .* active=0/);
  assert.equal(status(b).active.length, 0);
  rmSync(old, { recursive: true });

  // settings written on the gate side reach the Broker
  const cf = join(b, 'guard-broker.json'), gp = join(f.ws, 'mcp-gate', 'gate.json');
  put(cf, { ...json(cf), kill_switch: { dir: ks, required: false } });
  put(gp, { ...json(gp), kill_switch_required: true });
  pinBoth('--dir', f.ws);
  rmSync(ks, { recursive: true });
  await each('KILL_SWITCH_STATE_CORRUPT');

  // witness_path from broker/guard-broker.json applies everywhere, and the CLI keeps that witness current
  const wit = join(f.root, 'witness.json');
  put(gp, { ...json(gp), kill_switch_required: false });
  put(cf, { ...json(cf), kill_switch: { dir: ks, witness_path: wit } });
  pinBoth('--dir', f.ws);
  ok('kill-switch', 'init', '--dir', f.ws);
  assert.equal(existsSync(wit), true);
  await each(null);
  const e2 = engage(b, 'global');
  assert.equal(release(f.ws, 'global', null, e2.seq, f.key).rc, 0);
  rmSync(ks, { recursive: true });
  await each('KILL_SWITCH_STATE_CORRUPT');

  // two different witnesses are never split between entries
  put(gp, { ...json(gp), kill_switch_witness_path: join(f.root, 'other-witness.json') });
  assert.match(guard('pin', 'mcp', '--dir', f.ws).err, /guard: KILL_SWITCH_CONFIG_BAD/);
  assert.match(guard('kill-switch', 'status', '--dir', f.ws).err, /KILL_SWITCH_CONFIG_BAD/);
  assert.match(guard('try', '--dir', f.ws, '--yes').err, /KILL_SWITCH_CONFIG_BAD/);
  assert.match(guard('http-serve', '--dir', f.ws, '--token-file', join(f.root, 'tok-x'), '--executor', join(LIB, 'practice-executor.mjs')).err, /KILL_SWITCH_CONFIG_BAD/);
});

test('a webhook_send retry of the running Broker rechecks the kill switch', { timeout: 90000 }, async () => {
  const { ws } = fresh();
  const base = join(ws, 'broker');
  let hits = 0;
  const srv = createServer((req, res) => { req.resume(); req.on('end', () => {
    hits++;
    if (hits === 1) { engage(ws, 'global'); res.writeHead(429, { 'content-type': 'application/json' }); res.end(JSON.stringify({ retry_after: 0.1 })); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ id: '123456' }));
  }); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const url = join(base, 'hook.url'); writeFileSync(url, 'http://127.0.0.1:' + srv.address().port + '/api/webhooks/123456/abcdefghij\n', { mode: 0o600 });
    const cf = join(base, 'guard-broker.json');
    put(cf, { ...json(cf), webhook: { dest_id: 'discord:test', url_path: url, mode: 'enforce', trial_expires_at: new Date(Date.now() + 3600e3).toISOString(), test_loopback_only: true } });
    ok('up', '--dir', ws); up.push(ws);
    const r = await brokerAsk(join(ws, 'run', 'broker.sock'), { op: 'webhook_send', dest_id: 'discord:test', content: 'hello', attempt_id: randomBytes(16).toString('hex') });
    assert.deepEqual([r.outcome, r.code, hits], ['UNKNOWN_DELIVERY', 'KILL_SWITCH_ACTIVE', 1], JSON.stringify(r));
    ok('down', '--dir', ws);
  } finally { srv.closeAllConnections(); await new Promise((r) => srv.close(r)); }
});
