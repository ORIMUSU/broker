// The MCP gate and HTTP charge budget and grants once per executed call and give them back when nothing was dispatched.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { sshSign } from '../../src/mcp/gate-core.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { activeUsage } from '../../src/mcp/gate-grant.mjs';
import { renameSync, symlinkSync, unlinkSync } from 'node:fs';
import { OrimusuBrokerClient } from '../../sdk/js/index.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('br-', 30);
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
  const meta = async (args, _meta) => { const r = await rpc('tools/call', { name: 'stripe_refund', arguments: args, _meta }); return r.result?._meta?.['io.immune-guard/gate'] ?? (r.result?.isError || r.error ? { code: JSON.stringify(r) } : { code: 'OK' }); };
  const keyed = (args, key) => meta(args, { 'io.immune-guard/idempotency_key': key });
  return { call, keyed, meta, stop };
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
  return { client, raw, propose, stop, ledger, t };
}
const approve = (ws, id) => ok('mcp', 'approve', '--dir', ws, '--card', id, '--yes');


const KEY = 'payments/stripe_refund';
const decide = (ws, level) => pinBoth('--dir', ws, '--decide', KEY + '=' + level);
const execute = (h, id) => h.raw('/v1/approvals/' + id + '/execute', {});
const journal = (ws) => readFileSync(join(ws, 'mcp-gate', 'hmac-journal.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));


const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
const MEM = { payments: { write_tools: ['stripe_refund'], read_tools: [] } };
const spent = (ws) => { const f = join(ws, 'mcp-gate', 'cumulative-budget.json'); return existsSync(f) ? Object.values(json(f).buckets).flat().map((e) => e.amount) : []; };
const grantFor = (f) => {
  const gp = join(f.ws, 'mcp-gate'), key = json(join(gp, 'gate.json')).owner_key ?? f.key, id = randomBytes(16).toString('hex');
  mkdirSync(join(gp, 'grants'), { mode: 0o700, recursive: true });
  const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', key + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
  const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'release-test', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 2, allow_high_risk: true,
    budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 60000, max_per_op: 6000 }, issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600000).toISOString(), issuer_fingerprint: fp });
  writeFileSync(join(gp, 'grants', id + '.grant'), bytes, { mode: 0o600 });
  writeFileSync(join(gp, 'grants', id + '.grant.sig'), sshSign(key, GRANT_V2_NS, bytes), { mode: 0o600 });
  const u = join(gp, 'grant-usage', id + '.jsonl');
  return () => existsSync(u) ? activeUsage(readFileSync(u, 'utf8').trim().split('\n').map((l) => JSON.parse(l))).length : 0;
};
const broken = async (ws, fn) => {
  const l = join(ws, 'mcp-gate', 'memory-ledger.jsonl'), keep = l + '.keep';
  renameSync(l, keep); symlinkSync(keep, l);
  try { return await fn(); } finally { unlinkSync(l); renameSync(keep, l); }
};

for (const side of ['gate', 'http']) test(side + ': budget and grant are charged once per executed call and given back when nothing was sent', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { arg_rules: { [KEY]: rule }, memory: MEM });
  pinBoth('--dir', f.ws);
  const used = grantFor(f);
  const x = side === 'gate' ? await startGate(s.entry) : await startHttp(f);
  const run = async (a, k) => side === 'gate' ? (k ? await x.keyed(a, k) : await x.call(a)).code : await x.propose(a, k ? { idempotency_key: k } : {}).then((r) => r.body.status === 'executed' ? 'OK' : r.body.code);
  try {
    const a = PAY(10);
    assert.equal(await run(a, 'once'), 'OK');
    assert.equal(await run(a, 'once'), 'IDEMPOTENCY_KEY_USED');
    assert.deepEqual(spent(f.ws), [10]);
    assert.equal(await run(PAY(5500)), 'OK');
    assert.equal(used(), 1);

    await broken(f.ws, async () => {
      assert.equal(await run(PAY(20)), 'MCP_MEMORY_LEDGER_FAILED');
      assert.equal(await run(PAY(5500)), 'MCP_MEMORY_LEDGER_FAILED');
    });
    assert.deepEqual(spent(f.ws), [10]);
    assert.equal(used(), 1);
    const rel = journal(f.ws).filter((r) => r.released === true);
    assert.equal(rel.length, 2);
    for (const r of rel) { assert.match(r.outcome, /not_sent/i); assert.equal(journal(f.ws).find((y) => y.seq === r.intent_seq).phase, 'intent'); }
    assert.equal(await run(PAY(5500)), 'OK', 'the released grant use is available again');
    assert.equal(used(), 2);
  } finally { await x.stop(); }
});

for (const side of ['gate', 'http']) test(side + ': a minimized call gives its charge back when nothing was sent', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, {
    arg_rules: { [KEY]: { op_kind: 'file.move', default_action: 'APPROVE', cumulative_budget: { field: 'amount', max_cumulative: 1000, window_s: 3600 }, rules: [{ id: 'any', action: 'APPROVE', risk: 'normal', when: { amount: { gte: 1 } } }] } },
    approval_ux: { minimization: { enabled: true, max_risk: 'normal', max_auto_per_session: 2 } },
    memory: MEM,
  });
  decide(f.ws, 'APPROVE');
  const x = side === 'gate' ? await startGate(s.entry) : await startHttp(f);
  const run = async (a) => side === 'gate' ? (await x.call(a)).code : await x.propose(a).then((r) => r.body.status === 'executed' ? 'OK' : r.body.code);
  try {
    assert.equal(await run(PAY(5)), 'OK');
    await broken(f.ws, async () => { assert.equal(await run(PAY(6)), 'MCP_MEMORY_LEDGER_FAILED'); });
    assert.deepEqual(spent(f.ws), [5]);
    assert.equal(await run(PAY(7)), 'OK', 'the refused call did not use up the session allowance');
    assert.deepEqual(spent(f.ws), [5, 7]);
  } finally { await x.stop(); }
});

test('HTTP keeps charges after the executor ran; IFC denials charge nothing on either entry', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f, { arg_rules: { [KEY]: rule } });
  ok('pin', 'mcp', '--dir', f.ws);
  const ex = join(f.root, 'failing.mjs');
  writeFileSync(ex, 'export async function execute() { throw Object.assign(new Error("nope"), { code: "UPSTREAM_DOWN", unsent: true }); }\n');
  ok('pin', 'http', '--dir', f.ws, '--executor', ex);
  const used = grantFor(f);
  const h = await startHttp(f, ex), m = await startGate(s.entry);
  try {
    assert.equal((await h.propose(PAY(10))).body.code, 'UPSTREAM_DOWN');
    assert.equal((await h.propose(PAY(5500))).body.code, 'UPSTREAM_DOWN');
    assert.deepEqual([spent(f.ws), used()], [[10], 1]);
    assert.match((await m.call({ ...PAY(10), customer_id: 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2' })).code, /^DLP_/);
    assert.equal((await m.call(PAY(10))).code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal((await h.propose(PAY(10))).body.code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.equal((await h.propose(PAY(5500))).body.code, 'IFC_TAINT_EGRESS_BLOCKED');
    assert.deepEqual([spent(f.ws), used()], [[10], 1]);
  } finally { await h.stop(); await m.stop(); }
});
