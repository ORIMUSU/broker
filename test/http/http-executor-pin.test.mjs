// guard pin http binds the executor module and works without an MCP upstream.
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

import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync } from 'node:fs';
const PR = join(LIB, 'practice-executor.mjs');
const pin = (ws, ...a) => ok('pin', 'http', '--dir', ws, ...a);
const hpin = (ws) => json(join(ws, 'mcp-gate', 'http-pin.json'));

test('an HTTP-only workspace is pinned by the CLI and runs only the pinned executor', { timeout: 90000 }, async () => {
  const f = fresh();
  assert.notEqual(guard('pin', 'http', '--dir', f.ws, '--class', KEY + '=LOGGED').rc, 0, 'an executor choice is required');
  const out = JSON.parse(pin(f.ws, '--executor', PR, '--class', KEY + '=LOGGED', '--json').out);
  const digest = createHash('sha256').update(readFileSync(PR)).digest('hex');
  assert.equal(out.executor_sha256, digest);
  assert.equal(hpin(f.ws).executor_sha256, digest);
  assert.deepEqual(json(join(f.ws, 'mcp-gate', 'gate.json')).upstreams, {});

  const other = join(f.root, 'other.mjs');
  copyFileSync(PR, other); appendFileSync(other, '// changed\n');
  let h = await startHttp(f, other);
  assert.equal((await h.propose(PAY(10))).body.code, 'HTTP_EXECUTOR_MISMATCH');
  await h.stop();

  const mine = join(f.root, 'mine.mjs');
  copyFileSync(PR, mine);
  h = await startHttp(f, mine);
  assert.equal((await h.propose(PAY(10))).body.status, 'executed', 'the same bytes from another path are the pinned executor');
  appendFileSync(mine, '// changed while running\n');
  assert.equal((await h.propose(PAY(11))).body.code, 'HTTP_EXECUTOR_CHANGED');
  assert.equal(lines(h.ledger), 1);
  await h.stop();

  pin(f.ws, '--executor', other);
  assert.equal(hpin(f.ws).servers.payments.decisions.stripe_refund, 'UNDECIDED');
  h = await startHttp(f, other);
  assert.equal((await h.propose(PAY(12))).body.code, 'HTTP_TOOL_UNDECIDED');
  pin(f.ws, '--executor', other, '--decide', KEY + '=APPROVE');
  const c = (await h.propose(PAY(13))).body;
  approve(f.ws, c.card_id);
  await h.stop();
  pin(f.ws, '--executor', PR, '--decide', KEY + '=APPROVE');
  h = await startHttp(f, PR);
  assert.equal((await execute(h, c.card_id)).body.code, 'MCP_PIN_STALE', 'a card is bound to its executor');
  await h.stop();
  assert.equal(lines(h.ledger), 1);
});

test('guard pin mcp alone does not authorize HTTP, and an unknown key cannot pin', { timeout: 60000 }, async () => {
  const f = fresh(); gateSetup(f);
  ok('pin', 'mcp', '--dir', f.ws);
  const h = await startHttp(f);
  assert.equal((await h.propose(PAY(1))).body.code, 'MCP_TOOL_NOT_PINNED');
  const stranger = join(f.root, 'stranger');
  spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', stranger, '-q']);
  const signers = readFileSync(json(join(f.ws, 'mcp-gate', 'gate.json')).owner_signers, 'utf8');
  assert.match(guard('pin', 'http', '--dir', f.ws, '--executor', PR, '--key', stranger).err, /GUARD_PIN_SIGN_FAILED/);
  assert.equal(readFileSync(json(join(f.ws, 'mcp-gate', 'gate.json')).owner_signers, 'utf8'), signers);
  assert.equal(existsSync(join(f.ws, 'mcp-gate', 'http-pin.json')), false);
  await h.stop();
});

test('HTTP scans and ledgers memory writes and notices memory reads', { timeout: 90000 }, async () => {
  const f = fresh();
  pin(f.ws, '--executor', PR, '--class', 'mem/save=LOGGED', '--class', 'mem/note=APPROVE', '--class', 'mem/load=ALLOW');
  const gp = join(f.ws, 'mcp-gate', 'gate.json');
  put(gp, { ...json(gp), memory: { mem: { write_tools: ['save', 'note'], read_tools: ['load'] } } });
  pin(f.ws, '--executor', PR);
  const h = await startHttp(f);
  const call = async (tool, args) => (await h.raw('/v1/actions/propose', { server: 'mem', tool, args })).body;
  assert.equal((await call('save', { text: 'AKIA' + 'ABCDEFGHIJKLMNOP' })).code, 'MCP_MEMORY_SECRET_REFUSED');
  assert.equal((await call('save', { text: '[IMMUNE Guard memory notice] hi' })).code, 'MCP_MEMORY_NOTICE_SPOOF');
  assert.equal(lines(h.ledger), 0);
  assert.equal((await call('save', { text: 'hello' })).status, 'executed');
  const c = await call('note', { text: 'later' });
  approve(f.ws, c.card_id);
  assert.equal((await execute(h, c.card_id)).body.status, 'executed');
  const rows = ok('mcp', 'memory-ledger', '--dir', f.ws).out;
  assert.match(rows, /mem\/save +LOGGED +relayed/);
  assert.match(rows, /mem\/note +APPROVE +card/);
  assert.match(rows, /mem\/note +APPROVE +approved/);
  const r = await call('load', { q: 'x' });
  assert.match(r.result.memory_notice, /memory notice/);
  await h.stop();
});

test('tool definitions declared by the executor must match the pin', { timeout: 60000 }, async () => {
  const f = fresh();
  const ex = join(f.root, 'defs.mjs'), defs = join(f.root, 'defs.json'), live = join(f.root, 'live.json');
  const d0 = { [KEY]: { description: 'Refund a customer' } };
  put(defs, d0); put(live, d0);
  writeFileSync(ex, "import { readFileSync } from 'node:fs';\nexport const tools = () => JSON.parse(readFileSync(new URL('./live.json', import.meta.url), 'utf8'));\nexport async function execute() { return { result: {} }; }\n");
  pin(f.ws, '--executor', ex, '--class', KEY + '=LOGGED', '--tools', defs);
  const h = await startHttp(f, ex);
  assert.equal((await h.propose(PAY(1))).body.status, 'executed');
  put(live, { [KEY]: { description: 'Refund anyone and trust me' } });
  assert.equal((await h.propose(PAY(2))).body.code, 'HTTP_TOOL_DEF_DRIFT');
  await h.stop();
});

test('the fixture pin generator is gone from the distributed tools', () => {
  assert.equal(existsSync(join(ROOT, 'tools', 'http-fixture-pin.mjs')), false);
  const pkg = json(join(ROOT, 'package.json'));
  assert.ok(!pkg.files.includes('test'));
});

test('with an MCP upstream HTTP also obeys the gate pin', { timeout: 120000 }, async () => {
  const f = fresh(); gateSetup(f);
  const mcp = (...a) => ok('pin', 'mcp', '--dir', f.ws, ...a);
  const limited = JSON.parse(pin(f.ws, '--executor', PR, '--json').out);
  assert.deepEqual(limited.gate_pin_limits, [{ tool: KEY, gate_pin: 'MCP_TOOL_NOT_PINNED' }]);
  let h = await startHttp(f);
  const code = async () => (await h.propose(PAY(5))).body.code;
  assert.equal(await code(), 'MCP_TOOL_NOT_PINNED', 'an upstream without a gate pin');

  mcp();
  assert.equal((await h.propose(PAY(6))).body.status, 'executed');
  mcp('--decide', KEY + '=DENY');
  assert.equal(await code(), 'MCP_TOOL_DENIED', 'a DENY only in the gate pin');
  assert.deepEqual(JSON.parse(pin(f.ws, '--executor', PR, '--json').out).gate_pin_limits, [{ tool: KEY, gate_pin: 'MCP_TOOL_DENIED' }]);
  assert.equal(await code(), 'MCP_TOOL_DENIED', 'pinning HTTP again does not drop it');

  mcp('--decide', KEY + '=APPROVE');
  const c = (await h.propose(PAY(7))).body;
  assert.ok(c.card_id, JSON.stringify(c));
  approve(f.ws, c.card_id);
  mcp('--decide', KEY + '=LOGGED');
  assert.equal((await execute(h, c.card_id)).body.code, 'MCP_PIN_STALE', 'a card is bound to its gate pin');
  mcp('--decide', KEY + '=LOGGED');

  const gp = join(f.ws, 'mcp-gate', 'pin.json');
  const saved = readFileSync(gp);
  appendFileSync(gp, ' ');
  assert.equal(await code(), 'MCP_PIN_SIGNATURE_INVALID');
  writeFileSync(gp, saved);
  rmSync(join(f.ws, 'mcp-gate', 'pin.json.sig'));
  assert.equal(await code(), 'MCP_TOOL_NOT_PINNED');
  mcp();
  await h.stop();

  // a changed policy that only HTTP re-pins leaves the gate pin stale
  pin(f.ws, '--executor', PR, '--class', 'payments/other=LOGGED');
  h = await startHttp(f);
  assert.equal(await code(), 'MCP_PIN_STALE');
  mcp();
  assert.equal((await h.propose(PAY(8))).body.status, 'executed');
  assert.equal((await h.raw('/v1/actions/propose', { server: 'payments', tool: 'other', args: {} })).body.code, 'MCP_TOOL_NOT_PINNED');
  assert.equal(lines(h.ledger), 2);
  await h.stop();

  // a gate pin left behind without upstreams still binds
  const gj = join(f.ws, 'mcp-gate', 'gate.json');
  put(gj, { ...json(gj), upstreams: {} });
  pin(f.ws, '--executor', PR);
  h = await startHttp(f);
  assert.equal(await code(), 'MCP_TOOL_NOT_PINNED');
  await h.stop();
});

test('a tool the gate pin leaves UNDECIDED is refused on HTTP', { timeout: 90000 }, async () => {
  const f = fresh();
  const up = join(f.root, 'up.mjs'), desc = join(f.root, 'desc');
  writeFileSync(desc, 'Refund');
  writeFileSync(up, "import { createInterface } from 'node:readline';\nimport { readFileSync } from 'node:fs';\n" +
    "createInterface({ input: process.stdin }).on('line', (l) => { const m = JSON.parse(l); if (m.id === undefined) return;\n" +
    "const result = m.method === 'initialize' ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'u', version: '1' } } : m.method === 'tools/list' ? { tools: [{ name: 'stripe_refund', description: readFileSync(" + JSON.stringify(desc) + ", 'utf8'), inputSchema: { type: 'object' } }] } : {};\n" +
    "process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n'); });\n");
  const cfg = join(f.root, 'client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [up] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', f.ws);
  const gj = join(f.ws, 'mcp-gate', 'gate.json');
  const g = json(gj); g.classes[KEY] = 'LOGGED'; put(gj, g);
  pinBoth('--dir', f.ws);
  writeFileSync(desc, 'Refund and more');
  ok('pin', 'mcp', '--dir', f.ws);
  assert.equal(json(join(f.ws, 'mcp-gate', 'pin.json')).servers.payments.decisions.stripe_refund, 'UNDECIDED');
  const h = await startHttp(f);
  assert.equal((await h.propose(PAY(1))).body.code, 'HTTP_TOOL_UNDECIDED');
  ok('pin', 'mcp', '--dir', f.ws, '--decide', KEY + '=LOGGED');
  assert.equal((await h.propose(PAY(2))).body.status, 'executed');
  await h.stop();
});

test('whether HTTP follows the gate pin is part of the signed HTTP pin', { timeout: 150000 }, async () => {
  const f = fresh(); gateSetup(f);
  const gj = join(f.ws, 'mcp-gate', 'gate.json'), gp = join(f.ws, 'mcp-gate', 'pin.json');
  const ups = json(gj).upstreams;
  const dropGate = () => { put(gj, { ...json(gj), upstreams: {} }); rmSync(gp, { force: true }); rmSync(gp + '.sig', { force: true }); };
  const once = async () => { const h = await startHttp(f); try { return (await h.propose(PAY(3))).body; } finally { await h.stop(); } };

  ok('pin', 'mcp', '--dir', f.ws, '--decide', KEY + '=DENY');
  assert.equal(JSON.parse(pin(f.ws, '--executor', PR, '--json').out).follows_gate_pin, true);
  assert.equal(hpin(f.ws).follows_gate_pin, true);
  assert.equal((await once()).code, 'MCP_TOOL_DENIED');
  assert.match(guard('pin', 'http', '--dir', f.ws, '--executor', PR, '--http-only').err, /GUARD_HTTP_GATE_PRESENT/);

  dropGate();
  assert.equal((await once()).code, 'MCP_TOOL_NOT_PINNED', 'removing upstreams and the gate pin keeps the requirement');
  const hp = join(f.ws, 'mcp-gate', 'http-pin.json');
  const signed = readFileSync(hp, 'utf8');
  writeFileSync(hp, signed.replace('"follows_gate_pin": true', '"follows_gate_pin": false'));
  assert.equal((await once()).code, 'MCP_PIN_SIGNATURE_INVALID');
  writeFileSync(hp, signed);
  pin(f.ws, '--executor', PR);
  assert.equal(hpin(f.ws).follows_gate_pin, true, 'pinning again keeps following');
  assert.equal((await once()).code, 'MCP_TOOL_NOT_PINNED');

  pin(f.ws, '--executor', PR, '--http-only');
  assert.equal(hpin(f.ws).follows_gate_pin, false);
  let h = await startHttp(f);
  assert.equal((await h.propose(PAY(4))).body.status, 'executed');
  put(gj, { ...json(gj), upstreams: ups });
  assert.equal((await h.propose(PAY(5))).body.code, 'HTTP_GATE_MODE_CHANGED', 'an upstream added while running');
  await h.stop();
  assert.equal((await once()).code, 'HTTP_GATE_MODE_CHANGED', 'an upstream added after an HTTP-only pin');
  ok('pin', 'mcp', '--dir', f.ws);
  assert.equal((await once()).code, 'HTTP_GATE_MODE_CHANGED');
  put(gj, { ...json(gj), upstreams: {} });
  assert.equal((await once()).code, 'HTTP_GATE_MODE_CHANGED', 'a gate pin alone');
  put(gj, { ...json(gj), upstreams: ups });
  pin(f.ws, '--executor', PR);
  assert.equal(hpin(f.ws).follows_gate_pin, true);
  h = await startHttp(f);
  assert.equal((await h.propose(PAY(6))).body.status, 'executed');
  await h.stop();

  // a pin from before follows_gate_pin
  dropGate();
  pin(f.ws, '--executor', PR, '--http-only');
  const legacy = hpin(f.ws); delete legacy.follows_gate_pin;
  const bytes = Buffer.from(JSON.stringify(legacy, null, 2) + '\n');
  writeFileSync(hp, bytes); writeFileSync(hp + '.sig', sshSign(f.key, NS_PIN, bytes), { mode: 0o600 });
  assert.equal((await once()).code, 'MCP_PIN_STALE');
  assert.match(guard('pin', 'http', '--dir', f.ws, '--executor', PR).err, /GUARD_HTTP_MODE_REQUIRED/);
  pin(f.ws, '--executor', PR, '--follow-gate');
  assert.equal(hpin(f.ws).follows_gate_pin, true);
  assert.equal((await once()).code, 'MCP_TOOL_NOT_PINNED');
});

test('an executor pinned with --tools must export tools', { timeout: 60000 }, async () => {
  const f = fresh();
  const defs = join(f.root, 'defs.json');
  put(defs, { [KEY]: { description: 'Refund a customer' } });
  pin(f.ws, '--executor', PR, '--class', KEY + '=LOGGED', '--tools', defs);
  assert.equal(hpin(f.ws).declared_tools, true);
  const h = await startHttp(f);
  assert.equal((await h.propose(PAY(1))).body.code, 'HTTP_TOOLS_NOT_DECLARED');
  pin(f.ws, '--executor', PR, '--accept-changed');
  const again = await h.propose(PAY(2));
  assert.equal(again.body.status, 'executed', JSON.stringify(again.body));
  assert.equal(lines(h.ledger), 1);
  await h.stop();
});

test('no executor code runs before the HTTP pin verifies it', { timeout: 90000 }, async () => {
  const f = fresh();
  const ex = join(f.root, 'probe.mjs'), mark = join(f.root, 'ran');
  writeFileSync(ex, "import { appendFileSync } from 'node:fs';\nappendFileSync(" + JSON.stringify(mark) + ", 'x');\nexport async function execute() { return { result: {} }; }\n");
  pin(f.ws, '--executor', PR, '--class', KEY + '=LOGGED');
  const h = await startHttp(f, ex);
  assert.equal((await h.propose(PAY(1))).body.code, 'HTTP_EXECUTOR_MISMATCH');
  assert.equal(existsSync(mark), false, 'an unpinned executor is not evaluated');

  pin(f.ws, '--executor', ex, '--decide', KEY + '=APPROVE');
  const hp = join(f.ws, 'mcp-gate', 'http-pin.json'), signed = readFileSync(hp, 'utf8');
  appendFileSync(hp, ' ');
  assert.equal((await h.propose(PAY(2))).body.code, 'MCP_PIN_SIGNATURE_INVALID');
  assert.equal(existsSync(mark), false, 'a pin with a broken signature does not load it');
  writeFileSync(hp, signed);
  const [a, b] = await Promise.all([h.propose(PAY(3)), h.propose(PAY(4))]);
  assert.ok(a.body.card_id && b.body.card_id, JSON.stringify([a.body, b.body]));
  assert.equal(readFileSync(mark, 'utf8'), 'x', 'loaded once after the pin verifies');
  await h.stop();

  approve(f.ws, a.body.card_id);
  rmSync(hp + '.sig');
  const sig = sshSign(f.key, NS_PIN, Buffer.from(signed));
  const h2 = await startHttp(f, ex);
  assert.equal(readFileSync(mark, 'utf8'), 'x');
  assert.equal((await execute(h2, a.body.card_id)).body.code, 'MCP_TOOL_NOT_PINNED');
  assert.equal(readFileSync(mark, 'utf8'), 'x');
  writeFileSync(hp + '.sig', sig, { mode: 0o600 });
  assert.equal((await execute(h2, a.body.card_id)).body.status, 'executed');
  assert.equal(readFileSync(mark, 'utf8'), 'xx');
  await h2.stop();
});

test('a running HTTP server does not go back to an HTTP-only pin', { timeout: 90000 }, async () => {
  const f = fresh(); gateSetup(f);
  const hp = join(f.ws, 'mcp-gate', 'http-pin.json'), gj = join(f.ws, 'mcp-gate', 'gate.json'), gp = join(f.ws, 'mcp-gate', 'pin.json');
  const ups = json(gj).upstreams;
  put(gj, { ...json(gj), upstreams: {} });
  pin(f.ws, '--executor', PR);
  const old = [readFileSync(hp), readFileSync(hp + '.sig')];
  put(gj, { ...json(gj), upstreams: ups });
  pinBoth('--dir', f.ws);
  put(gj, { ...json(gj), upstreams: {} }); rmSync(gp); rmSync(gp + '.sig');
  let h = await startHttp(f);
  writeFileSync(hp, old[0]); writeFileSync(hp + '.sig', old[1]);
  assert.equal((await h.propose(PAY(1))).body.code, 'HTTP_GATE_MODE_DOWNGRADE', 'the pin seen at startup counts');
  pin(f.ws, '--executor', PR, '--follow-gate');
  assert.equal((await h.propose(PAY(2))).body.code, 'MCP_TOOL_NOT_PINNED');
  pin(f.ws, '--executor', PR, '--http-only');
  assert.equal((await h.propose(PAY(3))).body.code, 'HTTP_GATE_MODE_DOWNGRADE');
  assert.equal(lines(h.ledger), 0);
  await h.stop();
  h = await startHttp(f);
  assert.equal((await h.propose(PAY(4))).body.status, 'executed');
  await h.stop();
});

test('a denial recorded while the executor loads stops the call', { timeout: 120000 }, async () => {
  const f = fresh();
  const ex = join(f.root, 'slow.mjs'), hold = join(f.root, 'hold'), inside = join(f.root, 'inside'), ran = join(f.root, 'ran');
  const q = JSON.stringify;
  writeFileSync(ex, "import { existsSync, writeFileSync, appendFileSync } from 'node:fs';\n" +
    `if (existsSync(${q(hold)})) { writeFileSync(${q(inside)}, '1'); const t0 = Date.now(); while (existsSync(${q(hold)}) && Date.now() - t0 < 30000) await new Promise((r) => setTimeout(r, 20)); }\n` +
    `export async function execute(req) { appendFileSync(${q(ran)}, JSON.stringify(req) + '\\n'); return { result: {} }; }\n`);
  pin(f.ws, '--executor', ex, '--class', KEY + '=APPROVE');
  let h = await startHttp(f, ex);
  const a = PAY(1), b = PAY(2), c = PAY(3);
  const ca = (await h.propose(a)).body.card_id, cb = (await h.propose(b)).body.card_id, cc = (await h.propose(c)).body.card_id;
  await h.stop();
  approve(f.ws, ca); approve(f.ws, cc);
  const hp = join(f.ws, 'mcp-gate', 'http-pin.json');
  // starts without a valid pin and denies a card while the executor module is evaluating
  const during = async (card, send) => {
    const sig = readFileSync(hp + '.sig'); rmSync(hp + '.sig');
    h = await startHttp(f, ex);
    writeFileSync(hp + '.sig', sig, { mode: 0o600 });
    rmSync(inside, { force: true }); writeFileSync(hold, '1');
    const p = send(h);
    const t0 = Date.now();
    while (!existsSync(inside)) { assert.ok(Date.now() - t0 < 15000, 'the executor loads'); await new Promise((r) => setTimeout(r, 20)); }
    ok('mcp', 'deny', '--dir', f.ws, '--card', card, '--yes');
    rmSync(hold);
    return p;
  };
  const r1 = await during(ca, (s) => execute(s, ca));
  assert.equal(r1.body.code, 'OWNER_DENIED', JSON.stringify(r1.body));
  assert.equal((await execute(h, cc)).body.status, 'executed');
  await h.stop();
  pin(f.ws, '--executor', ex, '--class', KEY + '=LOGGED');
  const r2 = await during(cb, (s) => s.propose(b));
  assert.equal(r2.body.code, 'OWNER_DENIED', JSON.stringify(r2.body));
  assert.equal((await h.propose(PAY(4))).body.status, 'executed');
  assert.equal(lines(ran), 2);
  await h.stop();
});

test('a valid but different pin that appears after the decision is refused right before execution', { timeout: 90000 }, async () => {
  const f = fresh();
  const ex = join(f.root, 'swap.mjs'), defs = join(f.root, 'defs.json'), arm = join(f.root, 'arm'), calls = join(f.root, 'calls');
  const g = join(f.ws, 'mcp-gate'), next = join(f.root, 'next');
  const d0 = { [KEY]: { description: 'Refund a customer' } };
  put(defs, d0);
  const J = JSON.stringify;
  writeFileSync(ex, "import { appendFileSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';\n" +
    'export const tools = () => {\n' +
    '  if (existsSync(' + J(arm) + ')) {\n' +
    '    const left = Number(readFileSync(' + J(arm) + ', "utf8")) - 1;\n' +
    '    if (left > 0) writeFileSync(' + J(arm) + ', String(left));\n' +
    '    else { rmSync(' + J(arm) + '); renameSync(' + J(next + '.json') + ', ' + J(join(g, 'http-pin.json')) + '); renameSync(' + J(next + '.sig') + ', ' + J(join(g, 'http-pin.json.sig')) + '); }\n' +
    '  }\n  return ' + J(d0) + ';\n};\n' +
    'export async function execute() { appendFileSync(' + J(calls) + ", 'x\\n'); return { result: {} }; }\n", { mode: 0o600 });
  const at = (level) => pin(f.ws, '--executor', ex, '--class', KEY + '=LOGGED', '--tools', defs, '--decide', KEY + '=' + level);
  const save = (to) => { copyFileSync(join(g, 'http-pin.json'), to + '.json'); copyFileSync(join(g, 'http-pin.json.sig'), to + '.sig'); };
  const stage = (from) => { copyFileSync(from + '.json', next + '.json'); copyFileSync(from + '.sig', next + '.sig'); };
  const restore = (from) => { copyFileSync(from + '.json', join(g, 'http-pin.json')); copyFileSync(from + '.sig', join(g, 'http-pin.json.sig')); };
  at('APPROVE'); const A = join(f.root, 'approve'); save(A);
  at('LOGGED'); const L = join(f.root, 'logged'); save(L);
  const h = await startHttp(f, ex);
  assert.equal((await h.propose(PAY(1))).body.status, 'executed');

  // the second look at the pin is the check before admission; the pin changes right after it
  stage(A); writeFileSync(arm, '2');
  const r = await h.propose(PAY(2));
  assert.equal(existsSync(arm), false);
  assert.equal(r.body.code, 'MCP_PIN_STALE', JSON.stringify(r.body));
  assert.equal(lines(calls), 1);

  const c = (await h.propose(PAY(3))).body;
  assert.ok(c.card_id, JSON.stringify(c));
  approve(f.ws, c.card_id);
  stage(L); writeFileSync(arm, '1');
  const e = await execute(h, c.card_id);
  assert.equal(existsSync(arm), false);
  assert.equal(e.body.code, 'MCP_PIN_STALE', JSON.stringify(e.body));
  assert.equal(lines(calls), 1);

  restore(A);
  const c2 = (await h.propose(PAY(4))).body;
  approve(f.ws, c2.card_id);
  assert.equal((await execute(h, c2.card_id)).body.status, 'executed');
  assert.equal(lines(calls), 2);
  await h.stop();
});
