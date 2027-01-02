// The gate and HTTP HMAC journal: durable intent before execution, locking, fail-closed writes and CLI verification.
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
const BASE = sockDir('hj-', 30);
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
const jfile = (ws) => join(ws, 'mcp-gate', 'hmac-journal.jsonl');
const jkey = (ws) => join(ws, 'mcp-gate', 'journal.hmac.key');
async function broken(ws, fn) {
  const saved = readFileSync(jkey(ws), 'utf8');
  writeFileSync(jkey(ws), 'broken\n');
  try { return await fn(); } finally { writeFileSync(jkey(ws), saved); }
}
const pairs = (rows) => {
  const intents = rows.filter((r) => r.phase === 'intent');
  for (const i of intents) assert.equal(rows.filter((r) => r.intent_seq === i.seq && r.seq > i.seq).length, 1, 'one outcome for intent ' + i.seq);
  return intents;
};

test('the MCP gate journals an intent before each execution and stops when it cannot journal', { timeout: 90000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  let m = await startGate(s.entry);
  try {
    assert.equal((await m.call(PAY(100))).code, 'OK');
    const rows = journal(f.ws);
    assert.deepEqual(rows.map((r) => [r.decision, r.outcome]), [['LOGGED', 'INTENT'], ['LOGGED', 'DONE']]);
    assert.equal(pairs(rows).length, 1);
    const r = await broken(f.ws, () => m.call(PAY(101)));
    assert.equal(r.code, 'MCP_HMAC_JOURNAL_FAILED', JSON.stringify(r));
    assert.equal(lines(s.ledger), 1);

    chmodSync(jfile(f.ws), 0o644);
    assert.equal((await m.call(PAY(102))).code, 'MCP_HMAC_JOURNAL_FAILED');
    chmodSync(jfile(f.ws), 0o600);
    assert.equal(lines(s.ledger), 1);
    await m.stop();

    decide(f.ws, 'APPROVE');
    m = await startGate(s.entry);
    const noCard = await broken(f.ws, () => m.call(PAY(103)));
    assert.equal(noCard.code, 'MCP_HMAC_JOURNAL_FAILED');
    const args = PAY(104);
    const c = await m.call(args);
    assert.equal(c.code, 'MCP_APPROVAL_REQUIRED');
    approve(f.ws, c.card_id);
    assert.equal((await broken(f.ws, () => m.call(args))).code, 'MCP_HMAC_JOURNAL_FAILED');
    assert.equal((await m.call(args)).code, 'OK', 'the card was not spent');
    const last = journal(f.ws).at(-1);
    assert.deepEqual([last.decision, last.outcome, last.card_id], ['APPROVED', 'DONE', c.card_id]);
    assert.equal(pairs(journal(f.ws)).length, 2);
    assert.equal(lines(s.ledger), 2);
  } finally { await m.stop(); }
});

test('the HTTP surface journals an intent before each execution and stops when it cannot journal', { timeout: 90000 }, async () => {
  const f = fresh();
  gateSetup(f);
  pinBoth('--dir', f.ws);
  const h = await startHttp(f);
  try {
    assert.equal((await h.propose(PAY(100))).body.status, 'executed');
    assert.deepEqual(journal(f.ws).map((r) => [r.decision, r.outcome]), [['LOGGED', 'intent'], ['LOGGED', 'executed']]);
    const r = await broken(f.ws, () => h.propose(PAY(101)));
    assert.deepEqual([r.status, r.body.code], [503, 'MCP_HMAC_JOURNAL_FAILED'], JSON.stringify(r.body));
    assert.equal(lines(h.ledger), 1);

    decide(f.ws, 'APPROVE');
    const c = (await h.propose(PAY(102))).body;
    approve(f.ws, c.card_id);
    const e1 = await broken(f.ws, () => execute(h, c.card_id));
    assert.deepEqual([e1.status, e1.body.code], [503, 'MCP_HMAC_JOURNAL_FAILED']);
    assert.equal((await execute(h, c.card_id)).body.status, 'executed', 'the card was not spent');
    assert.equal(pairs(journal(f.ws)).length, 2);
    assert.equal(lines(h.ledger), 2);
  } finally { await h.stop(); }

  decide(f.ws, 'LOGGED');
  // the journal becomes unwritable while the action runs: the intent is already on disk and the answer says so
  const ex = join(f.root, 'breaker.mjs');
  writeFileSync(ex, 'import { readFileSync, writeFileSync } from "node:fs";\n' +
    'export async function execute() { const last = JSON.parse(readFileSync(' + JSON.stringify(jfile(f.ws)) + ', "utf8").trim().split("\\n").at(-1));' +
    ' writeFileSync(' + JSON.stringify(join(f.root, 'seen')) + ', String(last.phase)); writeFileSync(' + JSON.stringify(jkey(f.ws)) + ', "broken"); return { result: {} }; }\n');
  const saved = readFileSync(jkey(f.ws), 'utf8');
  ok('pin', 'http', '--dir', f.ws, '--executor', ex, '--accept-changed');
  const b = await startHttp(f, ex);
  try {
    const r = await b.propose(PAY(105));
    assert.equal(readFileSync(join(f.root, 'seen'), 'utf8'), 'intent');
    assert.deepEqual([r.status, r.body.code, r.body.do_not_retry], [500, 'MCP_HMAC_JOURNAL_OUTCOME_UNRECORDED', true], JSON.stringify(r.body));
  } finally { writeFileSync(jkey(f.ws), saved); await b.stop(); }
});

test('concurrent writers keep one chain and the CLI verifies it', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const h1 = await startHttp(f), h2 = await startHttp(f), m = await startGate(s.entry);
  try {
    const work = [];
    for (let i = 0; i < 12; i++) work.push((i % 2 ? h1 : h2).propose(PAY(100 + i)).then((r) => assert.equal(r.body.status, 'executed', JSON.stringify(r.body))));
    work.push(m.call(PAY(99)).then((r) => assert.equal(r.code, 'OK', JSON.stringify(r))));
    await Promise.all(work);
  } finally { await Promise.all([h1.stop(), h2.stop(), m.stop()]); }
  assert.equal(pairs(journal(f.ws)).length, 13);

  const v = JSON.parse(ok('journal', 'gate', '--dir', f.ws, '--json').out);
  assert.deepEqual([v.chain.ok, v.chain.count, v.unfinished.length], [true, 26, 0]);
  const doc = JSON.parse(guard('doctor', '--dir', f.ws, '--json').out).checks.find((c) => c.name === 'gate journal');
  assert.equal(doc?.st, 'PASS');

  const good = readFileSync(jfile(f.ws), 'utf8');
  const hit = journal(f.ws).find((r) => r.outcome === 'executed').seq;
  writeFileSync(jfile(f.ws), good.replace('"outcome":"executed"', '"outcome":"tampered"'));
  const bad = guard('journal', 'gate', '--dir', f.ws, '--json');
  assert.equal(bad.rc, 1);
  assert.equal(JSON.parse(bad.out).chain.bad_seq, hit);
  const d2 = JSON.parse(guard('doctor', '--dir', f.ws, '--json').out);
  assert.equal(d2.ok, false);
  assert.equal(d2.checks.find((c) => c.name === 'gate journal')?.st, 'FAIL');
  writeFileSync(jfile(f.ws), good.slice(0, -1));
  assert.equal(guard('journal', 'gate', '--dir', f.ws).rc, 1, 'a torn last line');
  writeFileSync(jfile(f.ws), good);
  rmSync(jkey(f.ws));
  assert.equal(guard('journal', 'gate', '--dir', f.ws).rc, 1, 'a journal without its key');
});
test('tampering early in the journal or cutting it short stops the gate and HTTP', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws);
  const m = await startGate(s.entry), h = await startHttp(f);
  try {
    assert.equal((await m.call(PAY(1))).code, 'OK');
    assert.equal((await h.propose(PAY(2))).body.status, 'executed');
    assert.equal((await m.call(PAY(7))).code, 'OK');
    assert.equal((await h.propose(PAY(8))).body.status, 'executed');
    // each process notices only the loss of entries it has seen itself
    assert.equal((await m.call(PAY(9))).code, 'OK');
    const good = readFileSync(jfile(f.ws), 'utf8');
    const cut = good.split('\n').slice(0, 2).join('\n') + '\n';
    const edited = good.replace('"outcome":"INTENT"', '"outcome":"OTHER"');
    assert.notEqual(edited, good);
    for (const bad of [edited, cut, '']) {
      writeFileSync(jfile(f.ws), bad);
      assert.equal((await m.call(PAY(3))).code, 'MCP_HMAC_JOURNAL_FAILED');
      const r = await h.propose(PAY(4));
      assert.deepEqual([r.status, r.body.code], [503, 'MCP_HMAC_JOURNAL_FAILED'], JSON.stringify(r.body));
      assert.equal(readFileSync(jfile(f.ws), 'utf8'), bad, 'nothing was appended to it');
      writeFileSync(jfile(f.ws), good);
    }
    rmSync(jfile(f.ws));
    assert.equal((await h.propose(PAY(5))).body.code, 'MCP_HMAC_JOURNAL_FAILED');
    writeFileSync(jfile(f.ws), good, { mode: 0o600 });
    assert.equal((await h.propose(PAY(6))).body.status, 'executed', 'the restored chain is accepted');
    assert.equal(lines(s.ledger) + lines(h.ledger), 6);
  } finally { await m.stop(); await h.stop(); }

  const good = readFileSync(jfile(f.ws), 'utf8');
  writeFileSync(jfile(f.ws), good.replace('"outcome":"INTENT"', '"outcome":"OTHER"'));
  const g = spawnSync(s.entry.command, s.entry.args, { encoding: 'utf8', env: ENV, input: '', timeout: 20000 });
  assert.notEqual(g.status, 0);
  assert.match(g.stderr, /MCP_HMAC_JOURNAL_CORRUPT/);
  const x = spawnSync(process.execPath, [BIN, 'http-serve', '--dir', f.ws, '--token-file', join(f.root, 'tx'), '--executor', join(LIB, 'practice-executor.mjs')],
    { encoding: 'utf8', env: { ...ENV, ORIMUSU_PRACTICE_LEDGER: join(f.root, 'l2') }, timeout: 20000 });
  assert.notEqual(x.status, 0);
  assert.match(x.stderr, /MCP_HMAC_JOURNAL_CORRUPT/);
});
import { appendGateHmacJournal, checkGateHmacJournal, gateJournalSegmentsDir, verifyGateHmacJournal } from '../../src/mcp/gate-hmac-journal.mjs';
import { gatePaths } from '../../src/mcp/generic-gate.mjs';
import { readdirSync, linkSync, renameSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const big = (i, more = {}) => ({ server: 'payments', tool: 'stripe_refund', decision: 'LOGGED', outcome: 'DONE', filler: String(i) + 'x'.repeat(100 * 1024), ...more });
const segs = (P) => existsSync(gateJournalSegmentsDir(P.hmacJournal)) ? readdirSync(gateJournalSegmentsDir(P.hmacJournal)).map((n) => join(gateJournalSegmentsDir(P.hmacJournal), n)) : [];
/** runs code with another process's view of the journal */
function other(P, code) {
  const url = pathToFileURL(join(ROOT, 'src', 'mcp', 'gate-hmac-journal.mjs')).href;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', 'const J = await import(' + JSON.stringify(url) + '); const P = ' + JSON.stringify({ hmacJournal: P.hmacJournal, hmacKey: P.hmacKey }) + ';' +
    'try { ' + code + '; console.log("ok"); } catch (e) { console.log(e.code || e.message); }'], { encoding: 'utf8', env: ENV });
  return r.stdout.trim();
}

test('a long journal is split into chained segments that startup and the CLI verify', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  pinBoth('--dir', f.ws, '--decide', KEY + '=LOGGED');
  const P = gatePaths(f.ws);
  const intent = appendGateHmacJournal(P, big(0, { phase: 'intent', outcome: 'intent' }));
  for (let i = 1; i < 12; i++) appendGateHmacJournal(P, big(i));
  const list = segs(P);
  assert.ok(list.length >= 3, String(list.length));
  const rows = verifyGateHmacJournal(P.hmacJournal, P.hmacKey).rows;
  assert.deepEqual(rows.map((r) => r.seq), Array.from({ length: 12 }, (_, i) => i + 1));
  assert.deepEqual(rows.filter((r) => r.segment_link).map((r) => r.segment_link.index), list.map((_, i) => i + 1));
  assert.ok(statSync(P.hmacJournal).size < 512 * 1024);
  let v = JSON.parse(ok('journal', 'gate', '--dir', f.ws, '--json').out);
  assert.deepEqual([v.chain.count, v.chain.sealed_segments, v.unfinished.map((u) => u.seq)], [12, list.length, [intent.seq]]);
  assert.deepEqual(v.chain.head, { seq: 12, mac: rows.at(-1).mac });

  const h = await startHttp(f), m = await startGate(s.entry);
  try {
    assert.equal((await h.propose(PAY(1))).body.status, 'executed');
    // this process rotates while both run: they pick up the new active segment
    const n0 = segs(P).length;
    for (let i = 0; i < 4; i++) appendGateHmacJournal(P, big(20 + i));
    assert.ok(segs(P).length > n0);
    assert.equal((await m.call(PAY(2))).code, 'OK');
    assert.equal((await h.propose(PAY(3))).body.status, 'executed');
    const good = readFileSync(P.hmacJournal, 'utf8');
    writeFileSync(P.hmacJournal, good.replace('xxxx', 'yyyy'));
    assert.equal((await h.propose(PAY(4))).body.code, 'MCP_HMAC_JOURNAL_FAILED', 'the active segment is checked on every call');
    writeFileSync(P.hmacJournal, good.split('\n')[0] + '\n');
    assert.equal((await m.call(PAY(5))).code, 'MCP_HMAC_JOURNAL_FAILED');
    writeFileSync(P.hmacJournal, good);
    assert.equal((await m.call(PAY(6))).code, 'OK');
    const first = segs(P)[0], orig = readFileSync(first);
    writeFileSync(first, Buffer.from(orig.toString().replace('xxxx', 'zzzz')));
    assert.equal((await h.propose(PAY(7))).body.code, 'MCP_HMAC_JOURNAL_FAILED', 'a sealed segment changed while running');
    assert.equal((await m.call(PAY(8))).code, 'MCP_HMAC_JOURNAL_FAILED');
    writeFileSync(first, orig);
    assert.equal((await h.propose(PAY(9))).body.status, 'executed', 'restored bytes are accepted');
  } finally { await h.stop(); await m.stop(); }
  v = JSON.parse(ok('journal', 'gate', '--dir', f.ws, '--json').out);
  assert.equal(v.chain.ok, true);
  const total = v.chain.count;
  assert.ok(total > 16);

  const all = segs(P);
  const saved = all.map((p) => readFileSync(p));
  const restore = () => all.forEach((p, i) => { rmSync(p, { force: true }); writeFileSync(p, saved[i], { mode: 0o600 }); });
  const tamper = [
    () => writeFileSync(all[0], Buffer.concat([saved[0], Buffer.from('\n')])),
    () => { const b = Buffer.from(saved[1]); b[b.indexOf('xxxx')] = 0x7a; writeFileSync(all[1], b); },
    () => rmSync(all[1]),
    () => rmSync(all.at(-1)),
    () => { writeFileSync(all[0], saved[1]); writeFileSync(all[1], saved[0]); },
  ];
  for (const t of tamper) {
    t();
    assert.equal(guard('journal', 'gate', '--dir', f.ws).rc, 1);
    assert.throws(() => checkGateHmacJournal(P, { full: true }), { code: 'MCP_HMAC_JOURNAL_CORRUPT' });
    restore();
  }
  rmSync(all[0]);
  const g = spawnSync(s.entry.command, s.entry.args, { encoding: 'utf8', env: ENV, input: '', timeout: 20000 });
  assert.notEqual(g.status, 0);
  assert.match(g.stderr, /MCP_HMAC_JOURNAL_CORRUPT/);
  restore();
  ok('journal', 'gate', '--dir', f.ws);
});

test('an interrupted rotation recovers, writers share one chain across segments and a pinned head is checked', { timeout: 120000 }, async () => {
  const root = join(BASE, 'seg'); mkdirSync(root, { mode: 0o700 });
  const P = { hmacJournal: join(root, 'hmac-journal.jsonl'), hmacKey: join(root, 'journal.hmac.key') };
  for (let i = 0; i < 4; i++) appendGateHmacJournal(P, big(i));
  const n = segs(P).length;
  assert.equal(n, 1);
  // crash after the active file was linked as the next segment
  const next = join(gateJournalSegmentsDir(P.hmacJournal), String(n).padStart(12, '0') + '.jsonl');
  linkSync(P.hmacJournal, next);
  writeFileSync(P.hmacJournal + '.next', 'half', { mode: 0o600 });
  assert.equal(verifyGateHmacJournal(P.hmacJournal, P.hmacKey).count, 4);
  assert.equal(other(P, 'J.appendGateHmacJournal(P, { tool: "t" })'), 'ok');
  assert.equal(existsSync(P.hmacJournal + '.next'), false);
  assert.equal(verifyGateHmacJournal(P.hmacJournal, P.hmacKey).ok, true);

  const head = gateJournalCovering(P);
  const url = pathToFileURL(join(ROOT, 'src', 'mcp', 'gate-hmac-journal.mjs')).href;
  const writer = 'const J = await import(' + JSON.stringify(url) + '); const P = ' + JSON.stringify(P) + '; for (let i = 0; i < 6; i++) J.appendGateHmacJournal(P, { f: "y".repeat(80000) });';
  await Promise.all([0, 1, 2].map(() => new Promise((res, rej) => { const k = spawn(process.execPath, ['--input-type=module', '-e', writer], { env: ENV, stdio: 'ignore' }); kids.push(k); k.on('exit', (c) => c === 0 ? res() : rej(Error('writer ' + c))); })));
  const now = gateJournalCovering(P);
  assert.equal(now.seq, head.seq + 18);
  assert.equal(verifyGateHmacJournal(P.hmacJournal, P.hmacKey, { pinned: head }).ok, true);
  gateJournalCovering(P, head);
  assert.throws(() => gateJournalCovering(P, { ...now, mac: 'ab'.repeat(32) }), { code: 'MCP_HMAC_JOURNAL_FORKED' });
  assert.throws(() => gateJournalCovering(P, { seq: now.seq + 1, mac: now.mac }), { code: 'MCP_HMAC_JOURNAL_TRUNCATED' });
  assert.throws(() => appendGateHmacJournal(P, { segment_link: {} }), { code: 'MCP_HMAC_JOURNAL_FAILED' });

  // rolling the active segment back to before a rotation this process saw
  const list = segs(P);
  const keep = list.at(-1);
  const active = readFileSync(P.hmacJournal);
  renameSync(keep, P.hmacJournal);
  assert.throws(() => checkGateHmacJournal(P), { code: 'MCP_HMAC_JOURNAL_TRUNCATED' });
  renameSync(P.hmacJournal, keep);
  writeFileSync(P.hmacJournal, active, { mode: 0o600 });
  checkGateHmacJournal(P);
  rmSync(P.hmacJournal);
  assert.equal(other(P, 'J.checkGateHmacJournal(P)'), 'MCP_HMAC_JOURNAL_TRUNCATED');
});

import { openGateAnchor } from '../../src/mcp/gate-anchor.mjs';
import { gateJournalCovering } from '../../src/mcp/gate-hmac-journal.mjs';

function anchored(f, more = {}) {
  const wd = join(f.root, 'w'); mkdirSync(wd, { mode: 0o700 });
  const wk = join(wd, 'wk'); writeFileSync(wk, randomBytes(32), { mode: 0o600 });
  const bc = join(f.ws, 'broker', 'guard-broker.json');
  const c = json(bc); c.anchor = { require: 'high_risk', witness: { dir: wd, key_path: wk }, ...more }; put(bc, c);
  const log = join(wd, 'witness.jsonl');
  const rows = (suffix) => existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.journal.endsWith(suffix)) : [];
  const off = () => { const x = json(bc); const a = x.anchor; delete x.anchor; put(bc, x); return () => { x.anchor = a; put(bc, x); }; };
  return { log, rows, off, hold: () => chmodSync(log, 0o400), free: () => chmodSync(log, 0o600) };
}
const snap = (P, kind) => { const [a, b] = kind === 'http' ? [P.httpPin, P.httpPinSig] : [P.pin, P.pinSig]; const x = readFileSync(a), y = readFileSync(b); return () => { writeFileSync(a, x, { mode: 0o600 }); writeFileSync(b, y, { mode: 0o600 }); }; };
const gateStartFails = (s) => { const r = spawnSync(s.entry.command, s.entry.args, { encoding: 'utf8', env: ENV, timeout: 20000 }); assert.notEqual(r.status, 0); return r.stderr; };
const httpStartFails = (f) => { const r = guard('http-serve', '--dir', f.ws, '--executor', join(LIB, 'practice-executor.mjs')); assert.notEqual(r.rc, 0); return r.err; };

test('the external anchor covers the journal head before a card is used and catches truncation', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const P = gatePaths(f.ws);
  const A = anchored(f, { logged_max_unanchored: 2 });
  pinBoth('--dir', f.ws);
  assert.equal(json(P.pin).generation, 1);
  assert.match(json(P.pin).anchor.id, /^mcp-gate-/);
  assert.deepEqual(json(P.httpPin).anchor, json(P.pin).anchor);
  assert.equal(A.rows('.pin-mcp').at(-1).seq, 1);
  assert.equal(A.rows('.pin-http').at(-1).seq, 1);

  const h = await startHttp(f);
  try {
    for (const n of [1, 2]) assert.equal((await h.propose(PAY(n))).body.status, 'executed');
    assert.equal(A.rows('.journal').length, 0, 'ordinary calls are batched');
    assert.equal((await h.propose(PAY(3))).body.status, 'executed');
    const intent = journal(f.ws).filter((r) => r.phase === 'intent').at(-1);
    assert.equal(A.rows('.journal').at(-1).seq, intent.seq);
    A.hold();
    await h.propose(PAY(4)); await h.propose(PAY(5));
    const r = await h.propose(PAY(6), { idempotency_key: 'k-anchor' });
    assert.deepEqual([r.status, r.body.code], [503, 'ANCHOR_EXTERNAL_UNAVAILABLE'], JSON.stringify(r.body));
    assert.equal(journal(f.ws).at(-1).outcome, 'not_sent');
    assert.equal(existsSync(P.idempotency) ? readdirSync(P.idempotency).length : 0, 0);
    A.free();
    decide(f.ws, 'APPROVE');
    const c = (await h.propose(PAY(7))).body;
    approve(f.ws, c.card_id);
    A.hold();
    const e = await execute(h, c.card_id);
    assert.deepEqual([e.status, e.body.code], [503, 'ANCHOR_EXTERNAL_UNAVAILABLE'], JSON.stringify(e.body));
    assert.equal(existsSync(join(P.spent, c.card_id)), false);
    A.free();
    assert.equal((await execute(h, c.card_id)).body.status, 'executed', 'the card was not spent');
    assert.equal(A.rows('.journal').at(-1).seq, journal(f.ws).filter((r) => r.phase === 'intent').at(-1).seq);
  } finally { await h.stop(); }
  assert.equal(A.rows('.journal').at(-1).seq, journal(f.ws).at(-1).seq, 'a clean stop anchors the head');

  const m = await startGate(s.entry);
  try {
    const args = PAY(8);
    const c = await m.call(args);
    approve(f.ws, c.card_id);
    A.hold();
    assert.equal((await m.call(args)).code, 'ANCHOR_EXTERNAL_UNAVAILABLE');
    assert.equal(journal(f.ws).at(-1).outcome, 'NOT_SENT');
    assert.equal(existsSync(join(P.spent, c.card_id)), false);
    A.free();
    assert.equal((await m.call(args)).code, 'OK');
    assert.equal(A.rows('.journal').at(-1).seq, journal(f.ws).filter((r) => r.phase === 'intent').at(-1).seq);
  } finally { await m.stop(); }
  pairs(journal(f.ws));

  const saved = readFileSync(P.hmacJournal, 'utf8');
  writeFileSync(P.hmacJournal, saved.trimEnd().split('\n').slice(0, -1).join('\n') + '\n');
  assert.match(gateStartFails(s), /MCP_HMAC_JOURNAL_TRUNCATED/);
  assert.match(httpStartFails(f), /MCP_HMAC_JOURNAL_TRUNCATED/);
  writeFileSync(P.hmacJournal, saved);
  const key = readFileSync(P.hmacKey);
  rmSync(P.hmacJournal); rmSync(P.hmacKey);
  assert.match(httpStartFails(f), /ANCHOR_ROLLBACK_DETECTED/);
  writeFileSync(P.hmacKey, key); writeFileSync(P.hmacJournal, saved, { mode: 0o600 });
});

test('anchored pins refuse an older generation and must agree with the anchor config', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const P = gatePaths(f.ws);
  pinBoth('--dir', f.ws);
  assert.equal(json(P.pin).generation, 1);
  assert.equal(json(P.pin).anchor, undefined);
  const unanchored = snap(P, 'mcp');
  const A = anchored(f);
  let m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(1))).code, 'MCP_PIN_ANCHOR_MISSING'); } finally { await m.stop(); }

  pinBoth('--dir', f.ws);
  assert.equal(json(P.pin).generation, 2);
  const oldMcp = snap(P, 'mcp'), oldHttp = snap(P, 'http');
  const h = await startHttp(f);
  m = await startGate(s.entry);
  try {
    assert.equal((await h.propose(PAY(2))).body.status, 'executed');
    assert.equal((await m.call(PAY(3))).code, 'OK');
    decide(f.ws, 'LOGGED');
    assert.equal(json(P.pin).generation, 3);
    const newMcp = snap(P, 'mcp'), newHttp = snap(P, 'http');
    oldMcp();
    assert.equal((await m.call(PAY(4))).code, 'MCP_PIN_ROLLED_BACK');
    assert.equal((await h.propose(PAY(5))).body.code, 'MCP_PIN_ROLLED_BACK');
    newMcp();
    oldHttp();
    assert.equal((await h.propose(PAY(6))).body.code, 'MCP_PIN_ROLLED_BACK');
    assert.match(gateStartFails(s), /MCP_PIN_ROLLED_BACK/);
    assert.match(httpStartFails(f), /MCP_PIN_ROLLED_BACK/);
    newHttp();
    unanchored();
    assert.equal((await m.call(PAY(7))).code, 'MCP_PIN_ANCHOR_MISSING');
    oldMcp();
    ok('pin', 'mcp', '--dir', f.ws);
    assert.equal(json(P.pin).generation, 4);
    assert.equal(json(P.pin).servers.payments.decisions.stripe_refund, 'UNDECIDED', 'decisions of a rolled-back pin are not reused');
  } finally { await h.stop(); await m.stop(); }

  const back = A.off();
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(8))).code, 'MCP_PIN_ANCHOR_REQUIRED'); } finally { await m.stop(); }
  back();
  const bc = join(f.ws, 'broker', 'guard-broker.json');
  const c = json(bc);
  const was = c.anchor.require;
  c.anchor.require = was === 'all' ? 'high_risk' : 'all'; put(bc, c);
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(9))).code, 'MCP_PIN_ANCHOR_MISMATCH', 'the anchor policy is pinned'); } finally { await m.stop(); }
  c.anchor.require = was;
  c.anchor.witness.id = 'other'; put(bc, c);
  m = await startGate(s.entry);
  try { assert.equal((await m.call(PAY(9))).code, 'MCP_PIN_ANCHOR_MISMATCH'); } finally { await m.stop(); }
  c.anchor.require = 'off'; put(bc, c);
  assert.equal(openGateAnchor(f.ws, P), null);
});

test('an anchored head is found in a sealed or the active segment', async () => {
  const f = fresh();
  gateSetup(f);
  const P = gatePaths(f.ws);
  const first = appendGateHmacJournal(P, big(0));
  for (let i = 1; i < 8; i++) appendGateHmacJournal(P, big(i));
  const mid = appendGateHmacJournal(P, { tool: 't' });
  const head = appendGateHmacJournal(P, { tool: 't' });
  assert.deepEqual({ ...gateJournalCovering(P, first) }, head);
  assert.throws(() => gateJournalCovering(P, { ...mid, mac: 'ab'.repeat(32) }), { code: 'MCP_HMAC_JOURNAL_FORKED' });
  assert.throws(() => gateJournalCovering(P, { ...first, mac: 'ab'.repeat(32) }), { code: 'MCP_HMAC_JOURNAL_FORKED' });
  assert.throws(() => gateJournalCovering(P, { seq: head.seq + 1, mac: head.mac }), { code: 'MCP_HMAC_JOURNAL_TRUNCATED' });
  assert.deepEqual({ ...gateJournalCovering(P, mid) }, head);
});

test('an anchor named at launch survives a rolled-back Broker config, and an unreadable one is not ignored', { timeout: 120000 }, async () => {
  const f = fresh();
  const s = gateSetup(f);
  const P = gatePaths(f.ws);
  const bc = join(f.ws, 'broker', 'guard-broker.json');
  const ex = join(LIB, 'practice-executor.mjs');
  const wd = join(f.root, 'w2'); mkdirSync(wd, { mode: 0o700 });
  const wk = join(wd, 'wk'); writeFileSync(wk, randomBytes(32), { mode: 0o600 });
  const conf = { require: 'all', witness: { dir: wd, key_path: wk } };
  const outside = join(f.root, 'anchor.json'); put(outside, conf);
  const flag = ['--anchor-config', outside];

  const inside = join(f.ws, 'a.json'); put(inside, conf);
  assert.match(guard('http-serve', '--dir', f.ws, '--executor', ex, '--anchor-config', inside).err, /ANCHOR_CONFIG_BAD/);
  assert.match(guard('http-serve', '--dir', f.ws, '--executor', ex, '--no-anchor').err, /ANCHOR_CONFIG_BAD/);

  pinBoth('--dir', f.ws);
  const plain = snap(P, 'mcp');
  pinBoth('--dir', f.ws, ...flag);
  assert.ok(json(P.pin).anchor);
  const now = snap(P, 'mcp');
  const entry = { command: s.entry.command, args: [...s.entry.args, ...flag] };
  const m = await startGate(entry);
  try {
    assert.equal((await m.call(PAY(1))).code, 'OK');
    plain();
    assert.equal((await m.call(PAY(2))).code, 'MCP_PIN_ANCHOR_MISSING');
    now();
  } finally { await m.stop(); }

  const c = json(bc); c.anchor = { ...conf, require: 'high_risk' }; put(bc, c);
  assert.match(guard('http-serve', '--dir', f.ws, '--executor', ex, ...flag).err, /ANCHOR_CONFIG_MISMATCH/);
  assert.match(guard('http-serve', '--dir', f.ws, '--executor', ex, '--no-anchor').err, /cannot turn off/);
  delete c.anchor; put(bc, c);

  chmodSync(bc, 0o000);
  try {
    assert.match(httpStartFails(f), /ANCHOR_CONFIG_UNREADABLE/);
    assert.match(gateStartFails(s), /ANCHOR_CONFIG_UNREADABLE/);
    assert.ok(openGateAnchor(f.ws, P, { config: outside }));
    assert.throws(() => openGateAnchor(f.ws, P, { off: true }), { code: 'MCP_PIN_ANCHOR_REQUIRED' });
    assert.match(guard('pin', 'mcp', '--dir', f.ws, '--no-anchor').err, /MCP_PIN_ANCHOR_REQUIRED/);
    assert.match(guard('remote-approve', '--dir', f.ws, '--no-anchor').err, /^guard: MCP_PIN_ANCHOR_REQUIRED\n/);
    rmSync(P.httpPin); plain();
    assert.equal(openGateAnchor(f.ws, P, { off: true }), null);
  } finally { chmodSync(bc, 0o600); }
});

import { createWitnessAnchorSink, readWitnessLog } from '../../src/anchor/witness.mjs';
import { initWitness, serveWitness } from '../../src/anchor/witness-server.mjs';
import { createWitnessSocketSink } from '../../src/anchor/witness-client.mjs';
import { createHmac } from 'node:crypto';
import { canon } from '../../src/canon.mjs';

test('witness reads are reused until the log changes, and a changed log is verified again', { timeout: 60000 }, async () => {
  const f = fresh();
  gateSetup(f);
  const P = gatePaths(f.ws);
  const A = anchored(f);
  const wd = join(f.root, 'w'), key = readFileSync(join(wd, 'wk'));
  appendGateHmacJournal(P, { tool: 't' });
  const a = openGateAnchor(f.ws, P);
  await a.anchorJournal();
  const L = readWitnessLog({ dir: wd, key });
  assert.equal(readWitnessLog({ dir: wd, key }), L, 'the unchanged log is not verified again');
  const body = { v: 1, journal: a.journal, seq: 9, last_mac: 'ab'.repeat(32) };
  const mac = createHmac('sha256', Buffer.from(readFileSync(P.hmacKey, 'utf8').trim(), 'hex')).update('orimusu-broker-gate-anchor-v1\u0000' + canon(body)).digest('hex');
  await a.checkJournal();
  assert.equal((await createWitnessAnchorSink({ dir: wd, key }).publish({ ...body, mac })).ok, true);
  assert.equal(readWitnessLog({ dir: wd, key }).rows.length, L.rows.length + 1);
  await assert.rejects(a.checkJournal(), { code: 'MCP_HMAC_JOURNAL_TRUNCATED' }, 'another writer changes what is reused');
  writeFileSync(A.log, readFileSync(A.log, 'utf8').replace('"seq":9', '"seq":8'));
  assert.equal(readWitnessLog({ dir: wd, key }).ok, false);
  await assert.rejects(a.checkJournal(), { code: 'ANCHOR_EXTERNAL_UNAVAILABLE' });

  const d = join(f.root, 'wd'); mkdirSync(d, { mode: 0o700 });
  const { key_id } = initWitness(d);
  const sock = join(f.root, 's');
  const srv = await serveWitness({ dir: d, socket: sock });
  try {
    const c = createWitnessSocketSink({ socket: sock, keyId: key_id });
    const s0 = await c.stamp();
    assert.equal(s0.ok, true);
    assert.equal((await c.stamp()).stamp, s0.stamp);
    assert.equal((await c.publish({ ...body, mac })).ok, true);
    assert.notEqual((await c.stamp()).stamp, s0.stamp);
    assert.equal((await createWitnessSocketSink({ socket: sock, keyId: '0'.repeat(32) }).stamp()).code, 'ANCHOR_RECEIPT_INVALID');
    rmSync(join(d, 'witness.jsonl'));
    assert.equal((await c.latest(body.journal)).ok, false);
    assert.equal((await c.stamp()).ok, false);
  } finally { await srv.close(); }
});

test('a same-size rewrite of a witness log is seen even within one timestamp tick', { timeout: 60000 }, async () => {
  const f = fresh();
  const wd = join(f.root, 'w'); mkdirSync(wd, { mode: 0o700 });
  const key = randomBytes(32), file = join(wd, 'witness.jsonl');
  const sink = createWitnessAnchorSink({ dir: wd, key });
  assert.equal((await sink.publish({ v: 1, journal: 'j', seq: 7, last_mac: 'ab'.repeat(32), mac: 'cd'.repeat(32) })).ok, true);
  const good = readFileSync(file, 'utf8'), bad = good.replace('"seq":7', '"seq":8');
  assert.notEqual(good, bad);
  for (let i = 0; i < 20; i++) {
    writeFileSync(file, good);
    const L = readWitnessLog({ dir: wd, key });
    assert.equal(L.ok, true);
    assert.equal(readWitnessLog({ dir: wd, key }), L);
    const s0 = (await sink.stamp()).stamp;
    writeFileSync(file, bad);
    assert.notEqual((await sink.stamp()).stamp, s0);
    assert.equal(readWitnessLog({ dir: wd, key }).ok, false);
  }
  writeFileSync(file, good);
  assert.equal(readWitnessLog({ dir: wd, key }).ok, true);
});

test('a sealed segment is read again until its change time has settled', { timeout: 60000 }, async (t) => {
  const fs = (await import('node:fs')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const f = fresh(); gateSetup(f);
  const P = gatePaths(f.ws);
  for (let i = 0; i < 5; i++) appendGateHmacJournal(P, big(i));
  const seg = segs(P)[0];
  assert.ok(seg);
  const real = { openSync: fs.openSync, fstatSync: fs.fstatSync, lstatSync: fs.lstatSync };
  const frozen = real.lstatSync(seg, { bigint: true });
  const fds = new Set();
  let opens = 0;
  // Model a file system whose clock stays in one tick for this segment.
  const hold = (s) => Object.assign(Object.create(Object.getPrototypeOf(s)), s, { mtimeNs: frozen.mtimeNs, ctimeNs: frozen.ctimeNs });
  fs.openSync = (p, ...a) => { const fd = real.openSync(p, ...a); if (p === seg) { opens++; fds.add(fd); } else fds.delete(fd); return fd; };
  fs.fstatSync = (fd, o) => { const s = real.fstatSync(fd, o); return o?.bigint && fds.has(fd) ? hold(s) : s; };
  fs.lstatSync = (p, o) => { const s = real.lstatSync(p, o); return o?.bigint && p === seg && s ? hold(s) : s; };
  syncBuiltinESMExports();
  let clock = Number(frozen.ctimeNs / 1000000n) + 10;
  t.mock.method(Date, 'now', () => clock);
  const reads = (fn = () => checkGateHmacJournal(P)) => { opens = 0; fn(); return opens; };
  try {
    assert.equal(reads(), 1, 'read after sealing');
    assert.equal(reads(() => appendGateHmacJournal(P, { server: 'payments', tool: 'stripe_refund', decision: 'LOGGED', outcome: 'DONE' })), 1);
    clock += 1000;
    assert.equal(reads(), 1, 'still too recent');
    clock += 1500;
    assert.equal(reads(), 1, 'the last read; from here the identity is kept');
    assert.equal(reads(), 0, 'an aged identity is trusted');
  } finally { Object.assign(fs, real); syncBuiltinESMExports(); }

  // With a frozen identity, a rewrite made right after sealing is found.
  const f2 = fresh(); gateSetup(f2);
  const g = gatePaths(f2.ws);
  for (let i = 0; i < 5; i++) appendGateHmacJournal(g, big(i));
  const s2 = segs(g)[0], st = real.lstatSync(s2, { bigint: true });
  const hold2 = (s) => Object.assign(Object.create(Object.getPrototypeOf(s)), s, { mtimeNs: st.mtimeNs, ctimeNs: st.ctimeNs });
  fds.clear();
  fs.openSync = (p, ...a) => { const fd = real.openSync(p, ...a); if (p === s2) fds.add(fd); else fds.delete(fd); return fd; };
  fs.fstatSync = (fd, o) => { const s = real.fstatSync(fd, o); return o?.bigint && fds.has(fd) ? hold2(s) : s; };
  fs.lstatSync = (p, o) => { const s = real.lstatSync(p, o); return o?.bigint && p === s2 && s ? hold2(s) : s; };
  syncBuiltinESMExports();
  clock = Number(st.ctimeNs / 1000000n) + 10;
  try {
    checkGateHmacJournal(g, { full: true });
    const good = readFileSync(s2, 'utf8');
    writeFileSync(s2, good.replace('xxxx', 'zzzz'));
    assert.throws(() => checkGateHmacJournal(g), { code: 'MCP_HMAC_JOURNAL_CORRUPT' });
    writeFileSync(s2, good);
    checkGateHmacJournal(g);
  } finally { Object.assign(fs, real); syncBuiltinESMExports(); }
});
