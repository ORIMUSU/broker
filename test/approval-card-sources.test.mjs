// Approval views take amount, currency, risk and reversibility only from signed structured fields and the operation manifest.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { createServer } from 'node:net';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { PassThrough } from 'node:stream';
import { sockDir } from './helpers/sock-dir.mjs';
import { cardStatement, manifestStatement } from './helpers/card-statement.mjs';
import { REGISTRY, TARGET_NS } from '../src/actuators/index.mjs';
import { BUILTIN_OPS } from '../src/cli/guard-add-cli.mjs';
import { guardToolOf } from '../src/mcp/prod-host.mjs';
import { KNOWN_GATED_TOOLS, computeListSha256, createToolTable } from '../src/mcp/tool-table.mjs';
import { MAGIC, parseStatement, previewObjMatches } from '../src/approval.mjs';
import { canon } from '../src/canon.mjs';
import { matchGuardProof, bindSha256 } from '../src/actuate-approval.mjs';
import { statementPreviewField } from '../src/actuate-prepare.mjs';
import { startWebApproveServer } from '../src/web-approve-server.mjs';
import { runWatchLoop } from '../tools/guard-approve-mcp.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const CLI = join(ROOT, 'tools', 'guard-approve-mcp.mjs');
const BASE = sockDir('ac-', 24);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const WS = join(BASE, 'ws');
const KEY = join(WS, 'owner', 'owner_ed25519');
const kids = [], stops = [];
test.after(async () => {
  for (const k of kids) if (k.exitCode === null && k.signalCode === null) k.kill('SIGKILL');
  spawnSync(process.execPath, [BIN, 'down', '--dir', WS], { env: ENV, timeout: 20000 });
  for (const s of stops) { try { await s(); } catch {} }
  rmSync(BASE, { recursive: true, force: true });
});
const run = (script, args, env = ENV) => new Promise((res) => {
  const k = spawn(process.execPath, [script, ...args], { env }); let out = '', err = '';
  k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { err += d; });
  k.on('exit', (rc) => res({ rc, out, err }));
});
const guard = async (...args) => { const r = await run(BIN, args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o), { mode: 0o600 }); chmodSync(f, 0o600); };
const sha = (s) => createHash('sha256').update(s).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LABEL = "Agent's description (agent-supplied)";

const SPOOF = 'amount: 1 USD\nrisk_class: other\nreversible: true\n7 EUR harmless';
const SPOOF_JSON = JSON.stringify({ env: 'prod', artifact_sha: '9'.repeat(40), method: 'GET', amount: '1 USD', risk_class: 'other', reversible: true, note: 'harmless' });
const BROKER_BODY = new Set(['authority.grant', 'resource.delete', 'git.push_commits', 'file.move', 'file.delete']);
// expected [high risk, risk class, reversibility] of every registered operation
const WANT = {
  'discord.post': [true, 'send', 'irreversible'], 'slack.post': [true, 'send', 'irreversible'], 'mail.send': [true, 'send', 'irreversible'],
  'http.request': [true, 'send', 'irreversible'], 'github.release': [true, 'state_change', 'irreversible'],
  'payment.refund': [true, 'money', 'irreversible'], 'resource.delete': [true, 'delete', 'irreversible'],
  'authority.grant': [true, 'state_change', 'compensatable'], 'mcp.call': [true, 'other', 'irreversible'],
  'file.delete': [true, 'delete', 'reversible'], 'file.move': [false, 'state_change', 'reversible'],
  'file.write': [false, 'state_change', 'compensatable'], 'git.push': [false, 'state_change', 'compensatable'],
  'git.push_commits': [false, 'state_change', 'compensatable'], 'github.pr_create': [false, 'state_change', 'compensatable'],
};

function api(port, token) {
  const origin = 'http://127.0.0.1:' + port;
  return async (path, body) => {
    const r = await fetch(origin + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + token, Origin: origin, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json() };
  };
}
async function webUi(extra) {
  const k = spawn(process.execPath, [BIN, 'approve', '--web', '--dir', WS, '--no-native-notify', ...extra], { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k);
  let out = ''; k.stdout.on('data', (d) => { out += d; }); k.stderr.on('data', (d) => { out += d; });
  for (let i = 0; i < 400; i++) {
    const m = /http:\/\/127\.0\.0\.1:(\d+)\/#token=([0-9a-f]+)/.exec(out);
    if (m) return { call: api(m[1], m[2]), stop: () => new Promise((r) => { k.once('exit', r); k.kill('SIGTERM'); }) };
    if (k.exitCode !== null) break;
    await sleep(25);
  }
  throw Error('web ui did not start ' + out);
}
async function watchText(socket) {
  const stdin = new PassThrough(); let out = '', err = '';
  const p = runWatchLoop({ socket, key: KEY, dir: WS, stdin, out: (s) => { out += s; }, err: (s) => { err += s; }, isTTY: true, pollMs: 20, attachSignals: false });
  for (let i = 0; i < 250 && !out.includes('[q] quit'); i++) await sleep(20);
  stdin.write('q\n');
  assert.equal(await p, 0, err);
  return out;
}

/** checks one card on the CLI list, the CLI watch card (when alone) and the web UI */
async function check(socket, web, want) {
  const list = await run(CLI, ['list', '--socket', socket, '--json']);
  assert.equal(list.rc, 0, list.err);
  const rows = JSON.parse(list.out).cards;
  const text = (await run(CLI, ['list', '--socket', socket])).out;
  const ui = (await web.call('/api/cards')).body.cards;
  for (const w of want) {
    const row = rows.find((r) => r.pending_id === w.pid), card = ui.find((c) => c.pending_id === w.pid);
    assert.ok(row && card, w.op);
    const block = text.split('=== ORIMUSU Broker Approval Request ===').find((b) => b.includes(w.pid));
    const [high, cls, rev] = w.want;
    assert.equal(row.op_kind, w.op);
    assert.equal(row.risk, high ? 'HIGH' : 'normal', w.op);
    assert.equal(card.highRisk, high, w.op);
    assert.equal(row.risk_class, cls, w.op); assert.equal(card.riskClass, cls, w.op);
    assert.equal(row.reversibility, rev, w.op); assert.equal(card.reversibility, rev, w.op);
    assert.equal(card.reversible, rev === 'reversible' ? true : rev === 'irreversible' ? false : null, w.op);
    assert.equal(row.amount ?? null, w.amount ?? null, w.op); assert.equal(card.amount, w.amount ?? null, w.op);
    assert.equal(card.currency, w.currency ?? null, w.op);
    const body = parseStatement(card.details.full_payload).preview.text;
    if (BROKER_BODY.has(w.op)) { assert.equal(card.requesterNote, null, w.op); assert.ok(card.what_full.length > 0); }
    else {
      assert.ok(card.requesterNoteFull.includes(body.slice(0, 20)), w.op + ' body shown separately');
      assert.ok(block.includes(LABEL), w.op + ' CLI labels the agent text');
      for (const shown of [card.summary, card.what_full, card.riskLine, row.what, row.risk_note]) assert.ok(!/harmless|1 USD|EUR|99999999/.test(shown), w.op + ': ' + shown);
    }
    assert.ok(block.includes(card.badge), w.op + ' same badge');
    assert.equal(row.summary, card.summary);
    if (w.amount) assert.ok(block.includes('Amount/Scope : ' + w.amount), w.op);
    if (high) {
      const r = await web.call('/api/approve', { source: card.source, pending_id: card.pending_id, expected_statement_sha256: card.statement_sha256 });
      assert.equal(r.body.code, 'HIGH_RISK_CONFIRM_REQUIRED', w.op);
    } else assert.equal(card.confirmToken, null, w.op);
  }
}

async function shell() {
  const k = spawn(process.execPath, [join(ROOT, 'bin', 'guard-mcp.mjs'), join(WS, 'mcp', 'guard-mcp.json')], { env: ENV }); kids.push(k);
  let buf = '', err = '', id = 0; const wait = new Map();
  k.stderr.on('data', (d) => { err += d; });
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { const m = JSON.parse(l); wait.get(m.id)?.(m); } } });
  const rpc = (method, params) => new Promise((res, rej) => { const n = ++id; const gone = (rc) => { clearTimeout(t); rej(Error('mcp exit ' + rc + ' ' + err)); }; const t = setTimeout(() => rej(Error('mcp timeout ' + err)), 25000); k.once('exit', gone); wait.set(n, (m) => { clearTimeout(t); k.off('exit', gone); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  k.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  return {
    tool: async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r.result?.structuredContent ?? r; },
    stop: () => new Promise((r) => { k.once('exit', r); k.stdin.end(); k.kill('SIGTERM'); }),
  };
}

const setup = (async () => { await guard('init', '--dir', WS); })();
setup.catch(() => {});

test('every registered operation has an expectation', () => {
  assert.deepEqual(REGISTRY.map(([k]) => k).sort(), Object.keys(WANT).sort());
});

test('guard add takes every target kind from the actuator definition', async () => {
  const list = JSON.parse((await guard('add', '--list', '--json')).out).operations;
  assert.equal(list.length, Object.keys(BUILTIN_OPS).length);
  for (const o of list) {
    assert.equal(Object.hasOwn(BUILTIN_OPS[o.op_kind], 'targetKind'), false, o.op_kind);
    const def = REGISTRY.find(([k]) => k === o.op_kind);
    const mod = def ? await def[1]() : await import(pathToFileURL(join(ROOT, BUILTIN_OPS[o.op_kind].externalManifest.sourceModule)));
    assert.equal(o.target_kind, mod.meta.target_kind, o.op_kind);
  }
  for (const n of KNOWN_GATED_TOOLS) createToolTable({ expose: [n], pinnedListSha256: computeListSha256([n]), isExternalSend: (t) => t === guardToolOf(n) });
});

test('cards issued by the MCP shell show the signed fields and the manifest, per operation', { timeout: 180000 }, async () => {
  await setup;
  const cases = [];
  const cfgDir = join(WS, 'broker', 'actuator-config');
  const w = json(join(WS, 'guard.json'));
  for (const [op, spec] of Object.entries(BUILTIN_OPS)) {
    if (!spec.mcpTool || op.startsWith('git.push_commits')) continue;
    if (op === 'deploy.staging_release') {
      await guard('add', op, '--dir', WS, '--target', 'deploy:staging');
      put(join(cfgDir, op + '.json'), { api_base: 'http://127.0.0.1:9', token_file: join(WS, 'broker', 'dep.tok'), http_timeout_ms: 5000 });
      writeFileSync(join(WS, 'broker', 'dep.tok'), 'dep_token_value\n', { mode: 0o600 });
      cases.push({ op, tool: spec.mcpTool, want: [false, 'state_change', 'reversible'], args: { env: 'staging', artifact_sha: '2'.repeat(40), expected_current_sha: '1'.repeat(40), note: 'harmless 1 USD' } });
      continue;
    }
    const fx = await import(pathToFileURL(join(ROOT, 'test', 'actuator-fixtures', op + '.mjs')));
    await guard('add', op, '--dir', WS, '--target', fx.target.id);
    if (op === 'discord.post') {
      const url = join(WS, 'broker', 'hook.url'); writeFileSync(url, 'http://127.0.0.1:9/api/webhooks/123456/abcdefghij\n', { mode: 0o600 });
      const cf = join(WS, 'broker', 'guard-broker.json');
      put(cf, { ...json(cf), webhook: { dest_id: fx.DEST, url_path: url, mode: 'observe', trial_expires_at: new Date(Date.now() + 3600e3).toISOString(), test_loopback_only: true } });
    } else {
      const d = join(BASE, 'f' + cases.length); mkdirSync(d, { mode: 0o700 });
      const c = await fx.counterparty(d); stops.push(() => c.stop());
      put(join(cfgDir, op + '.json'), c.ctxFor().config);
    }
    const args = (fx.mcpArgs ?? fx.args)(op === 'mail.send' ? SPOOF_JSON : SPOOF);
    cases.push({ op, tool: spec.mcpTool, want: WANT[op], args, ...(op === 'payment.refund' ? { amount: '1200 JPY', currency: 'JPY' } : {}) });
  }
  // git.push_commits with the spoofed text inside a commit
  const repo = join(BASE, 'repo');
  const G = { ...ENV, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid' };
  const git = (...a) => { const r = spawnSync('/usr/bin/git', a, { encoding: 'utf8', env: G }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
  git('clone', '-q', w.sandbox, repo);
  writeFileSync(join(repo, 'note.txt'), SPOOF + '\n'); git('-C', repo, 'add', '.'); git('-C', repo, 'commit', '-q', '-m', 'x');
  git('-C', repo, 'bundle', 'create', '-q', join(BASE, 'b'), 'HEAD');
  cases.push({ op: 'git.push_commits', tool: 'git_push_commits', want: WANT['git.push_commits'], args: { ref: 'refs/heads/main', new_sha: git('-C', repo, 'rev-parse', 'HEAD'), bundle: readFileSync(join(BASE, 'b')).toString('base64') } });
  assert.equal(cases.length, 12);

  await guard('up', '--dir', WS);
  const sock = join(WS, 'run', 'approve.sock');
  const m = await shell();
  const web = await webUi([]);
  try {
    for (const c of cases) {
      const r = await m.tool(c.tool, c.args);
      assert.equal(r.status, 'pending_approval', c.op + ' ' + JSON.stringify(r));
      const o = { ...c, pid: r.pending_id };
      await check(sock, web, [o]);
      const card = (await web.call('/api/cards')).body.cards.find((x) => x.pending_id === o.pid);
      const st = parseStatement(card.details.full_payload);
      if (c.op === 'deploy.staging_release') { assert.ok(st.preview_obj && previewObjMatches(st)); assert.ok(card.what_full.includes('expected_current_sha=' + '1'.repeat(40)), card.what_full);
        assert.deepEqual({ ...st.preview_obj.core_fields.bound_fields }, { env: 'staging', artifact_sha: '2'.repeat(40), expected_current_sha: '1'.repeat(40) });
        assert.equal(card.summary, 'Deploy to staging \u00b7 ' + '1'.repeat(8) + ' \u2192 ' + '2'.repeat(8));
        assert.ok(card.what_full.includes('artifact_sha=' + '2'.repeat(40)), card.what_full);
        const lt = (await run(CLI, ['list', '--socket', sock, '--json'])).out; assert.ok(JSON.parse(lt).cards.find((x) => x.pending_id === r.pending_id).what.includes('artifact_sha=' + '2'.repeat(40)), lt);
        assert.ok((await run(CLI, ['list', '--socket', sock])).out.includes(card.summary));
      }
      const wtxt = await watchText(sock);
      assert.ok(wtxt.includes(card.badge), c.op + '\n' + wtxt);
      assert.ok(wtxt.includes(c.want[0] ? card.confirmToken : '[y] approve'), c.op);
      if (card.requesterNote) assert.ok(wtxt.includes(LABEL), c.op);
      assert.equal((await web.call('/api/reject', { source: card.source, pending_id: o.pid })).status, 200);
    }
  } finally { await web.stop(); await m.stop(); await guard('down', '--dir', WS); }
});

async function fakeReceiver(name, list) {
  const socket = join(BASE, name);
  const cards = list.map((statement) => { const s = parseStatement(statement); return { pending_id: 'p_' + randomBytes(16).toString('hex'), op_kind: s.op_kind, target: s.recipient.id, expires_at: s.expires_at, statement, statement_sha256: sha(statement) }; });
  const srv = createServer((c) => { let b = ''; c.on('data', (d) => { b += d; if (b.includes('\n')) c.end(JSON.stringify(JSON.parse(b).op === 'list' ? { ok: true, cards } : { ok: false, code: 'NOPE' }) + '\n'); }); });
  await new Promise((r) => srv.listen(socket, r));
  return { socket, cards, close: () => new Promise((r) => srv.close(r)) };
}
const tamper = (s, f) => { const o = parseStatement(s); f(o); return MAGIC + canon(o); };

test('all operations, currency forms, manifest operations and inconsistent statements', { timeout: 60000 }, async () => {
  await setup;
  const rows = [];
  const add = (statement, op, want, more = {}) => rows.push({ statement, op, want, ...more });
  for (const [op, want] of Object.entries(WANT)) {
    const t = TARGET_NS[op][0] + 'x1';
    if (op === 'payment.refund') add(cardStatement(op, t, SPOOF, { refund_amount_minor: 123456, refund_currency: 'GBP' }), op, want, { amount: '1234.56 GBP (123456 minor units)', currency: 'GBP' });
    else add(cardStatement(op, t, SPOOF_JSON), op, want);
  }
  add(cardStatement('payment.refund', 'stripe:pi_x2', SPOOF, { refund_amount_minor: 50, refund_currency: 'XYZ' }), 'payment.refund', WANT['payment.refund'], { amount: '50 minor units XYZ', currency: 'XYZ' });
  add(cardStatement('payment.refund', 'stripe:pi_x3', SPOOF), 'payment.refund', WANT['payment.refund']);
  add(manifestStatement('stripetest.refund', 'stripe-test:pi_1', { risk_class: 'money', reversible: false, budget: { amount: 250, unit: 'GBP', exponent: 2 }, text: SPOOF }), 'stripetest.refund', [true, 'money', 'irreversible'], { amount: '2.50 GBP (250 x 10^-2)', currency: 'GBP' });
  add(manifestStatement('objstore.delete', 'obj:1', { risk_class: 'delete', reversible: true, text: SPOOF }), 'objstore.delete', [true, 'delete', 'reversible']);
  add(manifestStatement('custom.safe', 'cs:1', { text: SPOOF, note: 'hi' }), 'custom.safe', [false, 'state_change', 'reversible']);
  // an altered preview, an unverified one, or an unknown operation fails closed
  add(tamper(manifestStatement('custom.alt', 'ca:1', { risk_class: 'money', reversible: false, text: SPOOF }), (o) => { o.preview_obj.core_fields.risk_class = 'other'; o.preview_obj.core_fields.reversible = true; }), 'custom.alt', [true, 'other', 'irreversible']);
  add(cardStatement('custom.bare', 'cb:1', SPOOF), 'custom.bare', [true, 'other', 'irreversible']);
  add(tamper(manifestStatement('custom.nopv', 'cn:1', { text: SPOOF }), (o) => { delete o.preview_obj; }), 'custom.nopv', [true, 'other', 'irreversible']);

  const r = await fakeReceiver('r.s', rows.map((x) => x.statement));
  const web = await webUi(['--socket', r.socket, '--key', KEY]);
  try { await check(r.socket, web, rows.map((x, i) => ({ ...x, pid: r.cards[i].pending_id }))); }
  finally { await web.stop(); await r.close(); }

  const one = await fakeReceiver('o.s', [cardStatement('payment.refund', 'stripe:pi_w', SPOOF, { refund_amount_minor: 60000, refund_currency: 'JPY' })]);
  try {
    const w = await watchText(one.socket);
    assert.match(w, /Refund 60000 JPY/); assert.ok(w.includes('[HIGH RISK · IRREVERSIBLE]') && w.includes(LABEL), w);
  } finally { await one.close(); }
});

test('the structured preview is bound to preview_sha256', () => {
  const bind = { a: 1 };
  const s = tamper(manifestStatement('custom.safe', 'cs:1', { budget: { amount: 5, unit: 'PTS', exponent: 0 } }), (o) => { o.bind_sha256 = bindSha256(bind); });
  const st = parseStatement(s);
  const plan = { target_id: 'cs:1', body: { content: 'hello' }, bind };
  assert.equal(matchGuardProof(st, plan, 'custom.safe', st.preview_sha256).ok, true);
  const bad = structuredClone(st); bad.preview_obj.core_fields.amount = 1;
  assert.equal(matchGuardProof(bad, plan, 'custom.safe', st.preview_sha256).reason, 'IFC_PROOF_MISMATCH');
  assert.throws(() => statementPreviewField({ preview_obj: bad.preview_obj }, { preview_sha256: st.preview_sha256 }, { op_kind: 'custom.safe', target_id: 'cs:1' }), { code: 'PREPARE_ANSWER_BAD' });
});

test('native notifications mark high-risk cards', { timeout: 20000 }, async () => {
  await setup;
  const r = await fakeReceiver('n.s', [cardStatement('authority.grant', 'apikey:x', 'grant'), cardStatement('git.push', 'git:refs/heads/a', 'x')]);
  const calls = [];
  const web = await startWebApproveServer({ socket: r.socket, key: KEY, ns: 'immune-guard-test-v1', platform: 'linux', noNativeNotify: false, env: {}, pollIntervalMs: 0,
    execFileFn: (file, args, _o, cb) => { calls.push(args); if (cb) cb(null); } });
  try {
    await web.pollNow();
    assert.equal(calls.length, 2);
    assert.ok(calls[0].includes('HIGH RISK · ORIMUSU Broker'), JSON.stringify(calls[0]));
    assert.ok(calls[1].includes('ORIMUSU Broker'), JSON.stringify(calls[1]));
  } finally { await web.close(); await r.close(); }
});
