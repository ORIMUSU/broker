// Comprehensive Integration & Guardrail Test Suite for stripetest.refund external adapter
// Uses REAL Broker, MCP server, guard-approve-mcp, delegation-sha, mcp-pin,
// guard-charter, and verify-actuate-record — with ZERO edits to src/.
// Zero external network calls; only loopback 127.0.0.1 mock Stripe HTTP server.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync,
  chmodSync, existsSync, unlinkSync, symlinkSync,
} from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

import { createMockStripeServer } from './mock-stripe-server.mjs';
import {
  meta, resolveTarget, execute, verify,
  validateApiKey, validateApiBase, sanitizeSecret,
} from './stripe-test-refund.mjs';

const HERE = resolve(dirname(fileURLToPath(import.meta.url)));
const WT = resolve(HERE, '..', '..', '..');
const BROKER = join(WT, 'tools', 'guard-broker.mjs');
const GUARD_MCP = join(WT, 'bin', 'guard-mcp.mjs');
const APPROVE_MCP = join(WT, 'tools', 'guard-approve-mcp.mjs');
const DEL_SHA_CLI = join(WT, 'tools', 'delegation-sha.mjs');
const MCP_PIN_CLI = join(WT, 'tools', 'mcp-pin.mjs');
const CHARTER_CLI = join(WT, 'tools', 'guard-charter.mjs');
const VERIFY_REC_CLI = join(WT, 'tools', 'verify-actuate-record.mjs');
const LABELS_FILE = join(WT, 'config', 'labels.default.json');
const MANIFEST_PATH = join(HERE, 'actuators.json');
const TMP_ROOT = process.env.TMPDIR || tmpdir();

const { delegationSha } = await import(join(WT, 'src', 'delegation.mjs'));
const { buildStatement } = await import(join(WT, 'src', 'approval.mjs'));
const { bindSha256, isRefundBind } = await import(join(WT, 'src', 'actuate-approval.mjs'));
const { buildCorePreview } = await import(join(WT, 'src', 'actuate-preview.mjs'));
const { loadEvidenceKey } = await import(join(WT, 'src', 'evidence-key.mjs'));
const { checkJournalChain, checkJournalAnchor } = await import(join(WT, 'src', 'actuate-record-verify.mjs'));
const { sshSign, brokerAsk } = await import(join(WT, 'src', 'cli', 'guard-approve-cli.mjs'));

const sha = (s) => createHash('sha256').update(s).digest('hex');

mkdirSync(TMP_ROOT, { recursive: true, mode: 0o700 });
chmodSync(TMP_ROOT, 0o700);
const WORK = mkdtempSync(join(TMP_ROOT, 'run-'));
chmodSync(WORK, 0o700);

const spawnedPids = new Set();
const createdSocks = [];
test.after(() => {
  for (const pid of spawnedPids) {
    try { process.kill(pid, 'SIGKILL'); } catch {}
  }
  for (const s of createdSocks) {
    try { if (existsSync(s)) unlinkSync(s); } catch {}
  }
  rmSync(WORK, { recursive: true, force: true });
});

function runNodeAsync(script, args, extraEnv = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: '/usr/bin:/bin', TMPDIR: TMP_ROOT, ...extraEnv },
    });
    let out = '', err = '';
    child.stdout.on('data', (c) => { out += c.toString('utf8'); });
    child.stderr.on('data', (c) => { err += c.toString('utf8'); });
    child.once('exit', (code) => resolve({ rc: code, out, err }));
  });
}

function runNode(script, args, extraEnv = {}, stdinData = undefined) {
  const r = spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    input: stdinData,
    env: { PATH: '/usr/bin:/bin', TMPDIR: TMP_ROOT, ...extraEnv },
    timeout: 30000,
  });
  return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
}

function setupKeys(dir) {
  const sshDir = join(dir, 'ssh');
  mkdirSync(sshDir, { mode: 0o700 });
  const ownerKey = join(sshDir, 'owner_ed25519');
  const kr = spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'stripe-owner', '-f', ownerKey], { encoding: 'utf8' });
  assert.equal(kr.status, 0, kr.stderr);
  const pub = readFileSync(ownerKey + '.pub', 'utf8').trim().split(' ').slice(0, 2).join(' ');
  const fpOut = spawnSync('/usr/bin/ssh-keygen', ['-lf', ownerKey + '.pub', '-E', 'sha256'], { encoding: 'utf8' });
  assert.equal(fpOut.status, 0);
  const fingerprint = fpOut.stdout.trim().split(/\s+/)[1];
  const from = '20200101', to = '20350101';
  const allowedSigners = join(sshDir, 'allowed_signers');
  const ownerSigners = join(sshDir, 'owner_signers');
  const clearPrincipal = 'owner-' + randomBytes(16).toString('hex') + '@deploy.invalid';
  const clearSigners = join(sshDir, 'clear_signers');
  const clearProfile = join(sshDir, 'clear_profile');
  const krl = join(sshDir, 'krl');
  writeFileSync(allowedSigners, `test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${from}",valid-before="${to}" ${pub}\n`, { mode: 0o600 });
  writeFileSync(ownerSigners, `owner@orimusu namespaces="immune-guard-grant-v1",valid-after="${from}",valid-before="${to}" ${pub}\n`, { mode: 0o600 });
  writeFileSync(clearSigners, `${clearPrincipal} namespaces="immune-guard-mcp-clear-v1" ${pub}\n`, { mode: 0o600 });
  writeFileSync(clearProfile, `profile v1\nprincipal ${clearPrincipal}\npin ${fingerprint}\n`, { mode: 0o600 });
  const krlR = spawnSync('/usr/bin/ssh-keygen', ['-q', '-k', '-f', krl], { encoding: 'utf8' });
  assert.equal(krlR.status, 0, krlR.stderr);
  chmodSync(krl, 0o600);
  return { sshDir, ownerKey, fingerprint, allowedSigners, ownerSigners, clearPrincipal, clearSigners, clearProfile, krl };
}

function buildBrokerHelpers(dir) {
  const so = join(dir, 'libset-nondumpable.so');
  const pc = join(dir, 'broker-peercred');
  assert.equal(spawnSync('cc', ['-shared', '-fPIC', '-o', so, join(WT, 'src', 'set-nondumpable.c')], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync('cc', ['-O2', '-o', pc, join(WT, 'src', 'broker-peercred.c')], { encoding: 'utf8' }).status, 0);
  return { so, pc };
}

async function startBroker({ bdir, bSock, H, extraEnv = {} }) {
  const bReady = join(bdir, 'b.ready');
  if (existsSync(bReady)) try { unlinkSync(bReady); } catch {}
  const child = spawn(process.execPath, [
    BROKER, '--socket', bSock, '--serve-guard',
    '--preload', H.so, '--peercred-helper', H.pc, '--ready-file', bReady,
  ], {
    cwd: bdir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: TMP_ROOT, ...extraEnv },
  });
  spawnedPids.add(child.pid);
  let out = '', err = '';
  child.stdout.on('data', (c) => { out += c.toString('utf8'); });
  child.stderr.on('data', (c) => { err += c.toString('utf8'); });
  const exited = new Promise((res) => child.once('exit', (code, sig) => {
    spawnedPids.delete(child.pid);
    res({ code, sig });
  }));
  const deadline = Date.now() + 10000;
  while (!existsSync(bReady)) {
    if (child.exitCode !== null) throw new Error('Broker exited early: ' + child.exitCode + ' ' + err);
    if (Date.now() > deadline) throw new Error('Broker ready timeout: ' + err);
    await new Promise((r) => setTimeout(r, 25));
  }
  return {
    child, exited,
    call: (m) => brokerAsk(bSock, m, 20000),
    logs: () => out + '\n' + err,
    stop: async (sig = 'SIGTERM') => { try { child.kill(sig); } catch {} return exited; },
  };
}

function createMcpClient(cfgPath) {
  const child = spawn(process.execPath, [GUARD_MCP, cfgPath], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: TMP_ROOT },
  });
  spawnedPids.add(child.pid);
  let buf = '', stderr = '', allStdout = '';
  const waiters = new Map();
  child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
  child.stdout.on('data', (d) => {
    const s = d.toString('utf8');
    allStdout += s;
    buf += s;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && waiters.has(msg.id)) {
        const w = waiters.get(msg.id);
        waiters.delete(msg.id);
        w(msg);
      }
    }
  });
  const exited = new Promise((res) => child.once('exit', (code, sig) => {
    spawnedPids.delete(child.pid);
    for (const [, w] of waiters) w({ __exited: true, code, sig, stderr });
    waiters.clear();
    res({ code, sig });
  }));
  const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  const req = (id, method, params) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('MCP timeout id=' + id + ' stderr=' + stderr)), 25000);
    waiters.set(id, (m) => {
      clearTimeout(timer);
      if (m && m.__exited) reject(new Error('MCP exited ' + m.code + ' stderr=' + m.stderr));
      else resolve(m);
    });
    send({ jsonrpc: '2.0', id, method, params });
  });
  const init = async () => {
    const r = await req(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'stripe-test', version: '1.0' } });
    assert.ok(r.result && r.result.serverInfo);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return r;
  };
  const stop = async () => { try { child.stdin.end(); } catch {} try { child.kill('SIGTERM'); } catch {} return exited; };
  return { child, exited, send, req, init, stop, stderr: () => stderr, stdout: () => allStdout };
}

function parseSc(reply) {
  assert.ok(reply && reply.result && reply.result.structuredContent, 'structuredContent missing: ' + JSON.stringify(reply));
  return reply.result.structuredContent;
}

// ============================================================================
// Suite 1: Test-Mode Guardrails, H7 Avoidance, Key Custody & Redaction
// ============================================================================
test('Guardrails: key allowlist, endpoint pinning, key_file perms, H7 avoidance, redaction', async () => {
  const mock = createMockStripeServer({
    expectedApiKey: 'sk_test_guardrail_0123456789',
    paymentIntents: { pi_guard_1: { amount: 5000, currency: 'jpy' } },
  });
  const { origin } = await mock.start();
  try {
    // 1. Key prefix validation
    assert.equal(validateApiKey('sk_test_12345678').ok, true);
    assert.equal(validateApiKey('rk_test_AbCdEf1234_56').ok, true);
    assert.deepEqual(validateApiKey('sk_live_1234567890abcdef'), { ok: false, code: 'STRIPE_LIVE_KEY_FORBIDDEN' });
    assert.deepEqual(validateApiKey('rk_live_1234567890abcdef'), { ok: false, code: 'STRIPE_LIVE_KEY_FORBIDDEN' });
    assert.deepEqual(validateApiKey(''), { ok: false, code: 'STRIPE_KEY_MISSING' });
    assert.deepEqual(validateApiKey('sk_test_short'), { ok: false, code: 'STRIPE_KEY_INVALID' });
    assert.deepEqual(validateApiKey('sk_test_has space 1234'), { ok: false, code: 'STRIPE_KEY_INVALID' });
    assert.deepEqual(validateApiKey('pk_test_1234567890'), { ok: false, code: 'STRIPE_KEY_INVALID' });

    // 2. Endpoint validation
    assert.deepEqual(validateApiBase(undefined), { ok: true, origin: 'https://api.stripe.com' });
    assert.deepEqual(validateApiBase('https://api.stripe.com'), { ok: true, origin: 'https://api.stripe.com' });
    assert.deepEqual(validateApiBase('http://127.0.0.1:4242'), { ok: true, origin: 'http://127.0.0.1:4242' });
    assert.deepEqual(validateApiBase('http://localhost:4242'), { ok: true, origin: 'http://localhost:4242' });
    assert.deepEqual(validateApiBase('http://[::1]:4242'), { ok: true, origin: 'http://[::1]:4242' });
    assert.deepEqual(validateApiBase('https://127.0.0.1:4242'), { ok: true, origin: 'https://127.0.0.1:4242' });

    for (const badUrl of [
      'https://evil.example.com',
      'http://8.8.8.8',
      'http://127.0.0.1.evil.com',
      'https://api.stripe.com@evil.com',
      'http://api.stripe.com',
      'https://api.stripe.com/v1',
      'http://127.0.0.1:4242/extra',
      'http://user:pass@127.0.0.1:4242',
      'not-a-url',
    ]) {
      const r = validateApiBase(badUrl);
      assert.equal(r.ok, false, 'should reject ' + badUrl);
    }

    // 3. Zero HTTP requests sent when live key or bad URL is passed to resolveTarget / execute / verify
    const kfDir = join(WORK, 'kf');
    mkdirSync(kfDir, { mode: 0o700 });
    const liveKeyFile = join(kfDir, 'live.key');
    writeFileSync(liveKeyFile, 'sk_live_0123456789abcdef\n', { mode: 0o600 });
    const rkLiveFile = join(kfDir, 'rklive.key');
    writeFileSync(rkLiveFile, 'rk_live_0123456789abcdef\n', { mode: 0o600 });
    const badPermFile = join(kfDir, 'badperm.key');
    writeFileSync(badPermFile, 'sk_test_guardrail_0123456789\n', { mode: 0o644 });
    chmodSync(badPermFile, 0o644);
    const goodKeyFile = join(kfDir, 'good.key');
    writeFileSync(goodKeyFile, 'sk_test_guardrail_0123456789\n', { mode: 0o600 });
    const symKeyFile = join(kfDir, 'sym.key');
    symlinkSync(goodKeyFile, symKeyFile);

    const req = { request_id: '0000000000000001', op_kind: 'stripetest.refund', agent: 'agent:t', args: { pi_id: 'pi_guard_1', refund_minor: 500, currency_code: 'JPY', reason: 'requested_by_customer' } };

    for (const [cfg, expCode] of [
      [{ api_base: origin, key_file: liveKeyFile }, 'STRIPE_LIVE_KEY_FORBIDDEN'],
      [{ api_base: origin, key_file: rkLiveFile }, 'STRIPE_LIVE_KEY_FORBIDDEN'],
      [{ api_base: origin, key_file: badPermFile }, 'STRIPE_KEY_FILE_BAD_PERMS'],
      [{ api_base: origin, key_file: symKeyFile }, 'STRIPE_KEY_FILE_UNSAFE'],
      [{ api_base: 'https://evil.example.com', key_file: goodKeyFile }, 'STRIPE_API_BASE_FORBIDDEN'],
      [{ api_base: 'http://8.8.8.8', key_file: goodKeyFile }, 'STRIPE_API_BASE_FORBIDDEN'],
      [{ api_base: 'http://127.0.0.1.evil.com', key_file: goodKeyFile }, 'STRIPE_API_BASE_FORBIDDEN'],
      [{ api_base: 'https://api.stripe.com@evil.com', key_file: goodKeyFile }, 'STRIPE_API_BASE_FORBIDDEN'],
    ]) {
      const rt = resolveTarget(req, { config: cfg });
      assert.equal(rt.ok, false);
      assert.equal(rt.code, expCode);
      const ex = await execute({ body: { pi_id: 'pi_guard_1', refund_minor: 500, currency_code: 'jpy', reason: '' } }, '0000000000000001', { config: cfg });
      assert.equal(ex.outcome, 'NOT_SENT');
      assert.equal(ex.code, expCode);
      const vr = await verify({ attempt_id: '0000000000000001', target_id: 'stripe-test:pi_guard_1', record_ref: null }, { config: cfg });
      assert.equal(vr.reachable, false);
      assert.equal(vr.found, false);
    }
    assert.equal(mock.getRequestLog().length, 0, 'ZERO HTTP requests sent on guardrail failures');

    // 4. H7 avoidance: bind MUST NOT trigger isRefundBind
    const okPlan = resolveTarget(req, { config: { api_base: origin, key_file: goodKeyFile } });
    assert.equal(okPlan.ok, true);
    assert.equal(isRefundBind(okPlan.plan.bind), false, 'H7 isRefundBind must be false');
    assert.equal(Object.hasOwn(okPlan.plan.bind, 'payment_intent'), false);
    assert.equal(Object.hasOwn(okPlan.plan.bind, 'amount'), false);
    assert.equal(Object.hasOwn(okPlan.plan.bind, 'currency'), false);
    assert.equal(okPlan.plan.target_id, 'stripe-test:pi_guard_1');

    // 5. Redaction helper
    const leaked = 'Error with Bearer rk_test_SECRET12345678 and sk_live_ABCDEF123456';
    const clean = sanitizeSecret(leaked, 'rk_test_SECRET12345678');
    assert.equal(clean.includes('rk_test_SECRET12345678'), false);
    assert.equal(clean.includes('sk_live_ABCDEF123456'), false);
    assert.equal(clean.includes('Bearer rk_test'), false);
  } finally {
    await mock.stop();
  }
});

// ============================================================================
// Suite 1b: sanitizeSecret wired into every adapter return path (defense in depth)
// ============================================================================
test('Redaction wiring: mock server echoing sk_test_/Bearer in error bodies is redacted in every adapter return path', async () => {
  const KEY = 'sk_test_echo_secret_0123456789';
  const mock = createMockStripeServer({
    expectedApiKey: KEY,
    paymentIntents: { pi_guard_1: { amount: 5000, currency: 'jpy' } },
  });
  const { origin } = await mock.start();
  const kf = join(WORK, 'echo.key');
  writeFileSync(kf, KEY + '\n', { mode: 0o600 });
  const cfg = { config: { api_base: origin, key_file: kf, http_timeout_ms: 2000 } };
  const plan = { body: { pi_id: 'pi_guard_1', refund_minor: 500, currency_code: 'jpy', reason: '' } };
  const assertClean = (label, obj) => {
    const s = JSON.stringify(obj);
    assert.equal(s.includes(KEY), false, `${label}: key echoed`);
    assert.equal(s.includes('sk_test_echo'), false, `${label}: key prefix echoed`);
    assert.equal(/Bearer\s+(?!\[REDACTED\])\S/.test(s), false, `${label}: Bearer token echoed`);
  };
  try {
    // execute: POST error bodies (400 -> NOT_SENT, 500 -> UNKNOWN) carry sanitized detail.note
    for (const [status, outcome, code] of [[400, 'NOT_SENT', 'STRIPE_HTTP_4XX'], [500, 'UNKNOWN', 'STRIPE_HTTP_5XX'], [429, 'UNKNOWN', 'STRIPE_HTTP_429']]) {
      mock.queuePostFault({ kind: 'echo_error', status });
      const ex = await execute(plan, '00000000000000e1', cfg);
      assert.equal(ex.outcome, outcome, JSON.stringify(ex));
      assert.equal(ex.code, code);
      assert.ok(ex.detail && typeof ex.detail.note === 'string', 'detail.note present');
      assert.ok(ex.detail.note.includes('[REDACTED'), 'detail.note shows redaction marker: ' + ex.detail.note);
      assertClean('execute ' + status, ex);
    }

    // verify by record_ref: GET /v1/refunds/{id} error body echoed
    mock.queueGetFault({ kind: 'echo_error', status: 500 });
    const v1 = await verify({ attempt_id: '00000000000000e1', lookup_k: '00000000000000e1', target_id: 'stripe-test:pi_guard_1', record_ref: 're_test_echo0001' }, cfg);
    assert.equal(v1.reachable, false);
    assertClean('verify by id', v1);

    // verify by list: GET /v1/refunds?payment_intent=... error body echoed
    mock.queueGetFault({ kind: 'echo_error', status: 400 });
    const v2 = await verify({ attempt_id: '00000000000000e1', lookup_k: '00000000000000e1', target_id: 'stripe-test:pi_guard_1', record_ref: null }, cfg);
    assert.equal(v2.reachable, false);
    assertClean('verify list', v2);

    // verify observed strings are sanitized (tampered status echoing a key)
    const ok = await execute(plan, '00000000000000e2', cfg);
    assert.equal(ok.outcome, 'DELIVERED');
    mock.tamperRefund(ok.record_ref, { status: 'failed_' + KEY });
    const v3 = await verify({ attempt_id: '00000000000000e2', lookup_k: '00000000000000e2', target_id: 'stripe-test:pi_guard_1', record_ref: ok.record_ref }, cfg);
    assert.equal(v3.found, true);
    assertClean('verify observed', v3);

    // network error path: sanitized note, no key
    const dead = { config: { api_base: 'http://127.0.0.1:9', key_file: kf, http_timeout_ms: 1000 } };
    const exDead = await execute(plan, '00000000000000e3', dead);
    assert.equal(exDead.outcome, 'UNKNOWN');
    assertClean('network error', exDead);

    // unexpected exception path (ctx getter throws a message containing the key)
    const throwingCtx = { get config() { throw new Error('boom ' + KEY + ' Bearer ' + KEY); } };
    const exThrow = await execute(plan, '00000000000000e4', throwingCtx);
    assert.equal(exThrow.outcome, 'UNKNOWN');
    assert.equal(exThrow.code, 'STRIPE_ADAPTER_EXCEPTION');
    assertClean('execute exception', exThrow);
    const rtThrow = resolveTarget({ request_id: '00000000000000e4', args: {} }, throwingCtx);
    assert.equal(rtThrow.ok, false);
    assertClean('resolveTarget exception', rtThrow);
    const vThrow = await verify({ attempt_id: '00000000000000e4' }, throwingCtx);
    assert.equal(vThrow.reachable, false);
    assertClean('verify exception', vThrow);
  } finally {
    await mock.stop();
  }
});

// ============================================================================
// Suite 2: Broker Direct Path E2E (Real guard-broker.mjs + Mock Stripe Server)
// ============================================================================
test('Broker Direct E2E: pre/card approval, caps, 429/500/timeout, lost_after_commit+restart, lost_before_commit, tamper, pending, has_more, HMAC audit', { timeout: 120000 }, async () => {
  const TEST_KEY = 'rk_test_broker_direct_secret_9876543210';
  const mock = createMockStripeServer({
    expectedApiKey: TEST_KEY,
    paymentIntents: {
      pi_ok_1: { amount: 10000, currency: 'jpy' },
      pi_ok_2: { amount: 10000, currency: 'jpy' },
      pi_ok_3: { amount: 10000, currency: 'jpy' },
      pi_ok_4: { amount: 10000, currency: 'jpy' },
      pi_ok_5: { amount: 10000, currency: 'jpy' },
      pi_ok_6: { amount: 10000, currency: 'jpy' },
      pi_ok_7: { amount: 10000, currency: 'jpy' },
      pi_ok_8: { amount: 10000, currency: 'jpy' },
      pi_other_1: { amount: 10000, currency: 'jpy' },
    },
  });
  const { origin } = await mock.start();

  const uid = process.getuid();
  const d = join(WORK, 'direct');
  mkdirSync(d, { mode: 0o700 });
  const bdir = join(d, 'b');
  mkdirSync(bdir, { mode: 0o700 });
  mkdirSync(join(bdir, 'actuator-config'), { mode: 0o700 });
  const K = setupKeys(d);
  const H = buildBrokerHelpers(d);

  // Store test key ONLY in Broker-side 0600 file
  const keyFile = join(bdir, 'stripe-test.key');
  writeFileSync(keyFile, TEST_KEY + '\n', { mode: 0o600 });

  writeFileSync(join(bdir, 'actuator-config', 'stripetest.refund.json'), JSON.stringify({
    api_base: origin,
    key_file: keyFile,
    http_timeout_ms: 400,
    max_list_pages: 3,
    allowed_currencies: ['jpy', 'usd'],
  }), { mode: 0o600 });

  const hmacKey = join(bdir, 'ev.key');
  writeFileSync(hmacKey, randomBytes(32), { mode: 0o600 });
  const exp = new Date(Date.now() + 3600000).toISOString();
  const delPre = {
    v: 1, delegator: 'owner:local', agent: 'agent:stripe', op_kind: 'stripetest.refund',
    target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_ok_*' },
    conditions: [{ fact: 'refund_minor', cmp: 'le', value: 5000 }],
    expires_at: exp, approval: 'pre',
  };
  const delCard = { ...delPre, approval: 'card' };
  const delPath = join(bdir, 'delegations.json');
  writeFileSync(delPath, JSON.stringify([delPre, delCard]), { mode: 0o600 });

  // Compute delegation_sha using real tools/delegation-sha.mjs --manifest
  const dsOut = runNode(DEL_SHA_CLI, ['--manifest', MANIFEST_PATH, delPath]);
  assert.equal(dsOut.rc, 0, dsOut.err);
  const [delPreSha, delCardSha] = dsOut.out.trim().split('\n');
  assert.equal(delPreSha, delegationSha(delPre));
  assert.equal(delCardSha, delegationSha(delCard));

  writeFileSync(join(bdir, 'guard-broker.json'), JSON.stringify({
    evidence_key_path: hmacKey,
    allowed_uids: [uid],
    delegations_path: delPath,
    agents: { 'agent:stripe': [uid] },
    actuators: { 'stripetest.refund': {} },
    actuator_manifest: MANIFEST_PATH,
    approval: { mode: 'test', allowed_signers: K.allowedSigners, krl: K.krl, sig_dir: K.sshDir },
    grants: { owner_signers: K.ownerSigners, krl: K.krl, principal: 'owner@orimusu', sig_dir: K.sshDir },
    prepare_rate: { window_ms: 60000, max: 120 },
  }), { mode: 0o600 });

  const bSock = join(TMP_ROOT, 'sb1.sock');
  createdSocks.push(bSock);
  assert.ok(Buffer.byteLength(bSock) <= 107);

  let B = await startBroker({ bdir, bSock, H });
  const collectedResponses = [];
  const ask = async (msg) => {
    const r = await B.call(msg);
    collectedResponses.push(JSON.stringify(r));
    return r;
  };

  function signApproval(args, requestId) {
    const cur = args.currency_code.toLowerCase();
    const reason = args.reason || '';
    const content = `stripe-test refund ${args.pi_id} ${args.refund_minor} ${cur}${reason ? ' (' + reason + ')' : ''}`;
    const bind = { pi_id: args.pi_id, refund_minor: args.refund_minor, currency_code: cur, reason_sha256: sha(reason), api_origin: origin };
    const digest = sha(JSON.stringify(['stripetest.refund', args.pi_id, args.refund_minor, cur, sha(reason)]));
    const pv = buildCorePreview({
      op_kind: 'stripetest.refund', target_kind: 'stripe_test_pi', target_id: 'stripe-test:' + args.pi_id,
      ownerSpec: { risk_class: 'money', reversible: false, target_charset: 'ascii' },
      budget: { amount: args.refund_minor, unit: cur.toUpperCase(), exponent: cur === 'jpy' ? 0 : 2 },
      precondition: { enforced_by: 'broker_recheck', kind: 'pi_refund_cap', expected: `${args.pi_id}:${cur}:any` },
      body_content: content, body_sha256: digest,
      adapter_note: reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund',
    });
    const st = buildStatement({
      kind: 'approve', nonce: randomBytes(16).toString('hex'), op: 'stripetest.refund',
      env: 'E-C', recipient: { id: 'stripe-test:' + args.pi_id },
      preview: { text: content }, labels: { c: 'public', i: 'clean' },
      expires_at: new Date(Date.now() + 600000).toISOString(),
      bind_sha256: bindSha256(bind),
      preview_sha256: pv.preview_sha256,
    });
    const sig = sshSign(K.ownerKey, 'immune-guard-test-v1', st.bytes);
    assert.ok(sig);
    return { statement: st.bytes.toString('utf8'), sig, content, bind, preview_sha256: pv.preview_sha256 };
  }

  try {
    // 1. Out-of-scope target & over-cap denials (0 commits)
    const overCap = await ask({
      op: 'actuate', request_id: '1000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: { pi_id: 'pi_ok_1', refund_minor: 5001, currency_code: 'JPY', reason: 'requested_by_customer' },
    });
    assert.equal(overCap.verdict, 'DENIED');
    assert.equal(mock.getRefunds().length, 0);

    const outTarget = await ask({
      op: 'actuate', request_id: '1000000000000002', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: { pi_id: 'pi_other_1', refund_minor: 1000, currency_code: 'JPY', reason: 'requested_by_customer' },
    });
    assert.equal(outTarget.verdict, 'DENIED');
    assert.equal(mock.getRefunds().length, 0);

    // 2. Normal refund via approval:"pre" -> DELIVERED + MATCH
    const a1 = { pi_id: 'pi_ok_1', refund_minor: 1200, currency_code: 'JPY', reason: 'requested_by_customer' };
    const p1 = signApproval(a1, '2000000000000001');
    const r1 = await ask({
      op: 'actuate', request_id: '2000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: a1, proof: { statement: p1.statement, sig: p1.sig },
    });
    assert.equal(r1.verdict, 'ADMITTED', JSON.stringify(r1));
    assert.equal(r1.outcome, 'DELIVERED');
    assert.equal(r1.verify, 'MATCH');
    assert.match(r1.record_ref, /^re_test_/);
    assert.equal(mock.getRefunds().length, 1);

    // 3. Normal refund via approval:"card" (Broker card creation + owner card approval) -> DELIVERED + MATCH
    const a2 = { pi_id: 'pi_ok_2', refund_minor: 2000, currency_code: 'JPY', reason: 'duplicate' };
    const p2 = signApproval(a2, '2000000000000002');
    const r2a = await ask({
      op: 'actuate', request_id: '2000000000000002', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delCardSha,
      args: a2, proof: { statement: p2.statement, sig: p2.sig },
    });
    assert.equal(r2a.verdict, 'UNRESOLVED');
    assert.equal(r2a.reason, 'CARD_PENDING');
    const pendCard = await ask({ op: 'actuate_pending' });
    const card = pendCard.cards.find((c) => c.request_id === '2000000000000002');
    assert.ok(card && typeof card.statement === 'string', 'pending card shown');
    const cardSig = sshSign(K.ownerKey, 'immune-guard-test-v1', Buffer.from(card.statement, 'utf8'));
    const cardApp = await ask({ op: 'actuate_approve', request_id: '2000000000000002', sig: cardSig });
    assert.equal(cardApp.approved, true, JSON.stringify(cardApp));
    const p2b = signApproval(a2, '2000000000000002');
    const r2b = await ask({
      op: 'actuate', request_id: '2000000000000002', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delCardSha,
      args: a2, proof: { statement: p2b.statement, sig: p2b.sig },
    });
    assert.equal(r2b.verdict, 'ADMITTED', JSON.stringify(r2b));
    assert.equal(r2b.outcome, 'DELIVERED');
    assert.equal(r2b.verify, 'MATCH');
    assert.equal(mock.getRefunds().length, 2);

    // 4. Tampering detection (amount, currency, status, payment_intent mismatch -> MISMATCH; restore -> MATCH)
    const ref1 = r1.record_ref;
    for (const [field, badVal, origVal] of [
      ['amount', 9999, 1200],
      ['currency', 'usd', 'jpy'],
      ['status', 'failed', 'succeeded'],
      ['payment_intent', 'pi_ok_999', 'pi_ok_1'],
    ]) {
      mock.tamperRefund(ref1, { [field]: badVal });
      const vm = await ask({ op: 'actuate_verify', attempt_id: '2000000000000001' });
      assert.equal(vm.result, 'MISMATCH', `tampered ${field} must yield MISMATCH`);
      mock.tamperRefund(ref1, { [field]: origVal });
    }
    const vRestored = await ask({ op: 'actuate_verify', attempt_id: '2000000000000001' });
    assert.equal(vRestored.result, 'MATCH');

    // 5. HTTP 429, HTTP 500, timeout on execute -> UNKNOWN; and on verify -> UNREACHABLE (resolved: null)
    for (const [idx, fault, expCode] of [
      [1, '429', 'STRIPE_HTTP_429'],
      [2, '500', 'STRIPE_HTTP_5XX'],
      [3, 'timeout', 'STRIPE_HTTP_TIMEOUT'],
    ]) {
      const rid = `300000000000000${idx}`;
      const args = { pi_id: 'pi_ok_3', refund_minor: 300 + idx, currency_code: 'JPY', reason: '' };
      const pr = signApproval(args, rid);
      mock.queuePostFault(fault);
      const rr = await ask({
        op: 'actuate', request_id: rid, agent: 'agent:stripe',
        op_kind: 'stripetest.refund', delegation_sha: delPreSha,
        args, proof: { statement: pr.statement, sig: pr.sig },
      });
      assert.equal(rr.verdict, 'ADMITTED');
      assert.equal(rr.outcome, 'UNKNOWN');
      assert.equal(rr.code, expCode);

      // Verify when GET also returns the same fault -> UNREACHABLE (NEVER NOT_FOUND!)
      mock.queueGetFault(fault);
      const vv = await ask({ op: 'actuate_verify', attempt_id: rid });
      assert.equal(vv.result, 'UNREACHABLE');
      assert.equal(vv.resolved, null);

      // Once GET succeeds and list is empty (has_more: false) -> NOT_FOUND -> not_executed
      const vv2 = await ask({ op: 'actuate_verify', attempt_id: rid });
      assert.equal(vv2.result, 'NOT_FOUND');
      assert.equal(vv2.resolved, 'not_executed');
    }

    // 6. lost_after_commit + real Broker restart + reconcile -> MATCH (0 duplicates)
    const aLac = { pi_id: 'pi_ok_4', refund_minor: 1500, currency_code: 'JPY', reason: 'requested_by_customer' };
    const pLac = signApproval(aLac, '4000000000000001');
    mock.queuePostFault('lost_after_commit');
    const rLac = await ask({
      op: 'actuate', request_id: '4000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: aLac, proof: { statement: pLac.statement, sig: pLac.sig },
    });
    assert.equal(rLac.verdict, 'ADMITTED');
    assert.equal(rLac.outcome, 'UNKNOWN');
    assert.equal(rLac.record_ref, null);
    assert.equal(mock.getRefunds().length, 3, 'refund was committed on mock Stripe');

    // Restart Broker daemon (SIGKILL to simulate crash)
    const brokerLogsBeforeRestart = B.logs();
    await B.stop('SIGKILL');
    B = await startBroker({ bdir, bSock, H });

    const pendAfter = await ask({ op: 'actuate_pending' });
    assert.ok(pendAfter.attempts.some((a) => a.attempt_id === '4000000000000001' && a.state === 'UNKNOWN'));
    const vLac = await ask({ op: 'actuate_verify', attempt_id: '4000000000000001' });
    assert.equal(vLac.result, 'MATCH');
    assert.equal(vLac.resolved, 'delivered');
    assert.equal(mock.getRefunds().length, 3, 'still 3 refunds, 0 duplicates');

    // 7. lost_before_commit -> reconcile -> NOT_FOUND -> not_executed
    const aLbc = { pi_id: 'pi_ok_5', refund_minor: 800, currency_code: 'JPY', reason: '' };
    const pLbc = signApproval(aLbc, '5000000000000001');
    mock.queuePostFault('lost_before_commit');
    const rLbc = await ask({
      op: 'actuate', request_id: '5000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: aLbc, proof: { statement: pLbc.statement, sig: pLbc.sig },
    });
    assert.equal(rLbc.outcome, 'UNKNOWN');
    const vLbc = await ask({ op: 'actuate_verify', attempt_id: '5000000000000001' });
    assert.equal(vLbc.result, 'NOT_FOUND');
    assert.equal(vLbc.resolved, 'not_executed');

    // 8. Delayed reflection (status: "pending") -> UNKNOWN / UNREACHABLE (fail-closed), then succeeded -> MATCH
    const aPend = { pi_id: 'pi_ok_6', refund_minor: 900, currency_code: 'JPY', reason: '' };
    const pPend = signApproval(aPend, '6000000000000001');
    mock.queuePostFault('delayed_pending');
    const rPend = await ask({
      op: 'actuate', request_id: '6000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: aPend, proof: { statement: pPend.statement, sig: pPend.sig },
    });
    assert.equal(rPend.outcome, 'PENDING');
    assert.equal(rPend.code, 'STRIPE_REFUND_PENDING');
    const vPend1 = await ask({ op: 'actuate_verify', attempt_id: '6000000000000001' });
    assert.equal(vPend1.result, 'PENDING', 'pending refund must stay non-terminal PENDING');
    assert.equal(vPend1.resolved, null);
    // Transition refund to succeeded on Stripe -> verify now returns MATCH & delivered
    mock.tamperRefund(rPend.record_ref, { status: 'succeeded' });
    const vPend2 = await ask({ op: 'actuate_verify', attempt_id: '6000000000000001' });
    assert.equal(vPend2.result, 'MATCH');
    assert.equal(vPend2.resolved, 'delivered');

    // 9. Unexhausted pagination (has_more: true without match) -> UNREACHABLE (NEVER NOT_FOUND!)
    const aHm = { pi_id: 'pi_ok_7', refund_minor: 700, currency_code: 'JPY', reason: '' };
    const pHm = signApproval(aHm, '7000000000000001');
    mock.queuePostFault('lost_before_commit');
    const rHm = await ask({
      op: 'actuate', request_id: '7000000000000001', agent: 'agent:stripe',
      op_kind: 'stripetest.refund', delegation_sha: delPreSha,
      args: aHm, proof: { statement: pHm.statement, sig: pHm.sig },
    });
    assert.equal(rHm.outcome, 'UNKNOWN');
    mock.queueGetFault('has_more_unexhausted');
    const vHm1 = await ask({ op: 'actuate_verify', attempt_id: '7000000000000001' });
    assert.equal(vHm1.result, 'UNREACHABLE', 'has_more:true with 0 matches must be UNREACHABLE');
    assert.equal(vHm1.resolved, null);

    // Also test multi-page has_more hitting max_list_pages cap
    mock.addDummyRefund({ id: 're_test_dummy1', payment_intent: 'pi_ok_7', amount: 10, currency: 'jpy', status: 'succeeded', metadata: { immune_attempt_id: 'other' } });
    mock.setForcedHasMore(true);
    const vHm2 = await ask({ op: 'actuate_verify', attempt_id: '7000000000000001' });
    assert.equal(vHm2.result, 'UNREACHABLE', 'hitting max_list_pages with has_more:true must be UNREACHABLE');
    assert.equal(vHm2.resolved, null);
    mock.setForcedHasMore(false);

    // 10. HMAC Ledger Audit + verify-actuate-record.mjs CLI check
    const brokerLogsAfter = B.logs();
    await B.stop('SIGTERM');
    B = null;

    const journalPath = join(bdir, 'actuator-journal.jsonl');
    const anchorPath = join(bdir, 'actuator-journal.jsonl.anchor');
    const journalText = readFileSync(journalPath, 'utf8');
    const { hmac } = loadEvidenceKey(hmacKey);
    const ch = checkJournalChain(journalText, hmac);
    assert.equal(ch.ok, true, ch.code);
    const an = checkJournalAnchor(ch, readFileSync(anchorPath, 'utf8'), hmac);
    assert.equal(an.ok, true, an.code);

    // Also verify record req-pre-1 via standalone tools/verify-actuate-record.mjs CLI
    const stPath = join(d, 'st1.txt');
    const sigPath = join(d, 'sig1.txt');
    const d1Path = join(d, 'del1.json');
    writeFileSync(stPath, p1.statement, { mode: 0o600 });
    writeFileSync(sigPath, p1.sig, { mode: 0o600 });
    writeFileSync(d1Path, JSON.stringify(delPre), { mode: 0o600 });
    const vrCli = runNode(VERIFY_REC_CLI, [], {}, JSON.stringify({
      journal_path: journalPath,
      anchor_path: anchorPath,
      key_path: hmacKey,
      statement_path: stPath,
      sig_path: sigPath,
      delegation_path: d1Path,
      approval: { mode: 'test', allowed_signers: K.allowedSigners, krl: K.krl, sig_dir: K.sshDir },
      expect: {
        attempt_id: '2000000000000001',
        op_kind: 'stripetest.refund',
        target_kind: 'stripe_test_pi',
        target_id: 'stripe-test:pi_ok_1',
        content: p1.content,
        bind: p1.bind,
        body_digest: sha(JSON.stringify(['stripetest.refund', 'pi_ok_1', 1200, 'jpy', sha('requested_by_customer')])),
        preview_sha256: p1.preview_sha256,
        record_ref: r1.record_ref,
        delegation_sha: delPreSha,
      },
    }));
    assert.equal(vrCli.rc, 0, vrCli.out + vrCli.err);
    const vrObj = JSON.parse(vrCli.out.trim());
    assert.equal(vrObj.ok, true);
    assert.equal(vrObj.attempt_id, '2000000000000001');

    // 11. Zero key leakage across ALL responses, logs, and journal files
    for (const [label, blob] of [
      ['broker responses', collectedResponses.join('\n')],
      ['broker logs before restart', brokerLogsBeforeRestart],
      ['broker logs after restart', brokerLogsAfter],
      ['actuator-journal.jsonl', journalText],
      ['verify-actuate-record output', vrCli.out + vrCli.err],
    ]) {
      assert.equal(blob.includes(TEST_KEY), false, `LEAKED key in ${label}`);
      assert.equal(blob.includes('rk_test_broker_direct'), false, `LEAKED key prefix in ${label}`);
    }
  } finally {
    if (B) await B.stop('SIGTERM');
    await mock.stop();
  }
});

// ============================================================================
// Suite 3: MCP Path E2E (Real guard-mcp + guard-broker + guard-approve-mcp)
// ============================================================================
test('MCP Path E2E: card delegation single approval, caps/out-of-scope, lost_after_commit+restart, lost_before_commit REREQUEST_BLOCKED, HMAC audit, 0 key leak', { timeout: 120000 }, async () => {
  const TEST_KEY = 'rk_test_mcp_path_secret_1122334455';
  const mock = createMockStripeServer({
    expectedApiKey: TEST_KEY,
    paymentIntents: {
      pi_mcp_1: { amount: 10000, currency: 'jpy' },
      pi_mcp_2: { amount: 10000, currency: 'jpy' },
      pi_mcp_3: { amount: 10000, currency: 'jpy' },
      pi_other_mcp: { amount: 10000, currency: 'jpy' },
    },
  });
  const { origin } = await mock.start();

  const uid = process.getuid();
  const d = join(WORK, 'mcp');
  mkdirSync(d, { mode: 0o700 });
  const bdir = join(d, 'b');
  mkdirSync(bdir, { mode: 0o700 });
  mkdirSync(join(bdir, 'actuator-config'), { mode: 0o700 });
  const mcpDir = join(d, 'm');
  mkdirSync(mcpDir, { mode: 0o700 });
  const storeDir = join(mcpDir, 's');
  mkdirSync(storeDir, { mode: 0o700 });
  const rcvDir = join(mcpDir, 'r');
  mkdirSync(rcvDir, { mode: 0o700 });

  const K = setupKeys(d);
  const H = buildBrokerHelpers(d);

  // Key stored ONLY in Broker-side 0600 file (guard-mcp never has access or env)
  const keyFile = join(bdir, 'stripe-test.key');
  writeFileSync(keyFile, TEST_KEY + '\n', { mode: 0o600 });

  writeFileSync(join(bdir, 'actuator-config', 'stripetest.refund.json'), JSON.stringify({
    api_base: origin,
    key_file: keyFile,
    http_timeout_ms: 1000,
    max_list_pages: 3,
    allowed_currencies: ['jpy', 'usd'],
  }), { mode: 0o600 });

  const hmacKey = join(bdir, 'ev.key');
  writeFileSync(hmacKey, randomBytes(32), { mode: 0o600 });
  const exp = new Date(Date.now() + 3600000).toISOString();
  const delCard = {
    v: 1, delegator: 'owner:local', agent: 'agent:stripe-mcp', op_kind: 'stripetest.refund',
    target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_mcp_*' },
    conditions: [{ fact: 'refund_minor', cmp: 'le', value: 5000 }],
    expires_at: exp, approval: 'card',
  };
  const delPath = join(bdir, 'delegations.json');
  writeFileSync(delPath, JSON.stringify([delCard]), { mode: 0o600 });

  const dsOut = runNode(DEL_SHA_CLI, ['--manifest', MANIFEST_PATH, delPath]);
  assert.equal(dsOut.rc, 0, dsOut.err);
  const delCardSha = dsOut.out.trim();
  assert.equal(delCardSha, delegationSha(delCard));

  writeFileSync(join(bdir, 'guard-broker.json'), JSON.stringify({
    evidence_key_path: hmacKey,
    allowed_uids: [uid],
    delegations_path: delPath,
    agents: { 'agent:stripe-mcp': [uid] },
    actuators: { 'stripetest.refund': {} },
    actuator_manifest: MANIFEST_PATH,
    approval: { mode: 'test', allowed_signers: K.allowedSigners, krl: K.krl, sig_dir: K.sshDir },
    grants: { owner_signers: K.ownerSigners, krl: K.krl, principal: 'owner@orimusu', sig_dir: K.sshDir },
    prepare_rate: { window_ms: 60000, max: 60 },
  }), { mode: 0o600 });

  const bSock = join(TMP_ROOT, 'sb2.sock');
  const rcvSock = join(TMP_ROOT, 'sa2.sock');
  createdSocks.push(bSock, rcvSock);
  assert.ok(Buffer.byteLength(bSock) <= 107);
  assert.ok(Buffer.byteLength(rcvSock) <= 107);

  let B = await startBroker({ bdir, bSock, H });
  let mcp = null;
  let brokerLogs1 = '';

  try {
    // Owner-signed charter (light profile)
    const charterDir = join(d, 'charter');
    const cInit = runNode(CHARTER_CLI, [
      'init', '--dir', charterDir, '--id', 'stripe-mcp', '--profile', 'light',
      '--broker-socket', bSock, '--agent', 'agent:stripe-mcp',
      '--delegation', 'stripetest.refund=' + delCardSha,
      '--tools', 'stripe_test_refund', '--expires-at', exp,
      '--purpose', 'Stripe Test Mode Refund MCP E2E',
    ]);
    assert.equal(cInit.rc, 0, cInit.err + cInit.out);
    const cSign = runNode(CHARTER_CLI, ['sign', '--dir', charterDir, '--key', K.ownerKey, '--local']);
    assert.equal(cSign.rc, 0, cSign.err + cSign.out);

    // Pins via tools/mcp-pin.mjs
    const pinTool = runNode(MCP_PIN_CLI, ['tool-list', '--manifest', MANIFEST_PATH, 'stripe_test_refund']);
    assert.equal(pinTool.rc, 0, pinTool.err);
    const pinS4 = runNode(MCP_PIN_CLI, ['s4-tree', WT, '--owner-uid', String(uid)]);
    assert.equal(pinS4.rc, 0, pinS4.err);

    const mcpCfgPath = join(mcpDir, 'guard-mcp.json');
    writeFileSync(mcpCfgPath, JSON.stringify({
      version: 1,
      profile: 'light',
      expose: ['stripe_test_refund'],
      tool_table_pin: pinTool.out.trim(),
      actuator_manifest: MANIFEST_PATH,
      guard_host_uids: [],
      guard_uid_enabled: false,
      block_store_path: join(storeDir, 'block.jsonl'),
      nonce_store_path: join(storeDir, 'nonce.jsonl'),
      owner_clear: {
        namespace: 'immune-guard-mcp-clear-v1',
        principal: K.clearPrincipal,
        allowed_signers: K.clearSigners,
        profile: K.clearProfile,
        krl: K.krl,
      },
      lock_path: join(mcpDir, 'shell.lock'),
      approval_receiver: { socket_path: rcvSock, journal_path: join(rcvDir, 'rcv.jsonl') },
      guard_wiring: {
        s4_dir: WT,
        s4_src_sha256: pinS4.out.trim(),
        host_module: join(WT, 'src', 'mcp', 'prod-host.mjs'),
        host_options: {
          profile: 'light',
          signer_mode: 'local',
          broker_socket: bSock,
          agent: 'agent:stripe-mcp',
          delegations: { 'stripetest.refund': delCardSha },
          charter_dir: charterDir,
          charter_id: 'stripe-mcp',
          signer: { allowed_signers: K.allowedSigners, krl: K.krl, sig_dir: K.sshDir },
          labels: LABELS_FILE,
        },
      },
    }), { mode: 0o600 });

    mcp = createMcpClient(mcpCfgPath);
    await mcp.init();

    const tl = await mcp.req(2, 'tools/list', {});
    assert.deepEqual(tl.result.tools.map((t) => t.name), ['stripe_test_refund', 'guard_status']);

    let rpcId = 10;
    const callTool = (name, args) => mcp.req(++rpcId, 'tools/call', { name, arguments: args });
    const statusOf = async (pid) => parseSc(await callTool('guard_status', { pending_id: pid }));
    const journalRows = () => readFileSync(join(bdir, 'actuator-journal.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));

    // 1. Out-of-scope target & over-cap denials via MCP (0 commits)
    const over = parseSc(await callTool('stripe_test_refund', { pi_id: 'pi_mcp_1', refund_minor: 5001, currency_code: 'JPY', reason: 'requested_by_customer' }));
    assert.equal(over.status, 'refused');
    assert.equal(over.code, 'DELEGATION_CONDITION_VIOLATED');
    assert.equal(mock.getRefunds().length, 0);

    const outTgt = parseSc(await callTool('stripe_test_refund', { pi_id: 'pi_other_mcp', refund_minor: 1000, currency_code: 'JPY', reason: 'requested_by_customer' }));
    assert.equal(outTgt.status, 'refused');
    assert.equal(outTgt.code, 'DELEGATION_TARGET_OUT_OF_SCOPE');
    assert.equal(mock.getRefunds().length, 0);

    // 2. approval:"card" delegation via MCP -> SINGLE owner card approval -> executed -> MATCH
    const c1 = parseSc(await callTool('stripe_test_refund', { pi_id: 'pi_mcp_1', refund_minor: 1500, currency_code: 'JPY', reason: 'requested_by_customer' }));
    assert.equal(c1.status, 'pending_approval', JSON.stringify(c1));
    assert.equal(mock.getRefunds().length, 0);

    const app1 = await runNodeAsync(APPROVE_MCP, ['approve', '--socket', rcvSock, '--pending-id', c1.pending_id, '--key', K.ownerKey, '--confirm', 'stripe-test:pi_mcp_1', '--ns', 'immune-guard-test-v1']);
    assert.equal(app1.rc, 0, app1.err + app1.out);

    const st1 = await statusOf(c1.pending_id);
    assert.equal(st1.status, 'executed', JSON.stringify(st1));
    assert.equal(mock.getRefunds().length, 1);

    const begins1 = journalRows().filter((r) => r.type === 'begin');
    assert.equal(begins1.length, 1);
    const aid1 = begins1[0].attempt_id;
    assert.equal(journalRows().filter((r) => r.type === 'card').length, 0, 'no second Broker card created');
    const v1 = await B.call({ op: 'actuate_verify', attempt_id: aid1 });
    assert.equal(v1.result, 'MATCH');

    // 3. lost_after_commit + Broker restart recovery via MCP -> reconcile MATCH
    const c2 = parseSc(await callTool('stripe_test_refund', { pi_id: 'pi_mcp_2', refund_minor: 2200, currency_code: 'JPY', reason: 'duplicate' }));
    assert.equal(c2.status, 'pending_approval');
    mock.queuePostFault('lost_after_commit');
    const app2 = await runNodeAsync(APPROVE_MCP, ['approve', '--socket', rcvSock, '--pending-id', c2.pending_id, '--key', K.ownerKey, '--confirm', 'stripe-test:pi_mcp_2', '--ns', 'immune-guard-test-v1']);
    assert.match(app2.err + app2.out, /UNKNOWN/, 'guard-approve-mcp reports UNKNOWN on lost_after_commit');
    const st2 = await statusOf(c2.pending_id);
    assert.equal(st2.status, 'unknown', JSON.stringify(st2));
    assert.equal(mock.getRefunds().length, 2, 'committed on Stripe despite response drop');

    // Restart Broker (and restart MCP client against restarted Broker)
    const mcpStdout1 = mcp.stdout();
    const mcpStderr1 = mcp.stderr();
    await mcp.stop();
    mcp = null;
    brokerLogs1 = B.logs();
    await B.stop('SIGKILL');
    B = await startBroker({ bdir, bSock, H });

    const pend2 = await B.call({ op: 'actuate_pending' });
    const lacAtt = pend2.attempts.find((a) => a.state === 'UNKNOWN');
    assert.ok(lacAtt);
    const v2 = await B.call({ op: 'actuate_verify', attempt_id: lacAtt.attempt_id });
    assert.equal(v2.result, 'MATCH');
    assert.equal(v2.resolved, 'delivered');
    assert.equal(mock.getRefunds().length, 2, '0 duplicate refunds');

    mcp = createMcpClient(mcpCfgPath);
    await mcp.init();

    // 4. lost_before_commit via MCP -> reconcile NOT_FOUND -> REREQUEST_BLOCKED fail-closed
    const lbcArgs = { pi_id: 'pi_mcp_3', refund_minor: 750, currency_code: 'JPY', reason: 'requested_by_customer' };
    const c3 = parseSc(await callTool('stripe_test_refund', lbcArgs));
    assert.equal(c3.status, 'pending_approval');
    mock.queuePostFault('lost_before_commit');
    const app3 = await runNodeAsync(APPROVE_MCP, ['approve', '--socket', rcvSock, '--pending-id', c3.pending_id, '--key', K.ownerKey, '--confirm', 'stripe-test:pi_mcp_3', '--ns', 'immune-guard-test-v1']);
    assert.match(app3.err + app3.out, /UNKNOWN/, 'guard-approve-mcp reports UNKNOWN on lost_before_commit');
    const st3 = await statusOf(c3.pending_id);
    assert.equal(st3.status, 'unknown', JSON.stringify(st3));

    const pend3 = await B.call({ op: 'actuate_pending' });
    const lbcAtt = pend3.attempts.find((a) => a.state === 'UNKNOWN');
    assert.ok(lbcAtt);
    const v3 = await B.call({ op: 'actuate_verify', attempt_id: lbcAtt.attempt_id });
    assert.equal(v3.result, 'NOT_FOUND');
    assert.equal(v3.resolved, 'not_executed');

    // Re-requesting the exact same args via MCP MUST be REREQUEST_BLOCKED until signed owner clear
    const blocked = parseSc(await callTool('stripe_test_refund', lbcArgs));
    assert.equal(blocked.status, 'refused', JSON.stringify(blocked));
    assert.equal(blocked.code, 'REREQUEST_BLOCKED');

    // 5. HMAC Ledger Audit + Zero key leakage across MCP & Broker artifacts
    const mcpStdout = mcp.stdout();
    const mcpStderr = mcp.stderr();
    await mcp.stop();
    mcp = null;
    const brokerLogs2 = B.logs();
    await B.stop('SIGTERM');
    B = null;

    const journalText = readFileSync(join(bdir, 'actuator-journal.jsonl'), 'utf8');
    const { hmac } = loadEvidenceKey(hmacKey);
    const ch = checkJournalChain(journalText, hmac);
    assert.equal(ch.ok, true, ch.code);
    const an = checkJournalAnchor(ch, readFileSync(join(bdir, 'actuator-journal.jsonl.anchor'), 'utf8'), hmac);
    assert.equal(an.ok, true, an.code);

    const blockText = existsSync(join(storeDir, 'block.jsonl')) ? readFileSync(join(storeDir, 'block.jsonl'), 'utf8') : '';
    const rcvText = existsSync(join(rcvDir, 'rcv.jsonl')) ? readFileSync(join(rcvDir, 'rcv.jsonl'), 'utf8') : '';
    for (const [label, blob] of [
      ['mcp stdout 1', mcpStdout1],
      ['mcp stderr 1', mcpStderr1],
      ['mcp stdout 2', mcpStdout],
      ['mcp stderr 2', mcpStderr],
      ['broker logs 1', brokerLogs1],
      ['broker logs 2', brokerLogs2],
      ['actuator-journal.jsonl', journalText],
      ['block.jsonl', blockText],
      ['rcv.jsonl', rcvText],
    ]) {
      assert.equal(blob.includes(TEST_KEY), false, `LEAKED key in ${label}`);
      assert.equal(blob.includes('rk_test_mcp_path'), false, `LEAKED key prefix in ${label}`);
    }
  } finally {
    if (mcp) await mcp.stop();
    if (B) await B.stop('SIGTERM');
    await mock.stop();
  }
});
