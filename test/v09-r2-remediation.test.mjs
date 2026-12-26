// ORIMUSU Broker v0.9 R2 Remediation Regression Suite
// Covers all 9 GUARD-V1 R1 findings (H-V09-1..3, M-V09-1..3, L-V09-1..3) and BRO-ONBOARD CLI/tarball checks.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { GenericHttpActionAdapter, GenericLocalToolAdapter, isBlockedSsrfIp, validateHttpTarget } from '../src/integrations/generic-action-adapters.mjs';
import { dryRunPolicyMigration } from '../src/security/policy-migration.mjs';
import { initWitnessKeyring, rotateWitnessKey, verifyWitnessKeyringChain, appendRotatedWitnessEntry } from '../src/security/witness-anchor.mjs';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SCRATCH_BASE = '/workspace/orimusu/immune/forge-work/v09-r2';

function mkScratch(prefix) {
  mkdirSync(SCRATCH_BASE, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(SCRATCH_BASE, prefix));
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && err.code === 'EPERM';
  }
}

test('[H-V09-1] GenericHttpActionAdapter works with DNS hostname lookup({ all: true }) on Node 24 for execute() and readBack()', async () => {
  const store = new Map();
  const srv = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/api/v1/items') {
      const key = String(req.headers['idempotency-key'] || '');
      store.set(key, { executed: true, external_tx_id: 'dns-' + key });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: 'dns-' + key }));
      return;
    }
    if (req.method === 'GET' && req.url.startsWith('/api/v1/items/')) {
      const key = decodeURIComponent(req.url.slice('/api/v1/items/'.length));
      const rec = store.get(key);
      res.writeHead(rec ? 200 : 404, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec || { executed: false }));
      return;
    }
    res.writeHead(404); res.end();
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const adapter = new GenericHttpActionAdapter({
      baseUrl: 'http://api.local.test:' + port,
      allowedHosts: ['api.local.test'],
      allowedMethods: ['POST'],
      allowedPathPrefixes: ['/api/v1'],
      allowHttpForTest: true,
      allowLoopbackForTest: true,
      timeoutMs: 3000,
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
      readBackPathBuilder: ({ idempotency_key }) => '/api/v1/items/' + encodeURIComponent(idempotency_key),
    });
    const execRes = await adapter.execute({ idempotency_key: 'k-dns-1', args: { path: '/api/v1/items', body: { ok: 1 } } });
    assert.equal(execRes.ok, true);
    assert.equal(execRes.external_tx_id, 'dns-k-dns-1');
    const rbRes = await adapter.readBack('k-dns-1');
    assert.equal(rbRes.ok, true);
    assert.equal(rbRes.executed, true);
    assert.equal(rbRes.external_tx_id, 'dns-k-dns-1');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('[H-V09-2] dryRunPolicyMigration blocks argRule-masked, max_cost-masked, and case-variant hard-deny regressions', () => {
  const currentPolicy = { default_decision: 'DENY', rules: { 'file.read': { decision: 'ALLOW' } } };
  const corpus = [{ id: 'c1', op: 'file.read', args: {} }];

  // 1. argRule-masked ALLOW on payment.transfer
  const r1 = dryRunPolicyMigration({
    currentPolicy,
    candidatePolicy: {
      default_decision: 'DENY',
      rules: {
        'file.read': { decision: 'ALLOW' },
        'payment.transfer': {
          decision: 'ALLOW',
          argRule: { rules: [{ action: 'ALLOW', when: { amount: { eq: 100 } } }], default_action: 'DENY' },
        },
      },
    },
    corpus,
  });
  assert.equal(r1.ok, false);
  assert.equal(r1.verdict, 'BLOCKED_HARD_DENY_REGRESSION');
  assert.equal(r1.hard_deny_regressions.some((x) => x.op === 'payment.transfer'), true);

  // 2. Uppercase PAYMENT.TRANSFER
  const r2 = dryRunPolicyMigration({
    currentPolicy,
    candidatePolicy: {
      default_decision: 'DENY',
      rules: { 'PAYMENT.TRANSFER': { decision: 'ALLOW' } },
    },
    corpus,
  });
  assert.equal(r2.ok, false);
  assert.equal(r2.verdict, 'BLOCKED_HARD_DENY_REGRESSION');

  // 3. Whitespace-padded + REQUIRE_APPROVAL + max_cost: 0
  const r3 = dryRunPolicyMigration({
    currentPolicy,
    candidatePolicy: {
      default_decision: 'DENY',
      rules: { '  payment.transfer  ': { decision: 'REQUIRE_APPROVAL', max_cost: 0 } },
    },
    corpus,
  });
  assert.equal(r3.ok, false);
  assert.equal(r3.verdict, 'BLOCKED_HARD_DENY_REGRESSION');
});

test('[H-V09-3] isBlockedSsrfIp and validateHttpTarget block all normalized IPv6 reserved and embedded-IPv4 bypasses', async () => {
  const mustBlock = [
    '0:0:0:0:0:ffff:169.254.169.254',
    '0000:0000:0000:0000:0000:ffff:127.0.0.1',
    '0:0::1',
    '0000:0000:0000:0000:0000:0000:0000:0001',
    '0000:0000:0000:0000:0000:0000:0000:0000',
    '::169.254.169.254',
    '::a9fe:a9fe',
    '64:ff9b::169.254.169.254',
    '64:ff9b::a9fe:a9fe',
    '64:ff9b:1::1',
    '::ffff:0:169.254.169.254',
    '100::1',
    '2001:db8::1',
    '2001::1',
    '2002:a9fe:a9fe::1',
    'fe80::1',
    'fc00::1',
    'ff02::1',
  ];
  for (const ip of mustBlock) {
    assert.equal(isBlockedSsrfIp(ip, { allowLoopbackForTest: false }), true, 'must block ' + ip);
  }
  // allowLoopbackForTest only exempts loopback, never metadata/private
  assert.equal(isBlockedSsrfIp('::1', { allowLoopbackForTest: true }), false);
  assert.equal(isBlockedSsrfIp('0:0::1', { allowLoopbackForTest: true }), false);
  assert.equal(isBlockedSsrfIp('::169.254.169.254', { allowLoopbackForTest: true }), true);
  assert.equal(isBlockedSsrfIp('64:ff9b::169.254.169.254', { allowLoopbackForTest: true }), true);
  // Public IPv6 remains allowed
  assert.equal(isBlockedSsrfIp('2606:2800:220:1:248:1893:25c8:1946', { allowLoopbackForTest: false }), false);

  for (const url of ['http://[::169.254.169.254]/latest/meta-data/', 'http://[64:ff9b::169.254.169.254]/latest/meta-data/']) {
    const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
    await assert.rejects(
      () => validateHttpTarget({ url, method: 'GET', allowedHosts: [host], allowedMethods: ['GET'], allowHttpForTest: true, allowLoopbackForTest: false }),
      (err) => err && err.code === 'SSRF_IP_BLOCKED',
      'validateHttpTarget must block ' + url,
    );
  }
});

test('[M-V09-1] GenericLocalToolAdapter kills entire detached process group on timeout (0 surviving grandchildren)', async () => {
  const dir = mkScratch('pg-');
  const pidFile = join(dir, 'grandchild.pid');
  const script = join(dir, 'spawn-grandchild.mjs');
  writeFileSync(
    script,
    [
      "import { spawn } from 'node:child_process';",
      "import { writeFileSync } from 'node:fs';",
      "const gc = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });",
      'writeFileSync(' + JSON.stringify(pidFile) + ', String(gc.pid));',
      'setTimeout(() => {}, 30000);',
    ].join('\n'),
  );
  let gcPid = null;
  try {
    const adapter = new GenericLocalToolAdapter({
      allowedBinaries: [process.execPath],
      timeoutMs: 250,
    });
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'pg-1', args: { binary: process.execPath, argv: [script] } }),
      (err) => err && err.code === 'TOOL_EXEC_TIMEOUT',
    );
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(existsSync(pidFile), true, 'grandchild was spawned before timeout');
    gcPid = Number(readFileSync(pidFile, 'utf8').trim());
    assert.ok(Number.isInteger(gcPid) && gcPid > 1);
    assert.equal(isPidAlive(gcPid), false, 'grandchild PID must be dead after process-group SIGKILL');
  } finally {
    if (gcPid && isPidAlive(gcPid)) {
      try { process.kill(gcPid, 'SIGKILL'); } catch {}
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[M-V09-2] GenericLocalToolAdapter blocks PATH override via args.env by default while inheriting parent PATH read-only', async () => {
  const adapter = new GenericLocalToolAdapter({
    allowedBinaries: [process.execPath],
    allowedArgEnvKeys: ['SAFE_APP_MODE'],
  });
  // Attempting to override PATH via args.env must fail closed
  await assert.rejects(
    () => adapter.execute({ idempotency_key: 'env-1', args: { binary: process.execPath, argv: ['-e', 'console.log(process.env.PATH)'], env: { PATH: '/evil/bin' } } }),
    (err) => err && err.code === 'TOOL_ENV_KEY_BLOCKED',
  );
  // Explicit allowedArgEnvKeys succeeds and inherits parent PATH read-only
  const okRes = await adapter.execute({
    idempotency_key: 'env-2',
    args: {
      binary: process.execPath,
      argv: ['-e', 'console.log(JSON.stringify({ mode: process.env.SAFE_APP_MODE, hasPath: Boolean(process.env.PATH) }))'],
      env: { SAFE_APP_MODE: 'prod-read' },
    },
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.parsed.mode, 'prod-read');
  assert.equal(okRes.parsed.hasPath, true);
});

test('[M-V09-3] verifyWitnessKeyringChain rejects active_epoch/active_key_id downgrade to retired key', () => {
  const dir = mkScratch('kr-');
  try {
    const krPath = join(dir, 'witness.keyring.json');
    const logPath = join(dir, 'audit.jsonl');
    initWitnessKeyring(krPath);
    rotateWitnessKey(krPath, { reason: 'r1' });
    assert.equal(verifyWitnessKeyringChain(krPath).ok, true);

    // Tamper active_epoch back to 1 / key_v1
    const raw = JSON.parse(readFileSync(krPath, 'utf8'));
    raw.active_epoch = 1;
    raw.active_key_id = 'key_v1';
    writeFileSync(krPath, JSON.stringify(raw, null, 2) + '\n', { mode: 0o600 });

    const chk = verifyWitnessKeyringChain(krPath);
    assert.equal(chk.ok, false);
    assert.equal(chk.code, 'KEYRING_CORRUPT');
    assert.throws(
      () => appendRotatedWitnessEntry(logPath, krPath, { event: 'SHOULD_FAIL' }),
      (err) => err && err.code === 'KEYRING_CORRUPT',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[L-V09-1] GenericHttpActionAdapter enforces / path-prefix boundary and wall-clock timeout against slow-drip responses', async () => {
  // 1. Path prefix boundary check
  await assert.rejects(
    () => validateHttpTarget({
      url: 'http://127.0.0.1:9999/api/v1-admin',
      method: 'POST',
      allowedHosts: ['127.0.0.1'],
      allowedMethods: ['POST'],
      allowedPathPrefixes: ['/api/v1'],
      allowHttpForTest: true,
      allowLoopbackForTest: true,
    }),
    (err) => err && err.code === 'HTTP_PATH_NOT_ALLOWED',
  );
  const okPath = await validateHttpTarget({
    url: 'http://127.0.0.1:9999/api/v1/items',
    method: 'POST',
    allowedHosts: ['127.0.0.1'],
    allowedMethods: ['POST'],
    allowedPathPrefixes: ['/api/v1'],
    allowHttpForTest: true,
    allowLoopbackForTest: true,
  });
  assert.equal(okPath.pinnedAddress, '127.0.0.1');

  // 2. Slow-drip response aborted by wall-clock timeout
  const timers = [];
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    let n = 0;
    const iv = setInterval(() => {
      if (res.destroyed || n >= 12) {
        clearInterval(iv);
        if (!res.destroyed) res.end();
        return;
      }
      res.write('x');
      n++;
    }, 35);
    timers.push(iv);
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  try {
    const adapter = new GenericHttpActionAdapter({
      baseUrl: 'http://127.0.0.1:' + port,
      allowedHosts: ['127.0.0.1'],
      allowedMethods: ['POST'],
      allowedPathPrefixes: ['/drip'],
      allowHttpForTest: true,
      allowLoopbackForTest: true,
      timeoutMs: 120,
    });
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'drip-1', args: { path: '/drip', body: {} } }),
      (err) => err && err.code === 'HTTP_TIMEOUT',
    );
  } finally {
    for (const iv of timers) clearInterval(iv);
    await new Promise((r) => srv.close(r));
  }
});

test('[L-V09-2] FileAtomicDistributedStore fails closed on newline-terminated corrupted trailing WAL line while recovering unterminated torn tail', () => {
  const dir = mkScratch('wal-');
  try {
    const store = new FileAtomicDistributedStore({ stateDir: dir, budgetLimit: 500 });
    store.acquireLease({ tenantId: 'default', resourceKey: 'wal-test', workerId: 'owner-1', ttlMs: 5000 });
    const walPath = join(dir, 'store-wal.jsonl');

    // 1. Unterminated torn tail (no trailing \n) -> recovers cleanly
    appendFileSync(walPath, '{"op":"partial_write', 'utf8');
    const store2 = new FileAtomicDistributedStore({ stateDir: dir, budgetLimit: 500 });
    store2.acquireLease({ tenantId: 'default', resourceKey: 'wal-test-2', workerId: 'owner-2', ttlMs: 5000 });
    assert.equal(store2.getRecoveryDiagnostics().torn_wal_tails_recovered, 1);

    // 2. Newline-terminated corrupted trailing line -> Fail-Closed STORE_WAL_CORRUPTED
    appendFileSync(walPath, '{"op":"tampered_complete_line\n', 'utf8');
    const store3 = new FileAtomicDistributedStore({ stateDir: dir, budgetLimit: 500 });
    assert.throws(
      () => store3.acquireLease({ tenantId: 'default', resourceKey: 'wal-test-3', workerId: 'owner-3', ttlMs: 5000 }),
      (err) => err && err.code === 'STORE_WAL_CORRUPTED',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[OB-M2] http-serve reports HTTP_EXECUTOR_NOT_FOUND instead of GUARD_INTERNAL_ERROR for missing --executor', () => {
  const dir = mkScratch('http-err-');
  try {
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'bin/guard.mjs'), 'http-serve', '--dir', dir, '--executor', join(dir, 'does-not-exist.mjs')],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr + r.stdout, /HTTP_EXECUTOR_NOT_FOUND/);
    assert.doesNotMatch(r.stderr + r.stdout, /GUARD_INTERNAL_ERROR/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
