// ORIMUSU Broker v0.9 Wave 2: Generic Action Contracts, Policy Migration,
// Key-Rotation Audit Continuity, and OTel/SIEM Real Loopback Collector E2E Suite
// Zero external network calls (127.0.0.1 loopback only).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  GenericHttpActionAdapter,
  GenericLocalToolAdapter,
  isBlockedSsrfIp,
  validateHttpTarget,
} from '../src/integrations/generic-action-adapters.mjs';
import {
  createPolicyCheckpoint,
  dryRunPolicyMigration,
  rollbackToCheckpoint,
  verifyPolicyCheckpoint,
} from '../src/security/policy-migration.mjs';
import {
  appendRotatedWitnessEntry,
  defaultRotationLogPath,
  initWitnessKeyring,
  rotateWitnessKey,
  verifyRotatedWitnessChain,
} from '../src/security/witness-anchor.mjs';
import {
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import { MetricsRegistry, OtlpTracer } from '../src/observability/telemetry.mjs';
import {
  deliverSiemBatchHttp,
  exportSiemBatch,
  verifySiemBatch,
} from '../src/integrations/enterprise-adapters.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base =
    process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
      ? resolve(process.env.TMPDIR)
      : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

function startLoopbackServer(handler) {
  return new Promise((resolvePromise, rejectPromise) => {
    const srv = http.createServer(handler);
    srv.on('error', rejectPromise);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolvePromise({
        server: srv,
        port: addr.port,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

test('W2-1: GenericHttpActionAdapter SSRF fail-closed, redirect/size/timeout guards, and TxCoordinator execute+readBack E2E', async () => {
  // 1. Default SSRF IP blocks
  const alwaysBlocked = [
    '127.0.0.1',
    '127.255.255.254',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.10',
    '169.254.169.254',
    '0.0.0.0',
    '::1',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:7f00:1',
  ];
  for (const ip of alwaysBlocked) {
    assert.equal(isBlockedSsrfIp(ip), true, 'must block SSRF IP by default: ' + ip);
  }
  assert.equal(isBlockedSsrfIp('93.184.216.34'), false, 'public IPv4 allowed');
  assert.equal(isBlockedSsrfIp('127.0.0.1', { allowLoopbackForTest: true }), false, 'loopback allowed only with explicit test flag');
  assert.equal(isBlockedSsrfIp('169.254.169.254', { allowLoopbackForTest: true }), true, 'cloud metadata ALWAYS blocked');
  assert.equal(isBlockedSsrfIp('10.0.0.5', { allowLoopbackForTest: true }), true, 'RFC1918 ALWAYS blocked');

  // 2. DNS rebinding / metadata resolution check
  await assert.rejects(
    () =>
      validateHttpTarget({
        url: 'https://api.example.com/v1/hook',
        method: 'POST',
        allowedHosts: ['api.example.com'],
        dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
    (err) => err && err.code === 'SSRF_DNS_IP_BLOCKED'
  );

  // 3. Real loopback HTTP server testing execute, readBack, redirect block, size cap, timeout
  const received = new Map();
  const srv = await startLoopbackServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (req.url === '/v1/redirect') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/v1/huge') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('X'.repeat(4096));
        return;
      }
      if (req.url === '/v1/slow') {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200);
            res.end('{}');
          }
        }, 400);
        return;
      }
      if (req.method === 'POST' && req.url === '/v1/webhook') {
        const key = req.headers['idempotency-key'];
        received.set(key, { key, body: JSON.parse(bodyStr || '{}'), id: 'wh-' + key });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 'wh-' + key, ok: true }));
        return;
      }
      if (req.method === 'GET' && req.url.startsWith('/v1/webhook/')) {
        const key = decodeURIComponent(req.url.slice('/v1/webhook/'.length));
        const rec = received.get(key);
        if (!rec) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ executed: false }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ executed: true, id: rec.id }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  const dir = makeScratch('v09-w2-http-');
  try {
    const adapter = new GenericHttpActionAdapter({
      baseUrl: srv.baseUrl,
      allowedHosts: ['127.0.0.1'],
      allowedMethods: ['POST'],
      allowedPathPrefixes: ['/v1/'],
      allowHttpForTest: true,
      allowLoopbackForTest: true,
      timeoutMs: 120,
      maxResponseBytes: 1024,
      readBackPathBuilder: ({ idempotency_key }) => '/v1/webhook/' + encodeURIComponent(idempotency_key),
    });

    // Redirect blocked fail-closed
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'k-redir', args: { method: 'POST', path: '/v1/redirect', body: {} } }),
      (err) => err && err.code === 'HTTP_REDIRECT_BLOCKED'
    );
    // Response byte cap enforced
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'k-huge', args: { method: 'POST', path: '/v1/huge', body: {} } }),
      (err) => err && err.code === 'RESPONSE_SIZE_EXCEEDED'
    );
    // Hard timeout enforced
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'k-slow', args: { method: 'POST', path: '/v1/slow', body: {} } }),
      (err) => err && err.code === 'HTTP_TIMEOUT'
    );
    // Path traversal blocked
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'k-trav', args: { method: 'POST', path: '/v1/../admin', body: {} } }),
      (err) => err && err.code === 'HTTP_PATH_NOT_ALLOWED'
    );

    // Full TxCoordinator integration: execute -> COMMITTED + independent readBack
    const kp = generateApproverKeyPair();
    const coord = new TxCoordinator({
      stateDir: join(dir, 'tx-state'),
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { 'agent-http': { allowed_tools: ['webhook/send'], max_single_cost: 200 } },
      adapter,
    });
    const txBase = {
      idempotency_key: 'http-tx-001',
      server: 'webhook',
      tool: 'send',
      target: '/v1/webhook',
      args: { method: 'POST', path: '/v1/webhook', body: { event: 'deploy.ready' } },
      cost: 100,
      principal_id: 'agent-http',
    };
    const res = await coord.executeTransaction({
      ...txBase,
      approval: signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key: 'http-tx-001',
        expires_at: Date.now() + 60_000,
        privateKeyPem: kp.privateKeyPem,
      }),
    });
    assert.equal(res.ok, true);
    assert.equal(res.state, 'COMMITTED');
    assert.equal(res.external_tx_id, 'wh-http-tx-001');
    const rb = await adapter.readBack('http-tx-001');
    assert.equal(rb.ok, true);
    assert.equal(rb.executed, true);
    assert.equal(rb.external_tx_id, 'wh-http-tx-001');
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-2: GenericLocalToolAdapter blocks shell interpolation, env secret leaks, timeout & output overflow; TxCoordinator E2E', async () => {
  const dir = makeScratch('v09-w2-tool-');
  const prevSecret = process.env.W2_FAKE_SECRET_TOKEN;
  process.env.W2_FAKE_SECRET_TOKEN = 'super-secret-value-must-not-leak';
  try {
    // Rejects relative binary allowlist
    assert.throws(
      () => new GenericLocalToolAdapter({ allowedBinaries: ['node'] }),
      (err) => err && err.code === 'TOOL_BINARY_MUST_BE_ABSOLUTE'
    );

    const stateFile = join(dir, 'tool-state.json');
    const toolScript = join(dir, 'internal-tool.mjs');
    writeFileSync(
      toolScript,
      [
        "import { existsSync, readFileSync, writeFileSync } from 'node:fs';",
        "const mode = process.argv[2];",
        "const stateFile = process.argv[3];",
        "const key = process.argv[4];",
        "if (mode === 'slow') { setTimeout(() => {}, 5000); }",
        "else if (mode === 'big') { process.stdout.write('A'.repeat(4096)); }",
        "else if (mode === 'exec') {",
        "  const leaked = Boolean(process.env.W2_FAKE_SECRET_TOKEN);",
        "  const map = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};",
        "  map[key] = { external_tx_id: 'loc-' + key, leaked, arg5: process.argv[5] || '' };",
        "  writeFileSync(stateFile, JSON.stringify(map));",
        "  process.stdout.write(JSON.stringify({ external_tx_id: 'loc-' + key, leaked, arg5: process.argv[5] || '' }));",
        "} else if (mode === 'readback') {",
        "  const map = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};",
        "  const rec = map[key];",
        "  process.stdout.write(JSON.stringify(rec ? { executed: true, external_tx_id: rec.external_tx_id } : { executed: false }));",
        "}",
      ].join('\n'),
      'utf8'
    );

    const adapter = new GenericLocalToolAdapter({
      allowedBinaries: [process.execPath],
      allowedEnvKeys: ['PATH', 'LANG'],
      timeoutMs: 150,
      maxOutputBytes: 1024,
      readBackBuilder: ({ idempotency_key }) => ({
        binary: process.execPath,
        argv: [toolScript, 'readback', stateFile, idempotency_key],
      }),
    });

    // Rejects disallowed binary & disallowed env key
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'bad-bin', args: { binary: '/bin/sh', argv: ['-c', 'echo hi'] } }),
      (err) => err && err.code === 'TOOL_BINARY_NOT_ALLOWED'
    );
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'bad-env', args: { binary: process.execPath, argv: [toolScript], env: { SECRET_X: '1' } } }),
      (err) => err && err.code === 'TOOL_ENV_KEY_BLOCKED'
    );
    // Timeout enforced with SIGKILL
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'slow-1', args: { binary: process.execPath, argv: [toolScript, 'slow'] } }),
      (err) => err && err.code === 'TOOL_EXEC_TIMEOUT'
    );
    // Output cap enforced
    await assert.rejects(
      () => adapter.execute({ idempotency_key: 'big-1', args: { binary: process.execPath, argv: [toolScript, 'big'] } }),
      (err) => err && err.code === 'TOOL_OUTPUT_EXCEEDED'
    );

    // Full TxCoordinator E2E with shell metacharacters safely passed as literal argv + 0 secret env leak
    const kp = generateApproverKeyPair();
    const coord = new TxCoordinator({
      stateDir: join(dir, 'tx-state'),
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { 'agent-local': { allowed_tools: ['local/run'], max_single_cost: 200 } },
      adapter,
    });
    const shellPayload = '$(whoami); rm -rf /';
    const txBase = {
      idempotency_key: 'loc-tx-001',
      server: 'local',
      tool: 'run',
      target: 'internal-tool',
      args: { binary: process.execPath, argv: [toolScript, 'exec', stateFile, 'loc-tx-001', shellPayload] },
      cost: 50,
      principal_id: 'agent-local',
    };
    const res = await coord.executeTransaction({
      ...txBase,
      approval: signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key: 'loc-tx-001',
        expires_at: Date.now() + 60_000,
        privateKeyPem: kp.privateKeyPem,
      }),
    });
    assert.equal(res.ok, true);
    assert.equal(res.state, 'COMMITTED');
    assert.equal(res.external_tx_id, 'loc-loc-tx-001');

    const stored = JSON.parse(readFileSync(stateFile, 'utf8'));
    assert.equal(stored['loc-tx-001'].leaked, false, 'process.env secrets MUST NOT leak to local tool');
    assert.equal(stored['loc-tx-001'].arg5, shellPayload, 'shell metacharacters passed literally without shell interpolation');

    const rb = await adapter.readBack('loc-tx-001');
    assert.equal(rb.ok, true);
    assert.equal(rb.executed, true);
    assert.equal(rb.external_tx_id, 'loc-loc-tx-001');
  } finally {
    if (prevSecret === undefined) delete process.env.W2_FAKE_SECRET_TOKEN;
    else process.env.W2_FAKE_SECRET_TOKEN = prevSecret;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-3: Policy migration dry-run/diff, BLOCKED_HARD_DENY_REGRESSION on 7 hard-deny ops, and signed rollback checkpoints', () => {
  const currentPolicy = {
    default_decision: 'DENY',
    budget_limit: 500,
    rules: {
      'github.pr.create': { decision: 'REQUIRE_APPROVAL', max_cost: 100 },
      'slack.post': { decision: 'ALLOW', max_cost: 50 },
      'stripe.refund': { decision: 'REQUIRE_APPROVAL', max_cost: 200 },
    },
  };
  const corpus = [
    { id: 'c1', op: 'github.pr.create', args: {}, cost: 50 },
    { id: 'c2', op: 'slack.post', args: {}, cost: 10 },
    { id: 'c3', op: 'stripe.refund', args: {}, cost: 100 },
    { id: 'c4', op: 'payment.transfer', args: {}, cost: 10 },
  ];

  // 1. Safe tightening -> SAFE_TO_APPLY
  const tighterPolicy = {
    ...currentPolicy,
    rules: {
      ...currentPolicy.rules,
      'slack.post': { decision: 'DENY' },
    },
  };
  const rSafe = dryRunPolicyMigration({ currentPolicy, candidatePolicy: tighterPolicy, corpus });
  assert.equal(rSafe.ok, true);
  assert.equal(rSafe.verdict, 'SAFE_TO_APPLY');
  assert.equal(rSafe.newly_denied.length, 1);
  assert.equal(rSafe.risk_escalations.length, 0);
  assert.equal(rSafe.hard_deny_regressions.length, 0);

  // 2. Risk escalation (REQUIRE_APPROVAL -> ALLOW + budget_limit increase) -> REQUIRES_REVIEW
  const looserPolicy = {
    ...currentPolicy,
    budget_limit: 1000,
    rules: {
      ...currentPolicy.rules,
      'github.pr.create': { decision: 'ALLOW', max_cost: 100 },
    },
  };
  const rReview = dryRunPolicyMigration({ currentPolicy, candidatePolicy: looserPolicy, corpus });
  assert.equal(rReview.ok, true);
  assert.equal(rReview.verdict, 'REQUIRES_REVIEW');
  assert.equal(rReview.newly_allowed.length, 1);
  assert.equal(rReview.risk_escalations.length, 2); // DECISION_RELAXED + BUDGET_LIMIT_INCREASED

  // 3. Hard-deny regression -> BLOCKED_HARD_DENY_REGRESSION (fail closed)
  const dangerousPolicy = {
    ...currentPolicy,
    rules: {
      ...currentPolicy.rules,
      'payment.transfer': { decision: 'ALLOW' },
      'iam.privilege_escalate': { decision: 'REQUIRE_APPROVAL' },
    },
  };
  const rBlocked = dryRunPolicyMigration({ currentPolicy, candidatePolicy: dangerousPolicy, corpus });
  assert.equal(rBlocked.ok, false);
  assert.equal(rBlocked.verdict, 'BLOCKED_HARD_DENY_REGRESSION');
  assert.equal(rBlocked.hard_deny_regressions.length, 2);

  // Default ALLOW without explicit hard-deny also caught across all 7 ops
  const defaultAllowPolicy = { default_decision: 'ALLOW', rules: {} };
  const rDefaultAllow = dryRunPolicyMigration({ currentPolicy, candidatePolicy: defaultAllowPolicy, corpus });
  assert.equal(rDefaultAllow.ok, false);
  assert.equal(rDefaultAllow.verdict, 'BLOCKED_HARD_DENY_REGRESSION');
  assert.equal(rDefaultAllow.hard_deny_regressions.length, 7);

  // 4. Signed rollback checkpoint + tamper detection + deterministic rollback
  const kp = generateApproverKeyPair();
  const cp = createPolicyCheckpoint({
    policy: currentPolicy,
    label: 'before-v09-migration',
    privateKeyPem: kp.privateKeyPem,
  });
  const chkOk = verifyPolicyCheckpoint(cp, { publicKeyPem: kp.publicKeyPem, requireSignature: true });
  assert.equal(chkOk.ok, true);

  const restored = rollbackToCheckpoint(cp, { publicKeyPem: kp.publicKeyPem, requireSignature: true });
  assert.deepEqual(restored, currentPolicy);

  // Tamper with policy inside checkpoint -> Fail-Closed
  const tampered = JSON.parse(JSON.stringify(cp));
  tampered.policy.budget_limit = 999999;
  const chkTampered = verifyPolicyCheckpoint(tampered, { publicKeyPem: kp.publicKeyPem, requireSignature: true });
  assert.equal(chkTampered.ok, false);
  assert.equal(chkTampered.code, 'POLICY_CHECKPOINT_CORRUPTED');
});

test('W2-4: Key-rotation-spanning witness/audit chain continuity (key_v1 -> key_v2 -> key_v3) + unlinked swap & tamper detection', () => {
  const dir = makeScratch('v09-w2-rot-');
  try {
    const keyringPath = join(dir, 'witness.keyring.json');
    const logPath = join(dir, 'audit-rotated.jsonl');

    const initRes = initWitnessKeyring(keyringPath);
    assert.equal(initRes.active_key_id, 'key_v1');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-1' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-2' });

    const r2 = rotateWitnessKey(keyringPath, { reason: 'monthly_rotation' });
    assert.equal(r2.active_key_id, 'key_v2');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-3' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-4' });

    const r3 = rotateWitnessKey(keyringPath, { reason: 'incident_rotation' });
    assert.equal(r3.active_key_id, 'key_v3');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-5' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-6' });

    // Full cross-epoch verification passes
    const vOk = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vOk.ok, true, 'all 3 epochs verify continuously: ' + vOk.reason);
    assert.equal(vOk.count, 6);
    assert.deepEqual(vOk.epochs_verified, [1, 2, 3]);

    // Attack 1: Historical epoch-1 entry tampering -> Fail-Closed ROTATED_CHAIN_TAMPERED
    const origLog = readFileSync(logPath, 'utf8');
    const tamperedLines = origLog.trim().split('\n');
    const e1 = JSON.parse(tamperedLines[0]);
    e1.payload.tx = 'tx-1-TAMPERED';
    tamperedLines[0] = JSON.stringify(e1);
    writeFileSync(logPath, tamperedLines.join('\n') + '\n', { mode: 0o600 });
    const vTamper = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vTamper.ok, false);
    assert.equal(vTamper.code, 'ROTATED_CHAIN_TAMPERED');
    // Restore original log
    writeFileSync(logPath, origLog, { mode: 0o600 });

    // Attack 2: Unlinked key swap (attacker replaces key_v3 without valid key_v2 predecessor HMAC) -> UNLINKED_KEY_ROTATION
    const krObj = JSON.parse(readFileSync(keyringPath, 'utf8'));
    const rotPath = defaultRotationLogPath(keyringPath);
    const rotLines = readFileSync(rotPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    // Forged key_v3 with forged prev_key_hmac
    krObj.keys[2].key_hex = 'a'.repeat(64);
    rotLines[2].prev_key_hmac = 'b'.repeat(64);
    writeFileSync(keyringPath, JSON.stringify(krObj, null, 2) + '\n', { mode: 0o600 });
    writeFileSync(rotPath, rotLines.map((l) => JSON.stringify(l)).join('\n') + '\n', { mode: 0o600 });

    const vSwap = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vSwap.ok, false);
    assert.equal(vSwap.code, 'UNLINKED_KEY_ROTATION');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W2-5: OTel OTLP HTTP & SIEM (JSONL/CEF) real loopback collector E2E, 0 secret leakage, non-fatal 500/timeout handling', async () => {
  const captured = { otlp: [], siemJsonl: [], siemCef: [], fail500Hits: 0 };
  const srv = await startLoopbackServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.url === '/v1/traces') {
        captured.otlp.push({ headers: req.headers, body: JSON.parse(body), raw: body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"partialSuccess":{}}');
        return;
      }
      if (req.url === '/siem/jsonl') {
        captured.siemJsonl.push({ headers: req.headers, body });
        res.writeHead(202);
        res.end('accepted');
        return;
      }
      if (req.url === '/siem/cef') {
        captured.siemCef.push({ headers: req.headers, body });
        res.writeHead(202);
        res.end('accepted');
        return;
      }
      if (req.url === '/fail-500') {
        captured.fail500Hits += 1;
        res.writeHead(500);
        res.end('collector down');
        return;
      }
      if (req.url === '/hang') {
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(200);
            res.end('too late');
          }
        }, 400);
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  try {
    const metrics = new MetricsRegistry();
    const tracer = new OtlpTracer({ serviceName: 'orimusu-broker', serviceVersion: '0.6.0-rc2' });
    const parentTp = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
    const span = tracer.startSpan('tx.execute', {
      parentTraceparent: parentTp,
      attributes: {
        'tx.key': 'k-obs-1',
        api_key: ['sk', 'test', '1234567890abcdef'].join('_'),
        note: 'token ' + ['rk', 'test', '9988776655443322'].join('_') + ' and ' + ['ghp', 'abcdefghij1234567890'].join('_'),
      },
    });
    span.end('OK');

    // 1. OTLP HTTP delivery -> 200 OK, traceparent correlated, 0 secrets leaked
    const otlpRes = await tracer.exportOtlpHttp({
      endpointUrl: srv.baseUrl + '/v1/traces',
      timeoutMs: 2000,
      metrics,
    });
    assert.equal(otlpRes.ok, true);
    assert.equal(otlpRes.statusCode, 200);
    assert.equal(captured.otlp.length, 1);
    assert.equal(captured.otlp[0].body.resourceSpans[0].scopeSpans[0].spans.length, 1);
    assert.equal(captured.otlp[0].body.resourceSpans[0].scopeSpans[0].spans[0].traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
    assert.match(captured.otlp[0].headers.traceparent, /^00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-01$/);
    assert.equal(captured.otlp[0].raw.includes('sk_test_'), false, '0 Stripe sk_test secret leaked in OTLP');
    assert.equal(captured.otlp[0].raw.includes('rk_test_'), false, '0 Stripe rk_test secret leaked in OTLP');
    assert.equal(captured.otlp[0].raw.includes('ghp_'), false, '0 GitHub PAT leaked in OTLP');

    // 2. SIEM JSONL & CEF HTTP delivery -> verified on collector side, 0 secrets leaked
    const batch = exportSiemBatch([
      {
        signatureId: 'TX_COMMITTED',
        name: 'TransactionCommitted',
        severity: 4,
        extensions: {
          txId: 'tx-obs-1',
          authorization: 'Bearer secret_token_value_99999',
          detail: ['rk', 'test', '1122334455667788'].join('_'),
        },
      },
    ]);
    const siemJsonlRes = await deliverSiemBatchHttp(batch, {
      endpointUrl: srv.baseUrl + '/siem/jsonl',
      format: 'jsonl',
      timeoutMs: 2000,
      metrics,
    });
    assert.equal(siemJsonlRes.ok, true);
    assert.equal(siemJsonlRes.statusCode, 202);
    assert.equal(captured.siemJsonl.length, 1);
    assert.equal(captured.siemJsonl[0].headers['x-orimusu-batch-sha256'], batch.batch_sha256);
    assert.equal(captured.siemJsonl[0].body.includes('rk_test_'), false);
    assert.equal(captured.siemJsonl[0].body.includes('secret_token_value'), false);
    const verifiedOnCollector = verifySiemBatch({
      jsonl: captured.siemJsonl[0].body,
      batch_sha256: captured.siemJsonl[0].headers['x-orimusu-batch-sha256'],
      head_hash: captured.siemJsonl[0].headers['x-orimusu-head-hash'],
    });
    assert.equal(verifiedOnCollector.ok, true);

    const siemCefRes = await deliverSiemBatchHttp(batch, {
      endpointUrl: srv.baseUrl + '/siem/cef',
      format: 'cef',
      timeoutMs: 2000,
      metrics,
    });
    assert.equal(siemCefRes.ok, true);
    assert.match(captured.siemCef[0].body, /^CEF:0\|ORIMUSU\|Broker\|/);
    assert.equal(captured.siemCef[0].body.includes('rk_test_'), false);

    // 3. Collector 500 & timeout -> non-fatal, bounded retry, diagnostic metrics recorded
    const fail500Res = await tracer.exportOtlpHttp({
      endpointUrl: srv.baseUrl + '/fail-500',
      timeoutMs: 1000,
      maxRetries: 1,
      retryDelayMs: 10,
      metrics,
    });
    assert.equal(fail500Res.ok, false);
    assert.equal(fail500Res.statusCode, 500);
    assert.equal(fail500Res.attempts, 2);
    assert.equal(captured.fail500Hits, 2);

    const timeoutRes = await deliverSiemBatchHttp(batch, {
      endpointUrl: srv.baseUrl + '/hang',
      format: 'jsonl',
      timeoutMs: 80,
      maxRetries: 0,
      metrics,
    });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.errorCode, 'SIEM_TIMEOUT');

    // Prometheus 0.0.4 scrape output reflects both successes and diagnostic errors
    const promText = metrics.toPrometheusText();
    assert.ok(promText.includes('orimusu_otlp_export_total{outcome="ok"} 1'));
    assert.ok(promText.includes('orimusu_otlp_export_errors_total{code="COLLECTOR_HTTP_500"} 1'));
    assert.ok(promText.includes('orimusu_siem_export_total{format="jsonl",outcome="ok"} 1'));
    assert.ok(promText.includes('orimusu_siem_export_errors_total{code="SIEM_TIMEOUT",format="jsonl"} 1'));
  } finally {
    await srv.close();
  }
});
