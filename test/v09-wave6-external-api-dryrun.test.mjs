// ORIMUSU Broker v0.9 Wave 6: External API Offline Dry-Run E2E Verification Suite
// Spins up a local loopback (127.0.0.1:0) HTTP server emulating GitHub, Slack, and Stripe Test APIs
// and verifies the full Broker control path (static policy check -> IFC -> circuit breaker ->
// signed TxCoordinator -> HTTP POST + independent GET read-back -> signed witness -> offline
// evidence bundle export & verification -> zero dummy-token plaintext leakage).
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import { verifyPolicyInvariants } from '../src/security/policy-verifier.mjs';
import { MultiStepIfcFlowGuard } from '../src/security/ifc-flow-guard.mjs';
import { AdaptiveCircuitBreaker, CIRCUIT_STATES } from '../src/security/circuit-breaker.mjs';
import {
  exportEvidenceBundle,
  scanForSecretLeaks,
  verifyEvidenceBundle,
} from '../src/security/evidence-bundle.mjs';
import {
  appendSignedWitnessEntry,
  initSignedWitnessKeyring,
} from '../src/security/witness-anchor.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// Strictly non-real synthetic dry-run tokens (never real credentials)
const DUMMY_TOKENS = Object.freeze({
  github: ['ghp', 'dryrun00000000000000000000000000000001'].join('_'),
  slack: ['xoxb', 'dryrun000000', '000000000000', 'aaaaaaaaaaaaaaaaaaaaaaaa'].join('-'),
  stripe: ['sk', 'test', 'dryrun0000000000000000000000000001'].join('_'),
});

function makeScratchDir(prefix) {
  const base =
    process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
      ? resolve(process.env.TMPDIR)
      : join(ROOT, '.tmp-run');
  const baseExisted = existsSync(base);
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(base, prefix));
  return {
    dir,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
      if (!baseExisted && existsSync(base) && readdirSync(base).length === 0) {
        rmSync(base, { recursive: true, force: true });
      }
    },
  };
}

function readJsonBody(req) {
  return new Promise((res, rej) => {
    let raw = '';
    req.on('data', (c) => { raw += c.toString(); });
    req.on('end', () => {
      try {
        res(raw ? JSON.parse(raw) : {});
      } catch (e) {
        rej(e);
      }
    });
    req.on('error', rej);
  });
}

function startLoopbackMockApis() {
  const records = new Map();
  let forceErrorMode = false;
  let requestCount = 0;

  const server = createServer(async (req, res) => {
    requestCount++;
    const url = new URL(req.url, 'http://127.0.0.1');
    const auth = req.headers.authorization || '';

    if (forceErrorMode) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'simulated_upstream_500' }));
      return;
    }

    // 1. GitHub Issues Comment API
    if (req.method === 'POST' && url.pathname === '/repos/orimusu/testbed/issues/42/comments') {
      if (auth !== 'Bearer ' + DUMMY_TOKENS.github) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const body = await readJsonBody(req);
      const id = body.idempotency_key;
      const rec = { id, provider: 'github', body: body.body, html_url: 'http://127.0.0.1/gh/' + id };
      records.set('github:' + id, rec);
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec));
      return;
    }
    if (req.method === 'GET' && url.pathname.startsWith('/repos/orimusu/testbed/issues/42/comments/')) {
      const id = url.pathname.split('/').pop();
      const rec = records.get('github:' + id);
      res.writeHead(rec ? 200 : 404, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec || { error: 'not_found' }));
      return;
    }

    // 2. Slack chat.postMessage + conversations.history read-back
    if (req.method === 'POST' && url.pathname === '/api/chat.postMessage') {
      if (auth !== 'Bearer ' + DUMMY_TOKENS.slack) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_auth' }));
        return;
      }
      const body = await readJsonBody(req);
      const id = body.idempotency_key;
      const rec = { ok: true, provider: 'slack', channel: body.channel, ts: id, text: body.text };
      records.set('slack:' + id, rec);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/api/conversations.history') {
      const id = url.searchParams.get('ts');
      const rec = records.get('slack:' + id);
      res.writeHead(rec ? 200 : 404, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec ? { ok: true, messages: [rec] } : { ok: false, error: 'not_found' }));
      return;
    }

    // 3. Stripe Test Refund API
    if (req.method === 'POST' && url.pathname === '/v1/refunds') {
      if (auth !== 'Bearer ' + DUMMY_TOKENS.stripe) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { type: 'authentication_error' } }));
        return;
      }
      const body = await readJsonBody(req);
      const id = body.idempotency_key;
      const rec = { id, provider: 'stripe', status: 'succeeded', amount: body.amount, charge: body.charge };
      records.set('stripe:' + id, rec);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec));
      return;
    }
    if (req.method === 'GET' && url.pathname.startsWith('/v1/refunds/')) {
      const id = url.pathname.split('/').pop();
      const rec = records.get('stripe:' + id);
      res.writeHead(rec ? 200 : 404, { 'content-type': 'application/json' });
      res.end(JSON.stringify(rec || { error: 'not_found' }));
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'unknown_route' }));
  });

  return new Promise((resolvePromise, rejectPromise) => {
    server.on('error', rejectPromise);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({
        baseUrl: 'http://127.0.0.1:' + addr.port,
        setForceError(flag) { forceErrorMode = Boolean(flag); },
        getRequestCount() { return requestCount; },
        close() {
          return new Promise((res) => server.close(() => res()));
        },
      });
    });
  });
}

class LoopbackSaaSAdapter {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.lastProviderByKey = new Map();
  }

  async execute({ idempotency_key, server, args }) {
    this.lastProviderByKey.set(idempotency_key, server);
    let path;
    let token;
    if (server === 'github') {
      path = '/repos/orimusu/testbed/issues/42/comments';
      token = DUMMY_TOKENS.github;
    } else if (server === 'slack') {
      path = '/api/chat.postMessage';
      token = DUMMY_TOKENS.slack;
    } else if (server === 'stripe') {
      path = '/v1/refunds';
      token = DUMMY_TOKENS.stripe;
    } else {
      throw new Error('unsupported server: ' + server);
    }

    const r = await fetch(this.baseUrl + path, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer ' + token,
      },
      body: JSON.stringify({ ...args, idempotency_key }),
    });
    if (!r.ok) {
      const err = new Error('upstream HTTP ' + r.status);
      err.status = r.status;
      throw err;
    }
    const data = await r.json();
    return { ok: true, external_tx_id: server + ':' + idempotency_key, response_status: r.status, provider: data.provider };
  }

  async readBack(idempotency_key) {
    const server = this.lastProviderByKey.get(idempotency_key);
    let path;
    if (server === 'github') path = '/repos/orimusu/testbed/issues/42/comments/' + encodeURIComponent(idempotency_key);
    else if (server === 'slack') path = '/api/conversations.history?ts=' + encodeURIComponent(idempotency_key);
    else if (server === 'stripe') path = '/v1/refunds/' + encodeURIComponent(idempotency_key);
    else return { exists: false };

    const r = await fetch(this.baseUrl + path, { method: 'GET' });
    if (r.status === 200) {
      return { exists: true, external_ref: server + ':' + idempotency_key };
    }
    return { exists: false };
  }
}

test('W6-DRYRUN-1: End-to-end GitHub, Slack, and Stripe loopback success + deny paths + zero secret leakage', async () => {
  const scratch = makeScratchDir('v09-w6-dryrun-');
  const mockApi = await startLoopbackMockApis();
  try {
    const stateDir = join(scratch.dir, 'state');
    const bundleDir = join(scratch.dir, 'evidence-bundle');
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });

    // 1. Static policy verification (clean policy passes; hard-deny loophole rejected)
    const validPolicy = {
      default_decision: 'DENY',
      rules: {
        'github.issue_comment': { decision: 'REQUIRE_APPROVAL', max_cost: 0 },
        'slack.post_message': { decision: 'REQUIRE_APPROVAL', max_cost: 0 },
        'stripe.refund': { decision: 'REQUIRE_APPROVAL', max_cost: 500 },
      },
    };
    const policyOk = verifyPolicyInvariants(validPolicy);
    assert.equal(policyOk.ok, true, 'clean policy passes static invariant verifier');

    const unsafePolicy = {
      default_decision: 'DENY',
      rules: {
        'iam.privilege_escalate': { decision: 'ALLOW' },
      },
    };
    const policyBad = verifyPolicyInvariants(unsafePolicy);
    assert.equal(policyBad.ok, false, 'hard-deny bypass policy rejected fail-closed');

    // 2. Multi-step IFC guard (clean flow allowed; SECRET egress blocked fail-closed)
    const ifcKeys = generateKeyPairSync('ed25519');
    const ifcGuard = new MultiStepIfcFlowGuard({
      statePath: join(scratch.dir, 'ifc-state.json'),
      declassificationPublicKeyPem: ifcKeys.publicKey.export({ type: 'spki', format: 'pem' }),
    });
    ifcGuard.recordStepOutput({ stepId: 'step-clean', labels: [] });
    ifcGuard.recordStepOutput({ stepId: 'step-secret', labels: ['SECRET'] });
    const cleanSink = ifcGuard.evaluateSink({ opKind: 'slack.post', sinkType: 'external_egress', inputSteps: ['step-clean'] });
    assert.equal(cleanSink.allowed, true);
    assert.throws(
      () => ifcGuard.evaluateSink({ opKind: 'slack.post', sinkType: 'external_egress', inputSteps: ['step-secret'] }),
      (err) => err.code === 'IFC_FLOW_VIOLATION',
    );

    // 3. Adaptive Circuit Breaker + TxCoordinator with real loopback HTTP adapter
    const cb = new AdaptiveCircuitBreaker({
      statePath: join(scratch.dir, 'cb-state.json'),
      consecutiveFailureThreshold: 2,
      cooldownMs: 80,
      halfOpenMaxProbes: 1,
      halfOpenSuccessThreshold: 1,
    });
    const kp = generateApproverKeyPair();
    const adapter = new LoopbackSaaSAdapter(mockApi.baseUrl);
    const coord = new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 1000,
      delegations: {
        'agent-dryrun': {
          allowed_tools: ['github/issue_comment', 'slack/post_message', 'stripe/refund'],
          max_single_cost: 500,
        },
      },
      adapter,
    });

    const keyringPath = join(stateDir, 'witness-keyring.json');
    const chainPath = join(stateDir, 'witness-chain.jsonl');
    initSignedWitnessKeyring(keyringPath);

    const ops = [
      {
        idempotency_key: 'dryrun-gh-1',
        server: 'github',
        tool: 'issue_comment',
        target: 'orimusu/testbed#42',
        args: { body: 'Broker dry-run verified comment' },
        cost: 0,
      },
      {
        idempotency_key: 'dryrun-slack-1',
        server: 'slack',
        tool: 'post_message',
        target: '#ops-dryrun',
        args: { channel: 'C_DRYRUN', text: 'Broker dry-run verified message' },
        cost: 0,
      },
      {
        idempotency_key: 'dryrun-stripe-1',
        server: 'stripe',
        tool: 'refund',
        target: 'ch_dryrun_001',
        args: { charge: 'ch_dryrun_001', amount: 250 },
        cost: 250,
      },
    ];

    const receiptsLines = [];
    for (const op of ops) {
      assert.equal(cb.admit({ estimatedCost: op.cost }).status, CIRCUIT_STATES.CLOSED);
      const txBase = { ...op, principal_id: 'agent-dryrun' };
      const approval = signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key: op.idempotency_key,
        expires_at: Date.now() + 120_000,
        privateKeyPem: kp.privateKeyPem,
      });
      const res = await coord.executeTransaction({ ...txBase, approval });
      assert.equal(res.ok, true, op.server + ' dry-run committed');
      assert.equal(res.state, 'COMMITTED');
      cb.recordOutcome({ ok: true, cost: op.cost });

      // Independent read-back verification against loopback server
      const rb = await adapter.readBack(op.idempotency_key);
      assert.equal(rb.exists, true, op.server + ' independent GET read-back verified');

      appendSignedWitnessEntry(chainPath, keyringPath, {
        op: op.server + '.' + op.tool,
        idempotency_key: op.idempotency_key,
        status: 'COMMITTED',
      });

      // Intentionally include dummy token fields in raw state receipt to verify exportEvidenceBundle redacts them
      receiptsLines.push(
        JSON.stringify({
          id: op.idempotency_key,
          server: op.server,
          status: 'COMMITTED',
          authorization: 'Bearer ' + DUMMY_TOKENS[op.server],
          apiKey: DUMMY_TOKENS[op.server],
        }),
      );
    }

    // 4. Deny path: unsigned / tampered approval rejected before hitting loopback API
    const reqsBeforeBadApproval = mockApi.getRequestCount();
    const badApprovalRes = await coord.executeTransaction({
      idempotency_key: 'dryrun-gh-bad-approval',
      server: 'github',
      tool: 'issue_comment',
      target: 'orimusu/testbed#42',
      args: { body: 'should never reach upstream' },
      cost: 0,
      principal_id: 'agent-dryrun',
      approval: { signature: 'forged' },
    });
    assert.equal(badApprovalRes.ok, false, 'forged approval denied');
    assert.equal(mockApi.getRequestCount(), reqsBeforeBadApproval, 'denied call sent 0 HTTP requests');

    // 5. Upstream 500 fault injection -> AdaptiveCircuitBreaker trips OPEN
    mockApi.setForceError(true);
    for (let i = 0; i < 2; i++) {
      cb.admit({ estimatedCost: 0 });
      const r = await fetch(mockApi.baseUrl + '/v1/refunds', { method: 'POST' });
      assert.equal(r.status, 500);
      cb.recordOutcome({ ok: false, cost: 0 });
    }
    assert.throws(
      () => cb.admit({ estimatedCost: 0 }),
      (err) => err.code === 'CIRCUIT_BREAKER_OPEN',
      'circuit breaker blocks calls after upstream 500 spike',
    );
    mockApi.setForceError(false);

    // 6. Export offline evidence bundle and verify zero dummy-token plaintext leakage
    writeFileSync(join(stateDir, 'receipts.jsonl'), receiptsLines.join('\n') + '\n', 'utf8');
    exportEvidenceBundle({ stateDir, outputDir: bundleDir });

    const verifyRes = verifyEvidenceBundle({ bundleDir });
    assert.equal(verifyRes.ok, true, 'offline evidence bundle verification PASS');

    for (const fileName of readdirSync(bundleDir)) {
      const content = readFileSync(join(bundleDir, fileName), 'utf8');
      for (const [provider, token] of Object.entries(DUMMY_TOKENS)) {
        assert.equal(
          content.includes(token),
          false,
          'zero plaintext leakage of ' + provider + ' dummy token in ' + fileName,
        );
      }
      const leakScan = scanForSecretLeaks(content);
      assert.equal(leakScan.ok, true, 'scanForSecretLeaks clean for ' + fileName);
    }

    console.log('W6-DRYRUN-OK', JSON.stringify({
      providers: ['github', 'slack', 'stripe'],
      committed: 3,
      readBackVerified: 3,
      denyPathsVerified: ['policy_hard_deny', 'ifc_secret_egress', 'forged_approval', 'circuit_breaker_open'],
      secretLeakageCount: 0,
    }));
  } finally {
    await mockApi.close();
    scratch.cleanup();
  }
});
