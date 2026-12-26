# v0.9 Operational Contracts: Local Verification Guide

This guide shows how to run all twelve v0.9 operational contracts (§1–§12) directly from an extracted `orimusu-broker` npm tarball (`package/`) or repository checkout, using only modules shipped in the package (zero external dependencies, no network, no `.git`, no `test/`).

All commands below run from the extracted package root (`cd package` for an `npm pack` tarball, or `cd orimusu-broker-0.7.0-rc1` for a source archive).

---

## 1. Generic HTTP/REST Adapter (`GenericHttpActionAdapter`) + `TxCoordinator`

- **Modules**: `./src/integrations/generic-action-adapters.mjs`, `./src/security/tx-coordinator.mjs`
- **Production defaults (Fail-Closed)**:
  - HTTPS only (`allowHttpForTest: false`). Plaintext `http:` is rejected with `HTTP_SCHEME_BLOCKED`.
  - Loopback, RFC 1918, link-local/metadata (`169.254.0.0/16`), CGNAT, and reserved/embedded-IPv4 IPv6 ranges (`::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, etc.) are blocked (`allowLoopbackForTest: false`).
  - Every resolved DNS address is checked and the connection is pinned to the checked IP. Redirects (`3xx`) are rejected (`HTTP_REDIRECT_BLOCKED`).
  - `allowedPathPrefixes` enforces `/` path boundaries (e.g. `'/api/v1'` permits `'/api/v1'` and `'/api/v1/...'` but rejects `'/api/v1-admin'`).
  - `timeoutMs` enforces both idle and wall-clock request deadlines (`HTTP_TIMEOUT`).
- **Local loopback practice**: To test against an in-process plaintext `http://127.0.0.1` server, you must explicitly pass **both** `allowHttpForTest: true` and `allowLoopbackForTest: true`. Never enable either flag in production.

### Copy-pasteable local verification (loopback server -> `COMMITTED` -> `readBack` -> replay rejected)

```sh
node --input-type=module -e "
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { GenericHttpActionAdapter } from './src/integrations/generic-action-adapters.mjs';
import { TxCoordinator, generateApproverKeyPair, computeProposalDigest, signTxApproval } from './src/security/tx-coordinator.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-http-'));
const store = new Map();
const srv = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/v1/actions') {
    const key = String(req.headers['idempotency-key'] || '');
    const id = 'act-' + key;
    store.set(key, { executed: true, external_tx_id: id });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ id }));
    return;
  }
  if (req.method === 'GET' && req.url.startsWith('/v1/actions/')) {
    const key = decodeURIComponent(req.url.slice('/v1/actions/'.length));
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
    baseUrl: 'http://127.0.0.1:' + port,
    allowedHosts: ['127.0.0.1'],
    allowedMethods: ['POST'],
    allowedPathPrefixes: ['/v1/'],
    allowHttpForTest: true,
    allowLoopbackForTest: true,
    timeoutMs: 3000,
    readBackPathBuilder: ({ idempotency_key }) => '/v1/actions/' + encodeURIComponent(idempotency_key),
  });
  const kp = generateApproverKeyPair();
  const coord = new TxCoordinator({
    stateDir: join(dir, 'tx-state'),
    approverPublicKeyPem: kp.publicKeyPem,
    budgetLimit: 500,
    delegations: { 'dev-1': { allowed_tools: ['http/action'], max_single_cost: 200 } },
    adapter,
  });
  const req = {
    idempotency_key: 'demo-key-1', server: 'http', tool: 'action', target: '/v1/actions',
    args: { method: 'POST', path: '/v1/actions', body: { hello: 'world' } }, cost: 100, principal_id: 'dev-1',
  };
  const approval = signTxApproval({ proposal_digest: computeProposalDigest(req), idempotency_key: req.idempotency_key, expires_at: Date.now() + 60000, privateKeyPem: kp.privateKeyPem });
  const first = await coord.executeTransaction({ ...req, approval });
  const readback = await adapter.readBack('demo-key-1');
  const replay = await coord.executeTransaction({ ...req, approval });
  console.log(JSON.stringify({ first: first.state, external_tx_id: first.external_tx_id, readback, replay_code: replay.code, audit_ok: coord.verifyAuditChain().ok }, null, 2));
} finally {
  await new Promise((r) => srv.close(r));
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `first: "COMMITTED"`, `readback.executed: true`, `replay_code: "DUPLICATE_IDEMPOTENCY_KEY"`, `audit_ok: true`.

### Local/Internal CLI Tool Adapter (`GenericLocalToolAdapter`)

`GenericLocalToolAdapter` (exported from `./src/integrations/generic-action-adapters.mjs`) executes allowlisted absolute binary paths with `spawn(..., { shell: false, detached: true })`:

- `allowedBinaries`: required non-empty array of absolute paths.
- `inheritedEnvKeys`: read-only keys inherited from the parent environment (default `['PATH', 'LANG', 'LC_ALL']`).
- `allowedArgEnvKeys` (alias `allowedExtraEnvKeys`): keys that callers are allowed to pass via `args.env` (default `[]`, so `PATH` and all other keys cannot be overridden by callers unless explicitly opted in).
- `timeoutMs` / `maxOutputBytes`: on timeout or output overflow, kills the entire detached process group (`SIGKILL` to `-child.pid`) so child and grandchild processes are terminated.

---

## 2. Policy Migration Dry-Run & Rollback Checkpoints (`dryRunPolicyMigration`)

- **Module**: `./src/security/policy-migration.mjs`
- **Input schema** (distinct from `mcp-gate/gate.json`; for `gate.json` shadow logs, use `node bin/guard.mjs policy draft|replay|enforce`):
  - `currentPolicy` / `candidatePolicy`: `{ default_decision: 'DENY' | 'REQUIRE_APPROVAL' | 'ALLOW', budget_limit?: number, rules: { [op]: { decision: 'DENY' | 'REQUIRE_APPROVAL' | 'ALLOW', max_cost?: number, argRule?: object } } }`
  - `corpus`: array of `{ id?: string, op: string, args?: object, cost?: number }`
- **Hard-deny regression guard**: Any candidate rule (case-insensitive, with or without `argRule` or `max_cost`) or non-`DENY` `default_decision` that allows or weakens any of the 7 `OUT_OF_SCOPE_HARD_DENY` operations fails closed with `ok: false, verdict: 'BLOCKED_HARD_DENY_REGRESSION'`.

### Copy-pasteable local verification

```sh
node --input-type=module -e "
import { dryRunPolicyMigration, createPolicyCheckpoint, verifyPolicyCheckpoint } from './src/security/policy-migration.mjs';

const currentPolicy = {
  default_decision: 'DENY',
  budget_limit: 500,
  rules: { 'http.action': { decision: 'REQUIRE_APPROVAL', max_cost: 100 } },
};
const corpus = [{ id: 'c1', op: 'http.action', args: {}, cost: 50 }];

// 1. Tightening a rule -> SAFE_TO_APPLY
const safe = dryRunPolicyMigration({
  currentPolicy,
  candidatePolicy: { ...currentPolicy, rules: { 'http.action': { decision: 'DENY' } } },
  corpus,
});

// 2. Attempting to relax one of the 7 hard-denied operations -> BLOCKED_HARD_DENY_REGRESSION
const blocked = dryRunPolicyMigration({
  currentPolicy,
  candidatePolicy: { ...currentPolicy, rules: { ...currentPolicy.rules, 'payment.transfer': { decision: 'ALLOW' } } },
  corpus,
});

// 3. SHA-256-sealed rollback checkpoint
const cp = createPolicyCheckpoint({ policy: currentPolicy, label: 'pre-migration' });
const cpCheck = verifyPolicyCheckpoint(cp);
console.log(JSON.stringify({ safe: safe.verdict, blocked: { ok: blocked.ok, verdict: blocked.verdict, regressions: blocked.hard_deny_regressions.length }, checkpoint_ok: cpCheck.ok }, null, 2));
"
```

Expected output: `safe: "SAFE_TO_APPLY"`, `blocked.ok: false`, `blocked.verdict: "BLOCKED_HARD_DENY_REGRESSION"`, `blocked.regressions: 1`, `checkpoint_ok: true`.

---

## 3. Key-Rotation-Spanning Witness Audit Chain (`witness-anchor.mjs`)

- **Module**: `./src/security/witness-anchor.mjs`
- **Functions & argument order**:
  - `initWitnessKeyring(keyringPath)` — creates epoch 1 (`key_v1`) and `<keyringPath>.rotations.jsonl`.
  - `rotateWitnessKey(keyringPath, { reason })` — generates epoch `N+1` authenticated by epoch `N`'s key HMAC.
  - `verifyWitnessKeyringChain(keyringPath)` — verifies all rotation links and enforces `active_epoch === epochs` and `active_key_id === 'key_v' + epochs` (rejects retired-key downgrades with `KEYRING_CORRUPT`).
  - `appendRotatedWitnessEntry(logPath, keyringPath, payload)` — appends a hash-chained entry authenticated with the current active epoch key.
  - `verifyRotatedWitnessChain(logPath, keyringPath)` — note the argument order: **1st argument is the audit `logPath`, 2nd argument is `keyringPath`** (the rotation log defaults to `<keyringPath>.rotations.jsonl`).

### Copy-pasteable local verification (`key_v1 -> key_v2 -> key_v3`)

```sh
node --input-type=module -e "
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { initWitnessKeyring, rotateWitnessKey, verifyWitnessKeyringChain, appendRotatedWitnessEntry, verifyRotatedWitnessChain } from './src/security/witness-anchor.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-kr-'));
try {
  const keyringPath = join(dir, 'witness.keyring.json');
  const logPath = join(dir, 'audit-rotated.jsonl');
  initWitnessKeyring(keyringPath);
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'BOOT', epoch: 1 });
  rotateWitnessKey(keyringPath, { reason: 'scheduled_rotation_1' });
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', epoch: 2 });
  rotateWitnessKey(keyringPath, { reason: 'scheduled_rotation_2' });
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'CHECKPOINT', epoch: 3 });
  const krCheck = verifyWitnessKeyringChain(keyringPath);
  const chainCheck = verifyRotatedWitnessChain(logPath, keyringPath);
  console.log(JSON.stringify({ keyring_ok: krCheck.ok, active_epoch: krCheck.active_epoch, chain: chainCheck }, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `keyring_ok: true`, `active_epoch: 3`, `chain.ok: true`, `chain.count: 3`, `chain.epochs_verified: [1, 2, 3]`.

---

## 4. Multi-Tenant / Multi-Workspace Isolation (`MultiTenantBrokerHost`)

- **Module**: `./src/security/tenant-isolation.mjs`
- **Guarantees**:
  - Strict Fail-Closed scope validation (`INVALID_TENANT_SCOPE`) rejecting path traversal (`..`, `/`, `\\`, NUL, control characters, prototype keys).
  - Physical `0700` workspace containment (`<baseDir>/tenants/<tenantId>/workspaces/<workspaceId>`) with `realpathSync` escape checks.
  - Independent `TxCoordinator` (budget, idempotency ledger, process lock), policy bundle, principal allowlist, and Ed25519 signed witness chain per workspace.
  - Cross-tenant / cross-workspace receipt reads, idempotency-key prefix spoofing, and unauthorized principals fail closed with `CROSS_TENANT_ACCESS_DENIED`.

### Copy-pasteable local verification (isolated tenants + cross-tenant denial)

```sh
node --input-type=module -e "
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { MultiTenantBrokerHost, scopedIdempotencyKey } from './src/security/tenant-isolation.mjs';
import { MockExternalAdapter, computeProposalDigest, generateApproverKeyPair, signTxApproval } from './src/security/tx-coordinator.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-mt-'));
try {
  const host = new MultiTenantBrokerHost({ baseDir: join(dir, 'host') });
  const kpA = generateApproverKeyPair();
  const kpB = generateApproverKeyPair();
  const policy = { default_decision: 'DENY', rules: { 'http.post': { decision: 'ALLOW', max_cost: 50 } } };

  host.registerWorkspace({ tenantId: 'tenant-a', workspaceId: 'prod', policy, budgetLimit: 50, approverPublicKeyPem: kpA.publicKeyPem, adapter: new MockExternalAdapter({ statePath: join(dir, 'a.json') }), principals: ['agent-a'] });
  host.registerWorkspace({ tenantId: 'tenant-b', workspaceId: 'prod', policy, budgetLimit: 50, approverPublicKeyPem: kpB.publicKeyPem, adapter: new MockExternalAdapter({ statePath: join(dir, 'b.json') }), principals: ['agent-b'] });

  const hA = host.forScope({ tenantId: 'tenant-a', workspaceId: 'prod', principalId: 'agent-a' });
  const hB = host.forScope({ tenantId: 'tenant-b', workspaceId: 'prod', principalId: 'agent-b' });

  const skA = scopedIdempotencyKey({ tenantId: 'tenant-a', workspaceId: 'prod', idempotencyKey: 'k1' });
  const dA = computeProposalDigest({ idempotency_key: skA, server: 'broker', tool: 'http.post', target: 't', args: {}, cost: 50, principal_id: 'agent-a' });
  const appA = signTxApproval({ proposal_digest: dA, idempotency_key: skA, expires_at: Date.now() + 60000, privateKeyPem: kpA.privateKeyPem });
  const resA = await hA.executeAction({ idempotencyKey: 'k1', server: 'broker', tool: 'http.post', target: 't', args: {}, cost: 50, approval: appA });

  let crossDenied = null;
  try { hB.readReceipt('k1', { tenantId: 'tenant-a', workspaceId: 'prod' }); } catch (e) { crossDenied = e.code; }

  console.log(JSON.stringify({ tenant_a_ok: resA.ok, tenant_a_avail: hA.getBudget().available, tenant_b_avail: hB.getBudget().available, cross_denied: crossDenied, witness_a_ok: hA.verifyWitness().ok }, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `tenant_a_ok: true`, `tenant_a_avail: 0`, `tenant_b_avail: 50`, `cross_denied: "CROSS_TENANT_ACCESS_DENIED"`, `witness_a_ok: true`.

---

## 5. Policy Lifecycle: Snapshot, Safe Rollback, Drift Detection & Explain (`policy-migration.mjs`)

- **Module**: `./src/security/policy-migration.mjs`
- **Functions**:
  - `snapshotPolicyBundle({ stateDir, policy, version, privateKeyPem })` — writes a canonical, SHA-256-hashed, Ed25519-signed policy snapshot (`0600`).
  - `rollbackPolicyBundle({ stateDir, snapshotId, publicKeyPem })` — verifies the snapshot signature and runs `dryRunPolicyMigration` before restoring (blocks tampered snapshots with `SNAPSHOT_TAMPERED` and hard-deny regressions with `BLOCKED_HARD_DENY_REGRESSION`).
  - `detectPolicyDrift({ stateDir, activePolicy, publicKeyPem })` — returns `IN_SYNC`, `DRIFT_DETECTED` (with deterministic rule-level diff), or `SNAPSHOT_TAMPERED`.
  - `explainPolicyDecision(policy, action, context)` — returns deterministic `decision`, `matched_rule`, and machine-readable `reasons[]` (the 7 hard-denied operations always return `DENY` with `HARD_DENY_CATALOG`).

### Copy-pasteable local verification (snapshot -> drift -> safe rollback -> explain)

```sh
node --input-type=module -e "
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { snapshotPolicyBundle, rollbackPolicyBundle, detectPolicyDrift, explainPolicyDecision } from './src/security/policy-migration.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-pol-'));
try {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const p1 = { default_decision: 'DENY', budget_limit: 500, rules: { 'http.get': { decision: 'ALLOW', max_cost: 20 } } };
  const p2 = { default_decision: 'DENY', budget_limit: 300, rules: { 'http.get': { decision: 'ALLOW', max_cost: 10 } } };
  const s1 = snapshotPolicyBundle({ stateDir: dir, policy: p1, version: '1.0.0', privateKeyPem: priv });
  snapshotPolicyBundle({ stateDir: dir, policy: p2, version: '2.0.0', privateKeyPem: priv });

  const drift = detectPolicyDrift({ stateDir: dir, activePolicy: { ...p2, budget_limit: 999 }, publicKeyPem: pub });
  const rb = rollbackPolicyBundle({ stateDir: dir, snapshotId: s1.snapshot_id, publicKeyPem: pub });
  const expAllow = explainPolicyDecision(p1, { op: 'http.get', cost: 10 }, { budgetRemaining: 100 });
  const expHardDeny = explainPolicyDecision({ default_decision: 'ALLOW', rules: { 'iam.privilege_escalate': { decision: 'ALLOW' } } }, { op: 'iam.privilege_escalate' });

  console.log(JSON.stringify({ drift_status: drift.status, rollback_ok: rb.ok, explain_allow: expAllow.decision, explain_hard_deny: { decision: expHardDeny.decision, code: expHardDeny.reasons[0].code } }, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `drift_status: "DRIFT_DETECTED"`, `rollback_ok: true`, `explain_allow: "ALLOW"`, `explain_hard_deny: { decision: "DENY", code: "HARD_DENY_CATALOG" }`.

---

## 6. Offline Audit Evidence Bundle (`tools/evidence-bundle.mjs`)

- **Modules / CLI**: `./src/security/evidence-bundle.mjs`, `./tools/evidence-bundle.mjs`
- **Guarantees**:
  - Exports public keyring ONLY (zero private keys or symmetric secrets), rotation log, witness chain, secret-redacted receipts, policy metadata, and SHA-256 (+ optional Ed25519) `bundle-manifest.json`.
  - Automatically redacts `Authorization`, `Bearer`, `sk_`, `rk_`, `ghp_`, `github_pat_`, `xoxb-`, `password`, `secret`, `token`, `api_key`, and PEM private key blocks; aborts fail-closed (`EVIDENCE_SECRET_LEAK_DETECTED`) if any secret survives pre-write scanning.
  - Verifies completely offline with a single CLI command without touching production state.

### Copy-pasteable local verification (export -> delete state -> offline CLI verify)

```sh
node --input-type=module -e "
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { initSignedWitnessKeyring, rotateSignedWitnessKey, appendSignedWitnessEntry } from './src/security/witness-anchor.mjs';
import { exportEvidenceBundle } from './src/security/evidence-bundle.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-ev-'));
try {
  const stateDir = join(dir, 'state');
  const bundleDir = join(dir, 'bundle');
  const kr = join(stateDir, 'witness', 'signed-keyring.json');
  const log = join(stateDir, 'witness', 'signed-chain.jsonl');
  initSignedWitnessKeyring(kr);
  appendSignedWitnessEntry(log, kr, { event: 'TX_1' });
  rotateSignedWitnessKey(kr, { reason: 'rot_1' });
  appendSignedWitnessEntry(log, kr, { event: 'TX_2' });
  writeFileSync(join(stateDir, 'receipts.jsonl'), JSON.stringify({ id: 'r1', Authorization: 'Bearer secret_tok_12345678', status: 'COMMITTED' }) + '\n');

  const { privateKey } = generateKeyPairSync('ed25519');
  exportEvidenceBundle({ stateDir, outputDir: bundleDir, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() });
  rmSync(stateDir, { recursive: true, force: true });

  const out = execFileSync(process.execPath, ['./tools/evidence-bundle.mjs', 'verify', '--bundle', bundleDir, '--json'], { encoding: 'utf8' });
  console.log(out.trim());
} finally {
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `ok: true`, `keyring_epochs: 2`, `witness_entries: 2`, `receipts_count: 1`, `bundle_signed: true`.

---

## 7. Fail-Closed Backpressure Guard (`BackpressureGuard`)

- **Module**: `./src/security/backpressure.mjs`
- **Guarantees**: Enforces `maxConcurrent`, `maxQueueDepth` (`BACKPRESSURE_QUEUE_FULL`), and per-scope sliding-window rate limits (`RATE_LIMIT_EXCEEDED`) fail-closed before invoking downstream handlers.

### Copy-pasteable local verification

```sh
node --input-type=module -e "
import { BackpressureGuard } from './src/security/backpressure.mjs';

const guard = new BackpressureGuard({ maxConcurrent: 1, maxQueueDepth: 1, rateLimitMax: 10, rateLimitWindowMs: 1000 });
const res = await Promise.allSettled([
  guard.execute('s1', () => new Promise((r) => setTimeout(() => r('ok1'), 20))),
  guard.execute('s1', () => new Promise((r) => setTimeout(() => r('ok2'), 20))),
  guard.execute('s1', () => Promise.resolve('overflow')),
]);
console.log(JSON.stringify({ fulfilled: res.filter((r) => r.status === 'fulfilled').length, rejected_code: res.find((r) => r.status === 'rejected')?.reason?.code, stats: guard.getStats() }, null, 2));
"
```

Expected output: `fulfilled: 2`, `rejected_code: "BACKPRESSURE_QUEUE_FULL"`.

---

See [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) for what is verified locally versus what remains unverified externally.

---

## 8. Multi-Step Information Flow Control (`MultiStepIfcFlowGuard`)

- **Module**: `src/security/ifc-flow-guard.mjs`
- **Guarantees**:
  - Transitive propagation of `SECRET`, `PII`, `UNTRUSTED_EXTERNAL`, and `TENANT:<id>` across multi-hop step outputs and derived variables.
  - Fail-closed `IFC_FLOW_VIOLATION` on sensitive external egress, untrusted privilege/approval escalation, and cross-tenant data flows.
  - Single-use Ed25519-signed declassification tokens with replay rejection; hard-denied ops and cross-tenant flows can never be declassified.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { MultiStepIfcFlowGuard } from './src/security/ifc-flow-guard.mjs';

const guard = new MultiStepIfcFlowGuard();
guard.recordStepOutput({
  stepId: 's1',
  source: 'vault.get_secret',
  labels: ['SECRET'],
  tenantId: 'alpha',
  outputVars: ['v1'],
});
guard.deriveVariable({ varName: 'v2', fromVars: ['v1'] });

assert.equal(guard.evaluateSink({ opKind: 'file.write', sinkType: 'internal', targetTenantId: 'alpha', inputVars: ['v2'] }).allowed, true);
assert.throws(
  () => guard.evaluateSink({ opKind: 'http.request', sinkType: 'external_egress', targetTenantId: 'alpha', inputVars: ['v2'] }),
  (err) => err.code === 'IFC_FLOW_VIOLATION',
);
assert.throws(
  () => guard.evaluateSink({ opKind: 'file.write', sinkType: 'internal', targetTenantId: 'beta', inputVars: ['v2'] }),
  (err) => err.code === 'IFC_FLOW_VIOLATION',
);
console.log('V09-IFC-OK', guard.getVariableLabels('v2').join(','));
"
```

Expected output: `V09-IFC-OK SECRET,TENANT:alpha`.

---

## 9. Attenuated Sub-Agent Delegation Chains (`delegation-attenuation.mjs`)

- **Module**: `src/security/delegation-attenuation.mjs`
- **Guarantees**:
  - Ed25519-signed `root -> sub1 -> sub2` chains with strict monotonic narrowing of actions, budget, TTL, and workspace scope.
  - Rejects hard-denied operations, wildcards, privilege/budget/TTL escalation, chain depth overflow, and revoked ancestors fail-closed.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  issueRootDelegation,
  attenuateDelegation,
  verifyDelegationChain,
  DelegationRevocationRegistry,
} from './src/security/delegation-attenuation.mjs';

const gen = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
};
const rootK = gen(), sub1K = gen(), sub2K = gen();
const now = Date.now();

const rootTok = issueRootDelegation({
  issuerId: 'owner',
  delegateId: 'agent-1',
  delegatePublicKeyPem: sub1K.pub,
  issuerPrivateKeyPem: rootK.priv,
  allowedActions: ['file.write', 'git.push'],
  maxBudget: 500,
  expiresAtMs: now + 600_000,
  tenantId: 'acme',
  workspaceId: '*',
  nowMs: now,
});
const sub1Tok = attenuateDelegation({
  parentToken: rootTok,
  parentPrivateKeyPem: sub1K.priv,
  delegateId: 'agent-2',
  delegatePublicKeyPem: sub2K.pub,
  allowedActions: ['file.write'],
  maxBudget: 200,
  expiresAtMs: now + 300_000,
  workspaceId: 'ws-prod',
  nowMs: now,
});
const ok = verifyDelegationChain({
  chain: [rootTok, sub1Tok],
  rootPublicKeyPem: rootK.pub,
  action: 'file.write',
  cost: 100,
  tenantId: 'acme',
  workspaceId: 'ws-prod',
  nowMs: now + 1000,
});
assert.equal(ok.ok, true);

const rev = new DelegationRevocationRegistry();
rev.revoke(rootTok.payload.token_id);
assert.throws(
  () => verifyDelegationChain({
    chain: [rootTok, sub1Tok],
    rootPublicKeyPem: rootK.pub,
    action: 'file.write',
    cost: 100,
    tenantId: 'acme',
    workspaceId: 'ws-prod',
    revocationRegistry: rev,
    nowMs: now + 1000,
  }),
  (err) => err.code === 'DELEGATION_REVOKED',
);
console.log('V09-DELEGATION-OK', ok.chain_depth);
"
```

Expected output: `V09-DELEGATION-OK 1`.

---

## 10. Static Policy Invariant & Contradiction Verifier (`policy-verifier.mjs`)

- **Module**: `src/security/policy-verifier.mjs`
- **Guarantees**:
  - Deterministically detects 7 hard-deny bypasses (direct and wildcard), normalized and raw-JSON duplicate/contradictory rules, shadowed rules, invalid budgets, and relaxed `default_decision`.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { assertPolicyInvariants, verifyPolicyInvariants } from './src/security/policy-verifier.mjs';

assert.equal(assertPolicyInvariants({
  default_decision: 'DENY',
  max_budget: 1000,
  rules: { 'file.write': { decision: 'ALLOW', max_cost: 50 } },
}).ok, true);

const bad = verifyPolicyInvariants({
  default_decision: 'ALLOW',
  rules: { 'git.push': 'ALLOW', ' GIT.PUSH ': 'DENY', 'payment.*': 'ALLOW' },
});
assert.equal(bad.ok, false);
assert.equal(bad.code, 'POLICY_INVARIANT_VIOLATION');
console.log('V09-POLICY-VERIFIER-OK', bad.violations.map((v) => v.code).join(','));
"
```

Expected output: `V09-POLICY-VERIFIER-OK RELAXED_DEFAULT_DECISION,HARD_DENY_BYPASS,RULE_CONTRADICTION`.

---

## 11. Atomic WAL Compaction & Signed Backup/Restore (`backup-compaction.mjs`)

- **Module**: `src/security/backup-compaction.mjs`
- **Guarantees**:
  - Lock-coordinated WAL compaction preserving 100% of committed idempotency keys, unknown transactions, and per-tenant budget totals.
  - Ed25519-signed SHA-256 backup creation and pre-write verified restore rejecting 1-byte tampering, invalid signatures, symlinks, and path escapes.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { FileAtomicDistributedStore } from './src/security/distributed-store.mjs';
import { compactDistributedStoreWal, createSignedBackup, restoreSignedBackup } from './src/security/backup-compaction.mjs';

const base = mkdtempSync(join(process.cwd(), '.v09-bkp-'));
try {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const stateDir = join(base, 'state');
  const backupDir = join(base, 'backup');
  const restoreDir = join(base, 'restored');

  const store = new FileAtomicDistributedStore({ stateDir });
  const lease = store.acquireLease({ tenantId: 'acme', resourceKey: 'wallet', workerId: 'w1' });
  const tok = lease.lease.fencing_token;
  store.reserveBudgetAtomic({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-1', amount: 250, limit: 1000, fencingToken: tok, workerId: 'w1' });
  store.reconcileCommit({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-1', fencingToken: tok, externalRef: 'ref-1' });

  const comp = compactDistributedStoreWal({ stateDir });
  assert.equal(comp.ok, true);
  assert.equal(comp.committed_count, 1);

  const bkp = createSignedBackup({ stateDir, backupDir, privateKeyPem: priv });
  assert.equal(bkp.ok, true);
  const rest = restoreSignedBackup({ backupDir, targetDir: restoreDir, publicKeyPem: pub });
  assert.equal(rest.ok, true);

  const restoredStore = new FileAtomicDistributedStore({ stateDir: restoreDir });
  assert.equal(restoredStore.getBudget({ tenantId: 'acme', resourceKey: 'wallet' }).spent, 250);
  console.log('V09-BACKUP-COMPACTION-OK', comp.compaction_epoch, rest.restored_files.length);
} finally {
  rmSync(base, { recursive: true, force: true });
}
"
```

Expected output: `V09-BACKUP-COMPACTION-OK 1 2`.

---

## 12. Persistent Adaptive Circuit Breaker (`AdaptiveCircuitBreaker`)

- **Module**: `src/security/circuit-breaker.mjs`
- **Guarantees**:
  - Automatically trips `OPEN` (`CIRCUIT_BREAKER_OPEN`) on consecutive failures, sliding-window failure rates, denial spikes, or budget burn-rate anomalies.
  - SHA-256-sealed persistence across process restarts and bounded `HALF_OPEN` probe recovery after `cooldownMs`.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { AdaptiveCircuitBreaker, CIRCUIT_STATES } from './src/security/circuit-breaker.mjs';

const base = mkdtempSync(join(process.cwd(), '.v09-cb-'));
try {
  let clock = 1_000_000;
  const statePath = join(base, 'cb.json');
  const cb = new AdaptiveCircuitBreaker({
    statePath,
    maxBurnPerWindow: 200,
    cooldownMs: 5_000,
    halfOpenMaxProbes: 1,
    halfOpenSuccessThreshold: 1,
    nowFn: () => clock,
  });
  assert.equal(cb.admit({ estimatedCost: 100 }).status, CIRCUIT_STATES.CLOSED);
  cb.recordOutcome({ ok: true, cost: 100 });
  assert.throws(() => cb.admit({ estimatedCost: 150 }), (err) => err.code === 'CIRCUIT_BREAKER_OPEN');

  const restarted = new AdaptiveCircuitBreaker({
    statePath,
    maxBurnPerWindow: 200,
    cooldownMs: 5_000,
    halfOpenMaxProbes: 1,
    halfOpenSuccessThreshold: 1,
    nowFn: () => clock,
  });
  assert.equal(restarted.getSnapshot().status, CIRCUIT_STATES.OPEN);
  clock += 6_000;
  assert.equal(restarted.admit({ estimatedCost: 10 }).status, CIRCUIT_STATES.HALF_OPEN);
  assert.equal(restarted.recordOutcome({ ok: true, cost: 10 }).status, CIRCUIT_STATES.CLOSED);
  console.log('V09-CIRCUIT-BREAKER-OK', restarted.getSnapshot().status);
} finally {
  rmSync(base, { recursive: true, force: true });
}
"
```

Expected output: `V09-CIRCUIT-BREAKER-OK CLOSED`.
