// ORIMUSU Broker v0.9 Wave 5: Long-Term Hardening & R2 Low Remediation Test Suite
// Covers:
//   - [L-V09-W4-R2-1] Recursive JSON/JSONL sensitive-key leak scanning in evidence-bundle.mjs
//   - Wave 5 Area 1: Multi-Step IFC / Transitive Taint Propagation (ifc-flow-guard.mjs)
//   - Wave 5 Area 2: Ed25519 Monotonically Attenuated Delegation Chains (delegation-attenuation.mjs)
//   - Wave 5 Area 3: Deterministic Static Policy Invariant & Contradiction Verifier (policy-verifier.mjs)
//   - Wave 5 Area 4: Lock-Coordinated WAL Compaction & Signed Backup/Restore (backup-compaction.mjs)
//   - Wave 5 Area 5: Persistent Adaptive Circuit Breaker & Anomaly Guard (circuit-breaker.mjs)
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  exportEvidenceBundle,
  scanForSecretLeaks,
  verifyEvidenceBundle,
} from '../src/security/evidence-bundle.mjs';
import {
  MultiStepIfcFlowGuard,
  signDeclassification,
  tenantLabel,
} from '../src/security/ifc-flow-guard.mjs';
import {
  attenuateDelegation,
  DelegationRevocationRegistry,
  issueRootDelegation,
  verifyDelegationChain,
} from '../src/security/delegation-attenuation.mjs';
import {
  assertPolicyInvariants,
  verifyPolicyInvariants,
} from '../src/security/policy-verifier.mjs';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';
import {
  compactDistributedStoreWal,
  createSignedBackup,
  restoreSignedBackup,
} from '../src/security/backup-compaction.mjs';
import {
  AdaptiveCircuitBreaker,
  CIRCUIT_STATES,
} from '../src/security/circuit-breaker.mjs';
import { createHash } from 'node:crypto';
import { initSignedWitnessKeyring, appendSignedWitnessEntry } from '../src/security/witness-anchor.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratchDir(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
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

function genEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

// ============================================================================
// [L-V09-W4-R2-1]: Recursive JSON/JSONL camelCase secret key leak detection
// ============================================================================
test('[L-V09-W4-R2-1] scanForSecretLeaks & verifyEvidenceBundle catch raw camelCase sensitive keys in JSON/JSONL', () => {
  const s1 = scanForSecretLeaks(JSON.stringify({ apiKey: 'plain-value-not-matching-prefix' }));
  assert.equal(s1.ok, false);
  assert.ok(s1.findings.some((f) => f.pattern === 'json_sensitive_key' && f.key === 'apiKey'));

  const s2 = scanForSecretLeaks('{"ok":true}\n{"nested":{"accessToken":"raw123"}}\n');
  assert.equal(s2.ok, false);
  assert.ok(s2.findings.some((f) => f.pattern === 'json_sensitive_key' && f.key === 'accessToken'));

  // Properly redacted JSON passes
  const s3 = scanForSecretLeaks(JSON.stringify({ apiKey: '[REDACTED]', accessToken: '[REDACTED]', nested: { clientSecret: '[REDACTED]' } }));
  assert.equal(s3.ok, true);

  // Full evidence bundle tamper test: raw camelCase key injected into receipts.jsonl
  const scratch = makeScratchDir('w5-r2-leak-');
  try {
    const stateDir = join(scratch.dir, 'state');
    const bundleDir = join(scratch.dir, 'bundle');
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });

    const keyringPath = join(stateDir, 'witness-keyring.json');
    const chainPath = join(stateDir, 'witness-chain.jsonl');
    initSignedWitnessKeyring(keyringPath);
    appendSignedWitnessEntry(chainPath, keyringPath, { op: 'file.write', status: 'COMMITTED' });
    writeFileSync(
      join(stateDir, 'receipts.jsonl'),
      JSON.stringify({ id: 'rcpt-1', apiKey: 'plain-value-not-matching-prefix', accessToken: 'raw123' }) + '\n',
      'utf8',
    );

    exportEvidenceBundle({ stateDir, outputDir: bundleDir });

    // Legitimately exported bundle (where exportEvidenceBundle redacted apiKey/accessToken) passes
    const okRes = verifyEvidenceBundle({ bundleDir });
    assert.equal(okRes.ok, true);

    // Adversarial injection: overwrite receipts.jsonl with raw camelCase secret AND rehash manifest
    const injected = JSON.stringify({ id: 'rcpt-1', apiKey: 'plain-value-not-matching-prefix' }) + '\n';
    writeFileSync(join(bundleDir, 'receipts.jsonl'), injected, 'utf8');
    const manifestPath = join(bundleDir, 'bundle-manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    const { manifest_sha256: _old, ...body } = manifest;
    const buf = readFileSync(join(bundleDir, 'receipts.jsonl'));
    body.files['receipts.jsonl'] = { sha256: createHash('sha256').update(buf).digest('hex'), bytes: buf.length };
    const canonical = (v) => (v === null || typeof v !== 'object' ? JSON.stringify(v) : Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']' : '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}');
    writeFileSync(manifestPath, JSON.stringify({ ...body, manifest_sha256: createHash('sha256').update(canonical(body)).digest('hex') }, null, 2) + '\n');

    const badRes = verifyEvidenceBundle({ bundleDir });
    assert.equal(badRes.ok, false);
    assert.equal(badRes.code, 'EVIDENCE_SECRET_LEAK_DETECTED');
  } finally {
    scratch.cleanup();
  }
});

// ============================================================================
// Wave 5 Area 1: Multi-Step IFC / Transitive Taint Propagation
// ============================================================================
test('Wave 5 Area 1: Multi-step transitive IFC blocks secret egress, untrusted privilege escalation, and cross-tenant flows', () => {
  const scratch = makeScratchDir('w5-ifc-');
  try {
    const keys = genEd25519();
    const statePath = join(scratch.dir, 'ifc-state.json');
    const guard = new MultiStepIfcFlowGuard({
      statePath,
      declassificationPublicKeyPem: keys.publicKeyPem,
    });

    // Step 1 reads secret customer record for tenant alpha -> varA -> varB -> step2 -> varC
    guard.recordStepOutput({
      stepId: 'step-read-vault',
      source: 'vault.get_secret',
      labels: ['SECRET', 'PII'],
      tenantId: 'alpha',
      outputVars: ['varA'],
    });
    guard.deriveVariable({ varName: 'varB', fromVars: ['varA'] });
    guard.recordStepOutput({
      stepId: 'step-format',
      source: 'local.format',
      parentSteps: ['step-read-vault'],
      fromVars: ['varB'],
      outputVars: ['varC'],
    });

    assert.deepEqual(guard.getVariableLabels('varC'), ['PII', 'SECRET', tenantLabel('alpha')]);

    // Internal same-tenant sink is allowed
    const okInternal = guard.evaluateSink({
      opKind: 'file.write',
      sinkType: 'internal',
      targetTenantId: 'alpha',
      inputVars: ['varC'],
    });
    assert.equal(okInternal.allowed, true);

    // 3-hop transitive SECRET/PII to external egress -> blocked fail-closed
    assert.throws(
      () => guard.evaluateSink({
        opKind: 'http.request',
        sinkType: 'external_egress',
        targetTenantId: 'alpha',
        inputVars: ['varC'],
      }),
      (err) => err.code === 'IFC_FLOW_VIOLATION' && err.detail.reason === 'SENSITIVE_EXTERNAL_EGRESS',
    );

    // Cross-tenant exfiltration blocked
    assert.throws(
      () => guard.evaluateSink({
        opKind: 'file.write',
        sinkType: 'internal',
        targetTenantId: 'beta',
        inputVars: ['varC'],
      }),
      (err) => err.code === 'IFC_FLOW_VIOLATION' && err.detail.reason === 'CROSS_TENANT_FLOW',
    );

    // Untrusted external input flowing into privileged_op & approval_escalation -> blocked
    guard.recordStepOutput({
      stepId: 'step-web-fetch',
      source: 'web.fetch',
      labels: ['UNTRUSTED_EXTERNAL'],
      tenantId: 'alpha',
      outputVars: ['untrustedBody'],
    });
    guard.deriveVariable({ varName: 'promptArg', fromVars: ['untrustedBody'] });

    assert.throws(
      () => guard.evaluateSink({
        opKind: 'authority.grant',
        sinkType: 'privileged_op',
        targetTenantId: 'alpha',
        inputVars: ['promptArg'],
      }),
      (err) => err.code === 'IFC_FLOW_VIOLATION' && err.detail.reason === 'UNTRUSTED_PRIVILEGE_ESCALATION',
    );
    assert.throws(
      () => guard.evaluateSink({
        opKind: 'approval.escalate',
        sinkType: 'approval_escalation',
        targetTenantId: 'alpha',
        inputVars: ['promptArg'],
      }),
      (err) => err.code === 'IFC_FLOW_VIOLATION' && err.detail.reason === 'UNTRUSTED_PRIVILEGE_ESCALATION',
    );

    // Hard-denied op always blocked
    assert.throws(
      () => guard.evaluateSink({ opKind: 'payment.transfer', sinkType: 'internal', targetTenantId: 'alpha' }),
      (err) => err.code === 'OUT_OF_SCOPE_OP_HARD_DENY',
    );

    // Signed single-use Ed25519 declassification allows scoped PII/SECRET egress once, then rejects replay
    const now = Date.now();
    const token = signDeclassification({
      privateKeyPem: keys.privateKeyPem,
      opKind: 'http.request',
      allowedLabels: ['PII', 'SECRET'],
      tenantId: 'alpha',
      expiresAtMs: now + 60_000,
      nowMs: now,
    });
    const declOk = guard.evaluateSink({
      opKind: 'http.request',
      sinkType: 'external_egress',
      targetTenantId: 'alpha',
      inputVars: ['varC'],
      declassification: token,
      nowMs: now,
    });
    assert.equal(declOk.allowed, true);
    assert.equal(declOk.code, 'IFC_DECLASSIFIED_ALLOW');

    // Replay of same declassification token rejected
    assert.throws(
      () => guard.evaluateSink({
        opKind: 'http.request',
        sinkType: 'external_egress',
        targetTenantId: 'alpha',
        inputVars: ['varC'],
        declassification: token,
        nowMs: now,
      }),
      (err) => err.code === 'IFC_FLOW_VIOLATION' && err.detail.reason === 'DECLASSIFICATION_REPLAY',
    );

    // Restart persistence & tamper fail-closed
    const reloaded = new MultiStepIfcFlowGuard({ statePath, declassificationPublicKeyPem: keys.publicKeyPem });
    assert.deepEqual(reloaded.getVariableLabels('varC'), ['PII', 'SECRET', tenantLabel('alpha')]);
    writeFileSync(statePath, readFileSync(statePath, 'utf8').replace('alpha', 'gamma'), 'utf8');
    assert.throws(
      () => new MultiStepIfcFlowGuard({ statePath }),
      (err) => err.code === 'IFC_STATE_CORRUPTED',
    );
  } finally {
    scratch.cleanup();
  }
});

// ============================================================================
// Wave 5 Area 2: Monotonically Attenuated Delegation Chains
// ============================================================================
test('Wave 5 Area 2: Attenuated delegation chains enforce monotonic narrowing, hard-deny block, depth cap, and revocation cascade', () => {
  const rootKey = genEd25519();
  const sub1Key = genEd25519();
  const sub2Key = genEd25519();
  const sub3Key = genEd25519();
  const now = Date.UTC(2026, 11, 26, 12, 0, 0);

  // Hard-denied op cannot be delegated at root
  assert.throws(
    () => issueRootDelegation({
      issuerId: 'owner',
      delegateId: 'agent-1',
      delegatePublicKeyPem: sub1Key.publicKeyPem,
      issuerPrivateKeyPem: rootKey.privateKeyPem,
      allowedActions: ['file.write', 'iam.privilege_escalate'],
      maxBudget: 1000,
      expiresAtMs: now + 3600_000,
      tenantId: 'acme',
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_HARD_DENY_FORBIDDEN',
  );

  // Valid root -> sub1 -> sub2 chain with strict narrowing
  const rootTok = issueRootDelegation({
    issuerId: 'owner',
    delegateId: 'agent-1',
    delegatePublicKeyPem: sub1Key.publicKeyPem,
    issuerPrivateKeyPem: rootKey.privateKeyPem,
    allowedActions: ['file.write', 'git.push', 'slack.post'],
    maxBudget: 1000,
    expiresAtMs: now + 3600_000,
    tenantId: 'acme',
    workspaceId: '*',
    maxDepth: 2,
    nowMs: now,
  });

  const sub1Tok = attenuateDelegation({
    parentToken: rootTok,
    parentPrivateKeyPem: sub1Key.privateKeyPem,
    delegateId: 'agent-2',
    delegatePublicKeyPem: sub2Key.publicKeyPem,
    allowedActions: ['file.write', 'slack.post'],
    maxBudget: 500,
    expiresAtMs: now + 1800_000,
    tenantId: 'acme',
    workspaceId: 'ws-prod',
    nowMs: now,
  });

  const sub2Tok = attenuateDelegation({
    parentToken: sub1Tok,
    parentPrivateKeyPem: sub2Key.privateKeyPem,
    delegateId: 'agent-3',
    delegatePublicKeyPem: sub3Key.publicKeyPem,
    allowedActions: ['file.write'],
    maxBudget: 200,
    expiresAtMs: now + 900_000,
    tenantId: 'acme',
    workspaceId: 'ws-prod',
    nowMs: now,
  });

  const ok = verifyDelegationChain({
    chain: [rootTok, sub1Tok, sub2Tok],
    rootPublicKeyPem: rootKey.publicKeyPem,
    action: 'file.write',
    cost: 150,
    tenantId: 'acme',
    workspaceId: 'ws-prod',
    nowMs: now + 1000,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.chain_depth, 2);

  // Adversarial: action not in leaf
  assert.throws(
    () => verifyDelegationChain({
      chain: [rootTok, sub1Tok, sub2Tok],
      rootPublicKeyPem: rootKey.publicKeyPem,
      action: 'git.push',
      cost: 10,
      tenantId: 'acme',
      workspaceId: 'ws-prod',
      nowMs: now + 1000,
    }),
    (err) => err.code === 'DELEGATION_ACTION_DENIED',
  );

  // Adversarial: privilege escalation, budget escalation, TTL extension, workspace widening, depth exceeded
  assert.throws(
    () => attenuateDelegation({
      parentToken: sub1Tok,
      parentPrivateKeyPem: sub2Key.privateKeyPem,
      delegateId: 'bad',
      delegatePublicKeyPem: sub3Key.publicKeyPem,
      allowedActions: ['git.push'],
      maxBudget: 100,
      expiresAtMs: now + 900_000,
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_PRIVILEGE_ESCALATION',
  );
  assert.throws(
    () => attenuateDelegation({
      parentToken: sub1Tok,
      parentPrivateKeyPem: sub2Key.privateKeyPem,
      delegateId: 'bad',
      delegatePublicKeyPem: sub3Key.publicKeyPem,
      allowedActions: ['file.write'],
      maxBudget: 501,
      expiresAtMs: now + 900_000,
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_BUDGET_ESCALATION',
  );
  assert.throws(
    () => attenuateDelegation({
      parentToken: sub1Tok,
      parentPrivateKeyPem: sub2Key.privateKeyPem,
      delegateId: 'bad',
      delegatePublicKeyPem: sub3Key.publicKeyPem,
      allowedActions: ['file.write'],
      maxBudget: 100,
      expiresAtMs: now + 2000_000,
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_TTL_ESCALATION',
  );
  assert.throws(
    () => attenuateDelegation({
      parentToken: sub1Tok,
      parentPrivateKeyPem: sub2Key.privateKeyPem,
      delegateId: 'bad',
      delegatePublicKeyPem: sub3Key.publicKeyPem,
      allowedActions: ['file.write'],
      maxBudget: 100,
      expiresAtMs: now + 900_000,
      workspaceId: '*',
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_SCOPE_ESCALATION',
  );
  assert.throws(
    () => attenuateDelegation({
      parentToken: sub2Tok,
      parentPrivateKeyPem: sub3Key.privateKeyPem,
      delegateId: 'too-deep',
      delegatePublicKeyPem: sub3Key.publicKeyPem,
      allowedActions: ['file.write'],
      maxBudget: 50,
      expiresAtMs: now + 600_000,
      nowMs: now,
    }),
    (err) => err.code === 'DELEGATION_DEPTH_EXCEEDED',
  );

  // Revoking intermediate parent (sub1) immediately invalidates descendant (sub2)
  const revocations = new DelegationRevocationRegistry();
  revocations.revoke(sub1Tok.payload.token_id, { reason: 'compromised' });
  assert.throws(
    () => verifyDelegationChain({
      chain: [rootTok, sub1Tok, sub2Tok],
      rootPublicKeyPem: rootKey.publicKeyPem,
      action: 'file.write',
      cost: 50,
      tenantId: 'acme',
      workspaceId: 'ws-prod',
      revocationRegistry: revocations,
      nowMs: now + 1000,
    }),
    (err) => err.code === 'DELEGATION_REVOKED',
  );
});

// ============================================================================
// Wave 5 Area 3: Static Policy Invariant & Contradiction Verifier
// ============================================================================
test('Wave 5 Area 3: Static policy verifier detects hard-deny bypasses, contradictions, shadowed rules, and bad budgets', () => {
  const validPolicy = {
    default_decision: 'DENY',
    max_budget: 5000,
    rules: {
      'file.write': { decision: 'ALLOW', max_cost: 100 },
      'payment.refund': { decision: 'REQUIRE_APPROVAL', max_cost: 500 },
      'payment.transfer': { decision: 'DENY' },
    },
  };
  assert.equal(assertPolicyInvariants(validPolicy).ok, true);

  // Direct + wildcard hard-deny bypass
  const hardDenyRes = verifyPolicyInvariants({
    default_decision: 'DENY',
    rules: {
      'Payment.Transfer ': { decision: 'ALLOW' },
      'iam.*': { decision: 'REQUIRE_APPROVAL' },
    },
  });
  assert.equal(hardDenyRes.ok, false);
  assert.ok(hardDenyRes.violations.filter((v) => v.code === 'HARD_DENY_BYPASS').length >= 2);

  // Normalized key contradiction + raw JSON duplicate key
  const rawDup = '{"default_decision":"DENY","rules":{"git.push":"ALLOW","git.push":"DENY"}}';
  const dupRes = verifyPolicyInvariants(
    {
      default_decision: 'DENY',
      rules: {
        'git.push': 'ALLOW',
        ' GIT.PUSH ': 'DENY',
      },
    },
    { rawPolicyJson: rawDup },
  );
  assert.equal(dupRes.ok, false);
  assert.ok(dupRes.violations.some((v) => v.code === 'RULE_CONTRADICTION'));
  assert.ok(dupRes.violations.some((v) => v.code === 'DUPLICATE_RAW_JSON_KEY'));

  // Shadowed rule + impossible cost range + negative budget + relaxed default_decision
  assert.throws(
    () => assertPolicyInvariants({
      default_decision: 'ALLOW',
      max_budget: -10,
      rules: {
        'file.write': { decision: 'ALLOW', min_cost: 200, max_cost: 100 },
      },
      rule_list: [
        { id: 'r1', op: 'slack.post', decision: 'DENY' },
        { id: 'r2', op: 'slack.post', decision: 'ALLOW' },
      ],
    }),
    (err) =>
      err.code === 'POLICY_INVARIANT_VIOLATION' &&
      err.violations.some((v) => v.code === 'RELAXED_DEFAULT_DECISION') &&
      err.violations.some((v) => v.code === 'INVALID_BUDGET_CONFIG') &&
      err.violations.some((v) => v.code === 'SHADOWED_RULE') &&
      err.violations.some((v) => v.code === 'RULE_CONTRADICTION'),
  );
});

// ============================================================================
// Wave 5 Area 4: WAL Compaction & Signed Backup/Restore Integrity
// ============================================================================
test('Wave 5 Area 4: Atomic WAL compaction preserves invariants; signed backup/restore rejects 1-byte tamper & symlinks', () => {
  const scratch = makeScratchDir('w5-backup-');
  try {
    const keys = genEd25519();
    const stateDir = join(scratch.dir, 'live-state');
    const backupDir = join(scratch.dir, 'backup-1');
    const restoreDir = join(scratch.dir, 'restored-state');
    const tamperedRestoreDir = join(scratch.dir, 'tampered-restore');

    const store = new FileAtomicDistributedStore({ stateDir });
    const lease = store.acquireLease({ tenantId: 'acme', resourceKey: 'wallet', workerId: 'worker-1' });
    const tok = lease.lease ? lease.lease.fencing_token : lease.fencing_token;

    store.reserveBudgetAtomic({ tenantId: 'acme', idempotencyKey: 'tx-1', amount: 300, limit: 1000, fencingToken: tok, resourceKey: 'wallet', workerId: 'worker-1' });
    store.reconcileCommit({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-1', fencingToken: tok, externalRef: 'e1' });

    store.reserveBudgetAtomic({ tenantId: 'acme', idempotencyKey: 'tx-2', amount: 200, limit: 1000, fencingToken: tok, resourceKey: 'wallet', workerId: 'worker-1' });
    store.markUnknown({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-2', fencingToken: tok, reason: 'timeout' });

    // Compact WAL under exclusive lock
    const compactRes = compactDistributedStoreWal({ stateDir });
    assert.equal(compactRes.ok, true);
    assert.equal(compactRes.compaction_epoch, 1);
    assert.equal(compactRes.committed_count, 1);
    assert.equal(compactRes.unknown_count, 1);
    assert.equal(compactRes.budgets['acme::wallet'].spent, 300);
    assert.equal(compactRes.budgets['acme::wallet'].reserved, 200);

    // WAL should now be a single checkpoint line
    const walLines = readFileSync(join(stateDir, 'store-wal.jsonl'), 'utf8').trim().split('\n');
    assert.equal(walLines.length, 1);
    assert.equal(JSON.parse(walLines[0]).op, 'wal_compacted');

    // Create signed backup and restore into clean directory
    const bkp = createSignedBackup({ stateDir, backupDir, privateKeyPem: keys.privateKeyPem });
    assert.equal(bkp.ok, true);
    assert.ok(bkp.file_count >= 2);

    const rest = restoreSignedBackup({ backupDir, targetDir: restoreDir, publicKeyPem: keys.publicKeyPem });
    assert.equal(rest.ok, true);

    // Verify restored store preserves committed idempotency, unknown tx, and budget totals
    const restoredStore = new FileAtomicDistributedStore({ stateDir: restoreDir });
    assert.equal(restoredStore.getTransaction({ tenantId: 'acme', idempotencyKey: 'tx-1' }).status, 'COMMITTED');
    assert.equal(restoredStore.getTransaction({ tenantId: 'acme', idempotencyKey: 'tx-2' }).status, 'UNKNOWN');
    assert.equal(restoredStore.getBudget({ tenantId: 'acme', resourceKey: 'wallet' }).spent, 300);
    assert.equal(restoredStore.getBudget({ tenantId: 'acme', resourceKey: 'wallet' }).reserved, 200);

    // Wrong public key rejected
    const wrongKey = genEd25519();
    assert.throws(
      () => restoreSignedBackup({ backupDir, targetDir: tamperedRestoreDir, publicKeyPem: wrongKey.publicKeyPem }),
      (err) => err.code === 'BACKUP_SIGNATURE_INVALID',
    );
    assert.equal(existsSync(tamperedRestoreDir), false);

    // 1-byte tamper in backup file rejected with ZERO writes to targetDir
    const bkpStatePath = join(backupDir, 'files', 'store-state.json');
    const origBytes = readFileSync(bkpStatePath);
    const flipped = Buffer.from(origBytes);
    flipped[0] = flipped[0] ^ 0x01;
    writeFileSync(bkpStatePath, flipped);

    assert.throws(
      () => restoreSignedBackup({ backupDir, targetDir: tamperedRestoreDir, publicKeyPem: keys.publicKeyPem }),
      (err) => err.code === 'BACKUP_FILE_TAMPERED',
    );
    assert.equal(existsSync(tamperedRestoreDir), false);

    // Symlink in backupDir rejected
    const symBackup = join(scratch.dir, 'sym-backup');
    symlinkSync(backupDir, symBackup);
    assert.throws(
      () => restoreSignedBackup({ backupDir: symBackup, targetDir: tamperedRestoreDir, publicKeyPem: keys.publicKeyPem }),
      (err) => err.code === 'BACKUP_SYMLINK_REJECTED',
    );
  } finally {
    scratch.cleanup();
  }
});

// ============================================================================
// Wave 5 Area 5: Persistent Adaptive Circuit Breaker & Anomaly Guard
// ============================================================================
test('Wave 5 Area 5: AdaptiveCircuitBreaker trips OPEN on anomalies, persists across restart, and recovers via HALF_OPEN probes', () => {
  const scratch = makeScratchDir('w5-cb-');
  try {
    // NaN / invalid config rejected fail-closed
    assert.throws(
      () => new AdaptiveCircuitBreaker({ maxBurnPerWindow: Number.NaN }),
      (err) => err.code === 'INVALID_CONFIG',
    );

    let clock = 1_000_000;
    const statePath = join(scratch.dir, 'cb-state.json');
    const cb = new AdaptiveCircuitBreaker({
      statePath,
      windowMs: 10_000,
      minSamples: 4,
      failureRateThreshold: 0.5,
      consecutiveFailureThreshold: 3,
      denialSpikeThreshold: 3,
      maxBurnPerWindow: 500,
      cooldownMs: 5_000,
      halfOpenMaxProbes: 2,
      halfOpenSuccessThreshold: 2,
      nowFn: () => clock,
    });

    // Normal calls succeed
    assert.equal(cb.admit({ estimatedCost: 100 }).status, CIRCUIT_STATES.CLOSED);
    cb.recordOutcome({ ok: true, cost: 100 });

    // Budget burn-rate anomaly trips OPEN immediately
    assert.throws(
      () => cb.admit({ estimatedCost: 450 }),
      (err) => err.code === 'CIRCUIT_BREAKER_OPEN' && err.detail.trip_reason === 'BURN_RATE_ANOMALY',
    );

    // Process restart: new instance loads persisted OPEN state and stays fail-closed
    const restarted = new AdaptiveCircuitBreaker({
      statePath,
      windowMs: 10_000,
      minSamples: 4,
      failureRateThreshold: 0.5,
      consecutiveFailureThreshold: 3,
      denialSpikeThreshold: 3,
      maxBurnPerWindow: 500,
      cooldownMs: 5_000,
      halfOpenMaxProbes: 2,
      halfOpenSuccessThreshold: 2,
      nowFn: () => clock,
    });
    assert.equal(restarted.getSnapshot().status, CIRCUIT_STATES.OPEN);
    assert.throws(
      () => restarted.admit({ estimatedCost: 1 }),
      (err) => err.code === 'CIRCUIT_BREAKER_OPEN',
    );

    // Advance past cooldown -> HALF_OPEN probe fails -> immediately re-opens
    clock += 6_000;
    const p1 = restarted.admit({ estimatedCost: 10 });
    assert.equal(p1.status, CIRCUIT_STATES.HALF_OPEN);
    const afterFail = restarted.recordOutcome({ ok: false });
    assert.equal(afterFail.status, CIRCUIT_STATES.OPEN);

    // Advance past second cooldown -> 2 successful HALF_OPEN probes -> safely returns to CLOSED
    clock += 6_000;
    assert.equal(restarted.admit({ estimatedCost: 10 }).status, CIRCUIT_STATES.HALF_OPEN);
    assert.equal(restarted.recordOutcome({ ok: true, cost: 10 }).status, CIRCUIT_STATES.HALF_OPEN);
    assert.equal(restarted.admit({ estimatedCost: 10 }).status, CIRCUIT_STATES.HALF_OPEN);
    assert.equal(restarted.recordOutcome({ ok: true, cost: 10 }).status, CIRCUIT_STATES.CLOSED);

    // Denial spike trips OPEN
    restarted.recordOutcome({ ok: true, denied: true });
    restarted.recordOutcome({ ok: true, denied: true });
    const spike = restarted.recordOutcome({ ok: true, denied: true });
    assert.equal(spike.status, CIRCUIT_STATES.OPEN);
    assert.equal(spike.trip_reason, 'DENIAL_SPIKE_ANOMALY');

    // Tampered state file fails closed
    writeFileSync(statePath, readFileSync(statePath, 'utf8').replace('OPEN', 'CLOSED'), 'utf8');
    assert.throws(
      () => new AdaptiveCircuitBreaker({ statePath }),
      (err) => err.code === 'CIRCUIT_STATE_CORRUPTED',
    );
  } finally {
    scratch.cleanup();
  }
});
