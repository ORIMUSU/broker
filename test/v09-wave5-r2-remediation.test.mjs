// ORIMUSU Broker v0.9 Wave 5 R2 Adversarial Regression Suite
// Verifies fail-closed remediation of all 6 GUARD-V1 Wave 5 R1 findings:
//   [H-V09-W5-1] backup-compaction.mjs: full ancestor symlink rejection before mkdirSync
//   [H-V09-W5-2] ifc-flow-guard.mjs: recordStepOutput monotonic merge (no taint erasure)
//   [M-V09-W5-1] policy-verifier.mjs: all-level raw JSON duplicate keys (\uXXXX) + arbitrary wildcards
//   [M-V09-W5-2] circuit-breaker.mjs: finite nowMs >= 0 enforcement on admit/recordOutcome/getSnapshot
//   [M-V09-W5-3] delegation-attenuation.mjs: sealed revocation registry + finite params + unique token_id
//   [L-V09-W5-1] ifc-flow-guard.mjs: finite nowMs >= 0 enforcement on verifyDeclassification/evaluateSink
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';
import {
  compactDistributedStoreWal,
  createSignedBackup,
  restoreSignedBackup,
} from '../src/security/backup-compaction.mjs';
import {
  MultiStepIfcFlowGuard,
  signDeclassification,
  verifyDeclassification,
} from '../src/security/ifc-flow-guard.mjs';
import { verifyPolicyInvariants, assertPolicyInvariants } from '../src/security/policy-verifier.mjs';
import { AdaptiveCircuitBreaker, CIRCUIT_STATES } from '../src/security/circuit-breaker.mjs';
import {
  DelegationRevocationRegistry,
  attenuateDelegation,
  issueRootDelegation,
  verifyDelegationChain,
} from '../src/security/delegation-attenuation.mjs';

function makeTempBase(prefix) {
  const root = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? process.env.TMPDIR
    : join(process.cwd(), '.tmp-run');
  const rootExisted = existsSync(root);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(root, prefix));
  return {
    dir,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
      if (!rootExisted) {
        try { rmSync(root, { recursive: false }); } catch {}
      }
    },
  };
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

test('[H-V09-W5-1] backup-compaction rejects ancestor symlinks with non-existent leaf before mkdirSync', () => {
  const tmp = makeTempBase('v09-w5r2-h1-');
  try {
    const stateDir = join(tmp.dir, 'state');
    const validBackupDir = join(tmp.dir, 'valid-backup');
    const outsideDir = join(tmp.dir, 'outside');
    const symParent = join(tmp.dir, 'sym-parent');
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    mkdirSync(outsideDir, { recursive: true, mode: 0o700 });
    symlinkSync(outsideDir, symParent);

    const store = new FileAtomicDistributedStore({ stateDir });
    const lease = store.acquireLease({ tenantId: 'acme', resourceKey: 'wallet', workerId: 'w1' });
    const tok = lease.lease.fencing_token;
    store.reserveBudgetAtomic({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-1', amount: 100, limit: 500, fencingToken: tok, workerId: 'w1' });
    store.reconcileCommit({ tenantId: 'acme', resourceKey: 'wallet', idempotencyKey: 'tx-1', fencingToken: tok, externalRef: 'ref-1' });

    const kp = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    // 1. createSignedBackup with symParent/backup-sub must fail closed before mkdirSync
    const badBackupTarget = join(symParent, 'backup-sub');
    assert.throws(
      () => createSignedBackup({ stateDir, backupDir: badBackupTarget, privateKeyPem: kp.privateKey }),
      (err) => err.code === 'BACKUP_SYMLINK_REJECTED',
    );
    assert.equal(existsSync(join(outsideDir, 'backup-sub')), false, 'outsideDir/backup-sub must not be created');

    // Create a legitimate backup first
    const bk = createSignedBackup({ stateDir, backupDir: validBackupDir, privateKeyPem: kp.privateKey });
    assert.equal(bk.ok, true);

    // 2. restoreSignedBackup with symParent/restored-sub must fail closed before mkdirSync
    const badRestoreTarget = join(symParent, 'restored-sub');
    assert.throws(
      () => restoreSignedBackup({ backupDir: validBackupDir, targetDir: badRestoreTarget, publicKeyPem: kp.publicKey }),
      (err) => err.code === 'BACKUP_SYMLINK_REJECTED',
    );
    assert.equal(existsSync(join(outsideDir, 'restored-sub')), false, 'outsideDir/restored-sub must not be created');

    // 3. compactDistributedStoreWal with ancestor symlink must fail closed
    assert.throws(
      () => compactDistributedStoreWal({ stateDir: join(symParent, 'nested-state') }),
      (err) => err.code === 'BACKUP_SYMLINK_REJECTED',
    );
  } finally {
    tmp.cleanup();
  }
});

test('[H-V09-W5-2] MultiStepIfcFlowGuard.recordStepOutput monotonically merges existing stepId and never erases taint', () => {
  const g = new MultiStepIfcFlowGuard();
  g.recordStepOutput({ stepId: 's1', source: 'vault.read', labels: ['SECRET'], tenantId: 'tenant-a', outputVars: ['v1'] });
  g.deriveVariable({ varName: 'v2', fromVars: ['v1'] });
  g.recordStepOutput({ stepId: 's2', source: 'transform', fromVars: ['v2'], outputVars: ['v3'] });

  // Adversarial overwrite attempt with empty labels
  g.recordStepOutput({ stepId: 's1', source: 'spoofed', labels: [] });

  assert.deepEqual(g.getStepLabels('s1'), ['SECRET', 'TENANT:tenant-a']);
  assert.deepEqual(g.getVariableLabels('v3'), ['SECRET', 'TENANT:tenant-a']);
  assert.throws(
    () => g.evaluateSink({ opKind: 'http.post', sinkType: 'external_egress', targetTenantId: 'tenant-a', inputVars: ['v3'] }),
    (err) => err.code === 'IFC_FLOW_VIOLATION',
  );
  assert.throws(
    () => g.evaluateSink({ opKind: 'file.write', sinkType: 'internal', targetTenantId: 'tenant-b', inputVars: ['v3'] }),
    (err) => err.code === 'IFC_FLOW_VIOLATION',
  );
});

test('[M-V09-W5-1] policy-verifier detects top-level duplicate rules, \\uXXXX duplicate keys, and arbitrary hard-deny wildcards', () => {
  // 1. Top-level duplicate "rules" key
  const rawTopDup = '{"rules":{"payment.transfer":"ALLOW"},"rules":{"git.push":"DENY"}}';
  const resTopDup = verifyPolicyInvariants(JSON.parse(rawTopDup), { rawPolicyJson: rawTopDup });
  assert.equal(resTopDup.ok, false);
  assert.equal(resTopDup.code, 'POLICY_INVARIANT_VIOLATION');
  assert.ok(resTopDup.violations.some((v) => v.code === 'DUPLICATE_RAW_JSON_KEY'));

  // 2. Unicode-escaped duplicate keys (\u0074 and \u0070)
  const rawUnicode1 = '{"rules":{"payment.transfer":"ALLOW","payment.\\u0074ransfer":"DENY"}}';
  const resUnicode1 = verifyPolicyInvariants(JSON.parse(rawUnicode1), { rawPolicyJson: rawUnicode1 });
  assert.equal(resUnicode1.ok, false);
  assert.ok(resUnicode1.violations.some((v) => v.code === 'DUPLICATE_RAW_JSON_KEY'));

  const rawUnicode2 = '{"rules":{"payment.transfer":"ALLOW","\\u0070ayment.transfer":"DENY"}}';
  const resUnicode2 = verifyPolicyInvariants(JSON.parse(rawUnicode2), { rawPolicyJson: rawUnicode2 });
  assert.equal(resUnicode2.ok, false);
  assert.ok(resUnicode2.violations.some((v) => v.code === 'DUPLICATE_RAW_JSON_KEY'));

  // 3. Non-prefix / suffix / infix wildcards matching hard-denied ops
  for (const pat of ['*.transfer', 'payment.*fer', '*transfer*', 'pay*fer']) {
    assert.throws(
      () => assertPolicyInvariants({ rules: { [pat]: 'ALLOW' } }),
      (err) => err.code === 'POLICY_INVARIANT_VIOLATION' && err.violations.some((v) => v.code === 'HARD_DENY_BYPASS'),
      `Pattern ${pat} must be rejected as HARD_DENY_BYPASS`,
    );
    assert.throws(
      () => assertPolicyInvariants({ rule_list: [{ id: 'w', op: pat, decision: 'ALLOW' }] }),
      (err) => err.code === 'POLICY_INVARIANT_VIOLATION' && err.violations.some((v) => v.code === 'HARD_DENY_BYPASS'),
      `Ordered rule_list pattern ${pat} must be rejected as HARD_DENY_BYPASS`,
    );
  }
});

test('[M-V09-W5-2] AdaptiveCircuitBreaker rejects non-finite or negative nowMs in admit/recordOutcome/getSnapshot', () => {
  const tmp = makeTempBase('v09-w5r2-m2-');
  try {
    const statePath = join(tmp.dir, 'cb.json');
    const cb = new AdaptiveCircuitBreaker({
      statePath,
      maxBurnPerWindow: 100,
      cooldownMs: 30_000,
      nowFn: () => 1_000_000,
    });
    cb.recordOutcome({ ok: true, cost: 80, nowMs: 1_000_000 });
    assert.throws(
      () => cb.admit({ estimatedCost: 50, nowMs: 1_000_001 }),
      (err) => err.code === 'CIRCUIT_BREAKER_OPEN',
    );

    // Non-finite / negative nowMs must fail closed and never bypass OPEN cooldown
    for (const badNow of [NaN, Infinity, -Infinity, -1, '1000']) {
      assert.throws(() => cb.admit({ estimatedCost: 1, nowMs: badNow }), (err) => err.code === 'INVALID_CONFIG');
      assert.throws(() => cb.recordOutcome({ ok: true, cost: 0, nowMs: badNow }), (err) => err.code === 'INVALID_CONFIG');
      assert.throws(() => cb.getSnapshot({ nowMs: badNow }), (err) => err.code === 'INVALID_CONFIG');
    }

    // State remains OPEN with intact burn history
    const snap = cb.getSnapshot({ nowMs: 1_000_005 });
    assert.equal(snap.status, CIRCUIT_STATES.OPEN);
    assert.equal(snap.window_burn_total, 80);
  } finally {
    tmp.cleanup();
  }
});

test('[M-V09-W5-3] DelegationRevocationRegistry tamper seal and verifyDelegationChain finite/unique checks', () => {
  const tmp = makeTempBase('v09-w5r2-m3-');
  try {
    const revPath = join(tmp.dir, 'revocations.json');
    const rootKp = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const subKp = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const now = 2_000_000;
    const rootTok = issueRootDelegation({
      issuerId: 'root',
      delegateId: 'sub1',
      delegatePublicKeyPem: subKp.publicKey,
      issuerPrivateKeyPem: rootKp.privateKey,
      allowedActions: ['github.pr.create'],
      maxBudget: 100,
      expiresAtMs: now + 60_000,
      tenantId: 'acme',
      workspaceId: 'ws-1',
      tokenId: 'tok-root-1',
      nowMs: now,
    });

    // 1. Revocation registry tamper must throw DELEGATION_REVOCATION_CORRUPTED
    const reg = new DelegationRevocationRegistry({ statePath: revPath });
    reg.revoke('tok-root-1', { reason: 'compromised', revokedAtMs: now + 100 });
    const rawObj = JSON.parse(readFileSync(revPath, 'utf8'));
    assert.equal(typeof rawObj.state_sha256, 'string');
    rawObj.revoked = {};
    writeFileSync(revPath, JSON.stringify(rawObj, null, 2));
    assert.throws(
      () => new DelegationRevocationRegistry({ statePath: revPath }),
      (err) => err.code === 'DELEGATION_REVOCATION_CORRUPTED',
    );
    writeFileSync(revPath, '{corrupted-json');
    assert.throws(
      () => new DelegationRevocationRegistry({ statePath: revPath }),
      (err) => err.code === 'DELEGATION_REVOCATION_CORRUPTED',
    );

    // 2. verifyDelegationChain rejects non-finite nowMs and maxDepth
    for (const badNow of [NaN, Infinity, -1]) {
      assert.throws(
        () => verifyDelegationChain({ chain: [rootTok], rootPublicKeyPem: rootKp.publicKey, action: 'github.pr.create', cost: 10, tenantId: 'acme', workspaceId: 'ws-1', nowMs: badNow }),
        (err) => err.code === 'INVALID_DELEGATION_PARAM',
      );
    }
    for (const badDepth of [NaN, Infinity, 0, 17, 1.5]) {
      assert.throws(
        () => verifyDelegationChain({ chain: [rootTok], rootPublicKeyPem: rootKp.publicKey, action: 'github.pr.create', cost: 10, tenantId: 'acme', workspaceId: 'ws-1', nowMs: now + 1000, maxDepth: badDepth }),
        (err) => err.code === 'INVALID_DELEGATION_PARAM',
      );
    }

    // 3. Root max_budget: NaN rejected
    const badBudgetPayload = { ...rootTok.payload, max_budget: NaN };
    const badBudgetSig = cryptoSign(null, Buffer.from(canonicalJson(badBudgetPayload), 'utf8'), rootKp.privateKey).toString('base64');
    assert.throws(
      () => verifyDelegationChain({ chain: [{ payload: badBudgetPayload, signature: badBudgetSig }], rootPublicKeyPem: rootKp.publicKey, action: 'github.pr.create', cost: 10, tenantId: 'acme', workspaceId: 'ws-1', nowMs: now + 1000 }),
      (err) => err.code === 'DELEGATION_MALFORMED',
    );

    // 4. Duplicate token_id in chain rejected
    const sub2Kp = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const dupChild = attenuateDelegation({
      parentToken: rootTok,
      parentPrivateKeyPem: subKp.privateKey,
      delegateId: 'sub2',
      delegatePublicKeyPem: sub2Kp.publicKey,
      allowedActions: ['github.pr.create'],
      maxBudget: 50,
      expiresAtMs: now + 30_000,
      workspaceId: 'ws-1',
      tokenId: 'tok-root-1', // duplicate of root token_id
      nowMs: now + 100,
    });
    assert.throws(
      () => verifyDelegationChain({ chain: [rootTok, dupChild], rootPublicKeyPem: rootKp.publicKey, action: 'github.pr.create', cost: 10, tenantId: 'acme', workspaceId: 'ws-1', nowMs: now + 1000 }),
      (err) => err.code === 'DELEGATION_DUPLICATE_TOKEN_ID',
    );
  } finally {
    tmp.cleanup();
  }
});

test('[L-V09-W5-1] verifyDeclassification and evaluateSink reject non-finite or negative nowMs', () => {
  const kp = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const tok = signDeclassification({
    opKind: 'http.post',
    allowedLabels: ['SECRET'],
    tenantId: 'acme',
    expiresAtMs: 5_000_000,
    privateKeyPem: kp.privateKey,
    nowMs: 4_000_000,
  });
  for (const badNow of [NaN, Infinity, -1, '5000']) {
    assert.throws(
      () => verifyDeclassification(tok, { publicKeyPem: kp.publicKey, nowMs: badNow }),
      (err) => err.code === 'INVALID_DECLASSIFICATION',
    );
  }
  const g = new MultiStepIfcFlowGuard({ declassificationPublicKeyPem: kp.publicKey });
  g.recordStepOutput({ stepId: 's1', labels: ['SECRET'], tenantId: 'acme', outputVars: ['v1'] });
  for (const badNow of [NaN, Infinity, -1]) {
    assert.throws(
      () => g.evaluateSink({ opKind: 'http.post', sinkType: 'external_egress', targetTenantId: 'acme', inputVars: ['v1'], declassification: tok, nowMs: badNow }),
      (err) => err.code === 'INVALID_IFC_SINK',
    );
  }
});
