import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

import { isBlockedSsrfIp } from '../src/integrations/generic-action-adapters.mjs';
import {
  MultiTenantBrokerHost,
  scopedIdempotencyKey,
  validateTenantScope,
} from '../src/security/tenant-isolation.mjs';
import {
  detectPolicyDrift,
  explainPolicyDecision,
  rollbackPolicyBundle,
  snapshotPolicyBundle,
} from '../src/security/policy-migration.mjs';
import {
  exportEvidenceBundle,
  scanForSecretLeaks,
  verifyEvidenceBundle,
} from '../src/security/evidence-bundle.mjs';
import {
  appendSignedWitnessEntry,
  initSignedWitnessKeyring,
  rotateSignedWitnessKey,
} from '../src/security/witness-anchor.mjs';
import {
  MockExternalAdapter,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import { OUT_OF_SCOPE_HARD_DENY } from '../src/actuators/domain-catalog.mjs';

function makeTmpDir(prefix) {
  const base = process.env.TMPDIR || tmpdir();
  return mkdtempSync(join(base, prefix));
}

function makeEd25519Pem() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

describe('v0.9 Wave 4: R2 SSRF IANA Special-Purpose Regressions [I-V09-R2-1]', () => {
  it('blocks 192.0.0.0/24 (RFC 6890) and 198.18.0.0/15 (RFC 2544) in IPv4 and embedded IPv6', () => {
    const mustBlock = [
      '192.0.0.0',
      '192.0.0.1',
      '192.0.0.255',
      '198.18.0.1',
      '198.19.255.254',
      '::ffff:192.0.0.1',
      '::ffff:198.18.0.1',
      '::ffff:198.19.10.20',
      '64:ff9b::192.0.0.1',
      '64:ff9b::198.18.0.1',
      '::192.0.0.1',
      '::198.19.0.1',
    ];
    for (const ip of mustBlock) {
      assert.equal(isBlockedSsrfIp(ip), true, `expected ${ip} to be blocked`);
      assert.equal(isBlockedSsrfIp(ip, { allowLoopbackForTest: true }), true, `expected ${ip} blocked even with allowLoopbackForTest`);
    }
    // Public IPs remain permitted
    assert.equal(isBlockedSsrfIp('93.184.216.34'), false);
    assert.equal(isBlockedSsrfIp('192.0.1.1'), false);
    assert.equal(isBlockedSsrfIp('198.20.0.1'), false);
  });
});

describe('v0.9 Wave 4 Scope 1: Multi-Tenant / Multi-Workspace / Multi-Principal Isolation', () => {
  it('rejects path traversal, control chars, prototype keys, and oversized IDs fail-closed', () => {
    const badIds = ['', '../escape', 'a/b', 'a\\b', 'a\0b', 'bad\nchar', '__proto__', 'constructor', 'prototype', 'a'.repeat(65), 'UPPER'];
    for (const bad of badIds) {
      assert.throws(() => validateTenantScope({ tenantId: bad, workspaceId: 'ws1' }), (e) => e.code === 'INVALID_TENANT_SCOPE');
      assert.throws(() => validateTenantScope({ tenantId: 't1', workspaceId: bad }), (e) => e.code === 'INVALID_TENANT_SCOPE');
      assert.throws(() => validateTenantScope({ tenantId: 't1', workspaceId: 'ws1', principalId: bad }), (e) => e.code === 'INVALID_TENANT_SCOPE');
    }
  });

  it('isolates budgets, idempotency keys, receipts, principals, and witness chains across tenants', async () => {
    const dir = makeTmpDir('w4-tenant-');
    try {
      const approverA = generateApproverKeyPair();
      const approverB = generateApproverKeyPair();
      const adapterA = new MockExternalAdapter({ statePath: join(dir, 'ext-a.json') });
      const adapterB = new MockExternalAdapter({ statePath: join(dir, 'ext-b.json') });

      const host = new MultiTenantBrokerHost({ baseDir: join(dir, 'host') });
      const policyAllow = {
        default_decision: 'DENY',
        rules: {
          'http.post': { decision: 'ALLOW', max_cost: 100 },
          'iam.privilege_escalate': { decision: 'ALLOW' }, // Must STILL be hard-denied!
        },
      };

      host.registerWorkspace({
        tenantId: 'tenant-a',
        workspaceId: 'prod',
        policy: policyAllow,
        budgetLimit: 100,
        approverPublicKeyPem: approverA.publicKeyPem,
        adapter: adapterA,
        principals: ['agent-a1'],
      });
      host.registerWorkspace({
        tenantId: 'tenant-b',
        workspaceId: 'prod',
        policy: policyAllow,
        budgetLimit: 100,
        approverPublicKeyPem: approverB.publicKeyPem,
        adapter: adapterB,
        principals: ['agent-b1'],
      });

      // Unauthorized principal escalation fails closed
      assert.throws(
        () => host.forScope({ tenantId: 'tenant-a', workspaceId: 'prod', principalId: 'agent-b1' }),
        (e) => e.code === 'CROSS_TENANT_ACCESS_DENIED',
      );

      const handleA = host.forScope({ tenantId: 'tenant-a', workspaceId: 'prod', principalId: 'agent-a1' });
      const handleB = host.forScope({ tenantId: 'tenant-b', workspaceId: 'prod', principalId: 'agent-b1' });

      // Hard-deny op is ALWAYS denied even though policy says ALLOW
      const hdRes = await handleA.executeAction({
        idempotencyKey: 'hd-1',
        server: 'broker',
        tool: 'iam.privilege_escalate',
        target: 'vault',
        args: {},
        cost: 0,
      });
      assert.equal(hdRes.ok, false);
      assert.equal(hdRes.code, 'HARD_DENY_CATALOG');

      // Exhaust Tenant A budget (cost=100)
      const scopedKeyA = scopedIdempotencyKey({ tenantId: 'tenant-a', workspaceId: 'prod', idempotencyKey: 'op-1' });
      const digestA = computeProposalDigest({
        idempotency_key: scopedKeyA,
        server: 'broker',
        tool: 'http.post',
        target: 'https://api.example.com/a',
        args: { msg: 'hello-a' },
        cost: 100,
        principal_id: 'agent-a1',
      });
      const approvalA = signTxApproval({
        proposal_digest: digestA,
        idempotency_key: scopedKeyA,
        expires_at: Date.now() + 60_000,
        privateKeyPem: approverA.privateKeyPem,
      });
      const resA1 = await handleA.executeAction({
        idempotencyKey: 'op-1',
        server: 'broker',
        tool: 'http.post',
        target: 'https://api.example.com/a',
        args: { msg: 'hello-a' },
        cost: 100,
        approval: approvalA,
      });
      assert.equal(resA1.ok, true);
      assert.equal(handleA.getBudget().available, 0);

      // Tenant A next action fails with TENANT_QUOTA_EXCEEDED
      const resA2 = await handleA.executeAction({
        idempotencyKey: 'op-2',
        server: 'broker',
        tool: 'http.post',
        target: 'https://api.example.com/a',
        args: { msg: 'over' },
        cost: 10,
      });
      assert.equal(resA2.ok, false);
      assert.equal(resA2.code, 'TENANT_QUOTA_EXCEEDED');

      // Tenant B is completely unaffected & can use the SAME local idempotencyKey 'op-1'
      assert.equal(handleB.getBudget().available, 100);
      assert.equal(handleB.readReceipt('op-1'), null); // Cannot see Tenant A's receipt

      // Tenant B attempting cross-tenant targetScope or spoofed prefix is blocked fail-closed
      assert.throws(
        () => handleB.readReceipt('op-1', { tenantId: 'tenant-a', workspaceId: 'prod' }),
        (e) => e.code === 'CROSS_TENANT_ACCESS_DENIED',
      );
      assert.throws(
        () => handleB.readReceipt('tenant-a:prod:op-1'),
        (e) => e.code === 'CROSS_TENANT_ACCESS_DENIED',
      );
      await assert.rejects(
        () =>
          handleB.executeAction({
            idempotencyKey: 'tenant-a:prod:op-1',
            server: 'broker',
            tool: 'http.post',
            target: 'https://api.example.com/b',
            args: {},
            cost: 10,
          }),
        (e) => e.code === 'CROSS_TENANT_ACCESS_DENIED',
      );

      // Tenant B executes normally
      const scopedKeyB = scopedIdempotencyKey({ tenantId: 'tenant-b', workspaceId: 'prod', idempotencyKey: 'op-1' });
      const digestB = computeProposalDigest({
        idempotency_key: scopedKeyB,
        server: 'broker',
        tool: 'http.post',
        target: 'https://api.example.com/b',
        args: { msg: 'hello-b' },
        cost: 40,
        principal_id: 'agent-b1',
      });
      const approvalB = signTxApproval({
        proposal_digest: digestB,
        idempotency_key: scopedKeyB,
        expires_at: Date.now() + 60_000,
        privateKeyPem: approverB.privateKeyPem,
      });
      const resB1 = await handleB.executeAction({
        idempotencyKey: 'op-1',
        server: 'broker',
        tool: 'http.post',
        target: 'https://api.example.com/b',
        args: { msg: 'hello-b' },
        cost: 40,
        approval: approvalB,
      });
      assert.equal(resB1.ok, true);
      assert.equal(handleB.getBudget().available, 60);
      assert.equal(handleA.readReceipt('op-1').cost, 100);
      assert.equal(handleB.readReceipt('op-1').cost, 40);

      // Independent witness chain verification passes for both
      assert.equal(handleA.verifyWitness().ok, true);
      assert.equal(handleB.verifyWitness().ok, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('v0.9 Wave 4 Scope 2: Policy Lifecycle (snapshot / rollback / drift / explain)', () => {
  it('verifies signed snapshots, rejects tampered or hard-deny-weakening rollbacks, and detects drift', () => {
    const dir = makeTmpDir('w4-policy-');
    try {
      const kp = makeEd25519Pem();
      const safePolicyV1 = {
        default_decision: 'DENY',
        budget_limit: 500,
        rules: {
          'http.get': { decision: 'ALLOW', max_cost: 10 },
          'http.post': { decision: 'REQUIRE_APPROVAL', max_cost: 100 },
        },
      };
      const safePolicyV2 = {
        default_decision: 'DENY',
        budget_limit: 300,
        rules: {
          'http.get': { decision: 'ALLOW', max_cost: 5 },
          'slack.post': { decision: 'REQUIRE_APPROVAL', max_cost: 50 },
        },
      };
      const badPolicyHardDeny = {
        default_decision: 'DENY',
        budget_limit: 500,
        rules: {
          'iam.privilege_escalate': { decision: 'ALLOW' },
        },
      };

      const s1 = snapshotPolicyBundle({ stateDir: dir, policy: safePolicyV1, version: '1.0.0', privateKeyPem: kp.privateKeyPem });
      const sBad = snapshotPolicyBundle({
        stateDir: dir,
        policy: badPolicyHardDeny,
        version: '1.1.0-bad',
        privateKeyPem: kp.privateKeyPem,
        setActive: false,
      });
      const s2 = snapshotPolicyBundle({ stateDir: dir, policy: safePolicyV2, version: '2.0.0', privateKeyPem: kp.privateKeyPem });

      // Drift check: IN_SYNC right after snapshot
      const sync1 = detectPolicyDrift({ stateDir: dir, publicKeyPem: kp.publicKeyPem });
      assert.equal(sync1.ok, true);
      assert.equal(sync1.status, 'IN_SYNC');

      // Mutate active policy -> DRIFT_DETECTED with exact rule diff
      const driftedPolicy = {
        ...safePolicyV2,
        budget_limit: 999,
        rules: {
          'http.get': { decision: 'ALLOW', max_cost: 50 },
          'new.tool': { decision: 'ALLOW' },
        },
      };
      const drift = detectPolicyDrift({ stateDir: dir, activePolicy: driftedPolicy, publicKeyPem: kp.publicKeyPem });
      assert.equal(drift.ok, false);
      assert.equal(drift.status, 'DRIFT_DETECTED');
      assert.deepEqual(drift.diff.budget_limit_changed, { before: 300, after: 999 });
      assert.equal(drift.diff.added_rules.length, 1);
      assert.equal(drift.diff.added_rules[0].op, 'new.tool');
      assert.equal(drift.diff.removed_rules.length, 1);
      assert.equal(drift.diff.removed_rules[0].op, 'slack.post');
      assert.equal(drift.diff.modified_rules.length, 1);
      assert.equal(drift.diff.modified_rules[0].op, 'http.get');

      // Rollback to hard-deny-violating snapshot MUST be blocked fail-closed
      assert.throws(
        () => rollbackPolicyBundle({ stateDir: dir, snapshotId: sBad.snapshot_id, publicKeyPem: kp.publicKeyPem }),
        (e) => e.code === 'BLOCKED_HARD_DENY_REGRESSION',
      );

      // Legitimate rollback to safe V1 succeeds and writes rollback audit record
      const rb = rollbackPolicyBundle({ stateDir: dir, snapshotId: s1.snapshot_id, publicKeyPem: kp.publicKeyPem });
      assert.equal(rb.ok, true);
      assert.equal(rb.snapshot_id, s1.snapshot_id);
      assert.equal(rb.audit_record.event, 'POLICY_ROLLBACK');
      assert.equal(rb.audit_record.to_snapshot_id, s1.snapshot_id);
      assert.equal(detectPolicyDrift({ stateDir: dir, publicKeyPem: kp.publicKeyPem }).status, 'IN_SYNC');

      // Tamper 1 byte in s2 snapshot -> SNAPSHOT_TAMPERED on both rollback and drift check
      const rawS2 = readFileSync(s2.snapshot_path, 'utf8');
      writeFileSync(s2.snapshot_path, rawS2.replace('"budget_limit":300', '"budget_limit":301'));
      assert.throws(
        () => rollbackPolicyBundle({ stateDir: dir, snapshotId: s2.snapshot_id, publicKeyPem: kp.publicKeyPem }),
        (e) => e.code === 'SNAPSHOT_TAMPERED',
      );
      const tamperedDrift = detectPolicyDrift({ stateDir: dir, snapshotId: s2.snapshot_id, publicKeyPem: kp.publicKeyPem });
      assert.equal(tamperedDrift.ok, false);
      assert.equal(tamperedDrift.status, 'SNAPSHOT_TAMPERED');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('explainPolicyDecision deterministically explains ALLOW, DENY, REQUIRE_APPROVAL, all 7 hard-deny ops, and budget exceeded', () => {
    const policy = {
      default_decision: 'DENY',
      budget_limit: 500,
      rules: {
        'http.get': { decision: 'ALLOW', max_cost: 20, allowed_tenants: ['t1'], allowed_roles: ['ops'] },
        'payment.refund': { decision: 'REQUIRE_APPROVAL', max_cost: 100 },
        'rm.rf': { decision: 'DENY' },
        'iam.privilege_escalate': { decision: 'ALLOW' },
      },
    };

    // All 7 hard-deny ops ALWAYS DENY with HARD_DENY_CATALOG
    for (const op of Object.keys(OUT_OF_SCOPE_HARD_DENY)) {
      const exp = explainPolicyDecision(policy, { op, cost: 0 }, { tenantId: 't1', role: 'ops', budgetRemaining: 500 });
      assert.equal(exp.decision, 'DENY', `hard-deny ${op} must be DENY`);
      assert.equal(exp.reasons[0].code, 'HARD_DENY_CATALOG');
    }

    // ALLOW
    const allowExp = explainPolicyDecision(policy, { op: 'http.get', cost: 10 }, { tenantId: 't1', role: 'ops', budgetRemaining: 100 });
    assert.equal(allowExp.decision, 'ALLOW');
    assert.equal(allowExp.matched_rule, 'http.get');
    assert.ok(allowExp.reasons.some((r) => r.code === 'RULE_ALLOW'));

    // REQUIRE_APPROVAL
    const reqExp = explainPolicyDecision(policy, { op: 'payment.refund', cost: 50 }, { budgetRemaining: 100 });
    assert.equal(reqExp.decision, 'REQUIRE_APPROVAL');
    assert.ok(reqExp.reasons.some((r) => r.code === 'RULE_REQUIRE_APPROVAL'));

    // Explicit DENY
    const denyExp = explainPolicyDecision(policy, { op: 'rm.rf', cost: 0 });
    assert.equal(denyExp.decision, 'DENY');
    assert.equal(denyExp.reasons[0].code, 'RULE_DENY');

    // Default DENY
    const defExp = explainPolicyDecision(policy, { op: 'unknown.op', cost: 0 });
    assert.equal(defExp.decision, 'DENY');
    assert.equal(defExp.reasons[0].code, 'DEFAULT_DECISION');

    // OP_MAX_COST_EXCEEDED
    const maxCostExp = explainPolicyDecision(policy, { op: 'http.get', cost: 25 }, { tenantId: 't1', role: 'ops', budgetRemaining: 100 });
    assert.equal(maxCostExp.decision, 'DENY');
    assert.ok(maxCostExp.reasons.some((r) => r.code === 'OP_MAX_COST_EXCEEDED'));

    // BUDGET_EXCEEDED
    const budExp = explainPolicyDecision(policy, { op: 'payment.refund', cost: 80 }, { budgetRemaining: 50 });
    assert.equal(budExp.decision, 'DENY');
    assert.ok(budExp.reasons.some((r) => r.code === 'BUDGET_EXCEEDED'));

    // Tenant / Role constraint
    const tenantDeny = explainPolicyDecision(policy, { op: 'http.get', cost: 5 }, { tenantId: 't2', role: 'ops' });
    assert.equal(tenantDeny.decision, 'DENY');
    assert.ok(tenantDeny.reasons.some((r) => r.code === 'TENANT_NOT_ALLOWED'));
  });
});

describe('v0.9 Wave 4 Scope 3: Offline Audit Evidence Bundle (export-evidence / verify-evidence)', () => {
  it('exports redacted, Ed25519-signed bundle, verifies offline after deleting stateDir, and detects 1-byte tamper or secret leaks', () => {
    const dir = makeTmpDir('w4-evidence-');
    try {
      const stateDir = join(dir, 'prod-state');
      const bundleDir = join(dir, 'exported-bundle');
      const offlineCopyDir = join(dir, 'offline-copy');

      const bundleSigner = makeEd25519Pem();
      const policySigner = makeEd25519Pem();

      // 1. Create rotated Ed25519 witness keyring (3 epochs) & signed witness chain
      const keyringPath = join(stateDir, 'witness', 'signed-keyring.json');
      const witnessLogPath = join(stateDir, 'witness', 'signed-chain.jsonl');
      initSignedWitnessKeyring(keyringPath);
      appendSignedWitnessEntry(witnessLogPath, keyringPath, { event: 'TX_1', amount: 10 });
      rotateSignedWitnessKey(keyringPath, { reason: 'rotation_1' });
      appendSignedWitnessEntry(witnessLogPath, keyringPath, { event: 'TX_2', amount: 20 });
      rotateSignedWitnessKey(keyringPath, { reason: 'rotation_2' });
      appendSignedWitnessEntry(witnessLogPath, keyringPath, { event: 'TX_3', amount: 30 });

      // 2. Create signed policy snapshot
      snapshotPolicyBundle({
        stateDir,
        policy: { default_decision: 'DENY', rules: { 'http.get': { decision: 'ALLOW' } } },
        version: '1.0.0',
        privateKeyPem: policySigner.privateKeyPem,
      });

      // 3. Create receipts containing raw secrets that MUST be redacted
      const injectedSecrets = [
        'Bearer super_secret_bearer_token_99887766',
        ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUv'].join('_'),
        ['ghp', '1234567890abcdef1234567890abcdef'].join('_'),
        ['github', 'pat', '11AAAAAA_BBBBBBBBBBBBBB'].join('_'),
        ['xoxb', '123456789012', '123456789012', 'AbCdEfGhIjKl'].join('-'),
        'hunter2_super_password_99',
      ];
      const receiptsPath = join(stateDir, 'receipts.jsonl');
      const receiptRows = [
        {
          id: 'rcpt-1',
          headers: { Authorization: injectedSecrets[0] },
          stripe_key: injectedSecrets[1],
          note: `used ${injectedSecrets[2]} and ${injectedSecrets[3]}`,
        },
        {
          id: 'rcpt-2',
          slack_token: injectedSecrets[4],
          password: injectedSecrets[5],
          private_key_pem: bundleSigner.privateKeyPem,
          status: 'COMMITTED',
        },
      ];
      writeFileSync(receiptsPath, receiptRows.map((r) => JSON.stringify(r)).join('\n') + '\n');

      // 4. Export bundle
      const exp = exportEvidenceBundle({
        stateDir,
        outputDir: bundleDir,
        privateKeyPem: bundleSigner.privateKeyPem,
      });
      assert.equal(exp.ok, true);
      assert.equal(exp.keyring_epochs, 3);
      assert.equal(exp.witness_entries, 3);
      assert.equal(exp.receipts_count, 2);
      assert.equal(exp.bundle_signed, true);

      // Verify ZERO secret leakage across EVERY file in bundleDir
      for (const fname of readdirSync(bundleDir)) {
        const text = readFileSync(join(bundleDir, fname), 'utf8');
        assert.equal(scanForSecretLeaks(text).ok, true, `secret leak found in ${fname}`);
        for (const s of injectedSecrets) {
          assert.equal(text.includes(s), false, `injected secret leaked in ${fname}`);
        }
        assert.equal(text.includes('BEGIN PRIVATE KEY'), false, `private key leaked in ${fname}`);
      }

      // 5. Copy bundle to separate directory & DELETE prod stateDir -> verify offline via CLI
      cpSync(bundleDir, offlineCopyDir, { recursive: true });
      rmSync(stateDir, { recursive: true, force: true });
      assert.equal(existsSync(stateDir), false);

      const cliOut = execFileSync(
        process.execPath,
        [join(process.cwd(), 'tools', 'evidence-bundle.mjs'), 'verify', '--bundle', offlineCopyDir, '--json'],
        { encoding: 'utf8' },
      );
      const cliParsed = JSON.parse(cliOut);
      assert.equal(cliParsed.ok, true);
      assert.equal(cliParsed.keyring_epochs, 3);
      assert.equal(cliParsed.witness_entries, 3);
      assert.equal(cliParsed.receipts_count, 2);

      // 6. 1-byte tamper in receipts.jsonl -> BUNDLE_FILE_TAMPERED
      const tamperReceiptDir = join(dir, 'tamper-receipt');
      cpSync(offlineCopyDir, tamperReceiptDir, { recursive: true });
      const rText = readFileSync(join(tamperReceiptDir, 'receipts.jsonl'), 'utf8');
      writeFileSync(join(tamperReceiptDir, 'receipts.jsonl'), rText.replace('COMMITTED', 'COMMITTEd'));
      const resTamperR = verifyEvidenceBundle({ bundleDir: tamperReceiptDir });
      assert.equal(resTamperR.ok, false);
      assert.equal(resTamperR.code, 'BUNDLE_FILE_TAMPERED');

      // 7. 1-byte tamper in witness-chain.jsonl -> BUNDLE_FILE_TAMPERED
      const tamperWitnessDir = join(dir, 'tamper-witness');
      cpSync(offlineCopyDir, tamperWitnessDir, { recursive: true });
      const wText = readFileSync(join(tamperWitnessDir, 'witness-chain.jsonl'), 'utf8');
      writeFileSync(join(tamperWitnessDir, 'witness-chain.jsonl'), wText.replace('"amount":20', '"amount":21'));
      const resTamperW = verifyEvidenceBundle({ bundleDir: tamperWitnessDir });
      assert.equal(resTamperW.ok, false);
      assert.equal(resTamperW.code, 'BUNDLE_FILE_TAMPERED');

      // 8. Smuggled private key file -> EVIDENCE_SECRET_LEAK_DETECTED
      const smuggleDir = join(dir, 'smuggle-key');
      cpSync(offlineCopyDir, smuggleDir, { recursive: true });
      writeFileSync(join(smuggleDir, 'leaked.pem'), bundleSigner.privateKeyPem);
      const resSmuggle = verifyEvidenceBundle({ bundleDir: smuggleDir });
      assert.equal(resSmuggle.ok, false);
      assert.equal(resSmuggle.code, 'EVIDENCE_SECRET_LEAK_DETECTED');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
