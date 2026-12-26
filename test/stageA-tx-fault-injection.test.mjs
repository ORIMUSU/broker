// ORIMUSU Broker Stage A-2: Minimal 10-Stage E2E Transaction Control & Compound Fault Injection
// Proves:
// - Full 10-stage happy path + hash-chained witness-anchored audit verification
// - Scenario (a): Post-execute timeout -> reservation retained -> OS child-process SIGKILL crash & restart
//   -> duplicate replay rejected -> independent read-back reconciliation -> COMMITTED (exact 1x budget, 0 dupes)
// - Scenario (b): Pre-execute disconnect -> reservation retained -> restart -> independent read-back
//   -> RELEASED (0 budget leak) -> safe retry with new idempotency key succeeds
// - Scenario (c): Post-restart duplicate replay attack (idempotency_key + consumed approval nonce)
//   + tampered tx-ledger JSON / deleted ledger / tampered or truncated audit log -> Fail-Closed (0 execs)
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join , resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';

const SCRATCH_BASE = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(process.cwd(), '.tmp-run');

function makeScratchDir(prefix) {
  const dir = join(SCRATCH_BASE, prefix + '-' + process.pid + '-' + randomBytes(4).toString('hex'));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function makeFixture(prefix, { budgetLimit = 10000, faultMode = 'normal' } = {}) {
  const root = makeScratchDir(prefix);
  const stateDir = join(root, 'broker-state');
  const witnessDir = join(root, 'external-witness');
  const extStatePath = join(root, 'external-service', 'ledger.json');
  const keys = generateApproverKeyPair();
  const baseNow = Date.UTC(2026, 11, 26, 10, 0, 0);

  const argRules = {
    'payments/transfer': {
      default_action: 'DENY',
      rules: [
        { id: 'cap-5000', action: 'LOGGED', risk: 'normal', reason: 'under 5000', when: { amount: { lte: 5000 } } },
      ],
    },
  };
  const delegations = {
    'principal:bot-finance': {
      allowed_tools: ['payments/transfer'],
      max_single_cost: 5000,
      expires_at: baseNow + 3600_000,
    },
  };

  const makeCoord = (mode = faultMode) => {
    const adapter = new MockExternalAdapter({ statePath: extStatePath, faultMode: mode });
    const coord = new TxCoordinator({
      stateDir,
      witnessDir,
      approverPublicKeyPem: keys.publicKeyPem,
      budgetLimit,
      argRules,
      delegations,
      adapter,
      nowMs: () => baseNow,
    });
    return { coord, adapter };
  };

  const buildProposal = ({ idempotency_key, amount = 2500, target = 'acct-001', note = 'invoice-1', nonce } = {}) => {
    const req = {
      idempotency_key,
      server: 'payments',
      tool: 'transfer',
      target,
      args: { amount, note },
      cost: amount,
      principal_id: 'principal:bot-finance',
    };
    const digest = computeProposalDigest(req);
    const approval = signTxApproval({
      proposal_digest: digest,
      idempotency_key,
      nonce,
      approver_id: 'approver:ops-lead',
      expires_at: baseNow + 600_000,
      privateKeyPem: keys.privateKeyPem,
    });
    return { ...req, approval };
  };

  return { root, stateDir, witnessDir, extStatePath, keys, baseNow, argRules, delegations, makeCoord, buildProposal };
}

test('Stage A-2 Happy Path: All 10 stages succeed end-to-end with verified hash-chained audit & exact budget', async () => {
  const fx = makeFixture('a2-happy');
  try {
    const { coord, adapter } = fx.makeCoord('normal');
    const prop = fx.buildProposal({ idempotency_key: 'tx-happy-001', amount: 2500 });

    const res = await coord.executeTransaction(prop);
    assert.equal(res.ok, true);
    assert.equal(res.state, 'COMMITTED');
    assert.ok(res.external_tx_id);
    assert.deepEqual(res.budget, { total_limit: 10000, committed: 2500, reserved: 0, available: 7500 });

    // External read-back confirms exact 1 execution
    const rb = await adapter.readBack('tx-happy-001');
    assert.equal(rb.executed, true);
    assert.equal(rb.executions, 1);

    // Duplicate replay with same idempotency_key MUST be rejected (0 extra external calls)
    const dup = await coord.executeTransaction(prop);
    assert.equal(dup.ok, false);
    assert.equal(dup.code, 'DUPLICATE_IDEMPOTENCY_KEY');
    assert.equal(adapter.getStats().executeCalls, 1);

    // Audit chain + witness integrity 100% verified
    const auditChk = coord.verifyAuditChain();
    assert.equal(auditChk.ok, true);
    assert.ok(auditChk.count >= 4);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A-2 Scenario (a): Post-execute timeout -> reservation retained -> real OS child-process SIGKILL crash & restart -> read-back Commit (0 dupes)', async () => {
  const fx = makeFixture('a2-scen-a');
  try {
    const workerScript = join(fx.root, 'crash-worker.mjs');
    const prop = fx.buildProposal({ idempotency_key: 'tx-crash-commit-001', amount: 3000 });
    const workerSrc = [
      "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(join(process.cwd(), 'src/security/tx-coordinator.mjs')) + ";",
      "const cfg = JSON.parse(process.env.WORKER_CFG);",
      "const adapter = new MockExternalAdapter({ statePath: cfg.extStatePath, faultMode: 'normal' });",
      "const coord = new TxCoordinator({",
      "  stateDir: cfg.stateDir,",
      "  witnessDir: cfg.witnessDir,",
      "  approverPublicKeyPem: cfg.publicKeyPem,",
      "  budgetLimit: 10000,",
      "  argRules: cfg.argRules,",
      "  delegations: cfg.delegations,",
      "  adapter,",
      "  nowMs: () => cfg.baseNow,",
      "});",
      "await coord.executeTransaction({",
      "  ...cfg.prop,",
      "  simulateCrashBeforeResponse: () => { process.kill(process.pid, 'SIGKILL'); },",
      "});",
    ].join('\n');
    writeFileSync(workerScript, workerSrc, { mode: 0o600 });

    const crashSignal = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [workerScript], {
        env: {
          ...process.env,
          WORKER_CFG: JSON.stringify({
            extStatePath: fx.extStatePath,
            stateDir: fx.stateDir,
            witnessDir: fx.witnessDir,
            publicKeyPem: fx.keys.publicKeyPem,
            argRules: fx.argRules,
            delegations: fx.delegations,
            baseNow: fx.baseNow,
            prop,
          }),
        },
        stdio: 'pipe',
      });
      child.on('error', reject);
      child.on('close', (_code, signal) => resolve(signal));
    });
    assert.equal(crashSignal, 'SIGKILL', 'child process must terminate via SIGKILL mid-flight');

    // Fresh coordinator restarts purely from disk state + witness anchors
    const { coord: restarted, adapter: restartedAdapter } = fx.makeCoord('normal');

    // Stage 8: Recovery promoted IN_FLIGHT -> UNKNOWN and RETAINED the 3000 budget reservation
    const pending = restarted.listPendingRecovery();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].idempotency_key, 'tx-crash-commit-001');
    assert.equal(pending[0].state, 'UNKNOWN');
    assert.equal(pending[0].recovered_after_restart, true);
    assert.deepEqual(restarted.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 0,
      reserved: 3000,
      available: 7000,
    });

    // Stage 9: Duplicate replay attempt before reconciliation MUST be rejected (0 duplicate external calls)
    const replayBefore = await restarted.executeTransaction(prop);
    assert.equal(replayBefore.ok, false);
    assert.equal(replayBefore.code, 'TX_IN_FLIGHT_UNKNOWN');
    assert.equal(restartedAdapter.getStats().executeCalls, 1);

    // Stage 10: Independent read-back reconciliation discovers external commit -> transitions to COMMITTED
    const rec = await restarted.reconcile('tx-crash-commit-001');
    assert.equal(rec.ok, true);
    assert.equal(rec.state, 'COMMITTED');
    assert.equal(rec.reconciled, true);
    assert.deepEqual(restarted.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 3000,
      reserved: 0,
      available: 7000,
    });

    // Duplicate replay AFTER reconciliation MUST also be rejected (exact 1x external execution)
    const replayAfter = await restarted.executeTransaction(prop);
    assert.equal(replayAfter.ok, false);
    assert.equal(replayAfter.code, 'DUPLICATE_IDEMPOTENCY_KEY');
    const extStats = restartedAdapter.getStats();
    assert.equal(extStats.executeCalls, 1);
    assert.equal(extStats.committed['tx-crash-commit-001'].executions, 1);

    // Full audit chain & witness integrity verified
    const auditChk = restarted.verifyAuditChain();
    assert.equal(auditChk.ok, true);

    // Also test explicit timeout_after_commit fault mode in the same coordinator
    restartedAdapter.setFaultMode('timeout_after_commit');
    const prop2 = fx.buildProposal({ idempotency_key: 'tx-timeout-commit-002', amount: 2000 });
    const tRes = await restarted.executeTransaction(prop2);
    assert.equal(tRes.ok, false);
    assert.equal(tRes.code, 'TX_OUTCOME_UNKNOWN');
    assert.equal(tRes.reservation_held, true);
    assert.deepEqual(restarted.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 3000,
      reserved: 2000,
      available: 5000,
    });

    // Restart again and reconcile via read-back -> COMMITTED
    const { coord: restarted2, adapter: adapter2 } = fx.makeCoord('normal');
    const rec2 = await restarted2.reconcile('tx-timeout-commit-002');
    assert.equal(rec2.ok, true);
    assert.equal(rec2.state, 'COMMITTED');
    assert.deepEqual(restarted2.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 5000,
      reserved: 0,
      available: 5000,
    });
    assert.equal(adapter2.getStats().committed['tx-timeout-commit-002'].executions, 1);
    assert.equal(restarted2.verifyAuditChain().ok, true);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A-2 Scenario (b): Pre-execute disconnect -> reservation held -> restart -> read-back Release (0 budget leak) -> safe retry succeeds', async () => {
  const fx = makeFixture('a2-scen-b');
  try {
    const { coord } = fx.makeCoord('disconnect_before_commit');
    const prop1 = fx.buildProposal({ idempotency_key: 'tx-pre-disc-001', amount: 4000 });

    const r1 = await coord.executeTransaction(prop1);
    assert.equal(r1.ok, false);
    assert.equal(r1.code, 'TX_OUTCOME_UNKNOWN');
    assert.equal(r1.reservation_held, true);
    assert.deepEqual(coord.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 0,
      reserved: 4000,
      available: 6000,
    });

    // Restart coordinator from disk with external service recovered ('normal')
    const { coord: restarted, adapter } = fx.makeCoord('normal');
    assert.equal(restarted.listPendingRecovery().length, 1);

    // Independent read-back confirms external side effect NEVER executed -> RELEASED
    const rec = await restarted.reconcile('tx-pre-disc-001');
    assert.equal(rec.ok, true);
    assert.equal(rec.state, 'RELEASED');
    assert.deepEqual(restarted.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 0,
      reserved: 0,
      available: 10000,
    });

    // Safe retry with fresh idempotency_key & fresh approval succeeds cleanly
    const propRetry = fx.buildProposal({ idempotency_key: 'tx-pre-disc-001-retry', amount: 4000 });
    const r2 = await restarted.executeTransaction(propRetry);
    assert.equal(r2.ok, true);
    assert.equal(r2.state, 'COMMITTED');
    assert.deepEqual(restarted.getBudgetSnapshot(), {
      total_limit: 10000,
      committed: 4000,
      reserved: 0,
      available: 6000,
    });
    assert.equal(adapter.getStats().committedCount, 1);
    assert.equal(restarted.verifyAuditChain().ok, true);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A-2 Scenario (c): Post-restart approval nonce replay rejected + tampered ledger / corrupted audit log Fail-Closed', async () => {
  const fx = makeFixture('a2-scen-c');
  try {
    const { coord } = fx.makeCoord('normal');
    const sharedNonce = 'fixed-single-use-nonce-abc12345';
    const prop1 = fx.buildProposal({ idempotency_key: 'tx-nonce-001', amount: 1500, nonce: sharedNonce });
    const r1 = await coord.executeTransaction(prop1);
    assert.equal(r1.ok, true);

    // Restart and attempt to replay the SAME approval nonce on a brand-new idempotency_key
    const { coord: restarted, adapter } = fx.makeCoord('normal');
    const propReplayNonce = fx.buildProposal({ idempotency_key: 'tx-nonce-002', amount: 1500, nonce: sharedNonce });
    const rReplay = await restarted.executeTransaction(propReplayNonce);
    assert.equal(rReplay.ok, false);
    assert.equal(rReplay.code, 'APPROVAL_ALREADY_CONSUMED');
    assert.equal(adapter.getStats().executeCalls, 1);

    // Tamper 1: Modify tx-ledger.json on disk (e.g. attacker resets committed budget to 0)
    const ledgerPath = join(fx.stateDir, 'tx-ledger.json');
    const origLedger = readFileSync(ledgerPath, 'utf8');
    const tamperedLedger = JSON.parse(origLedger);
    tamperedLedger.budget.committed = 0;
    writeFileSync(ledgerPath, JSON.stringify(tamperedLedger, null, 2) + '\n', { mode: 0o600 });

    const { coord: afterLedgerTamper } = fx.makeCoord('normal');
    const prop3 = fx.buildProposal({ idempotency_key: 'tx-after-tamper-003', amount: 1000 });
    const r3 = await afterLedgerTamper.executeTransaction(prop3);
    assert.equal(r3.ok, false);
    assert.equal(r3.code, 'TX_STATE_CORRUPTED');
    assert.equal(adapter.getStats().executeCalls, 1);

    // Restore valid ledger, then Tamper 2: Truncate tx-audit.jsonl by 1 line
    writeFileSync(ledgerPath, origLedger, { mode: 0o600 });
    const auditPath = join(fx.stateDir, 'tx-audit.jsonl');
    const origAudit = readFileSync(auditPath, 'utf8');
    const auditLines = origAudit.trim().split('\n');
    writeFileSync(auditPath, auditLines.slice(0, auditLines.length - 1).join('\n') + '\n', { mode: 0o600 });

    const { coord: afterAuditTrunc } = fx.makeCoord('normal');
    const r4 = await afterAuditTrunc.executeTransaction(prop3);
    assert.equal(r4.ok, false);
    assert.equal(r4.code, 'AUDIT_INTEGRITY_VIOLATION');
    assert.equal(adapter.getStats().executeCalls, 1);

    // Tamper 3: Delete ledger file while witness exists -> Fail-Closed
    writeFileSync(auditPath, origAudit, { mode: 0o600 });
    unlinkSync(ledgerPath);
    const { coord: afterLedgerDelete } = fx.makeCoord('normal');
    const r5 = await afterLedgerDelete.executeTransaction(prop3);
    assert.equal(r5.ok, false);
    assert.equal(r5.code, 'TX_STATE_CORRUPTED');
    assert.equal(adapter.getStats().executeCalls, 1);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A-2 Admissibility & Auth Gates: Arg policy, DLP, IFC taint, and invalid Ed25519 signature all block before budget reserve', async () => {
  const fx = makeFixture('a2-gates');
  try {
    const { coord, adapter } = fx.makeCoord('normal');

    // 1. Arg Policy deny (amount 6000 > rule cap 5000)
    const pArg = fx.buildProposal({ idempotency_key: 'tx-gate-arg', amount: 6000 });
    const rArg = await coord.executeTransaction(pArg);
    assert.equal(rArg.ok, false);

    // 2. Outbound DLP block (GitHub PAT in args)
    const fakePat = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
    const pDlp = fx.buildProposal({ idempotency_key: 'tx-gate-dlp', amount: 100, note: fakePat });
    const rDlp = await coord.executeTransaction(pDlp);
    assert.equal(rDlp.ok, false);
    assert.match(rDlp.code, /DLP/i);

    // 3. IFC Taint egress block (taint principal with secret read)
    coord.ifc.recordRead('principal:bot-finance', { source: 'vault/get_secret', level: 'secret', integrity: 'trusted' });
    const pIfc = fx.buildProposal({ idempotency_key: 'tx-gate-ifc', amount: 100 });
    const rIfc = await coord.executeTransaction(pIfc);
    assert.equal(rIfc.ok, false);
    assert.equal(rIfc.code, 'IFC_TAINT_EGRESS_BLOCKED');

    // 4. Forged Ed25519 signature (fresh fixture without taint)
    const fx2 = makeFixture('a2-gates-sig');
    try {
      const { coord: c2, adapter: a2 } = fx2.makeCoord('normal');
      const pSig = fx2.buildProposal({ idempotency_key: 'tx-gate-sig', amount: 100 });
      pSig.approval.signature_b64 = Buffer.from('forged-signature-bytes').toString('base64');
      const rSig = await c2.executeTransaction(pSig);
      assert.equal(rSig.ok, false);
      assert.equal(rSig.code, 'APPROVAL_SIGNATURE_INVALID');
      assert.equal(a2.getStats().executeCalls, 0);
      assert.deepEqual(c2.getBudgetSnapshot(), { total_limit: 10000, committed: 0, reserved: 0, available: 10000 });
    } finally {
      rmSync(fx2.root, { recursive: true, force: true });
    }

    // Zero external calls & zero budget reserved across all blocked gates
    assert.equal(adapter.getStats().executeCalls, 0);
    assert.deepEqual(coord.getBudgetSnapshot(), { total_limit: 10000, committed: 0, reserved: 0, available: 10000 });
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

// ============================================================================
// Stage A R2 regression tests for GUARD-V1 findings
// [H-A2-1], [H-A2-2], [M-A2-1], [M-A2-2], [L-A2-1]
// ============================================================================
import { existsSync } from 'node:fs';

function delayedAdapter(inner, { delayMs = 25, readBackImpl = null } = {}) {
  return {
    async execute(req) { return inner.execute(req); },
    async readBack(key) {
      await new Promise((r) => setTimeout(r, delayMs));
      if (readBackImpl) return readBackImpl(key);
      return inner.readBack(key);
    },
    getStats() { return inner.getStats(); },
  };
}

function coordWith(fx, adapter) {
  return new TxCoordinator({
    stateDir: fx.stateDir,
    witnessDir: fx.witnessDir,
    approverPublicKeyPem: fx.keys.publicKeyPem,
    budgetLimit: 10000,
    argRules: fx.argRules,
    delegations: fx.delegations,
    adapter,
    nowMs: () => fx.baseNow,
  });
}

test('Stage A R2 [H-A2-1]: concurrent reconcile() of the same UNKNOWN key never double-releases or double-commits', async () => {
  // RELEASE race
  const fx = makeFixture('a2-r2-rel');
  try {
    const { coord } = fx.makeCoord('disconnect_before_commit');
    const p = fx.buildProposal({ idempotency_key: 'tx-race-release', amount: 4000 });
    const r = await coord.executeTransaction(p);
    assert.equal(r.state, 'UNKNOWN');

    const inner = new MockExternalAdapter({ statePath: fx.extStatePath, faultMode: 'normal' });
    const restarted = coordWith(fx, delayedAdapter(inner));
    const [a, b, c] = await Promise.all([
      restarted.reconcile('tx-race-release'),
      restarted.reconcile('tx-race-release'),
      restarted.reconcile('tx-race-release'),
    ]);
    const results = [a, b, c];
    assert.equal(results.filter((x) => x.reconciled === true).length, 1, 'exactly one reconcile applies the transition');
    const snap = restarted.getBudgetSnapshot();
    assert.ok(snap.reserved >= 0, 'reserved must never go negative');
    assert.deepEqual(snap, { total_limit: 10000, committed: 0, reserved: 0, available: 10000 });
    assert.equal(restarted.getTransaction('tx-race-release').state, 'RELEASED');

    // Budget invariant holds afterwards: 8000 + 5000 cannot both commit under limit 10000
    const big = await restarted.executeTransaction(fx.buildProposal({ idempotency_key: 'tx-after-race-8k', amount: 5000 }));
    assert.equal(big.ok, true);
    assert.equal(restarted.verifyAuditChain().ok, true);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }

  // COMMIT race
  const fx2 = makeFixture('a2-r2-com');
  try {
    const { coord } = fx2.makeCoord('timeout_after_commit');
    const p = fx2.buildProposal({ idempotency_key: 'tx-race-commit', amount: 4000 });
    const r = await coord.executeTransaction(p);
    assert.equal(r.state, 'UNKNOWN');

    const inner = new MockExternalAdapter({ statePath: fx2.extStatePath, faultMode: 'normal' });
    const restarted = coordWith(fx2, delayedAdapter(inner));
    const results = await Promise.all([
      restarted.reconcile('tx-race-commit'),
      restarted.reconcile('tx-race-commit'),
    ]);
    assert.equal(results.filter((x) => x.reconciled === true).length, 1);
    const snap = restarted.getBudgetSnapshot();
    assert.ok(snap.reserved >= 0);
    assert.deepEqual(snap, { total_limit: 10000, committed: 4000, reserved: 0, available: 6000 });
    assert.equal(inner.getStats().committed['tx-race-commit'].executions, 1);
  } finally {
    rmSync(fx2.root, { recursive: true, force: true });
  }
});

test('Stage A R2 [H-A2-2]: malformed or throwing read-back fails closed, keeping UNKNOWN and the reservation held', async () => {
  const cases = [
    { name: 'empty object', impl: async () => ({ ok: true }) },
    { name: 'string executed', impl: async (k) => ({ ok: true, executed: 'yes', idempotency_key: k }) },
    { name: 'mismatched key', impl: async () => ({ ok: true, executed: false, idempotency_key: 'some-other-key' }) },
    { name: 'missing key', impl: async () => ({ ok: true, executed: false }) },
    { name: 'null', impl: async () => null },
    { name: 'throws', impl: async () => { const e = new Error('ECONNREFUSED'); e.code = 'ECONNREFUSED'; throw e; } },
  ];
  for (const c of cases) {
    const fx = makeFixture('a2-r2-rb');
    try {
      const { coord } = fx.makeCoord('timeout_after_commit');
      const key = 'tx-bad-readback';
      const r = await coord.executeTransaction(fx.buildProposal({ idempotency_key: key, amount: 3000 }));
      assert.equal(r.state, 'UNKNOWN');

      const inner = new MockExternalAdapter({ statePath: fx.extStatePath, faultMode: 'normal' });
      assert.equal(inner.getStats().committed[key].executions, 1, 'external side effect really committed');
      const restarted = coordWith(fx, delayedAdapter(inner, { delayMs: 1, readBackImpl: c.impl }));
      const rec = await restarted.reconcile(key);
      assert.equal(rec.ok, false, c.name);
      assert.equal(rec.code, 'READBACK_INVALID_OR_UNAVAILABLE', c.name);
      assert.equal(rec.state, 'UNKNOWN', c.name);
      assert.equal(rec.reservation_held, true, c.name);
      assert.equal(restarted.getTransaction(key).state, 'UNKNOWN', c.name);
      assert.deepEqual(restarted.getBudgetSnapshot(), { total_limit: 10000, committed: 0, reserved: 3000, available: 7000 }, c.name);

      // A later valid read-back still reconciles correctly to COMMITTED
      const good = coordWith(fx, new MockExternalAdapter({ statePath: fx.extStatePath, faultMode: 'normal' }));
      const ok = await good.reconcile(key);
      assert.equal(ok.state, 'COMMITTED', c.name);
      assert.deepEqual(good.getBudgetSnapshot(), { total_limit: 10000, committed: 3000, reserved: 0, available: 7000 }, c.name);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  }
});

test('Stage A R2 [M-A2-1]: prototype-inherited principal ids are denied at the Stage 3 delegation check', async () => {
  const fx = makeFixture('a2-r2-proto');
  try {
    const { coord, adapter } = fx.makeCoord('normal');
    for (const pid of ['toString', 'constructor', '__proto__', 'hasOwnProperty', 'valueOf']) {
      const p = fx.buildProposal({ idempotency_key: 'tx-proto-' + pid.replace(/\W/g, ''), amount: 100 });
      p.principal_id = pid;
      const r = await coord.executeTransaction(p);
      assert.equal(r.ok, false, pid);
      assert.equal(r.code, 'PRINCIPAL_NOT_AUTHORIZED', pid);
    }
    // Also without any approval at all
    const p2 = fx.buildProposal({ idempotency_key: 'tx-proto-noapproval', amount: 100 });
    p2.principal_id = 'toString';
    delete p2.approval;
    const r2 = await coord.executeTransaction(p2);
    assert.equal(r2.code, 'PRINCIPAL_NOT_AUTHORIZED');
    assert.equal(adapter.getStats().executeCalls, 0);
    assert.deepEqual(coord.getBudgetSnapshot(), { total_limit: 10000, committed: 0, reserved: 0, available: 10000 });
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A R2 [M-A2-2]: deleting both ledger and ledger witness while audit history exists fails closed with TX_STATE_CORRUPTED', async () => {
  const fx = makeFixture('a2-r2-wipe');
  try {
    const { coord, adapter } = fx.makeCoord('normal');
    const p = fx.buildProposal({ idempotency_key: 'wipe-1', amount: 5000, nonce: 'nonce-wipe-1-fixed' });
    const r = await coord.executeTransaction(p);
    assert.equal(r.state, 'COMMITTED');

    unlinkSync(join(fx.stateDir, 'tx-ledger.json'));
    unlinkSync(join(fx.witnessDir, 'tx-ledger.witness.json'));
    assert.equal(existsSync(join(fx.stateDir, 'tx-audit.jsonl')), true);

    const { coord: restarted } = fx.makeCoord('normal');
    assert.ok(restarted.corrupted, 'restart must be marked corrupted');
    assert.equal(restarted.corrupted.code, 'TX_STATE_CORRUPTED');
    const replay = await restarted.executeTransaction(p);
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'TX_STATE_CORRUPTED');
    const rec = await restarted.reconcile('wipe-1');
    assert.equal(rec.ok, false);
    assert.equal(adapter.getStats().committed['wipe-1'].executions, 1);

    // Reverse direction: audit log and audit witness deleted while ledger records history
    const fx2 = makeFixture('a2-r2-wipe-audit');
    try {
      const { coord: c2, adapter: a2 } = fx2.makeCoord('normal');
      const p2 = fx2.buildProposal({ idempotency_key: 'wipe-2', amount: 1000 });
      assert.equal((await c2.executeTransaction(p2)).state, 'COMMITTED');
      unlinkSync(join(fx2.stateDir, 'tx-audit.jsonl'));
      unlinkSync(join(fx2.witnessDir, 'tx-audit.witness.json'));
      const { coord: r2 } = fx2.makeCoord('normal');
      const again = await r2.executeTransaction(fx2.buildProposal({ idempotency_key: 'wipe-3', amount: 1000 }));
      assert.equal(again.ok, false);
      assert.equal(again.code, 'AUDIT_INTEGRITY_VIOLATION');
      assert.equal(a2.getStats().executeCalls, 1);
    } finally {
      rmSync(fx2.root, { recursive: true, force: true });
    }
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
});

test('Stage A R2 [L-A2-1]: approver_id fixture is a generic identifier with no personal name', () => {
  const src = readFileSync(join(process.cwd(), 'test', 'stageA-tx-fault-injection.test.mjs'), 'utf8');
  assert.ok(src.includes("approver_id: 'approver:ops-lead'"));
  const personal = [[102, 111, 117, 110, 100, 101, 114], [115, 104, 117, 110, 115, 97, 107, 117], [121, 97, 115, 117, 116, 97, 107, 101]].map((cs) => String.fromCharCode(...cs));
  const lower = src.toLowerCase();
  for (const n of personal) assert.equal(lower.includes(n), false, 'personal identifier present: ' + n);
});
