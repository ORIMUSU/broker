// ORIMUSU Broker v0.9 Wave 6: Real OS Multi-Process Empirical Soak & Fault Injection Suite
// Exercises real OS child processes (child_process.spawn), lock contention, real SIGKILL
// recovery, WAL compaction, adaptive circuit breaker OPEN->HALF_OPEN->CLOSED recovery,
// and signed backup -> clean-directory restore with real wall-clock metrics & zero-residue checks.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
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
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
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

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TX_MOD_URL = pathToFileURL(join(ROOT, 'src/security/tx-coordinator.mjs')).href;
const LOCK_MOD_URL = pathToFileURL(join(ROOT, 'src/security/process-lock.mjs')).href;
const DS_MOD_URL = pathToFileURL(join(ROOT, 'src/security/distributed-store.mjs')).href;
const CB_MOD_URL = pathToFileURL(join(ROOT, 'src/security/circuit-breaker.mjs')).href;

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

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return Number(sorted[Math.max(0, idx)].toFixed(2));
}

function spawnNodeJson(scriptPath, args = []) {
  return new Promise((resolvePromise, rejectPromise) => {
    const ch = spawn(process.execPath, [scriptPath, ...args], {
      cwd: ROOT,
      env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    ch.stdout.on('data', (d) => { out += d.toString(); });
    ch.stderr.on('data', (d) => { err += d.toString(); });
    ch.on('error', rejectPromise);
    ch.on('exit', (code, signal) => {
      resolvePromise({ code, signal, stdout: out.trim(), stderr: err.trim(), pid: ch.pid });
    });
  });
}

function findResidueFiles(dir) {
  const residue = [];
  if (!existsSync(dir)) return residue;
  for (const name of readdirSync(dir)) {
    if (name.endsWith('.lock') || name.startsWith('.tmp-')) {
      residue.push(name);
    }
  }
  return residue;
}

test('W6-SOAK-1: 6-worker OS multi-process continuous load (60 tx + 48 store ops) -> 0 overrun, 0 corruption, 0 residue', async () => {
  const scratch = makeScratchDir('v09-w6-soak1-');
  try {
    const stateDir = join(scratch.dir, 'tx-state');
    const adapterPath = join(scratch.dir, 'adapter.json');
    const storeDir = join(scratch.dir, 'dist-store');
    const kp = generateApproverKeyPair();
    const delegations = { 'agent-soak': { allowed_tools: ['stripe/refund'], max_single_cost: 500 } };

    // Initialize shared coordinator & distributed store once
    const initAdapter = new MockExternalAdapter({ statePath: adapterPath });
    new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 4000,
      delegations,
      adapter: initAdapter,
    });
    new FileAtomicDistributedStore({ stateDir: storeDir });

    const workerPath = join(scratch.dir, 'soak-worker.mjs');
    const workerSrc = [
      "import { readFileSync } from 'node:fs';",
      "import { performance } from 'node:perf_hooks';",
      "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
      "import { FileAtomicDistributedStore } from " + JSON.stringify(DS_MOD_URL) + ";",
      "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
      "const adapter = new MockExternalAdapter({ statePath: cfg.adapterPath });",
      "const coord = new TxCoordinator({",
      "  stateDir: cfg.stateDir,",
      "  approverPublicKeyPem: cfg.publicKeyPem,",
      "  budgetLimit: 4000,",
      "  delegations: cfg.delegations,",
      "  adapter,",
      "});",
      "const store = new FileAtomicDistributedStore({ stateDir: cfg.storeDir });",
      "const txResults = [];",
      "const latenciesMs = [];",
      "for (const tx of cfg.txs) {",
      "  const t0 = performance.now();",
      "  const res = await coord.executeTransaction(tx);",
      "  latenciesMs.push(performance.now() - t0);",
      "  txResults.push({ ok: res.ok, state: res.state, code: res.code });",
      "}",
      "let storeCommitted = 0;",
      "for (let i = 0; i < cfg.storeOps; i++) {",
      "  const t0 = performance.now();",
      "  const key = 'store-' + cfg.workerId + '-' + i;",
      "  const lease = store.acquireLease({ tenantId: 'soak', resourceKey: 'wallet-' + cfg.workerId, workerId: cfg.workerId });",
      "  const tok = lease.lease.fencing_token;",
      "  store.reserveBudgetAtomic({ tenantId: 'soak', resourceKey: 'wallet-' + cfg.workerId, idempotencyKey: key, amount: 10, limit: 1000, fencingToken: tok, workerId: cfg.workerId });",
      "  store.reconcileCommit({ tenantId: 'soak', resourceKey: 'wallet-' + cfg.workerId, idempotencyKey: key, fencingToken: tok, externalRef: 'ext-' + key });",
      "  latenciesMs.push(performance.now() - t0);",
      "  storeCommitted++;",
      "}",
      "process.stdout.write(JSON.stringify({ workerId: cfg.workerId, txResults, storeCommitted, latenciesMs }));",
    ].join('\n');
    writeFileSync(workerPath, workerSrc, 'utf8');

    const WORKERS = 6;
    const TXS_PER_WORKER = 10;
    const STORE_OPS_PER_WORKER = 8;
    const cfgPaths = [];

    for (let w = 0; w < WORKERS; w++) {
      const txs = [];
      for (let i = 0; i < TXS_PER_WORKER; i++) {
        const idempotency_key = 'soak-w' + w + '-tx' + i;
        const txBase = {
          idempotency_key,
          server: 'stripe',
          tool: 'refund',
          target: 'ch_soak_' + w + '_' + i,
          args: { amount: 100, worker: w, seq: i },
          cost: 100,
          principal_id: 'agent-soak',
        };
        const approval = signTxApproval({
          proposal_digest: computeProposalDigest(txBase),
          idempotency_key,
          expires_at: Date.now() + 120_000,
          privateKeyPem: kp.privateKeyPem,
        });
        txs.push({ ...txBase, approval });
      }
      const cfgPath = join(scratch.dir, 'cfg-w' + w + '.json');
      writeFileSync(
        cfgPath,
        JSON.stringify({
          workerId: 'w' + w,
          stateDir,
          adapterPath,
          storeDir,
          publicKeyPem: kp.publicKeyPem,
          delegations,
          txs,
          storeOps: STORE_OPS_PER_WORKER,
        }),
        'utf8',
      );
      cfgPaths.push(cfgPath);
    }

    const tStart = performance.now();
    const rawResults = await Promise.all(cfgPaths.map((p) => spawnNodeJson(workerPath, [p])));
    const wallMs = Number((performance.now() - tStart).toFixed(2));

    let committed = 0;
    let denied = 0;
    let totalStoreCommitted = 0;
    const allLatencies = [];

    for (const [idx, r] of rawResults.entries()) {
      assert.equal(r.code, 0, 'worker ' + idx + ' exited cleanly: ' + r.stderr);
      const data = JSON.parse(r.stdout);
      for (const tr of data.txResults) {
        if (tr.ok && tr.state === 'COMMITTED') committed++;
        else if (!tr.ok && tr.code === 'BUDGET_INSUFFICIENT') denied++;
        else assert.fail('unexpected tx result: ' + JSON.stringify(tr));
      }
      totalStoreCommitted += data.storeCommitted;
      allLatencies.push(...data.latenciesMs);
    }

    allLatencies.sort((a, b) => a - b);
    const metrics = {
      workers: WORKERS,
      totalOps: WORKERS * TXS_PER_WORKER + WORKERS * STORE_OPS_PER_WORKER,
      txCommitted: committed,
      txDeniedBudget: denied,
      storeCommitted: totalStoreCommitted,
      wallMs,
      p50Ms: percentile(allLatencies, 50),
      p95Ms: percentile(allLatencies, 95),
      maxMs: percentile(allLatencies, 100),
    };

    assert.equal(committed, 40, 'exactly 40 of 60 concurrent OS txs fit in budget 4000');
    assert.equal(denied, 20, 'remaining 20 txs deterministically denied BUDGET_INSUFFICIENT');
    assert.equal(totalStoreCommitted, 48, 'all 48 distributed-store ops committed');

    const verifyCoord = new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 4000,
      delegations,
      adapter: initAdapter,
    });
    const budget = verifyCoord.getBudgetSnapshot();
    assert.equal(budget.committed, 4000);
    assert.equal(budget.reserved, 0);
    assert.equal(budget.available, 0);
    assert.equal(initAdapter.getStats().committedCount, 40);

    const verifyStore = new FileAtomicDistributedStore({ stateDir: storeDir });
    for (let w = 0; w < WORKERS; w++) {
      assert.equal(verifyStore.getBudget({ tenantId: 'soak', resourceKey: 'wallet-w' + w }).spent, 80);
    }

    assert.deepEqual(findResidueFiles(stateDir), [], 'zero lock/tmp residue in tx-state');
    assert.deepEqual(findResidueFiles(storeDir), [], 'zero lock/tmp residue in dist-store');
    console.log('W6-SOAK-1-METRICS', JSON.stringify(metrics));
  } finally {
    scratch.cleanup();
  }
});

test('W6-SOAK-2: Real SIGKILL while holding store.lock -> automatic stale lock reclaim & measured recovery time', async () => {
  const scratch = makeScratchDir('v09-w6-sigkill-');
  try {
    const storeDir = join(scratch.dir, 'dist-store');
    mkdirSync(storeDir, { recursive: true, mode: 0o700 });
    const lockPath = join(storeDir, 'store.lock');

    // Holder process acquires store.lock and blocks until killed by SIGKILL
    const holderPath = join(scratch.dir, 'lock-holder.mjs');
    writeFileSync(
      holderPath,
      [
        "import { withProcessLock, sleepSyncMs } from " + JSON.stringify(LOCK_MOD_URL) + ";",
        "withProcessLock(process.argv[2], () => {",
        "  process.stdout.write('LOCKED' + String.fromCharCode(10));",
        "  sleepSyncMs(30000);",
        "}, { timeoutMs: 5000 });",
      ].join('\n'),
      'utf8',
    );

    // Contender process reclaims stale lock and executes real store transaction
    const contenderPath = join(scratch.dir, 'lock-contender.mjs');
    writeFileSync(
      contenderPath,
      [
        "import { performance } from 'node:perf_hooks';",
        "import { FileAtomicDistributedStore } from " + JSON.stringify(DS_MOD_URL) + ";",
        "const t0 = performance.now();",
        "const store = new FileAtomicDistributedStore({ stateDir: process.argv[2] });",
        "const lease = store.acquireLease({ tenantId: 'sigkill', resourceKey: 'wallet', workerId: 'rescuer' });",
        "const tok = lease.lease.fencing_token;",
        "store.reserveBudgetAtomic({ tenantId: 'sigkill', resourceKey: 'wallet', idempotencyKey: 'post-kill-1', amount: 50, limit: 500, fencingToken: tok, workerId: 'rescuer' });",
        "store.reconcileCommit({ tenantId: 'sigkill', resourceKey: 'wallet', idempotencyKey: 'post-kill-1', fencingToken: tok, externalRef: 'ref-post-kill' });",
        "const elapsedMs = Number((performance.now() - t0).toFixed(2));",
        "process.stdout.write(JSON.stringify({ ok: true, elapsedMs }));",
      ].join('\n'),
      'utf8',
    );

    const holder = spawn(process.execPath, [holderPath, lockPath], {
      cwd: ROOT,
      env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    await new Promise((res, rej) => {
      let buf = '';
      holder.stdout.on('data', (d) => {
        buf += d.toString();
        if (buf.includes('LOCKED')) res();
      });
      holder.on('error', rej);
      holder.on('exit', (code, sig) => rej(new Error('holder exited early: ' + code + '/' + sig)));
    });

    assert.equal(existsSync(lockPath), true, 'lock file exists while holder is alive');

    // Inject real SIGKILL
    const tKill = performance.now();
    holder.kill('SIGKILL');
    const exitInfo = await new Promise((res) => holder.on('exit', (code, signal) => res({ code, signal })));
    assert.equal(exitInfo.signal, 'SIGKILL', 'holder terminated by real SIGKILL');
    assert.equal(existsSync(lockPath), true, 'stale lock remains on disk immediately after SIGKILL');

    // Contender reclaims stale lock and commits
    const contenderRes = await spawnNodeJson(contenderPath, [storeDir]);
    const totalRecoveryMs = Number((performance.now() - tKill).toFixed(2));
    assert.equal(contenderRes.code, 0, 'contender succeeded after SIGKILL: ' + contenderRes.stderr);
    const parsed = JSON.parse(contenderRes.stdout);
    assert.equal(parsed.ok, true);

    const verifyStore = new FileAtomicDistributedStore({ stateDir: storeDir });
    assert.equal(verifyStore.getBudget({ tenantId: 'sigkill', resourceKey: 'wallet' }).spent, 50);
    assert.deepEqual(findResidueFiles(storeDir), [], 'zero lock/tmp residue after stale lock reclaim');
    console.log('W6-SOAK-2-METRICS', JSON.stringify({ sigkillRecoveryMs: totalRecoveryMs, contenderOpMs: parsed.elapsedMs }));
  } finally {
    scratch.cleanup();
  }
});

test('W6-SOAK-3: WAL growth -> atomic compaction -> Ed25519-signed backup -> clean-dir restore + tamper rejection', () => {
  const scratch = makeScratchDir('v09-w6-backup-');
  try {
    const stateDir = join(scratch.dir, 'state');
    const backupDir = join(scratch.dir, 'backup');
    const restoreDir = join(scratch.dir, 'restored-clean');
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

    const store = new FileAtomicDistributedStore({ stateDir });
    const lease = store.acquireLease({ tenantId: 'prod', resourceKey: 'ledger', workerId: 'w-main' });
    const tok = lease.lease.fencing_token;

    for (let i = 0; i < 30; i++) {
      const k = 'wal-tx-' + i;
      store.reserveBudgetAtomic({
        tenantId: 'prod',
        resourceKey: 'ledger',
        idempotencyKey: k,
        amount: 25,
        limit: 5000,
        fencingToken: tok,
        workerId: 'w-main',
      });
      store.reconcileCommit({
        tenantId: 'prod',
        resourceKey: 'ledger',
        idempotencyKey: k,
        fencingToken: tok,
        externalRef: 'ext-' + i,
      });
    }
    // Leave 1 transaction in UNKNOWN state to confirm compaction preserves UNKNOWN records
    store.reserveBudgetAtomic({
      tenantId: 'prod',
      resourceKey: 'ledger',
      idempotencyKey: 'wal-unknown-1',
      amount: 100,
      limit: 5000,
      fencingToken: tok,
      workerId: 'w-main',
    });
    store.markUnknown({
      tenantId: 'prod',
      resourceKey: 'ledger',
      idempotencyKey: 'wal-unknown-1',
      fencingToken: tok,
    });

    const tComp = performance.now();
    const comp = compactDistributedStoreWal({ stateDir });
    const compactMs = Number((performance.now() - tComp).toFixed(2));
    assert.equal(comp.ok, true);
    assert.equal(comp.committed_count, 30);
    assert.equal(comp.unknown_count, 1);

    const tBkp = performance.now();
    const bkp = createSignedBackup({ stateDir, backupDir, privateKeyPem: privPem });
    const backupMs = Number((performance.now() - tBkp).toFixed(2));
    assert.equal(bkp.ok, true);

    const tRest = performance.now();
    const rest = restoreSignedBackup({ backupDir, targetDir: restoreDir, publicKeyPem: pubPem });
    const restoreMs = Number((performance.now() - tRest).toFixed(2));
    assert.equal(rest.ok, true);

    const restoredStore = new FileAtomicDistributedStore({ stateDir: restoreDir });
    const budget = restoredStore.getBudget({ tenantId: 'prod', resourceKey: 'ledger' });
    assert.equal(budget.spent, 750, '30 * 25 = 750 committed budget preserved after compaction + restore');
    assert.equal(budget.reserved, 100, 'UNKNOWN tx reserved budget preserved');

    // Verify 1-byte tamper in backup payload is rejected fail-closed with zero writes
    const badTarget = join(scratch.dir, 'should-not-exist');
    const manifest = JSON.parse(readFileSync(join(backupDir, 'backup-manifest.json'), 'utf8'));
    const firstFile = manifest.files[0];
    const bkpFilePath = join(backupDir, 'files', firstFile.path);
    const origBuf = readFileSync(bkpFilePath);
    const tampered = Buffer.from(origBuf);
    tampered[0] = tampered[0] ^ 0xff;
    writeFileSync(bkpFilePath, tampered);
    assert.throws(
      () => restoreSignedBackup({ backupDir, targetDir: badTarget, publicKeyPem: pubPem }),
      (err) => err.code === 'BACKUP_FILE_TAMPERED',
    );
    assert.equal(existsSync(badTarget), false, 'tampered backup wrote zero files to targetDir');
    assert.deepEqual(findResidueFiles(stateDir), [], 'zero lock/tmp residue in stateDir');
    assert.deepEqual(findResidueFiles(restoreDir), [], 'zero lock/tmp residue in restoreDir');
    console.log('W6-SOAK-3-METRICS', JSON.stringify({ compactMs, backupMs, restoreMs, committed: 30, unknown: 1 }));
  } finally {
    scratch.cleanup();
  }
});

test('W6-SOAK-4: Real OS multi-process AdaptiveCircuitBreaker OPEN -> restart persistence -> cooldown -> HALF_OPEN -> CLOSED', async () => {
  const scratch = makeScratchDir('v09-w6-cb-');
  try {
    const statePath = join(scratch.dir, 'cb-state.json');
    const COOLDOWN_MS = 120;

    // Process A: trips circuit breaker OPEN via consecutive failures and exits
    const tripWorker = join(scratch.dir, 'cb-trip.mjs');
    writeFileSync(
      tripWorker,
      [
        "import { AdaptiveCircuitBreaker } from " + JSON.stringify(CB_MOD_URL) + ";",
        "const cb = new AdaptiveCircuitBreaker({",
        "  statePath: process.argv[2],",
        "  consecutiveFailureThreshold: 3,",
        "  cooldownMs: " + COOLDOWN_MS + ",",
        "  halfOpenMaxProbes: 1,",
        "  halfOpenSuccessThreshold: 1,",
        "});",
        "for (let i = 0; i < 3; i++) {",
        "  cb.admit({ estimatedCost: 10 });",
        "  cb.recordOutcome({ ok: false, cost: 10 });",
        "}",
        "process.stdout.write(JSON.stringify(cb.getSnapshot()));",
      ].join('\n'),
      'utf8',
    );

    // Process B: fresh OS process verifies OPEN persisted, waits cooldown, probes HALF_OPEN, recovers CLOSED
    const recoverWorker = join(scratch.dir, 'cb-recover.mjs');
    writeFileSync(
      recoverWorker,
      [
        "import { setTimeout as delay } from 'node:timers/promises';",
        "import { AdaptiveCircuitBreaker, CIRCUIT_STATES } from " + JSON.stringify(CB_MOD_URL) + ";",
        "const cb = new AdaptiveCircuitBreaker({",
        "  statePath: process.argv[2],",
        "  consecutiveFailureThreshold: 3,",
        "  cooldownMs: " + COOLDOWN_MS + ",",
        "  halfOpenMaxProbes: 1,",
        "  halfOpenSuccessThreshold: 1,",
        "});",
        "const beforeStatus = cb.getSnapshot().status;",
        "let rejectedWhileOpen = false;",
        "try { cb.admit({ estimatedCost: 10 }); } catch (e) { rejectedWhileOpen = e.code === 'CIRCUIT_BREAKER_OPEN'; }",
        "await delay(" + (COOLDOWN_MS + 35) + ");",
        "const probe = cb.admit({ estimatedCost: 10 });",
        "const after = cb.recordOutcome({ ok: true, cost: 10 });",
        "process.stdout.write(JSON.stringify({ beforeStatus, rejectedWhileOpen, probeStatus: probe.status, afterStatus: after.status }));",
      ].join('\n'),
      'utf8',
    );

    const tTrip = performance.now();
    const rA = await spawnNodeJson(tripWorker, [statePath]);
    assert.equal(rA.code, 0, 'trip worker exited cleanly: ' + rA.stderr);
    const snapA = JSON.parse(rA.stdout);
    assert.equal(snapA.status, CIRCUIT_STATES.OPEN);

    const rB = await spawnNodeJson(recoverWorker, [statePath]);
    const cbRecoveryMs = Number((performance.now() - tTrip).toFixed(2));
    assert.equal(rB.code, 0, 'recover worker exited cleanly: ' + rB.stderr);
    const snapB = JSON.parse(rB.stdout);

    assert.equal(snapB.beforeStatus, CIRCUIT_STATES.OPEN, 'OPEN state persisted across OS process restart');
    assert.equal(snapB.rejectedWhileOpen, true, 'calls blocked while OPEN');
    assert.equal(snapB.probeStatus, CIRCUIT_STATES.HALF_OPEN, 'transitioned to HALF_OPEN after cooldown');
    assert.equal(snapB.afterStatus, CIRCUIT_STATES.CLOSED, 'recovered to CLOSED after successful probe');
    assert.deepEqual(findResidueFiles(scratch.dir), [], 'zero lock/tmp residue in circuit breaker dir');
    console.log('W6-SOAK-4-METRICS', JSON.stringify({ cooldownMs: COOLDOWN_MS, totalTripToClosedMs: cbRecoveryMs }));
  } finally {
    scratch.cleanup();
  }
});
