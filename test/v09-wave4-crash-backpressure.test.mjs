import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';
import { BackpressureGuard } from '../src/security/backpressure.mjs';
import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import {
  extractPublicWitnessKeyring,
  initSignedWitnessKeyring,
  initWitnessKeyring,
  verifyRotatedWitnessChain,
  verifySignedWitnessChainOffline,
} from '../src/security/witness-anchor.mjs';

function makeTmpDir(prefix) {
  const base = process.env.TMPDIR || tmpdir();
  return mkdtempSync(join(base, prefix));
}

function runChildScript(scriptPath, args = []) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

describe('v0.9 Wave 4 Scope 4: Real OS Multi-Process Crash Matrix & Backpressure', () => {
  it('1. Multi-process TxCoordinator SIGKILL + restart recovery: 0 lost commits, 0 double exec, 0 budget overrun', async () => {
    const dir = makeTmpDir('w4-sigkill-');
    try {
      const stateDir = join(dir, 'tx-state');
      const extPath = join(dir, 'ext-state.json');
      const approver = generateApproverKeyPair();
      const pubPath = join(dir, 'pub.pem');
      const privPath = join(dir, 'priv.pem');
      writeFileSync(pubPath, approver.publicKeyPem);
      writeFileSync(privPath, approver.privateKeyPem);

      const workerScript = join(dir, 'worker.mjs');
      writeFileSync(
        workerScript,
        [
          "import { readFileSync } from 'node:fs';",
          `import { TxCoordinator, MockExternalAdapter, computeProposalDigest, signTxApproval } from ${JSON.stringify(join(process.cwd(), 'src/security/tx-coordinator.mjs'))};`,
          "const [stateDir, extPath, pubPath, privPath, key, costStr, killSelf] = process.argv.slice(2);",
          "const pub = readFileSync(pubPath, 'utf8');",
          "const priv = readFileSync(privPath, 'utf8');",
          "const cost = Number(costStr);",
          "const adapter = new MockExternalAdapter({ statePath: extPath });",
          "const coord = new TxCoordinator({ stateDir, approverPublicKeyPem: pub, budgetLimit: 1000, delegations: { p1: { allowed_tools: ['srv/pay'], max_single_cost: 50 } }, adapter });",
          "const digest = computeProposalDigest({ idempotency_key: key, server: 'srv', tool: 'pay', target: 't', args: { key }, cost, principal_id: 'p1' });",
          "const approval = signTxApproval({ proposal_digest: digest, idempotency_key: key, expires_at: Date.now() + 60_000, privateKeyPem: priv });",
          "if (killSelf === '1') {",
          "  // Simulate abrupt OS SIGKILL right after adapter commit before coordinator finalizes",
          "  const origExec = adapter.execute.bind(adapter);",
          "  adapter.execute = async (req) => {",
          "    const r = await origExec(req);",
          "    process.kill(process.pid, 'SIGKILL');",
          "    return r;",
          "  };",
          "}",
          "const res = await coord.executeTransaction({ idempotency_key: key, server: 'srv', tool: 'pay', target: 't', args: { key }, cost, principal_id: 'p1', approval });",
          "console.log(JSON.stringify(res));",
        ].join('\n'),
      );

      // Spawn 6 real OS processes concurrently (each cost=15; budget=1000 so admission order cannot skip the 2 SIGKILL workers)
      const procs = [
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k1', '15', '1']),
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k2', '15', '0']),
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k3', '15', '1']),
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k4', '15', '0']),
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k5', '15', '0']),
        runChildScript(workerScript, [stateDir, extPath, pubPath, privPath, 'k2', '15', '0']), // duplicate key race!
      ];
      const results = await Promise.all(procs);
      const killedCount = results.filter((r) => r.signal === 'SIGKILL').length;
      assert.ok(killedCount >= 1, 'at least one child process should have been SIGKILLed');

      // Restart fresh coordinator & reconcile all dead-owner IN_FLIGHT / UNKNOWN transactions
      const adapter = new MockExternalAdapter({ statePath: extPath });
      const recovered = new TxCoordinator({
        stateDir,
        approverPublicKeyPem: approver.publicKeyPem,
        budgetLimit: 1000,
        delegations: { p1: { allowed_tools: ['srv/pay'], max_single_cost: 50 } },
        adapter,
      });
      await recovered.reconcileAll();

      const extState = JSON.parse(readFileSync(extPath, 'utf8'));
      const extKeys = Object.keys(extState.executed || {});
      const committedInLedger = Object.entries(recovered.ledger.transactions).filter(([, t]) => t.state === 'COMMITTED');

      // Invariants:
      // 1. Every externally executed tx is COMMITTED in ledger (0 lost committed receipts)
      for (const ek of extKeys) {
        assert.equal(recovered.ledger.transactions[ek]?.state, 'COMMITTED', `external key ${ek} must be COMMITTED`);
      }
      // 2. Zero double executions (each external record executed count === 1)
      for (const [ek, rec] of Object.entries(extState.executed || {})) {
        assert.equal(rec.exec_count ?? 1, 1, `key ${ek} executed more than once`);
      }
      // 3. Budget never exceeded (spent <= 1000, reserved === 0). Budget is large enough that
      //    scheduling order cannot deny the SIGKILL workers before they reach adapter.execute.
      assert.ok(recovered.ledger.budget.committed <= 1000, `budget overrun: spent=${recovered.ledger.budget.committed}`);
      assert.equal(recovered.ledger.budget.reserved, 0, 'no leaked reservations after reconcileAll');
      assert.equal(recovered.ledger.budget.committed, committedInLedger.length * 15);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('2. WAL partial-write (unterminated) auto-recovery vs newline-terminated tampered tail Fail-Closed', () => {
    const dir = makeTmpDir('w4-wal-');
    try {
      const storeDir = join(dir, 'store');
      const s1 = new FileAtomicDistributedStore({ stateDir: storeDir });
      const lease = s1.acquireLease({ tenantId: 't1', resourceKey: 'b1', workerId: 'w1', ttlMs: 30_000 });
      const resv = s1.reserveBudgetAtomic({
        tenantId: 't1',
        resourceKey: 'b1',
        idempotencyKey: 'k1',
        amount: 10,
        limit: 100,
        fencingToken: lease.lease.fencing_token,
        workerId: 'w1',
      });
      assert.equal(resv.ok, true);
      const walPath = s1.walPath;

      // (a) Append unterminated partial write (no trailing newline) -> auto-recovered cleanly on next op
      appendFileSync(walPath, '{"op":"RESERVE","key":"tx-half"');
      const s2 = new FileAtomicDistributedStore({ stateDir: storeDir });
      const rec = s2.reconcileCommit({
        tenantId: 't1',
        resourceKey: 'b1',
        idempotencyKey: 'k1',
        fencingToken: lease.lease.fencing_token,
      });
      assert.equal(rec.ok, true);
      assert.equal(s2.getRecoveryDiagnostics().torn_wal_tails_recovered, 1);

      // (b) Append newline-terminated corrupted tail -> Fail-Closed STORE_WAL_CORRUPTED
      appendFileSync(walPath, '{"op":"TAMPERED_GARBAGE"\n');
      const s3 = new FileAtomicDistributedStore({ stateDir: storeDir });
      assert.throws(
        () => s3.acquireLease({ tenantId: 't1', resourceKey: 'b2', workerId: 'w2', ttlMs: 30_000 }),
        (e) => e.code === 'STORE_WAL_CORRUPTED',
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('3. Multi-process concurrent stale-lock contention recovery: 0 double acquisitions', async () => {
    const dir = makeTmpDir('w4-stalelock-');
    try {
      const lockPath = join(dir, 'shared.lock');
      const counterPath = join(dir, 'counter.txt');
      writeFileSync(counterPath, '0');
      // Plant a stale lock owned by a guaranteed-dead PID
      writeFileSync(lockPath, JSON.stringify({ pid: 999999, host: 'dead-host', created_at: new Date(0).toISOString() }));

      const racerScript = join(dir, 'racer.mjs');
      writeFileSync(
        racerScript,
        [
          "import { readFileSync, writeFileSync } from 'node:fs';",
          `import { withProcessLock, sleepSyncMs } from ${JSON.stringify(join(process.cwd(), 'src/security/process-lock.mjs'))};`,
          "const [lockPath, counterPath] = process.argv.slice(2);",
          "for (let i = 0; i < 5; i++) {",
          "  withProcessLock(lockPath, () => {",
          "    const n = Number(readFileSync(counterPath, 'utf8').trim());",
          "    sleepSyncMs(5);",
          "    writeFileSync(counterPath, String(n + 1));",
          "  }, { timeoutMs: 15000 });",
          "}",
        ].join('\n'),
      );

      const workers = Array.from({ length: 6 }, () => runChildScript(racerScript, [lockPath, counterPath]));
      const results = await Promise.all(workers);
      for (const r of results) {
        assert.equal(r.code, 0, `racer failed: ${r.stderr}`);
      }
      // 6 processes x 5 increments = exactly 30 (proves 0 double lock acquisitions)
      assert.equal(Number(readFileSync(counterPath, 'utf8').trim()), 30);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('4. Concurrent multi-process key rotation alongside audit appends preserves chain integrity', async () => {
    const dir = makeTmpDir('w4-rot-race-');
    try {
      const hmacKr = join(dir, 'hmac-kr.json');
      const hmacLog = join(dir, 'hmac-log.jsonl');
      initWitnessKeyring(hmacKr);

      const edKr = join(dir, 'ed-kr.json');
      const edLog = join(dir, 'ed-log.jsonl');
      initSignedWitnessKeyring(edKr);

      const appenderScript = join(dir, 'appender.mjs');
      writeFileSync(
        appenderScript,
        [
          `import { appendRotatedWitnessEntry, appendSignedWitnessEntry } from ${JSON.stringify(join(process.cwd(), 'src/security/witness-anchor.mjs'))};`,
          "const [hmacLog, hmacKr, edLog, edKr, workerId] = process.argv.slice(2);",
          "for (let i = 0; i < 6; i++) {",
          "  appendRotatedWitnessEntry(hmacLog, hmacKr, { worker: workerId, i });",
          "  appendSignedWitnessEntry(edLog, edKr, { worker: workerId, i });",
          "}",
        ].join('\n'),
      );

      const rotatorScript = join(dir, 'rotator.mjs');
      writeFileSync(
        rotatorScript,
        [
          `import { rotateWitnessKey, rotateSignedWitnessKey } from ${JSON.stringify(join(process.cwd(), 'src/security/witness-anchor.mjs'))};`,
          `import { sleepSyncMs } from ${JSON.stringify(join(process.cwd(), 'src/security/process-lock.mjs'))};`,
          "const [hmacKr, edKr] = process.argv.slice(2);",
          "for (let i = 0; i < 3; i++) {",
          "  sleepSyncMs(15);",
          "  rotateWitnessKey(hmacKr, { reason: 'concurrent_rot_' + i });",
          "  rotateSignedWitnessKey(edKr, { reason: 'concurrent_rot_' + i });",
          "}",
        ].join('\n'),
      );

      const procs = [
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w1']),
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w2']),
        runChildScript(appenderScript, [hmacLog, hmacKr, edLog, edKr, 'w3']),
        runChildScript(rotatorScript, [hmacKr, edKr]),
      ];
      const results = await Promise.all(procs);
      for (const r of results) {
        assert.equal(r.code, 0, `concurrent rotation/append child failed: ${r.stderr}`);
      }

      const hmacChk = verifyRotatedWitnessChain(hmacLog, hmacKr);
      assert.equal(hmacChk.ok, true, `HMAC chain verification failed: ${hmacChk.reason}`);
      assert.equal(hmacChk.count, 18);
      assert.equal(hmacChk.keyring_epochs, 4);

      const pubKr = extractPublicWitnessKeyring(edKr);
      const edRotLines = readFileSync(edKr + '.rotations.jsonl', 'utf8').split('\n').filter(Boolean);
      const edLogLines = readFileSync(edLog, 'utf8').split('\n').filter(Boolean);
      const edChk = verifySignedWitnessChainOffline(edLogLines, pubKr, edRotLines);
      assert.equal(edChk.ok, true, `Ed25519 chain verification failed: ${edChk.reason}`);
      assert.equal(edChk.count, 18);
      assert.equal(edChk.keyring_epochs, 4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('5. BackpressureGuard enforces BACKPRESSURE_QUEUE_FULL and RATE_LIMIT_EXCEEDED while preserving TxCoordinator integrity', async () => {
    const dir = makeTmpDir('w4-bp-');
    try {
      const approver = generateApproverKeyPair();
      const adapter = new MockExternalAdapter({ statePath: join(dir, 'ext.json') });
      const coord = new TxCoordinator({
        stateDir: join(dir, 'tx'),
        approverPublicKeyPem: approver.publicKeyPem,
        budgetLimit: 1000,
        delegations: { p1: { allowed_tools: ['srv/op'], max_single_cost: 100 } },
        adapter,
      });

      // (a) Queue cap test: maxConcurrent=2, maxQueueDepth=2 -> 4 admitted, remaining rejected with BACKPRESSURE_QUEUE_FULL
      const guard = new BackpressureGuard({
        maxConcurrent: 2,
        maxQueueDepth: 2,
        rateLimitMax: 100,
        rateLimitWindowMs: 1000,
      });

      let releaseGate;
      const gate = new Promise((resolve) => { releaseGate = resolve; });
      const tasks = Array.from({ length: 8 }, (_, idx) => {
        const key = `bp-q-${idx}`;
        const digest = computeProposalDigest({
          idempotency_key: key,
          server: 'srv',
          tool: 'op',
          target: 't',
          args: { idx },
          cost: 10,
          principal_id: 'p1',
        });
        const approval = signTxApproval({
          proposal_digest: digest,
          idempotency_key: key,
          expires_at: Date.now() + 60_000,
          privateKeyPem: approver.privateKeyPem,
        });
        return guard
          .execute('tenant-1', async () => {
            await gate;
            return coord.executeTransaction({
              idempotency_key: key,
              server: 'srv',
              tool: 'op',
              target: 't',
              args: { idx },
              cost: 10,
              principal_id: 'p1',
              approval,
            });
          })
          .then((res) => ({ status: 'fulfilled', res }))
          .catch((err) => ({ status: 'rejected', code: err.code }));
      });

      // Admission is decided synchronously before fn awaits the gate, so all 8 submissions
      // are classified before any admitted task is allowed to finish.
      await Promise.resolve();
      releaseGate();
      const outcomes = await Promise.all(tasks);
      const fulfilled = outcomes.filter((o) => o.status === 'fulfilled' && o.res.ok);
      const queueFull = outcomes.filter((o) => o.status === 'rejected' && o.code === 'BACKPRESSURE_QUEUE_FULL');
      assert.equal(fulfilled.length, 4);
      assert.equal(queueFull.length, 4);
      assert.equal(coord.ledger.budget.committed, 40);
      assert.equal(coord.ledger.budget.reserved, 0);

      // (b) Sliding-window rate limit test -> RATE_LIMIT_EXCEEDED
      let now = 1000;
      const rlGuard = new BackpressureGuard({
        maxConcurrent: 10,
        maxQueueDepth: 10,
        rateLimitMax: 3,
        rateLimitWindowMs: 1000,
        nowFn: () => now,
      });
      for (let i = 0; i < 3; i++) {
        await rlGuard.execute('scope-rl', async () => i);
      }
      await assert.rejects(() => rlGuard.execute('scope-rl', async () => 'over'), (e) => e.code === 'RATE_LIMIT_EXCEEDED');
      // After window advances, requests are admitted again
      now += 1001;
      assert.equal(await rlGuard.execute('scope-rl', async () => 'recovered'), 'recovered');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
