import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BackpressureController } from '../src/security/backpressure.mjs';
import { DistributedTxCoordinator, FencedExternalAdapter } from '../src/security/distributed-coordinator.mjs';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';
import { runRealSigkillHaFailover } from '../tools/load-test-stageC.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

test('C-3.1 Backpressure sheds excess load with BROKER_OVERLOADED, 0 budget leaks, 0 lost commits', async () => {
  const dir = makeScratch('sc-c3-bp-');
  try {
    const store = new FileAtomicDistributedStore({ stateDir: join(dir, 'store') });
    const adapter = new FencedExternalAdapter({ statePath: join(dir, 'adapter.json') });
    const coord = new DistributedTxCoordinator({ store, adapter, workerId: 'bp-worker' });
    const lease = await coord.acquireLease({ tenantId: 'tenant-bp', resourceKey: 'ops', ttlMs: 30_000 });

    const bp = new BackpressureController({
      maxConcurrent: 2,
      maxQueueDepth: 3,
      perTenantRatePerSec: 1,
      perTenantBurst: 6,
    });

    const reqs = [];
    for (let i = 0; i < 30; i++) {
      reqs.push(
        bp.execute('tenant-bp', async () => {
          await new Promise((r) => setTimeout(r, 20));
          return coord.executeFenced({
            tenantId: 'tenant-bp',
            resourceKey: 'ops',
            idempotencyKey: `bp-op-${i}`,
            amount: 5,
            limit: 500,
            fencingToken: lease.lease.fencing_token,
          });
        }),
      );
    }

    const results = await Promise.all(reqs);
    const admitted = results.filter((r) => r.ok && r.result?.status === 'COMMITTED');
    const overloaded = results.filter((r) => !r.ok && r.code === 'BROKER_OVERLOADED');

    assert.ok(admitted.length >= 1 && admitted.length <= 6, 'admitted must respect burst/queue cap');
    assert.equal(admitted.length + overloaded.length, 30, 'every request must either commit or shed BROKER_OVERLOADED');
    assert.ok(overloaded.length >= 24, 'excess flood must be shed with BROKER_OVERLOADED');

    const budget = store.getBudget({ tenantId: 'tenant-bp', resourceKey: 'ops' });
    assert.equal(budget.reserved, 0, '0 reserved budget leaks');
    assert.equal(budget.spent, admitted.length * 5, 'spent must exactly match admitted commits');
    assert.equal(adapter.getExecutionCount('tenant-bp'), admitted.length, '0 lost or duplicate commits');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-3.2 Real OS SIGKILL HA failover: secondary takes over, blocks zombie, reconciles UNKNOWN -> COMMITTED with 0 duplicates & 0 budget drift', async () => {
  const dir = makeScratch('sc-c3-ha-');
  try {
    const res = await runRealSigkillHaFailover(dir);
    assert.equal(res.primary_fencing_token, 1);
    assert.equal(res.secondary_fencing_token, 2);
    assert.equal(res.zombie_store_blocked, true, 'zombie store write must fail with STALE_FENCING_TOKEN');
    assert.equal(res.zombie_actuator_blocked, true, 'zombie actuator execution must fail with STALE_FENCING_TOKEN');
    assert.equal(res.reconciled_status, 'COMMITTED', 'read-back must reconcile to COMMITTED');
    assert.equal(res.total_executions, 1);
    assert.equal(res.duplicate_executions, 0, '0 duplicate external executions');
    assert.equal(res.budget_spent, 40);
    assert.equal(res.budget_reserved, 0);
    assert.equal(res.budget_drift, 0, '0 budget drift');
    assert.ok(res.failover_recovery_ms > 0 && res.failover_recovery_ms < 5000);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
