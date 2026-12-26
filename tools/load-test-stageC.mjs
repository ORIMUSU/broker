#!/usr/bin/env node
// ORIMUSU Broker Stage C-3: Reproducible High-Concurrency Load, Backpressure & Real SIGKILL HA Failover Benchmark
// Zero external dependencies. Runs completely locally with short scratch dir (never /tmp).
// Usage: node tools/load-test-stageC.mjs [--json] [--out-md <path>]
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { BackpressureController } from '../src/security/backpressure.mjs';
import { DistributedTxCoordinator, FencedExternalAdapter } from '../src/security/distributed-coordinator.mjs';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';

const HERE = resolve(dirname(fileURLToPath(import.meta.url)));
const ROOT = resolve(HERE, '..');

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function getScratchBase() {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, 'sc-load-'));
}

export async function runLoadAndBackpressureBench(scratchDir) {
  const storeDir = join(scratchDir, 'load-store');
  const adapterStatePath = join(scratchDir, 'load-adapter.json');
  const store = new FileAtomicDistributedStore({ stateDir: storeDir });
  const adapter = new FencedExternalAdapter({ statePath: adapterStatePath });
  const coord = new DistributedTxCoordinator({ store, adapter, workerId: 'bench-worker-1' });

  const tenants = ['tenant-alpha', 'tenant-beta', 'tenant-gamma', 'tenant-delta'];
  const leases = new Map();
  for (const tid of tenants) {
    const l = await coord.acquireLease({ tenantId: tid, resourceKey: 'payments', ttlMs: 60_000 });
    leases.set(tid, l.lease.fencing_token);
  }

  // Phase 1: Normal sustained concurrent load (200 operations across 4 tenants)
  const bpNormal = new BackpressureController({
    maxConcurrent: 8,
    maxQueueDepth: 256,
    perTenantRatePerSec: 1000,
    perTenantBurst: 100,
  });

  const latencies = [];
  const totalNormal = 200;
  const t0 = performance.now();
  const tasks = [];
  for (let i = 0; i < totalNormal; i++) {
    const tid = tenants[i % tenants.length];
    const token = leases.get(tid);
    const idemp = `load-ok-${i}`;
    tasks.push(
      (async () => {
        const s = performance.now();
        const r = await bpNormal.execute(tid, () =>
          coord.executeFenced({
            tenantId: tid,
            resourceKey: 'payments',
            idempotencyKey: idemp,
            amount: 1,
            limit: 1000,
            fencingToken: token,
          }),
        );
        latencies.push(performance.now() - s);
        return r;
      })(),
    );
  }
  const normalResults = await Promise.all(tasks);
  const elapsedMs = performance.now() - t0;
  latencies.sort((a, b) => a - b);

  const committedCount = normalResults.filter((r) => r.ok && r.result?.status === 'COMMITTED').length;

  // Phase 2: Saturation & Backpressure Load-Shedding test
  const bpShed = new BackpressureController({
    maxConcurrent: 4,
    maxQueueDepth: 8,
    perTenantRatePerSec: 5,
    perTenantBurst: 12,
  });

  const floodTotal = 80;
  const shedTasks = [];
  for (let i = 0; i < floodTotal; i++) {
    const tid = 'tenant-alpha';
    const token = leases.get(tid);
    shedTasks.push(
      bpShed.execute(tid, async () => {
        await new Promise((res) => setTimeout(res, 15));
        return coord.executeFenced({
          tenantId: tid,
          resourceKey: 'payments',
          idempotencyKey: `shed-req-${i}`,
          amount: 1,
          limit: 1000,
          fencingToken: token,
        });
      }),
    );
  }
  const shedResults = await Promise.all(shedTasks);
  const shedCount = shedResults.filter((r) => !r.ok && r.code === 'BROKER_OVERLOADED').length;
  const admittedCommitted = shedResults.filter((r) => r.ok && r.result?.status === 'COMMITTED').length;

  // Verify 0 reserved-budget leaks across all tenants
  let totalReservedLeaks = 0;
  for (const tid of tenants) {
    const b = store.getBudget({ tenantId: tid, resourceKey: 'payments' });
    if (b && b.reserved !== 0) totalReservedLeaks += b.reserved;
  }

  return {
    normal_load: {
      total_ops: totalNormal,
      committed_ops: committedCount,
      elapsed_ms: Number(elapsedMs.toFixed(2)),
      throughput_ops_sec: Number(((committedCount / elapsedMs) * 1000).toFixed(2)),
      latency_ms: {
        p50: percentile(latencies, 50),
        p95: percentile(latencies, 95),
        p99: percentile(latencies, 99),
        max: Number((latencies[latencies.length - 1] || 0).toFixed(3)),
      },
    },
    backpressure_saturation: {
      flood_requests: floodTotal,
      admitted_committed: admittedCommitted,
      shed_overloaded: shedCount,
      shed_rate_pct: Number(((shedCount / floodTotal) * 100).toFixed(2)),
      reserved_budget_leaks: totalReservedLeaks,
    },
  };
}

export async function runRealSigkillHaFailover(scratchDir) {
  const haDir = join(scratchDir, 'ha-store');
  const adapterStatePath = join(scratchDir, 'ha-adapter.json');
  const readyFile = join(scratchDir, 'primary-ready.json');
  const workerScript = join(scratchDir, 'primary-worker.mjs');

  const storeUrl = pathToFileURL(join(ROOT, 'src', 'security', 'distributed-store.mjs')).href;
  const coordUrl = pathToFileURL(join(ROOT, 'src', 'security', 'distributed-coordinator.mjs')).href;

  writeFileSync(
    workerScript,
    `import { writeFileSync } from 'node:fs';
import { FileAtomicDistributedStore } from ${JSON.stringify(storeUrl)};
import { FencedExternalAdapter } from ${JSON.stringify(coordUrl)};

const store = new FileAtomicDistributedStore({ stateDir: ${JSON.stringify(haDir)} });
const adapter = new FencedExternalAdapter({ statePath: ${JSON.stringify(adapterStatePath)} });

const leaseRes = store.acquireLease({
  tenantId: 'tenant-ha',
  resourceKey: 'refunds',
  workerId: 'primary-worker',
  ttlMs: 120,
});
adapter.observeFencingToken('tenant-ha', 'refunds', leaseRes.lease.fencing_token);

const rsv = store.reserveBudgetAtomic({
  tenantId: 'tenant-ha',
  resourceKey: 'refunds',
  idempotencyKey: 'ha-tx-001',
  amount: 40,
  limit: 100,
  fencingToken: leaseRes.lease.fencing_token,
  workerId: 'primary-worker',
});
if (!rsv.ok) process.exit(3);

// Execute external side effect, then hang BEFORE committing to simulate crash window
await adapter.execute({
  tenantId: 'tenant-ha',
  resourceKey: 'refunds',
  idempotencyKey: 'ha-tx-001',
  fencingToken: leaseRes.lease.fencing_token,
  amount: 40,
});

writeFileSync(${JSON.stringify(readyFile)}, JSON.stringify({ fencing_token: leaseRes.lease.fencing_token, pid: process.pid }));
// Stay alive until SIGKILLed
setInterval(() => {}, 1000);
`,
    'utf8',
  );

  const child = spawn(process.execPath, [workerScript], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' },
  });

  // Wait until primary has executed external side effect and written readyFile
  const waitDeadline = Date.now() + 10_000;
  while (!existsSync(readyFile)) {
    if (Date.now() > waitDeadline) {
      try { child.kill('SIGKILL'); } catch {}
      throw new Error('Primary worker did not reach ready state in time');
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  const primaryInfo = JSON.parse(readFileSync(readyFile, 'utf8'));

  // Crash primary with real OS SIGKILL
  const failoverStart = performance.now();
  child.kill('SIGKILL');
  await new Promise((r) => child.once('exit', r));

  // Wait for short lease TTL to expire and secondary to take over
  const store = new FileAtomicDistributedStore({ stateDir: haDir });
  const adapter = new FencedExternalAdapter({ statePath: adapterStatePath });
  const secondary = new DistributedTxCoordinator({ store, adapter, workerId: 'secondary-worker' });

  let secLease = null;
  const leaseDeadline = Date.now() + 5000;
  while (Date.now() < leaseDeadline) {
    const attempt = await secondary.acquireLease({
      tenantId: 'tenant-ha',
      resourceKey: 'refunds',
      ttlMs: 5000,
    });
    if (attempt.ok) {
      secLease = attempt.lease;
      break;
    }
    await new Promise((r) => setTimeout(r, 15));
  }
  if (!secLease) throw new Error('Secondary failed to acquire lease after SIGKILL');

  // Verify zombie retry with stale primary fencing_token is rejected at BOTH store & actuator boundaries
  let zombieStoreBlocked = false;
  try {
    store.reconcileCommit({
      tenantId: 'tenant-ha',
      resourceKey: 'refunds',
      idempotencyKey: 'ha-tx-001',
      fencingToken: primaryInfo.fencing_token,
      externalRef: 'zombie-ref',
    });
  } catch (e) {
    zombieStoreBlocked = e?.code === 'STALE_FENCING_TOKEN';
  }

  let zombieActuatorBlocked = false;
  try {
    await adapter.execute({
      tenantId: 'tenant-ha',
      resourceKey: 'refunds',
      idempotencyKey: 'ha-tx-zombie-2',
      fencingToken: primaryInfo.fencing_token,
      amount: 10,
    });
  } catch (e) {
    zombieActuatorBlocked = e?.code === 'STALE_FENCING_TOKEN';
  }

  // Secondary reconciles IN_FLIGHT/UNKNOWN via independent read-back -> COMMITTED
  const pending = store.listUnknown({ tenantId: 'tenant-ha' });
  let reconciled = null;
  for (const tx of pending) {
    reconciled = await secondary.reconcileUnknown({
      tenantId: 'tenant-ha',
      resourceKey: tx.resource_key,
      idempotencyKey: tx.idempotency_key,
      fencingToken: secLease.fencing_token,
    });
  }
  const failoverRecoveryMs = Number((performance.now() - failoverStart).toFixed(2));

  const finalBudget = store.getBudget({ tenantId: 'tenant-ha', resourceKey: 'refunds' });
  const execCount = adapter.getExecutionCount('tenant-ha');

  return {
    primary_fencing_token: primaryInfo.fencing_token,
    secondary_fencing_token: secLease.fencing_token,
    zombie_store_blocked: zombieStoreBlocked,
    zombie_actuator_blocked: zombieActuatorBlocked,
    reconciled_status: reconciled?.status || null,
    duplicate_executions: Math.max(0, execCount - 1),
    total_executions: execCount,
    budget_reserved: finalBudget.reserved,
    budget_spent: finalBudget.spent,
    budget_drift: Math.abs(finalBudget.spent - 40) + finalBudget.reserved,
    failover_recovery_ms: failoverRecoveryMs,
  };
}

function renderMarkdown(result) {
  const n = result.load.normal_load;
  const s = result.load.backpressure_saturation;
  const h = result.ha_failover;
  const bt = '`';
  const fence = bt + bt + bt;
  return [
    '# ORIMUSU Broker Stage C-3: High-Concurrency Load, Backpressure & HA Failover Report',
    '',
    'Generated offline on ' + bt + result.environment.platform + '/' + result.environment.arch + bt + ' (Node.js ' + bt + result.environment.node_version + bt + ', zero external dependencies).',
    '',
    'Reproduce locally:',
    fence + 'bash',
    'node tools/load-test-stageC.mjs --json',
    fence,
    '',
    '## 1. Sustained Multi-Tenant Concurrent Load (Atomic File Store + Fencing)',
    '',
    '| Metric | Measured Value |',
    '| --- | --- |',
    '| Operations executed | ' + n.committed_ops + ' / ' + n.total_ops + ' COMMITTED |',
    '| Total wall time | ' + n.elapsed_ms + ' ms |',
    '| Throughput | ' + n.throughput_ops_sec + ' ops/sec |',
    '| Latency p50 | ' + n.latency_ms.p50 + ' ms |',
    '| Latency p95 | ' + n.latency_ms.p95 + ' ms |',
    '| Latency p99 | ' + n.latency_ms.p99 + ' ms |',
    '| Latency max | ' + n.latency_ms.max + ' ms |',
    '',
    '## 2. Backpressure & Fail-Closed Load Shedding (' + bt + 'BROKER_OVERLOADED' + bt + ')',
    '',
    '| Metric | Measured Value |',
    '| --- | --- |',
    '| Flood requests | ' + s.flood_requests + ' |',
    '| Admitted & committed | ' + s.admitted_committed + ' |',
    '| Shed (' + bt + 'BROKER_OVERLOADED' + bt + ') | ' + s.shed_overloaded + ' (' + s.shed_rate_pct + '%) |',
    '| Reserved budget leaks | ' + s.reserved_budget_leaks + ' |',
    '',
    '## 3. Real OS ' + bt + 'SIGKILL' + bt + ' Primary-to-Secondary HA Failover',
    '',
    '| Verification Item | Measured Result |',
    '| --- | --- |',
    '| Primary lease fencing token | ' + bt + h.primary_fencing_token + bt + ' |',
    '| Secondary takeover fencing token | ' + bt + h.secondary_fencing_token + bt + ' |',
    '| Zombie store write rejected (' + bt + 'STALE_FENCING_TOKEN' + bt + ') | ' + bt + h.zombie_store_blocked + bt + ' |',
    '| Zombie actuator call rejected (' + bt + 'STALE_FENCING_TOKEN' + bt + ') | ' + bt + h.zombie_actuator_blocked + bt + ' |',
    '| Read-back reconciliation outcome | ' + bt + h.reconciled_status + bt + ' |',
    '| External executions (duplicate count) | ' + h.total_executions + ' (' + h.duplicate_executions + ' duplicates) |',
    '| Final budget state | spent=' + h.budget_spent + ', reserved=' + h.budget_reserved + ', drift=' + h.budget_drift + ' |',
    '| Total ' + bt + 'SIGKILL' + bt + ' -> lease takeover -> reconciled recovery time | **' + h.failover_recovery_ms + ' ms** |',
    '',
  ].join('\n');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let asJson = false;
  let outMd = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') asJson = true;
    else if (args[i] === '--out-md') outMd = resolve(args[++i] || '');
  }

  const scratch = getScratchBase();
  try {
    const load = await runLoadAndBackpressureBench(scratch);
    const ha_failover = await runRealSigkillHaFailover(scratch);
    const result = {
      schema_version: 'orimusu-broker-stageC-load-ha-v1',
      environment: {
        node_version: process.version,
        platform: process.platform,
        arch: process.arch,
      },
      load,
      ha_failover,
    };
    if (outMd) {
      writeFileSync(outMd, renderMarkdown(result), 'utf8');
    }
    if (asJson) {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      process.stdout.write(renderMarkdown(result));
    }
  } finally {
    try { rmSync(scratch, { recursive: true, force: true }); } catch {}
  }
}
