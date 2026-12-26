import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DistributedTxCoordinator, FencedExternalAdapter } from '../src/security/distributed-coordinator.mjs';
import { FileAtomicDistributedStore, PostgresDistributedStoreContract } from '../src/security/distributed-store.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

test('C-1.1 Multi-process OS contention on shared budget & duplicate idempotency_key: 0 overrun, 0 duplicates', async () => {
  const dir = makeScratch('sc-c1-mp-');
  try {
    const storeDir = join(dir, 'store');
    const adapterPath = join(dir, 'adapter.json');
    const store = new FileAtomicDistributedStore({ stateDir: storeDir });
    const adapter = new FencedExternalAdapter({ statePath: adapterPath });
    const lease = store.acquireLease({
      tenantId: 'tenant-mp',
      resourceKey: 'credits',
      workerId: 'coordinator-init',
      ttlMs: 60_000,
    });
    assert.equal(lease.ok, true);
    adapter.observeFencingToken('tenant-mp', 'credits', lease.lease.fencing_token);

    // Budget limit = 50, each op costs 10 -> at most 5 distinct ops can succeed.
    // Spawn 6 OS processes:
    // - All 6 first race on the SAME idempotency_key 'shared-race-key' (only 1 must execute)
    // - Each then attempts 3 unique keys (18 total attempts across processes, budget allows only 4 more!)
    const storeUrl = pathToFileURL(join(ROOT, 'src', 'security', 'distributed-store.mjs')).href;
    const coordUrl = pathToFileURL(join(ROOT, 'src', 'security', 'distributed-coordinator.mjs')).href;
    const workerPath = join(dir, 'mp-worker.mjs');

    writeFileSync(
      workerPath,
      `import { FileAtomicDistributedStore } from ${JSON.stringify(storeUrl)};
import { DistributedTxCoordinator, FencedExternalAdapter } from ${JSON.stringify(coordUrl)};

const workerId = process.argv[2];
const token = Number(process.argv[3]);
const store = new FileAtomicDistributedStore({ stateDir: ${JSON.stringify(storeDir)} });
const adapter = new FencedExternalAdapter({ statePath: ${JSON.stringify(adapterPath)} });
const coord = new DistributedTxCoordinator({ store, adapter, workerId });

const results = [];
results.push(await coord.executeFenced({
  tenantId: 'tenant-mp',
  resourceKey: 'credits',
  idempotencyKey: 'shared-race-key',
  amount: 10,
  limit: 50,
  fencingToken: token,
}));
for (let i = 0; i < 3; i++) {
  results.push(await coord.executeFenced({
    tenantId: 'tenant-mp',
    resourceKey: 'credits',
    idempotencyKey: workerId + '-op-' + i,
    amount: 10,
    limit: 50,
    fencingToken: token,
  }));
}
process.stdout.write(JSON.stringify(results));
`,
      'utf8',
    );

    const procs = [];
    for (let w = 0; w < 6; w++) {
      procs.push(
        new Promise((res, rej) => {
          const ch = spawn(process.execPath, [workerPath, `worker-${w}`, String(lease.lease.fencing_token)], {
            stdio: ['ignore', 'pipe', 'pipe'],
            env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' },
          });
          let out = '';
          let err = '';
          ch.stdout.on('data', (d) => { out += d; });
          ch.stderr.on('data', (d) => { err += d; });
          ch.once('exit', (code) => {
            if (code !== 0) return rej(new Error(`worker-${w} exited ${code}: ${err}`));
            res(JSON.parse(out));
          });
        }),
      );
    }

    const allWorkerResults = (await Promise.all(procs)).flat();
    const committed = allWorkerResults.filter((r) => r.ok && r.status === 'COMMITTED');
    const sharedCommitted = committed.filter((r) => r.tx?.idempotency_key === 'shared-race-key');
    const dupRejected = allWorkerResults.filter((r) => !r.ok && r.code === 'DUPLICATE_IDEMPOTENCY_KEY');
    const budgetRejected = allWorkerResults.filter((r) => !r.ok && r.code === 'BUDGET_EXCEEDED');

    assert.equal(sharedCommitted.length, 1, 'shared idempotency_key must commit exactly once');
    assert.equal(dupRejected.length, 5, '5 competing workers must get DUPLICATE_IDEMPOTENCY_KEY');
    assert.equal(committed.length, 5, 'budget limit 50 with cost 10 allows exactly 5 total commits');
    assert.ok(budgetRejected.length >= 14, 'remaining ops must fail with BUDGET_EXCEEDED');

    const finalBudget = store.getBudget({ tenantId: 'tenant-mp', resourceKey: 'credits' });
    assert.equal(finalBudget.spent, 50, 'spent must equal exact limit (0 overrun)');
    assert.equal(finalBudget.reserved, 0, 'reserved must be 0');
    assert.equal(adapter.getExecutionCount('tenant-mp'), 5, 'external executions must equal 5 (0 duplicates)');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-1.2 Zombie worker with stale fencing_token is rejected at BOTH store and actuator boundaries', async () => {
  const dir = makeScratch('sc-c1-fence-');
  try {
    const store = new FileAtomicDistributedStore({ stateDir: join(dir, 'store') });
    const adapter = new FencedExternalAdapter({ statePath: join(dir, 'adapter.json') });
    const w1 = new DistributedTxCoordinator({ store, adapter, workerId: 'worker-old' });
    const w2 = new DistributedTxCoordinator({ store, adapter, workerId: 'worker-new' });

    const l1 = await w1.acquireLease({ tenantId: 'tenant-f', resourceKey: 'payouts', ttlMs: 50 });
    assert.equal(l1.ok, true);
    assert.equal(l1.lease.fencing_token, 1);

    await new Promise((r) => setTimeout(r, 70));

    const l2 = await w2.acquireLease({ tenantId: 'tenant-f', resourceKey: 'payouts', ttlMs: 5000 });
    assert.equal(l2.ok, true);
    assert.equal(l2.lease.fencing_token, 2);

    // Zombie w1 attempts store write with stale token 1 -> STALE_FENCING_TOKEN
    await assert.rejects(
      () => w1.executeFenced({
        tenantId: 'tenant-f',
        resourceKey: 'payouts',
        idempotencyKey: 'zombie-store-op',
        amount: 10,
        limit: 100,
        fencingToken: l1.lease.fencing_token,
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );

    // Zombie w1 bypasses store and hits actuator directly with stale token 1 -> STALE_FENCING_TOKEN
    await assert.rejects(
      () => adapter.execute({
        tenantId: 'tenant-f',
        resourceKey: 'payouts',
        idempotencyKey: 'zombie-direct-op',
        fencingToken: l1.lease.fencing_token,
        amount: 10,
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );

    // Legitimate w2 with token 2 succeeds
    const okRes = await w2.executeFenced({
      tenantId: 'tenant-f',
      resourceKey: 'payouts',
      idempotencyKey: 'legit-new-op',
      amount: 10,
      limit: 100,
      fencingToken: l2.lease.fencing_token,
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 'COMMITTED');
    assert.equal(adapter.getExecutionCount('tenant-f'), 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-1.3 PostgreSQL contract adapter emits SERIALIZABLE / FOR UPDATE / nextval SQL and enforces STALE_FENCING_TOKEN', async () => {
  const queries = [];
  let seq = 0;
  let currentToken = 0;
  const txSet = new Set();

  const mockDriver = {
    async query(sql, params) {
      queries.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
      if (sql.includes("nextval('broker_fencing_token_seq')")) {
        seq += 1;
        return { rows: [{ fencing_token: seq }] };
      }
      if (sql.startsWith('INSERT INTO leases')) {
        currentToken = params[3];
        return {
          rows: [{
            tenant_id: params[0],
            resource_key: params[1],
            worker_id: params[2],
            fencing_token: params[3],
            acquired_at_ms: params[4],
            expires_at_ms: params[5],
          }],
        };
      }
      if (sql.includes('SELECT fencing_token FROM leases')) {
        return { rows: [{ fencing_token: currentToken }] };
      }
      if (sql.startsWith('INSERT INTO transactions')) {
        const key = params[0] + ':' + params[2];
        if (txSet.has(key)) return { rows: [] };
        txSet.add(key);
        return { rows: [{ tenant_id: params[0], idempotency_key: params[2], status: 'IN_FLIGHT' }] };
      }
      if (sql.includes('SELECT limit_amount')) {
        return { rows: [{ limit_amount: 100, reserved_amount: 0, spent_amount: 0 }] };
      }
      if (sql.startsWith('UPDATE budget_accounts')) {
        return { rows: [{ limit_amount: 100, reserved_amount: params[2], spent_amount: 0 }] };
      }
      return { rows: [] };
    },
  };

  const pg = new PostgresDistributedStoreContract({ driver: mockDriver });
  const l1 = await pg.acquireLease({ tenantId: 'tenant-pg', resourceKey: 'api', workerId: 'w1', ttlMs: 1000 });
  assert.equal(l1.ok, true);
  assert.equal(l1.lease.fencing_token, 1);

  const l2 = await pg.acquireLease({ tenantId: 'tenant-pg', resourceKey: 'api', workerId: 'w2', ttlMs: 1000 });
  assert.equal(l2.lease.fencing_token, 2);

  // Stale token 1 must fail closed with STALE_FENCING_TOKEN and ROLLBACK
  await assert.rejects(
    () => pg.reserveBudgetAtomic({
      tenantId: 'tenant-pg',
      resourceKey: 'api',
      idempotencyKey: 'pg-k1',
      amount: 10,
      limit: 100,
      fencingToken: 1,
      workerId: 'w1',
    }),
    (err) => err?.code === 'STALE_FENCING_TOKEN',
  );

  // Valid token 2 succeeds
  const rsv = await pg.reserveBudgetAtomic({
    tenantId: 'tenant-pg',
    resourceKey: 'api',
    idempotencyKey: 'pg-k1',
    amount: 10,
    limit: 100,
    fencingToken: 2,
    workerId: 'w2',
  });
  assert.equal(rsv.ok, true);

  assert.ok(queries.some((q) => q.sql === 'BEGIN ISOLATION LEVEL SERIALIZABLE'));
  assert.ok(queries.some((q) => q.sql.includes('FOR UPDATE')));
  assert.ok(queries.some((q) => q.sql.includes('ON CONFLICT (tenant_id, idempotency_key) DO NOTHING')));
  assert.ok(queries.some((q) => q.sql === 'ROLLBACK'));
});

test('C-1.4 [H-C1-1] Deleting store-state.json while store-wal.jsonl remains fails closed', async () => {
  const { unlinkSync, existsSync, writeFileSync } = await import('node:fs');
  const dir = makeScratch('sc-c1-wal-');
  try {
    const storeDir = join(dir, 'store');
    const store = new FileAtomicDistributedStore({ stateDir: storeDir });
    const lease = store.acquireLease({ tenantId: 'tenant-wal', resourceKey: 'credits', workerId: 'w1', ttlMs: 60_000 });
    assert.equal(lease.ok, true);
    assert.equal(lease.lease.fencing_token, 1);
    const statePath = join(storeDir, 'store-state.json');
    const walPath = join(storeDir, 'store-wal.jsonl');
    assert.equal(existsSync(walPath), true);
    unlinkSync(statePath);
    assert.throws(
      () => store.acquireLease({ tenantId: 'tenant-wal', resourceKey: 'credits', workerId: 'w2', ttlMs: 60_000, forceTakeover: true }),
      (err) => err?.code === 'DISTRIBUTED_STATE_CORRUPTED',
    );
    // Empty WAL with missing state is also corruption, not a fresh store.
    writeFileSync(walPath, '', 'utf8');
    assert.throws(
      () => store.getBudget({ tenantId: 'tenant-wal', resourceKey: 'credits' }),
      (err) => err?.code === 'DISTRIBUTED_STATE_CORRUPTED',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('C-1.5 [M-C1-1] String fencing tokens and forged future tokens are rejected without poisoning highestSeen', async () => {
  const dir = makeScratch('sc-c1-forge-');
  try {
    const store = new FileAtomicDistributedStore({ stateDir: join(dir, 'store') });
    const adapter = new FencedExternalAdapter({ statePath: join(dir, 'adapter.json') });
    const coord = new DistributedTxCoordinator({ store, adapter, workerId: 'holder' });
    const lease = await coord.acquireLease({ tenantId: 'tenant-forge', resourceKey: 'credits', ttlMs: 60_000 });
    assert.equal(lease.lease.fencing_token, 1);

    await assert.rejects(
      () => coord.executeFenced({
        tenantId: 'tenant-forge',
        resourceKey: 'credits',
        idempotencyKey: 'string-token',
        amount: 1,
        limit: 100,
        fencingToken: '1',
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );
    assert.throws(
      () => store.reserveBudgetAtomic({
        tenantId: 'tenant-forge',
        resourceKey: 'credits',
        idempotencyKey: 'string-token-store',
        amount: 1,
        limit: 100,
        fencingToken: '1',
        workerId: 'holder',
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );

    assert.throws(
      () => store.reserveBudgetAtomic({
        tenantId: 'tenant-forge',
        resourceKey: 'credits',
        idempotencyKey: 'future-store',
        amount: 1,
        limit: 100,
        fencingToken: 999999,
        workerId: 'attacker',
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );

    await assert.rejects(
      () => adapter.execute({
        tenantId: 'tenant-forge',
        resourceKey: 'credits',
        idempotencyKey: 'future-adapter',
        fencingToken: 999999,
        amount: 1,
      }),
      (err) => err?.code === 'STALE_FENCING_TOKEN',
    );

    const legit = await coord.executeFenced({
      tenantId: 'tenant-forge',
      resourceKey: 'credits',
      idempotencyKey: 'legit-holder',
      amount: 1,
      limit: 100,
      fencingToken: 1,
    });
    assert.equal(legit.ok, true);
    assert.equal(legit.status, 'COMMITTED');
    assert.equal(adapter.getExecutionCount('tenant-forge'), 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
