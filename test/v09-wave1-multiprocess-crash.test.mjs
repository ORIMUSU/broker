// ORIMUSU Broker v0.9 Wave 1: Real OS Multi-Process Contention, SIGKILL Crash & Torn-Write Durability Suite
// Verifies with real OS child_process.spawn + real SIGKILL + real disk fault injection:
// - W1-1: 8-process OS contention on shared TxCoordinator budget (0 overrun, 0 lost update, intact audit hash chain)
// - W1-2: 8-process OS contention on identical idempotency_key (0 duplicate external executions)
// - W1-3: Real SIGKILL while holding tx-state.lock / store.lock -> stale lock auto-reclaimed; live lock NEVER stolen
// - W1-4: Real SIGKILL mid-IN_FLIGHT (post-commit & pre-commit) + 4-process concurrent reconcileAll() convergence (0 leak)
// - W1-5: Torn/partial WAL tail audited recovery, dead-.tmp cleanup, and Fail-Closed on ledger/audit/mid-WAL corruption
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import { FileAtomicDistributedStore } from '../src/security/distributed-store.mjs';
import { withProcessLock } from '../src/security/process-lock.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TX_MOD_URL = pathToFileURL(join(ROOT, 'src/security/tx-coordinator.mjs')).href;
const LOCK_MOD_URL = pathToFileURL(join(ROOT, 'src/security/process-lock.mjs')).href;
const DS_MOD_URL = pathToFileURL(join(ROOT, 'src/security/distributed-store.mjs')).href;

function makeScratch(prefix) {
  const base =
    process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
      ? resolve(process.env.TMPDIR)
      : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

function spawnNodeJson(scriptPath, args = [], envExtra = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const ch = spawn(process.execPath, [scriptPath, ...args], {
      cwd: ROOT,
      env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1', ...envExtra },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    ch.stdout.on('data', (d) => { out += d.toString(); });
    ch.stderr.on('data', (d) => { err += d.toString(); });
    ch.on('error', rejectPromise);
    ch.on('exit', (code, signal) => {
      resolvePromise({ code, signal, stdout: out.trim(), stderr: err.trim() });
    });
  });
}

test('W1-1: 8-process OS contention on shared TxCoordinator budget -> 0 overrun, 0 lost update, intact hash chain', async () => {
  const dir = makeScratch('v09-w1-budget-');
  try {
    const stateDir = join(dir, 'tx-state');
    const adapterPath = join(dir, 'adapter.json');
    const kp = generateApproverKeyPair();
    const delegations = { 'agent-mp': { allowed_tools: ['stripe/refund'], max_single_cost: 500 } };

    // Initialize shared state directory once
    const initAdapter = new MockExternalAdapter({ statePath: adapterPath });
    new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations,
      adapter: initAdapter,
    });

    const workerPath = join(dir, 'worker-budget.mjs');
    const workerSrc = [
      "import { readFileSync } from 'node:fs';",
      "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
      "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
      "const adapter = new MockExternalAdapter({ statePath: cfg.adapterPath });",
      "const coord = new TxCoordinator({",
      "  stateDir: cfg.stateDir,",
      "  approverPublicKeyPem: cfg.publicKeyPem,",
      "  budgetLimit: 500,",
      "  delegations: cfg.delegations,",
      "  adapter,",
      "});",
      "const res = await coord.executeTransaction(cfg.tx);",
      "process.stdout.write(JSON.stringify(res));",
    ].join('\n');
    writeFileSync(workerPath, workerSrc, 'utf8');

    const WORKERS = 8;
    const cfgPaths = [];
    for (let i = 0; i < WORKERS; i++) {
      const idempotency_key = 'mp-budget-' + i;
      const txBase = {
        idempotency_key,
        server: 'stripe',
        tool: 'refund',
        target: 'ch_test_' + i,
        args: { amount: 100, seq: i },
        cost: 100,
        principal_id: 'agent-mp',
      };
      const approval = signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key,
        expires_at: Date.now() + 120_000,
        privateKeyPem: kp.privateKeyPem,
      });
      const cfgPath = join(dir, 'cfg-' + i + '.json');
      writeFileSync(
        cfgPath,
        JSON.stringify({
          stateDir,
          adapterPath,
          publicKeyPem: kp.publicKeyPem,
          delegations,
          tx: { ...txBase, approval },
        }),
        'utf8'
      );
      cfgPaths.push(cfgPath);
    }

    const rawResults = await Promise.all(cfgPaths.map((p) => spawnNodeJson(workerPath, [p])));
    const parsed = rawResults.map((r, idx) => {
      assert.equal(r.code, 0, 'worker ' + idx + ' exited cleanly: ' + r.stderr);
      return JSON.parse(r.stdout);
    });

    const committed = parsed.filter((r) => r.ok === true && r.state === 'COMMITTED');
    const denied = parsed.filter((r) => r.ok === false && r.code === 'BUDGET_INSUFFICIENT');

    assert.equal(committed.length, 5, 'exactly 5 of 8 concurrent OS processes fit within budget 500');
    assert.equal(denied.length, 3, 'remaining 3 OS processes deterministically denied with BUDGET_INSUFFICIENT');

    const verifyCoord = new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations,
      adapter: initAdapter,
    });
    const budget = verifyCoord.getBudgetSnapshot();
    assert.equal(budget.committed, 500);
    assert.equal(budget.reserved, 0);
    assert.equal(budget.available, 0);

    const stats = initAdapter.getStats();
    assert.equal(stats.committedCount, 5);
    assert.equal(stats.executeCalls, 5);

    const audit = verifyCoord.verifyAuditChain();
    assert.equal(audit.ok, true, 'hash-chained audit log intact under 8-process concurrent writes: ' + audit.reason);
    assert.ok(audit.count >= 20, 'audit log recorded all 8 proposals/reserves/commits/denials');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W1-2: 8-process OS contention on identical idempotency_key -> exact 1 execution, 0 duplicates', async () => {
  const dir = makeScratch('v09-w1-dup-');
  try {
    const stateDir = join(dir, 'tx-state');
    const adapterPath = join(dir, 'adapter.json');
    const kp = generateApproverKeyPair();
    const delegations = { 'agent-dup': { allowed_tools: ['github/issue'], max_single_cost: 500 } };

    const initAdapter = new MockExternalAdapter({ statePath: adapterPath });
    new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 2000,
      delegations,
      adapter: initAdapter,
    });

    const workerPath = join(dir, 'worker-dup.mjs');
    const workerSrc = [
      "import { readFileSync } from 'node:fs';",
      "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
      "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
      "const adapter = new MockExternalAdapter({ statePath: cfg.adapterPath });",
      "const coord = new TxCoordinator({",
      "  stateDir: cfg.stateDir,",
      "  approverPublicKeyPem: cfg.publicKeyPem,",
      "  budgetLimit: 2000,",
      "  delegations: cfg.delegations,",
      "  adapter,",
      "});",
      "const res = await coord.executeTransaction(cfg.tx);",
      "process.stdout.write(JSON.stringify(res));",
    ].join('\n');
    writeFileSync(workerPath, workerSrc, 'utf8');

    const SAME_KEY = 'mp-identical-key-001';
    const WORKERS = 8;
    const cfgPaths = [];
    for (let i = 0; i < WORKERS; i++) {
      const txBase = {
        idempotency_key: SAME_KEY,
        server: 'github',
        tool: 'issue',
        target: 'org/repo',
        args: { title: 'idem test' },
        cost: 100,
        principal_id: 'agent-dup',
      };
      // Give each worker its own valid approval nonce so rejection MUST happen on idempotency_key, not nonce
      const approval = signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key: SAME_KEY,
        expires_at: Date.now() + 120_000,
        privateKeyPem: kp.privateKeyPem,
      });
      const cfgPath = join(dir, 'cfg-dup-' + i + '.json');
      writeFileSync(
        cfgPath,
        JSON.stringify({
          stateDir,
          adapterPath,
          publicKeyPem: kp.publicKeyPem,
          delegations,
          tx: { ...txBase, approval },
        }),
        'utf8'
      );
      cfgPaths.push(cfgPath);
    }

    const rawResults = await Promise.all(cfgPaths.map((p) => spawnNodeJson(workerPath, [p])));
    const parsed = rawResults.map((r, idx) => {
      assert.equal(r.code, 0, 'dup worker ' + idx + ' exited cleanly: ' + r.stderr);
      return JSON.parse(r.stdout);
    });

    const winners = parsed.filter((r) => r.ok === true && r.state === 'COMMITTED');
    const losers = parsed.filter(
      (r) => r.ok === false && (r.code === 'DUPLICATE_IDEMPOTENCY_KEY' || r.code === 'TX_IN_FLIGHT_UNKNOWN')
    );

    assert.equal(winners.length, 1, 'exactly 1 of 8 concurrent OS processes executes the key');
    assert.equal(losers.length, 7, 'all 7 other OS processes deterministically rejected');

    const stats = initAdapter.getStats();
    assert.equal(stats.executeCalls, 1, 'external adapter invoked exactly once');
    assert.equal(stats.committed[SAME_KEY].executions, 1, '0 duplicate external side effects');

    const verifyCoord = new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 2000,
      delegations,
      adapter: initAdapter,
    });
    const budget = verifyCoord.getBudgetSnapshot();
    assert.equal(budget.committed, 100);
    assert.equal(budget.reserved, 0);
    assert.equal(verifyCoord.verifyAuditChain().ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W1-3: Real SIGKILL while holding lock -> stale lock auto-reclaimed; live lock NEVER stolen', async () => {
  const dir = makeScratch('v09-w1-lock-');
  try {
    const storeDir = join(dir, 'dist-store');
    mkdirSync(storeDir, { recursive: true, mode: 0o700 });
    const lockPath = join(storeDir, 'store.lock');

    // Part A: Child acquires store.lock, then parent sends real SIGKILL -> stale lock auto-reclaimed
    const holderScript = join(dir, 'hold-lock.mjs');
    writeFileSync(
      holderScript,
      [
        "import { withProcessLock, sleepSyncMs } from " + JSON.stringify(LOCK_MOD_URL) + ";",
        "const lockPath = process.argv[2];",
        "const holdMs = Number(process.argv[3] || 5000);",
        "withProcessLock(lockPath, () => {",
        "  process.stdout.write('LOCKED\\n');",
        "  sleepSyncMs(holdMs);",
        "});",
      ].join('\n'),
      'utf8'
    );

    const killedChild = spawn(process.execPath, [holderScript, lockPath, '10000'], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    await new Promise((res, rej) => {
      let buf = '';
      killedChild.stdout.on('data', (d) => {
        buf += d.toString();
        if (buf.includes('LOCKED')) res();
      });
      killedChild.on('error', rej);
      killedChild.on('exit', (c) => rej(new Error('holder exited early: ' + c)));
    });
    assert.equal(existsSync(lockPath), true, 'lock file exists while child holds it');
    killedChild.kill('SIGKILL');
    const killExit = await new Promise((res) => killedChild.on('exit', (code, signal) => res({ code, signal })));
    assert.equal(killExit.signal, 'SIGKILL');
    assert.equal(existsSync(lockPath), true, 'orphaned stale lock remains on disk immediately after SIGKILL');

    const t0 = Date.now();
    const store = new FileAtomicDistributedStore({ stateDir: storeDir, lockTimeoutMs: 3000 });
    const leaseRes = store.acquireLease({
      tenantId: 'tenant-recover',
      resourceKey: 'credits',
      workerId: 'survivor-1',
      ttlMs: 30_000,
    });
    const recoveryMs = Date.now() - t0;
    assert.equal(leaseRes.ok, true, 'store automatically reclaimed dead-PID stale lock');
    assert.ok(store.getRecoveryDiagnostics().stale_locks_reclaimed >= 1);
    assert.ok(recoveryMs < 2000, 'stale lock recovery completed quickly (' + recoveryMs + 'ms)');

    // Part B: Live process holds lock -> another process with short timeout MUST NOT steal it
    const liveChild = spawn(process.execPath, [holderScript, lockPath, '450'], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    await new Promise((res, rej) => {
      let buf = '';
      liveChild.stdout.on('data', (d) => {
        buf += d.toString();
        if (buf.includes('LOCKED')) res();
      });
      liveChild.on('error', rej);
    });

    const contender = new FileAtomicDistributedStore({
      stateDir: storeDir,
      lockTimeoutMs: 120,
      staleLockMs: 50, // Even with tiny staleLockMs, live PID lock MUST NEVER be stolen!
    });
    assert.throws(
      () => contender.acquireLease({
        tenantId: 'tenant-recover',
        resourceKey: 'credits',
        workerId: 'thief-1',
        ttlMs: 30_000,
        forceTakeover: true,
      }),
      (err) => err && err.code === 'STORE_LOCK_TIMEOUT',
      'live process lock must never be stolen regardless of staleLockMs'
    );

    const liveExit = await new Promise((res) => liveChild.on('exit', (code, signal) => res({ code, signal })));
    assert.equal(liveExit.code, 0, 'live holder finished cleanly without its lock being stolen');

    // After live holder released lock, normal acquisition succeeds
    const afterRes = store.acquireLease({
      tenantId: 'tenant-recover',
      resourceKey: 'credits',
      workerId: 'survivor-2',
      ttlMs: 30_000,
      forceTakeover: true,
    });
    assert.equal(afterRes.ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W1-4: Real SIGKILL mid-IN_FLIGHT (post-commit & pre-commit) + 4-process concurrent reconcileAll() -> 0 leak', async () => {
  const dir = makeScratch('v09-w1-sigkill-');
  try {
    const stateDir = join(dir, 'tx-state');
    const adapterPath = join(dir, 'adapter.json');
    const kp = generateApproverKeyPair();
    const delegations = { 'agent-crash': { allowed_tools: ['stripe/refund'], max_single_cost: 500 } };

    const initAdapter = new MockExternalAdapter({ statePath: adapterPath });
    new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 1000,
      delegations,
      adapter: initAdapter,
    });

    // Crash Worker 1: SIGKILL AFTER external commit, BEFORE local commit
    const crashPostScript = join(dir, 'crash-post.mjs');
    writeFileSync(
      crashPostScript,
      [
        "import { readFileSync } from 'node:fs';",
        "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
        "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
        "const adapter = new MockExternalAdapter({ statePath: cfg.adapterPath });",
        "const coord = new TxCoordinator({ stateDir: cfg.stateDir, approverPublicKeyPem: cfg.publicKeyPem, budgetLimit: 1000, delegations: cfg.delegations, adapter });",
        "await coord.executeTransaction({ ...cfg.tx, simulateCrashBeforeResponse: () => process.kill(process.pid, 'SIGKILL') });",
      ].join('\n'),
      'utf8'
    );

    // Crash Worker 2: SIGKILL BEFORE external commit (while IN_FLIGHT on disk)
    const crashPreScript = join(dir, 'crash-pre.mjs');
    writeFileSync(
      crashPreScript,
      [
        "import { readFileSync } from 'node:fs';",
        "import { TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
        "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
        "const killingAdapter = {",
        "  async execute() { process.kill(process.pid, 'SIGKILL'); },",
        "  async readBack() { throw new Error('unused'); },",
        "};",
        "const coord = new TxCoordinator({ stateDir: cfg.stateDir, approverPublicKeyPem: cfg.publicKeyPem, budgetLimit: 1000, delegations: cfg.delegations, adapter: killingAdapter });",
        "await coord.executeTransaction(cfg.tx);",
      ].join('\n'),
      'utf8'
    );

    const makeTx = (key, cost) => {
      const base = {
        idempotency_key: key,
        server: 'stripe',
        tool: 'refund',
        target: 'ch_' + key,
        args: { amount: cost },
        cost,
        principal_id: 'agent-crash',
      };
      return {
        ...base,
        approval: signTxApproval({
          proposal_digest: computeProposalDigest(base),
          idempotency_key: key,
          expires_at: Date.now() + 120_000,
          privateKeyPem: kp.privateKeyPem,
        }),
      };
    };

    const cfgPost = join(dir, 'cfg-post.json');
    const cfgPre = join(dir, 'cfg-pre.json');
    writeFileSync(cfgPost, JSON.stringify({ stateDir, adapterPath, publicKeyPem: kp.publicKeyPem, delegations, tx: makeTx('tx-sigkill-post', 250) }));
    writeFileSync(cfgPre, JSON.stringify({ stateDir, adapterPath, publicKeyPem: kp.publicKeyPem, delegations, tx: makeTx('tx-sigkill-pre', 300) }));

    const [rPost, rPre] = await Promise.all([
      spawnNodeJson(crashPostScript, [cfgPost]),
      spawnNodeJson(crashPreScript, [cfgPre]),
    ]);
    assert.equal(rPost.signal, 'SIGKILL');
    assert.equal(rPre.signal, 'SIGKILL');

    // Now spawn 4 concurrent OS reconciler processes against the same stateDir!
    const reconScript = join(dir, 'reconciler.mjs');
    writeFileSync(
      reconScript,
      [
        "import { readFileSync } from 'node:fs';",
        "import { MockExternalAdapter, TxCoordinator } from " + JSON.stringify(TX_MOD_URL) + ";",
        "const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));",
        "const adapter = new MockExternalAdapter({ statePath: cfg.adapterPath });",
        "const coord = new TxCoordinator({ stateDir: cfg.stateDir, approverPublicKeyPem: cfg.publicKeyPem, budgetLimit: 1000, delegations: cfg.delegations, adapter });",
        "const out = await Promise.all([coord.reconcile('tx-sigkill-post'), coord.reconcile('tx-sigkill-pre')]);",
        "process.stdout.write(JSON.stringify(out));",
      ].join('\n'),
      'utf8'
    );
    const cfgRec = join(dir, 'cfg-rec.json');
    writeFileSync(cfgRec, JSON.stringify({ stateDir, adapterPath, publicKeyPem: kp.publicKeyPem, delegations }));

    const reconRuns = await Promise.all([
      spawnNodeJson(reconScript, [cfgRec]),
      spawnNodeJson(reconScript, [cfgRec]),
      spawnNodeJson(reconScript, [cfgRec]),
      spawnNodeJson(reconScript, [cfgRec]),
    ]);
    const allPost = [];
    const allPre = [];
    for (const run of reconRuns) {
      assert.equal(run.code, 0, 'reconciler exited cleanly: ' + run.stderr);
      const [pRes, preRes] = JSON.parse(run.stdout);
      allPost.push(pRes);
      allPre.push(preRes);
    }

    assert.equal(allPost.filter((r) => r.reconciled === true).length, 1, 'tx-sigkill-post reconciled exactly once across 4 OS processes');
    assert.equal(allPost.every((r) => r.ok === true && r.state === 'COMMITTED'), true);
    assert.equal(allPre.filter((r) => r.reconciled === true).length, 1, 'tx-sigkill-pre reconciled exactly once across 4 OS processes');
    assert.equal(allPre.every((r) => r.ok === true && r.state === 'RELEASED'), true);

    const finalCoord = new TxCoordinator({
      stateDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 1000,
      delegations,
      adapter: initAdapter,
    });
    const budget = finalCoord.getBudgetSnapshot();
    assert.equal(budget.committed, 250, 'only externally committed tx charged');
    assert.equal(budget.reserved, 0, '0 leaked budget reservations after SIGKILL recovery');
    assert.equal(budget.available, 750);
    assert.equal(finalCoord.verifyAuditChain().ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W1-5: Torn WAL tail audited recovery, dead-.tmp cleanup, and Fail-Closed on ledger/audit/mid-WAL corruption', async () => {
  const dir = makeScratch('v09-w1-torn-');
  try {
    // Part A: FileAtomicDistributedStore torn trailing WAL line + dead .tmp debris -> audited recovery
    const storeDir = join(dir, 'store-torn');
    const store = new FileAtomicDistributedStore({ stateDir: storeDir });
    const lease = store.acquireLease({ tenantId: 't-torn', resourceKey: 'res', workerId: 'w1', ttlMs: 60_000 });
    assert.equal(lease.ok, true);
    const resv = store.reserveBudgetAtomic({
      tenantId: 't-torn',
      resourceKey: 'res',
      idempotencyKey: 'k1',
      amount: 100,
      limit: 500,
      fencingToken: lease.lease.fencing_token,
      workerId: 'w1',
    });
    assert.equal(resv.ok, true);

    // Inject torn trailing partial WAL line + orphaned dead-PID tmp file
    const walPath = join(storeDir, 'store-wal.jsonl');
    const deadTmp = join(storeDir, 'store-state.tmp.99999999.12345');
    appendFileSync(walPath, '{"ts_ms":999,"op":"RESERVE_BUDG', 'utf8');
    writeFileSync(deadTmp, '{"partial":', 'utf8');

    const recoveredStore = new FileAtomicDistributedStore({ stateDir: storeDir });
    const b = recoveredStore.getBudget({ tenantId: 't-torn', resourceKey: 'res' });
    assert.equal(b.reserved, 100);
    assert.equal(b.available, 400);
    assert.equal(recoveredStore.getRecoveryDiagnostics().torn_wal_tails_recovered, 1);
    assert.ok(recoveredStore.getRecoveryDiagnostics().dead_tmp_files_cleaned >= 1);
    assert.equal(existsSync(deadTmp), false, 'dead-PID orphaned tmp file cleaned');

    const walLines = readFileSync(walPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const recEntry = walLines[walLines.length - 1];
    assert.equal(recEntry.op, 'WAL_TORN_TAIL_RECOVERED');
    assert.equal(recEntry.discarded_bytes, Buffer.byteLength('{"ts_ms":999,"op":"RESERVE_BUDG', 'utf8'));
    assert.match(recEntry.discarded_sha256, /^[0-9a-f]{64}$/);

    // Part B: Mid-WAL corruption -> MUST Fail-Closed (STORE_WAL_CORRUPTED), never hide
    const midLines = readFileSync(walPath, 'utf8').trim().split('\n');
    midLines[0] = '{corrupted_mid_line';
    writeFileSync(walPath, midLines.join('\n') + '\n', 'utf8');
    assert.throws(
      () => recoveredStore.getBudget({ tenantId: 't-torn', resourceKey: 'res' }),
      (err) => err && err.code === 'STORE_WAL_CORRUPTED',
      'mid-WAL corruption must fail closed'
    );

    // Truncated store-state.json -> MUST Fail-Closed (STORE_STATE_CORRUPTED)
    writeFileSync(join(storeDir, 'store-state.json'), '{"state": { truncated', 'utf8');
    assert.throws(
      () => recoveredStore.getBudget({ tenantId: 't-torn', resourceKey: 'res' }),
      (err) => err && err.code === 'STORE_STATE_CORRUPTED',
      'truncated store-state.json must fail closed'
    );

    // Part C: TxCoordinator dead-.tmp cleanup + Fail-Closed on trailing partial audit line & truncated ledger
    const txDir = join(dir, 'tx-torn');
    const adapterPath = join(dir, 'tx-adapter.json');
    const kp = generateApproverKeyPair();
    const adapter = new MockExternalAdapter({ statePath: adapterPath });
    const coord = new TxCoordinator({
      stateDir: txDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { a1: { allowed_tools: ['*'], max_single_cost: 500 } },
      adapter,
    });
    const txBase = { idempotency_key: 'k-ok', server: 's', tool: 't', target: 'x', args: {}, cost: 50, principal_id: 'a1' };
    const okRes = await coord.executeTransaction({
      ...txBase,
      approval: signTxApproval({
        proposal_digest: computeProposalDigest(txBase),
        idempotency_key: 'k-ok',
        expires_at: Date.now() + 60_000,
        privateKeyPem: kp.privateKeyPem,
      }),
    });
    assert.equal(okRes.ok, true);

    // Orphaned dead-PID .tx-tmp file is cleaned safely without disturbing valid ledger
    const deadTxTmp = join(txDir, '.tx-tmp-99999999-abcdef');
    writeFileSync(deadTxTmp, '{truncated', 'utf8');
    const coord2 = new TxCoordinator({
      stateDir: txDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { a1: { allowed_tools: ['*'], max_single_cost: 500 } },
      adapter,
    });
    assert.equal(existsSync(deadTxTmp), false, 'dead .tx-tmp file cleaned on recovery');
    assert.ok(coord2.getRecoveryDiagnostics().dead_tmp_files_cleaned >= 1);
    assert.equal(coord2.getBudgetSnapshot().committed, 50);

    // Trailing partial line appended to tx-audit.jsonl -> Fail-Closed AUDIT_INTEGRITY_VIOLATION
    appendFileSync(join(txDir, 'tx-audit.jsonl'), '{"seq":99,"partial":', 'utf8');
    const coordAuditCorrupt = new TxCoordinator({
      stateDir: txDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { a1: { allowed_tools: ['*'], max_single_cost: 500 } },
      adapter,
    });
    assert.equal(coordAuditCorrupt.corrupted?.code, 'AUDIT_INTEGRITY_VIOLATION');

    // Truncated tx-ledger.json -> Fail-Closed TX_STATE_CORRUPTED
    writeFileSync(join(txDir, 'tx-ledger.json'), '{"v":1,"budget":{', 'utf8');
    const coordLedgerCorrupt = new TxCoordinator({
      stateDir: txDir,
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { a1: { allowed_tools: ['*'], max_single_cost: 500 } },
      adapter,
    });
    assert.equal(coordLedgerCorrupt.corrupted?.code, 'TX_STATE_CORRUPTED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
