// ORIMUSU Broker v0.9 Wave 6: Real OS Multi-Process Empirical Soak & Fault Injection Suite
// Exercises real OS child processes (child_process.spawn), lock contention, real SIGKILL
// recovery with real wall-clock metrics & zero-residue checks.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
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


const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const USAGE_MOD_URL = pathToFileURL(join(ROOT, 'src/mcp/gate-usage.mjs')).href;
const LOCK_MOD_URL = pathToFileURL(join(ROOT, 'src/security/process-lock.mjs')).href;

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
    if (name.endsWith('.lock') || name.startsWith('.tmp-') || name.startsWith('.bgt-tmp-')) {
      residue.push(name);
    }
  }
  return residue;
}

test('W6-SOAK-1: 6-worker OS multi-process continuous budget load (60 charges) -> 0 overrun, 0 residue', async () => {
  const scratch = makeScratchDir('v09-w6-soak1-');
  try {
    const stateDir = join(scratch.dir, 'mcp-gate');
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const workerPath = join(scratch.dir, 'soak-worker.mjs');
    writeFileSync(workerPath, `import { openUsage } from ${JSON.stringify(USAGE_MOD_URL)};
import { performance } from 'node:perf_hooks';
const u = openUsage(process.argv[2], { principal: 'owner' }, process.argv[3]);
const codes = [], latenciesMs = [];
for (let i = 0; i < 10; i++) {
  const t0 = performance.now();
  const r = u.budget.checkAndRecord({ principal: u.principal, scope: 'stripe/refund', amount: 100, maxCumulative: 4000 });
  latenciesMs.push(performance.now() - t0); codes.push(r.blocked ? r.code : 'OK');
}
process.stdout.write(JSON.stringify({ codes, latenciesMs }));`, 'utf8');
    const WORKERS = 6;
    const tStart = performance.now();
    const rawResults = await Promise.all(Array.from({ length: WORKERS }, () => spawnNodeJson(workerPath, [scratch.dir, stateDir])));
    const wallMs = Number((performance.now() - tStart).toFixed(2));
    const codes = [], lat = [];
    for (const r of rawResults) { assert.equal(r.code, 0, r.stderr); const d = JSON.parse(r.stdout); codes.push(...d.codes); lat.push(...d.latenciesMs); }
    lat.sort((x, y) => x - y);
    assert.equal(codes.filter((c) => c === 'OK').length, 40);
    assert.equal(codes.filter((c) => c === 'BUDGET_CUMULATIVE_EXCEEDED').length, 20);
    const rows = Object.values(JSON.parse(readFileSync(join(stateDir, 'cumulative-budget.json'), 'utf8')).buckets).flat();
    assert.equal(rows.reduce((s, r) => s + r.amount, 0), 4000);
    assert.deepEqual(findResidueFiles(stateDir), []);
    console.log('W6-SOAK-1-METRICS', JSON.stringify({ workers: WORKERS, totalOps: codes.length, wallMs, p50Ms: percentile(lat, 50), p95Ms: percentile(lat, 95), maxMs: percentile(lat, 100) }));
  } finally {
    scratch.cleanup();
  }
});

test('W6-SOAK-2: Real SIGKILL while holding a process lock -> automatic stale lock reclaim & measured recovery time', async () => {
  const scratch = makeScratchDir('v09-w6-sigkill-');
  try {
    const storeDir = join(scratch.dir, 'lock-dir');
    mkdirSync(storeDir, { recursive: true, mode: 0o700 });
    const lockPath = join(storeDir, 'soak.lock');

    // Holder process acquires the lock and blocks until killed by SIGKILL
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

    // Contender process reclaims the stale lock
    const contenderPath = join(scratch.dir, 'lock-contender.mjs');
    writeFileSync(
      contenderPath,
      [
        "import { performance } from 'node:perf_hooks';",
        "import { withProcessLock } from " + JSON.stringify(LOCK_MOD_URL) + ";",
        "const t0 = performance.now();",
        "withProcessLock(process.argv[2], () => {}, { timeoutMs: 5000 });",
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

    // Contender reclaims stale lock
    const contenderRes = await spawnNodeJson(contenderPath, [lockPath]);
    const totalRecoveryMs = Number((performance.now() - tKill).toFixed(2));
    assert.equal(contenderRes.code, 0, 'contender succeeded after SIGKILL: ' + contenderRes.stderr);
    const parsed = JSON.parse(contenderRes.stdout);
    assert.equal(parsed.ok, true);

    assert.deepEqual(findResidueFiles(storeDir), [], 'zero lock/tmp residue after stale lock reclaim');
    console.log('W6-SOAK-2-METRICS', JSON.stringify({ sigkillRecoveryMs: totalRecoveryMs, contenderOpMs: parsed.elapsedMs }));
  } finally {
    scratch.cleanup();
  }
});
