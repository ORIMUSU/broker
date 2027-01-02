// Real OS multi-process contention, SIGKILL and torn-state tests on the stores the MCP gate and HTTP surface share.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { withProcessLock } from '../src/security/process-lock.mjs';
import { gatePaths } from '../src/mcp/generic-gate.mjs';
import { openUsage } from '../src/mcp/gate-usage.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const LOCK_MOD_URL = pathToFileURL(join(ROOT, 'src/security/process-lock.mjs')).href;
const USAGE_URL = pathToFileURL(join(ROOT, 'src/mcp/gate-usage.mjs')).href;
const GATE_URL = pathToFileURL(join(ROOT, 'src/mcp/generic-gate.mjs')).href;
const CFG = { principal: 'owner' };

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
function workspace(dir) { const P = gatePaths(dir); mkdirSync(P.g, { recursive: true, mode: 0o700 }); return P; }
const charge = (u, amount, maxCumulative) => u.budget.checkAndRecord({ principal: u.principal, scope: 'pay/refund', field: 'amount', amount, maxCumulative });

test('W1-1: 8 OS processes spending one shared workspace budget -> no overrun, no lost update', async () => {
  const dir = makeScratch('v09-w1-budget-');
  try {
    const P = workspace(dir);
    const worker = join(dir, 'worker.mjs');
    writeFileSync(worker, `import { openUsage } from ${JSON.stringify(USAGE_URL)};
const [dir, gate] = process.argv.slice(2);
const u = openUsage(dir, { principal: 'owner' }, gate);
process.stdout.write(JSON.stringify(u.budget.checkAndRecord({ principal: u.principal, scope: 'pay/refund', field: 'amount', amount: 100, maxCumulative: 500 })));`);
    const res = await Promise.all(Array.from({ length: 8 }, () => spawnNodeJson(worker, [dir, P.g])));
    for (const r of res) assert.equal(r.code, 0, r.stderr);
    const out = res.map((r) => JSON.parse(r.stdout));
    assert.equal(out.filter((r) => !r.blocked).length, 5);
    assert.deepEqual(out.filter((r) => r.blocked).map((r) => r.code), Array(3).fill('BUDGET_CUMULATIVE_EXCEEDED'));
    const rows = Object.values(JSON.parse(readFileSync(join(P.g, 'cumulative-budget.json'), 'utf8')).buckets).flat();
    assert.equal(rows.reduce((a, r) => a + r.amount, 0), 500);
    assert.deepEqual(readdirSync(P.g).filter((n) => n.endsWith('.lock') || n.startsWith('.bgt-tmp-')), []);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('W1-2: 8 OS processes claiming one idempotency key -> exactly one takes it', async () => {
  const dir = makeScratch('v09-w1-idem-');
  try {
    workspace(dir);
    const worker = join(dir, 'worker.mjs');
    writeFileSync(worker, `import { gatePaths, claimIdempotency } from ${JSON.stringify(GATE_URL)};
const r = claimIdempotency(gatePaths(process.argv[2]), 'ab'.repeat(32), 'pay', 'refund', 'cd'.repeat(32), 'test');
process.stdout.write(JSON.stringify(r === null ? 'TAKEN' : r.code));`);
    const res = await Promise.all(Array.from({ length: 8 }, () => spawnNodeJson(worker, [dir])));
    for (const r of res) assert.equal(r.code, 0, r.stderr);
    const out = res.map((r) => JSON.parse(r.stdout));
    assert.equal(out.filter((c) => c === 'TAKEN').length, 1);
    assert.deepEqual(out.filter((c) => c !== 'TAKEN'), Array(7).fill('IDEMPOTENCY_KEY_USED'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('W1-3: Real SIGKILL while holding lock -> stale lock auto-reclaimed; live lock NEVER stolen', async () => {
  const dir = makeScratch('v09-w1-lock-');
  try {
    const storeDir = join(dir, 'lock-dir');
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
    assert.equal(withProcessLock(lockPath, () => 'reclaimed', { timeoutMs: 3000 }), 'reclaimed', 'dead-PID stale lock is reclaimed');
    const recoveryMs = Date.now() - t0;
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

    assert.throws(
      () => withProcessLock(lockPath, () => 'stolen', { timeoutMs: 120, corruptGraceMs: 50 }),
      (err) => err && err.code === 'PROCESS_LOCK_TIMEOUT',
      'live process lock must never be stolen'
    );

    const liveExit = await new Promise((res) => liveChild.on('exit', (code, signal) => res({ code, signal })));
    assert.equal(liveExit.code, 0, 'live holder finished cleanly without its lock being stolen');

    // After live holder released lock, normal acquisition succeeds
    assert.equal(withProcessLock(lockPath, () => 'after', { timeoutMs: 1000 }), 'after');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});


test('W1-5: a truncated shared budget state fails closed', () => {
  const dir = makeScratch('v09-w1-torn-');
  try {
    const P = workspace(dir);
    assert.equal(charge(openUsage(dir, CFG, P.g), 50, 500).blocked, false);
    writeFileSync(join(P.g, 'cumulative-budget.json'), '{"v":1,"buckets":{');
    assert.equal(charge(openUsage(dir, CFG, P.g), 50, 500).code, 'BUDGET_STATE_UNREADABLE');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
