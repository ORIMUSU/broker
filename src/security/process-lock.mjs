// ORIMUSU Broker v0.9 Wave 1: Cross-Process Mutual Exclusion & Atomic Durability Primitives
// Guarantees:
// - POSIX O_CREAT|O_EXCL exclusive lockfile with fsync + unique owner token
// - Reaper-serialized stale-lock recovery (NEVER steals a lock held by a live PID)
// - Owner-verified unlock (never unlinks another process's lock)
// - Atomic write with file fsync + best-effort parent directory fsync
// - Dead-PID temp file debris cleanup
// Zero external dependencies (Node.js built-ins only).
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
  constants as FS,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const SLEEP_SAB = new SharedArrayBuffer(4);
const SLEEP_IA = new Int32Array(SLEEP_SAB);

export function sleepSyncMs(ms) {
  const wait = Math.max(1, Math.floor(Number(ms) || 1));
  Atomics.wait(SLEEP_IA, 0, 0, wait);
}

export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

export function fsyncDirBestEffort(dirPath) {
  let fd;
  try {
    fd = openSync(dirPath, FS.O_RDONLY);
    fsyncSync(fd);
  } catch {
    // Best-effort: some filesystems/platforms disallow fsync on directory fds.
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

// mkdir -p at 0700. The Broker runs under umask 0177, so a directory made here that lacks an owner bit gets 0700.
export function mkdirPrivateTree(dir) {
  const missing = [];
  for (let p = resolve(dir); ; p = dirname(p)) {
    try { statSync(p); break; } catch (err) { if (err?.code !== 'ENOENT') { mkdirSync(dir, { recursive: true, mode: 0o700 }); return; } }
    missing.push(p);
    if (dirname(p) === p) break;
  }
  for (const p of missing.reverse()) {
    try { mkdirSync(p, { mode: 0o700 }); } catch (err) { if (err?.code !== 'EEXIST') throw err; continue; }
    const st = lstatSync(p);
    if (st.isDirectory() && (st.mode & 0o700) !== 0o700) chmodSync(p, 0o700);
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
}

export function atomicWriteFsync(filePath, content, { mode = 0o600, tmpPrefix = '.tmp-' } = {}) {
  const dir = dirname(filePath);
  mkdirPrivateTree(dir);
  const tmp = join(dir, tmpPrefix + process.pid + '-' + randomBytes(6).toString('hex'));
  const fd = openSync(tmp, 'w', mode);
  try {
    writeSync(fd, content, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(tmp, mode);
  renameSync(tmp, filePath);
  fsyncDirBestEffort(dir);
}

/**
 * Remove orphaned temp files matching "<prefix><pid>..." whose owning PID is no longer alive.
 */
export function cleanupDeadTmpFiles(dirPath, prefixes) {
  const list = Array.isArray(prefixes) ? prefixes : [prefixes];
  let cleaned = 0;
  let entries;
  try {
    entries = readdirSync(dirPath);
  } catch {
    return 0;
  }
  for (const name of entries) {
    for (const prefix of list) {
      if (!name.startsWith(prefix)) continue;
      const rest = name.slice(prefix.length);
      const m = /^(\d+)[.-]/.exec(rest);
      if (!m) continue;
      const pid = Number(m[1]);
      if (pid > 0 && pid !== process.pid && !isPidAlive(pid)) {
        try {
          unlinkSync(join(dirPath, name));
          cleaned += 1;
        } catch {
          // Another process may have already removed it.
        }
      }
    }
  }
  return cleaned;
}

function readLockInfo(lockPath) {
  try {
    const raw = readFileSync(lockPath, 'utf8');
    if (!raw || !raw.trim()) {
      const st = statSync(lockPath);
      return { status: 'empty', mtimeMs: st.mtimeMs };
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') {
      const st = statSync(lockPath);
      return { status: 'corrupt', mtimeMs: st.mtimeMs };
    }
    return {
      status: 'valid',
      pid: Number(parsed.pid),
      token: typeof parsed.token === 'string' ? parsed.token : null,
      acquired_at_ms: Number(parsed.acquired_at_ms || 0),
    };
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { status: 'missing' };
    }
    try {
      const st = statSync(lockPath);
      return { status: 'corrupt', mtimeMs: st.mtimeMs };
    } catch {
      return { status: 'missing' };
    }
  }
}

function isLockInfoStale(info, corruptGraceMs) {
  if (info.status === 'missing') return false;
  if (info.status === 'valid') {
    // NEVER steal a lock held by a live process!
    if (Number.isInteger(info.pid) && info.pid > 0) {
      return !isPidAlive(info.pid);
    }
    return true;
  }
  // Empty or corrupt lock file: only reclaim after corruptGraceMs so we never race
  // a process that just executed O_CREAT|O_EXCL and has not finished writeSync yet.
  const age = Date.now() - Number(info.mtimeMs || 0);
  return age >= corruptGraceMs;
}

function writeLockFileExclusive(lockPath, token) {
  const fd = openSync(lockPath, 'wx', 0o600);
  try {
    const payload = JSON.stringify({
      pid: process.pid,
      token,
      acquired_at_ms: Date.now(),
    }) + '\n';
    writeSync(fd, payload, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function releaseLockIfOwned(lockPath, token) {
  const info = readLockInfo(lockPath);
  if (info.status === 'valid' && info.token === token) {
    try {
      unlinkSync(lockPath);
    } catch {
      // Ignore ENOENT.
    }
  }
}

/**
 * Serialize stale-lock reclamation through a dedicated reaper lock so two contenders
 * seeing the same dead PID can never cause contender C to unlink contender B's newly acquired live lock.
 */
function tryReapStaleLock(lockPath, { corruptGraceMs }) {
  const reapPath = lockPath + '.reap';
  const reapToken = randomBytes(12).toString('hex');
  try {
    writeLockFileExclusive(reapPath, reapToken);
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      // Only clear a dead/corrupt reaper lock; never disturb a live reaper.
      const rInfo = readLockInfo(reapPath);
      if (isLockInfoStale(rInfo, corruptGraceMs)) {
        try { unlinkSync(reapPath); } catch {}
      }
      return false;
    }
    return false;
  }

  try {
    const current = readLockInfo(lockPath);
    if (isLockInfoStale(current, corruptGraceMs)) {
      try {
        unlinkSync(lockPath);
        return true;
      } catch {
        return false;
      }
    }
    return false;
  } finally {
    releaseLockIfOwned(reapPath, reapToken);
  }
}

/**
 * Execute synchronous critical section fn() under an exclusive cross-process lock.
 */
export function withProcessLock(
  lockPath,
  fn,
  {
    timeoutMs = 15_000,
    corruptGraceMs = 250,
    retryMinMs = 2,
    retryMaxMs = 10,
    timeoutCode = 'PROCESS_LOCK_TIMEOUT',
  } = {}
) {
  mkdirPrivateTree(dirname(lockPath));
  const deadline = Date.now() + Math.max(50, Number(timeoutMs) || 15_000);
  const myToken = randomBytes(16).toString('hex');
  let acquired = false;
  let staleReclaimed = false;

  while (!acquired) {
    try {
      writeLockFileExclusive(lockPath, myToken);
      acquired = true;
    } catch (err) {
      if (!err || err.code !== 'EEXIST') {
        throw err;
      }
      const info = readLockInfo(lockPath);
      if (isLockInfoStale(info, corruptGraceMs)) {
        if (tryReapStaleLock(lockPath, { corruptGraceMs })) {
          staleReclaimed = true;
          continue;
        }
      }
      if (Date.now() >= deadline) {
        const timeoutErr = new Error('Timed out acquiring exclusive cross-process lock: ' + lockPath);
        timeoutErr.code = timeoutCode;
        throw timeoutErr;
      }
      const span = Math.max(1, retryMaxMs - retryMinMs + 1);
      const jitter = retryMinMs + ((process.pid + (Date.now() & 0xff)) % span);
      sleepSyncMs(jitter);
    }
  }

  try {
    return fn({ staleReclaimed, token: myToken });
  } finally {
    releaseLockIfOwned(lockPath, myToken);
  }
}

/** takes lockPath without waiting: a release function, or null when another live process holds it */
export function tryHoldProcessLock(lockPath) {
  const corruptGraceMs = 250;
  const token = randomBytes(16).toString('hex');
  for (let i = 0; i < 2; i++) {
    try { writeLockFileExclusive(lockPath, token); return () => releaseLockIfOwned(lockPath, token); } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
    const info = readLockInfo(lockPath);
    if (!(isLockInfoStale(info, corruptGraceMs) && tryReapStaleLock(lockPath, { corruptGraceMs }))) return null;
  }
  return null;
}

const asyncQueues = new Map();
/** withProcessLock for an asynchronous section. Waiters of this process queue in order; the directory of lockPath must exist. */
export async function withAsyncProcessLock(lockPath, fn, { timeoutMs = 60_000, timeoutCode = 'PROCESS_LOCK_TIMEOUT' } = {}) {
  const corruptGraceMs = 250;
  const deadline = Date.now() + timeoutMs;
  const before = asyncQueues.get(lockPath);
  let done;
  const mine = new Promise((r) => { done = r; });
  const tail = before ? before.then(() => mine) : mine;
  asyncQueues.set(lockPath, tail);
  const late = () => Object.assign(new Error(timeoutCode), { code: timeoutCode });
  try {
    if (before) await before;
    const token = randomBytes(16).toString('hex');
    for (;;) {
      try { writeLockFileExclusive(lockPath, token); break; } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
      const info = readLockInfo(lockPath);
      if (isLockInfoStale(info, corruptGraceMs) && tryReapStaleLock(lockPath, { corruptGraceMs })) continue;
      if (Date.now() >= deadline) throw late();
      await new Promise((r) => setTimeout(r, 5 + Math.floor(Math.random() * 15)));
    }
    try { return await fn(Boolean(before)); } finally { releaseLockIfOwned(lockPath, token); }
  } finally { done(); if (asyncQueues.get(lockPath) === tail) asyncQueues.delete(lockPath); }
}
