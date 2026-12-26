// ORIMUSU Broker v0.9 Wave 5: Lock-Coordinated WAL Compaction & Signed Backup/Restore
// Provides:
//   1. compactDistributedStoreWal: exclusive process-lock WAL compaction verifying state SHA-256
//      and WAL integrity, preserving 100% of committed idempotency keys, in-flight/unknown txs,
//      and per-tenant budget totals.
//   2. createSignedBackup: point-in-time locked snapshot with symlink/path-escape rejection,
//      per-file SHA-256 manifest, and Ed25519 signature.
//   3. restoreSignedBackup: pre-write full manifest + signature + per-file SHA-256 verification
//      (1-byte tamper rejected with zero writes to targetDir), atomic fsync restore.
// Zero external dependencies (Node.js built-ins only).
import { createHash, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
} from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { atomicWriteFsync, withProcessLock } from './process-lock.mjs';

export const BACKUP_MANIFEST_SCHEMA = 'orimusu-broker-backup-v1';
export const BACKUP_SIGNATURE_DOMAIN = 'orimusu-broker-backup-manifest-v1';

function makeBackupError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function assertNoSymlinkPath(p, label) {
  const abs = resolve(p);
  const chain = [];
  let cur = abs;
  while (true) {
    chain.push(cur);
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  chain.reverse();

  let leafStat = null;
  for (let i = 0; i < chain.length; i++) {
    const segment = chain[i];
    try {
      const st = lstatSync(segment);
      if (st.isSymbolicLink()) {
        throw makeBackupError(
          'BACKUP_SYMLINK_REJECTED',
          `Symlink rejected at ${label} (ancestor/target: ${segment}): ${abs}`,
          { path: abs, symlink: segment },
        );
      }
      if (i === chain.length - 1) {
        leafStat = st;
      }
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }
  return leafStat;
}

function validateRelFileName(name) {
  if (
    typeof name !== 'string' ||
    name.length === 0 ||
    name === '.' ||
    name === '..' ||
    isAbsolute(name) ||
    name.includes('..') ||
    name.includes('/') ||
    name.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(name)
  ) {
    throw makeBackupError('BACKUP_PATH_ESCAPE', `Invalid relative backup filename: ${JSON.stringify(name)}`);
  }
}

function extractStoreInvariants(state) {
  const committed = [];
  const unknown = [];
  for (const [k, tx] of Object.entries(state.transactions || {})) {
    if (tx && tx.status === 'COMMITTED') committed.push(k);
    if (tx && (tx.status === 'UNKNOWN' || tx.status === 'RESERVED')) unknown.push(k);
  }
  const budgets = {};
  for (const [k, b] of Object.entries(state.budgets || {})) {
    budgets[k] = {
      spent: Number(b.spent || 0),
      reserved: Number(b.reserved || 0),
      limit: b.limit ?? null,
    };
  }
  return {
    committed: committed.sort(),
    unknown: unknown.sort(),
    budgets,
  };
}

/**
 * Atomically compact FileAtomicDistributedStore WAL under its exclusive process lock.
 */
export function compactDistributedStoreWal({ stateDir, lockTimeoutMs = 10_000 }) {
  if (!stateDir || typeof stateDir !== 'string') {
    throw makeBackupError('INVALID_CONFIG', 'stateDir is required');
  }
  const absDir = resolve(stateDir);
  assertNoSymlinkPath(absDir, 'stateDir');
  const lockPath = join(absDir, 'store.lock');
  const statePath = join(absDir, 'store-state.json');
  const walPath = join(absDir, 'store-wal.jsonl');

  return withProcessLock(
    lockPath,
    () => {
      if (!existsSync(statePath)) {
        throw makeBackupError('STORE_STATE_MISSING', `Store state file not found: ${statePath}`);
      }
      assertNoSymlinkPath(statePath, 'store-state.json');
      let envelope;
      try {
        envelope = JSON.parse(readFileSync(statePath, 'utf8'));
      } catch (err) {
        throw makeBackupError('STORE_STATE_CORRUPTED', `Failed to parse store-state.json: ${err.message}`);
      }
      if (!envelope || typeof envelope.state !== 'object' || typeof envelope.state_sha256 !== 'string') {
        throw makeBackupError('STORE_STATE_CORRUPTED', 'store-state.json envelope is malformed');
      }
      const stateBody = envelope.state;
      const computedHash = sha256Hex(JSON.stringify(stateBody));
      if (envelope.state_sha256 !== computedHash) {
        throw makeBackupError('STORE_STATE_CORRUPTED', 'store-state.json SHA-256 verification failed');
      }

      // Verify WAL integrity before compaction
      let walEntryCount = 0;
      let recoveredTornTail = false;
      if (existsSync(walPath)) {
        assertNoSymlinkPath(walPath, 'store-wal.jsonl');
        const raw = readFileSync(walPath, 'utf8');
        if (raw.length > 0) {
          const endsWithNewline = raw.endsWith('\n');
          const parts = raw.split('\n');
          if (endsWithNewline) parts.pop();
          for (let i = 0; i < parts.length; i++) {
            const line = parts[i];
            const isLast = i === parts.length - 1;
            if (line.trim() === '') {
              if (!isLast) throw makeBackupError('STORE_WAL_CORRUPTED', `Blank WAL line at ${i + 1}`);
              continue;
            }
            try {
              JSON.parse(line);
              walEntryCount += 1;
            } catch {
              if (!isLast || endsWithNewline) {
                throw makeBackupError('STORE_WAL_CORRUPTED', `Corrupted WAL JSON at line ${i + 1}`);
              }
              recoveredTornTail = true;
            }
          }
        }
      }

      const beforeInv = extractStoreInvariants(stateBody);
      const nextEpoch = Number(envelope.compaction_epoch || 0) + 1;
      const newHash = sha256Hex(JSON.stringify(stateBody));
      const newEnvelope = {
        state: stateBody,
        state_sha256: newHash,
        compaction_epoch: nextEpoch,
        last_compacted_at_ms: Date.now(),
      };

      // Atomic state write + single checkpoint WAL replacement
      atomicWriteFsync(statePath, JSON.stringify(newEnvelope, null, 2) + '\n', { mode: 0o600 });
      const checkpointLine = JSON.stringify({
        ts_ms: Date.now(),
        pid: process.pid,
        op: 'wal_compacted',
        compacted_entries: walEntryCount,
        recovered_torn_tail: recoveredTornTail,
        compaction_epoch: nextEpoch,
        state_sha256: newHash,
      });
      atomicWriteFsync(walPath, checkpointLine + '\n', { mode: 0o600 });

      // Post-compaction invariant verification
      const reread = JSON.parse(readFileSync(statePath, 'utf8'));
      if (!reread || typeof reread.state !== 'object' || reread.state_sha256 !== sha256Hex(JSON.stringify(reread.state))) {
        throw makeBackupError('COMPACTION_INTEGRITY_FAILED', 'Post-compaction SHA-256 mismatch');
      }
      const afterInv = extractStoreInvariants(reread.state);
      if (canonicalJson(beforeInv) !== canonicalJson(afterInv)) {
        throw makeBackupError('COMPACTION_INTEGRITY_FAILED', 'Post-compaction invariants diverged from pre-compaction state');
      }

      return {
        ok: true,
        compacted_entries: walEntryCount,
        recovered_torn_tail: recoveredTornTail,
        compaction_epoch: nextEpoch,
        state_sha256: newHash,
        committed_count: afterInv.committed.length,
        unknown_count: afterInv.unknown.length,
        budgets: afterInv.budgets,
      };
    },
    { timeoutMs: lockTimeoutMs, timeoutCode: 'STORE_LOCK_TIMEOUT' },
  );
}

/**
 * Create an Ed25519-signed, SHA-256-manifested backup of a Broker state directory.
 */
export function createSignedBackup({
  stateDir,
  backupDir,
  privateKeyPem,
  keyId = 'backup_key_v1',
  lockTimeoutMs = 10_000,
}) {
  if (!stateDir || !backupDir || !privateKeyPem) {
    throw makeBackupError('INVALID_CONFIG', 'stateDir, backupDir, and privateKeyPem are required');
  }
  const absState = resolve(stateDir);
  const absBackup = resolve(backupDir);
  assertNoSymlinkPath(absState, 'stateDir');
  assertNoSymlinkPath(absBackup, 'backupDir');
  if (!existsSync(absState)) {
    throw makeBackupError('BACKUP_SOURCE_MISSING', `stateDir does not exist: ${absState}`);
  }

  const doSnapshot = () => {
    const realState = realpathSync(absState);
    mkdirSync(absBackup, { recursive: true, mode: 0o700 });
    const filesDir = join(absBackup, 'files');
    mkdirSync(filesDir, { recursive: true, mode: 0o700 });
    const realBackup = realpathSync(absBackup);

    const entries = readdirSync(absState).sort();
    const manifestFiles = [];

    for (const name of entries) {
      if (name.endsWith('.lock') || name.startsWith('.tmp-')) continue;
      validateRelFileName(name);
      const srcPath = join(absState, name);
      const st = assertNoSymlinkPath(srcPath, name);
      if (!st || !st.isFile()) continue;
      const realSrc = realpathSync(srcPath);
      if (realSrc !== join(realState, name)) {
        throw makeBackupError('BACKUP_PATH_ESCAPE', `Source file escaped stateDir: ${name}`);
      }

      const data = readFileSync(srcPath);
      const destPath = join(filesDir, name);
      atomicWriteFsync(destPath, data, { mode: 0o600 });
      const realDest = realpathSync(destPath);
      if (!realDest.startsWith(realBackup + '/')) {
        throw makeBackupError('BACKUP_PATH_ESCAPE', `Backup file escaped backupDir: ${name}`);
      }

      manifestFiles.push({
        path: name,
        bytes: data.length,
        sha256: sha256Hex(data),
      });
    }

    const body = {
      schema: BACKUP_MANIFEST_SCHEMA,
      domain: BACKUP_SIGNATURE_DOMAIN,
      created_at: new Date().toISOString(),
      key_id: String(keyId),
      file_count: manifestFiles.length,
      files: manifestFiles,
    };
    const manifestSha = sha256Hex(canonicalJson(body));
    const sigPayload = { ...body, manifest_sha256: manifestSha };
    const signature = cryptoSign(null, Buffer.from(canonicalJson(sigPayload), 'utf8'), privateKeyPem).toString('base64');
    const manifest = { ...sigPayload, signature };

    atomicWriteFsync(join(absBackup, 'backup-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { mode: 0o600 });
    return {
      ok: true,
      backup_dir: absBackup,
      file_count: manifestFiles.length,
      manifest_sha256: manifestSha,
    };
  };

  const lockPath = join(absState, 'store.lock');
  return withProcessLock(lockPath, doSnapshot, {
    timeoutMs: lockTimeoutMs,
    timeoutCode: 'STORE_LOCK_TIMEOUT',
  });
}

/**
 * Verify a signed backup and restore it cleanly into targetDir.
 * Rejects any 1-byte file/manifest tamper, bad signature, symlink, or path escape BEFORE writing to targetDir.
 */
export function restoreSignedBackup({
  backupDir,
  targetDir,
  publicKeyPem,
  requireSignature = true,
}) {
  if (!backupDir || !targetDir) {
    throw makeBackupError('INVALID_CONFIG', 'backupDir and targetDir are required');
  }
  const absBackup = resolve(backupDir);
  const absTarget = resolve(targetDir);
  assertNoSymlinkPath(absBackup, 'backupDir');
  assertNoSymlinkPath(absTarget, 'targetDir');

  const manifestPath = join(absBackup, 'backup-manifest.json');
  assertNoSymlinkPath(manifestPath, 'backup-manifest.json');
  if (!existsSync(manifestPath)) {
    throw makeBackupError('BACKUP_MANIFEST_MISSING', `Missing backup-manifest.json in ${absBackup}`);
  }

  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch (err) {
    throw makeBackupError('BACKUP_MANIFEST_TAMPERED', `Failed to parse backup-manifest.json: ${err.message}`);
  }

  if (manifest.schema !== BACKUP_MANIFEST_SCHEMA || manifest.domain !== BACKUP_SIGNATURE_DOMAIN) {
    throw makeBackupError('BACKUP_MANIFEST_TAMPERED', 'Unexpected backup manifest schema or domain');
  }

  const { signature, manifest_sha256: recordedSha, ...body } = manifest;
  const computedSha = sha256Hex(canonicalJson(body));
  if (!recordedSha || computedSha !== recordedSha) {
    throw makeBackupError('BACKUP_MANIFEST_TAMPERED', 'Backup manifest SHA-256 mismatch');
  }

  if (requireSignature) {
    if (!publicKeyPem || typeof signature !== 'string') {
      throw makeBackupError('BACKUP_SIGNATURE_INVALID', 'Missing publicKeyPem or manifest signature');
    }
    let sigOk = false;
    try {
      sigOk = cryptoVerify(
        null,
        Buffer.from(canonicalJson({ ...body, manifest_sha256: recordedSha }), 'utf8'),
        publicKeyPem,
        Buffer.from(signature, 'base64'),
      );
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      throw makeBackupError('BACKUP_SIGNATURE_INVALID', 'Backup manifest Ed25519 signature verification failed');
    }
  }

  // Phase 1: Verify EVERY file in memory BEFORE touching targetDir
  const realBackup = realpathSync(absBackup);
  const filesDir = join(absBackup, 'files');
  assertNoSymlinkPath(filesDir, 'files');
  const verifiedBuffers = [];

  for (const entry of manifest.files || []) {
    validateRelFileName(entry.path);
    const srcPath = join(filesDir, entry.path);
    const st = assertNoSymlinkPath(srcPath, entry.path);
    if (!st || !st.isFile()) {
      throw makeBackupError('BACKUP_FILE_MISSING', `Backup file missing: ${entry.path}`);
    }
    const realSrc = realpathSync(srcPath);
    if (!realSrc.startsWith(realBackup + '/')) {
      throw makeBackupError('BACKUP_PATH_ESCAPE', `Backup file escaped backupDir: ${entry.path}`);
    }
    const data = readFileSync(srcPath);
    if (data.length !== entry.bytes || sha256Hex(data) !== entry.sha256) {
      throw makeBackupError(
        'BACKUP_FILE_TAMPERED',
        `Backup file '${entry.path}' failed SHA-256 / length verification`,
        { file: entry.path },
      );
    }
    verifiedBuffers.push({ name: entry.path, data });
  }

  // Phase 2: All files verified -> atomically restore into targetDir
  mkdirSync(absTarget, { recursive: true, mode: 0o700 });
  const realTarget = realpathSync(absTarget);
  for (const { name, data } of verifiedBuffers) {
    const destPath = join(absTarget, name);
    assertNoSymlinkPath(destPath, name);
    atomicWriteFsync(destPath, data, { mode: 0o600 });
    const realDest = realpathSync(destPath);
    if (realDest !== join(realTarget, name)) {
      throw makeBackupError('BACKUP_PATH_ESCAPE', `Restored file escaped targetDir: ${name}`);
    }
  }

  // Phase 3: Verify restored store-state.json SHA-256 if present
  const restoredStatePath = join(absTarget, 'store-state.json');
  if (existsSync(restoredStatePath)) {
    const env = JSON.parse(readFileSync(restoredStatePath, 'utf8'));
    if (!env || typeof env.state !== 'object' || env.state_sha256 !== sha256Hex(JSON.stringify(env.state))) {
      throw makeBackupError('STORE_STATE_CORRUPTED', 'Restored store-state.json failed SHA-256 check');
    }
  }

  return {
    ok: true,
    restored_files: verifiedBuffers.map((f) => f.name),
    manifest_sha256: recordedSha,
    target_dir: absTarget,
  };
}
