// ORIMUSU Broker Stage C-1: Strongly Consistent Distributed Store & Fencing Tokens
// Provides:
// 1. DistributedStore interface
// 2. FileAtomicDistributedStore: zero-dependency local multi-process atomic store
//    using O_CREAT|O_EXCL lockfile, fsynced WAL, atomic rename, and SHA-256 state verification.
// 3. PostgresDistributedStoreContract: parameterized PostgreSQL SERIALIZABLE /
//    SELECT ... FOR UPDATE adapter matching docs/POSTGRESQL-SCHEMA.sql.
import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import {
  atomicWriteFsync,
  cleanupDeadTmpFiles,
  withProcessLock,
} from './process-lock.mjs';
import { validateTenantId } from './tenant-isolation.mjs';

function makeStoreError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function isStrictFencingToken(tok) {
  return typeof tok === 'number' && Number.isSafeInteger(tok) && tok > 0;
}

function scopedKey(tenantId, resourceKey) {
  return `${tenantId}::${resourceKey}`;
}

function txKey(tenantId, idempotencyKey) {
  return `${tenantId}::${idempotencyKey}`;
}

export class DistributedStore {
  acquireLease(_params) {
    throw new Error('Not implemented: acquireLease');
  }
  validateFencingToken(_params) {
    throw new Error('Not implemented: validateFencingToken');
  }
  reserveBudgetAtomic(_params) {
    throw new Error('Not implemented: reserveBudgetAtomic');
  }
  markUnknown(_params) {
    throw new Error('Not implemented: markUnknown');
  }
  reconcileCommit(_params) {
    throw new Error('Not implemented: reconcileCommit');
  }
  reconcileRelease(_params) {
    throw new Error('Not implemented: reconcileRelease');
  }
  getTransaction(_params) {
    throw new Error('Not implemented: getTransaction');
  }
  getBudget(_params) {
    throw new Error('Not implemented: getBudget');
  }
  listUnknown(_params) {
    throw new Error('Not implemented: listUnknown');
  }
}

/**
 * Zero-dependency multi-process strongly consistent local store.
 * Uses O_CREAT|O_EXCL atomic lockfile + stale-lock recovery + fsynced WAL +
 * SHA-256-sealed atomic state file replacement.
 */
export class FileAtomicDistributedStore extends DistributedStore {
  constructor({
    stateDir,
    lockTimeoutMs = 10_000,
    staleLockMs = 15_000,
  }) {
    super();
    if (!stateDir || typeof stateDir !== 'string') {
      throw makeStoreError('INVALID_CONFIG', 'stateDir is required');
    }
    this.stateDir = resolve(stateDir);
    this.lockTimeoutMs = lockTimeoutMs;
    this.staleLockMs = staleLockMs;
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    this.lockPath = join(this.stateDir, 'store.lock');
    this.statePath = join(this.stateDir, 'store-state.json');
    this.walPath = join(this.stateDir, 'store-wal.jsonl');
    this._recoveryDiagnostics = {
      stale_locks_reclaimed: 0,
      torn_wal_tails_recovered: 0,
      dead_tmp_files_cleaned: 0,
    };
  }

  getRecoveryDiagnostics() {
    return { ...this._recoveryDiagnostics };
  }

  _withExclusiveLock(fn) {
    return withProcessLock(
      this.lockPath,
      ({ staleReclaimed }) => {
        if (staleReclaimed) {
          this._recoveryDiagnostics.stale_locks_reclaimed += 1;
        }
        return fn();
      },
      {
        timeoutMs: this.lockTimeoutMs,
        corruptGraceMs: Math.min(250, Math.max(50, Math.floor(this.staleLockMs / 20))),
        timeoutCode: 'STORE_LOCK_TIMEOUT',
      },
    );
  }

  _verifyAndRecoverWalLocked() {
    if (!existsSync(this.walPath)) return;
    const raw = readFileSync(this.walPath, 'utf8');
    if (raw.length === 0) return;

    const endsWithNewline = raw.endsWith('\n');
    const parts = raw.split('\n');
    // If file ends with '\n', trailing split element is '' -> drop it.
    if (endsWithNewline) parts.pop();
    if (parts.length === 0) return;

    const validLines = [];
    for (let i = 0; i < parts.length; i++) {
      const line = parts[i];
      const isLast = i === parts.length - 1;
      if (line.trim() === '') {
        if (!isLast) {
          throw makeStoreError('STORE_WAL_CORRUPTED', `Blank/corrupted WAL line at index ${i + 1}`, { line_index: i + 1 });
        }
        continue;
      }
      try {
        JSON.parse(line);
        validLines.push(line);
      } catch {
        if (!isLast || endsWithNewline) {
          // Middle-of-WAL corruption OR newline-terminated trailing corruption is NEVER silently hidden -> Fail-Closed!
          throw makeStoreError(
            'STORE_WAL_CORRUPTED',
            !isLast
              ? `Corrupted WAL JSON at non-trailing line ${i + 1}`
              : `Corrupted newline-terminated trailing WAL JSON at line ${i + 1}`,
            { line_index: i + 1, ends_with_newline: endsWithNewline },
          );
        }
        // Trailing partial/torn line (e.g. SIGKILL mid-writeSync before state rename):
        // Recover cleanly while appending an explicit audited recovery record (never hide data loss).
        const discardedBytes = Buffer.byteLength(line, 'utf8');
        const discardedSha = sha256Hex(line);
        const recoveryEntry = JSON.stringify({
          ts_ms: Date.now(),
          pid: process.pid,
          op: 'WAL_TORN_TAIL_RECOVERED',
          discarded_bytes: discardedBytes,
          discarded_sha256: discardedSha,
        });
        const repaired = [...validLines, recoveryEntry].join('\n') + '\n';
        atomicWriteFsync(this.walPath, repaired, { mode: 0o600, tmpPrefix: '.wal-tmp-' });
        this._recoveryDiagnostics.torn_wal_tails_recovered += 1;
      }
    }
  }

  _loadStateLocked() {
    this._recoveryDiagnostics.dead_tmp_files_cleaned += cleanupDeadTmpFiles(this.stateDir, [
      'store-state.tmp.',
      '.wal-tmp-',
    ]);
    if (!existsSync(this.statePath)) {
      // [H-C1-1] A surviving WAL means this store was initialized. Missing state is corruption,
      // not a fresh empty store. Resetting fencing_seq to 0 would fail open.
      if (existsSync(this.walPath)) {
        throw makeStoreError(
          'DISTRIBUTED_STATE_CORRUPTED',
          'store-state.json is missing while store-wal.jsonl exists; refusing to reset fencing state',
        );
      }
      return {
        schema_version: 1,
        fencing_seq: 0,
        leases: Object.create(null),
        budgets: Object.create(null),
        transactions: Object.create(null),
      };
    }
    let envelope;
    try {
      envelope = JSON.parse(readFileSync(this.statePath, 'utf8'));
    } catch {
      throw makeStoreError('STORE_STATE_CORRUPTED', 'Distributed store state file is not valid JSON');
    }
    if (!envelope || typeof envelope.state !== 'object' || typeof envelope.state_sha256 !== 'string') {
      throw makeStoreError('STORE_STATE_CORRUPTED', 'Distributed store envelope is malformed');
    }
    const computed = sha256Hex(JSON.stringify(envelope.state));
    if (computed !== envelope.state_sha256) {
      throw makeStoreError('STORE_STATE_CORRUPTED', 'Distributed store state SHA-256 mismatch');
    }
    this._verifyAndRecoverWalLocked();
    const s = envelope.state;
    return {
      schema_version: s.schema_version || 1,
      fencing_seq: Number(s.fencing_seq || 0),
      leases: Object.assign(Object.create(null), s.leases || {}),
      budgets: Object.assign(Object.create(null), s.budgets || {}),
      transactions: Object.assign(Object.create(null), s.transactions || {}),
    };
  }

  _saveStateLocked(state, walEvent) {
    // 1. Append WAL entry + fsync
    const walLine = JSON.stringify({ ts_ms: Date.now(), pid: process.pid, ...walEvent }) + '\n';
    const walFd = openSync(this.walPath, 'a', 0o600);
    try {
      writeSync(walFd, walLine);
      fsyncSync(walFd);
    } finally {
      closeSync(walFd);
    }

    // 2. Write state to temp file + fsync + atomic rename + dir fsync
    const plainState = {
      schema_version: state.schema_version,
      fencing_seq: state.fencing_seq,
      leases: { ...state.leases },
      budgets: { ...state.budgets },
      transactions: { ...state.transactions },
    };
    const envelope = {
      state: plainState,
      state_sha256: sha256Hex(JSON.stringify(plainState)),
    };
    atomicWriteFsync(this.statePath, JSON.stringify(envelope, null, 2) + '\n', {
      mode: 0o600,
      tmpPrefix: 'store-state.tmp.',
    });
  }

  _assertFencingLocked(state, tenantId, resourceKey, fencingToken) {
    const lk = scopedKey(tenantId, resourceKey);
    const lease = Object.hasOwn(state.leases, lk) ? state.leases[lk] : null;
    const tok = fencingToken;
    if (!isStrictFencingToken(tok)) {
      throw makeStoreError('STALE_FENCING_TOKEN', 'Invalid or missing fencing_token', {
        tenant_id: tenantId,
        resource_key: resourceKey,
        fencing_token: fencingToken,
      });
    }
    // [M-C1-1] Exact equality: reject stale tokens AND forged future tokens.
    if (!lease || tok !== lease.fencing_token) {
      throw makeStoreError(
        'STALE_FENCING_TOKEN',
        `Fencing_token rejected: got ${tok}, active lease token is ${lease ? lease.fencing_token : 'none'}`,
        {
          tenant_id: tenantId,
          resource_key: resourceKey,
          provided_token: tok,
          highest_token: lease ? lease.fencing_token : 0,
        },
      );
    }
    return lease;
  }

  acquireLease({ tenantId, resourceKey, workerId, ttlMs = 5000, nowMs = Date.now(), forceTakeover = false }) {
    const tid = validateTenantId(tenantId);
    if (!resourceKey || typeof resourceKey !== 'string') {
      throw makeStoreError('INVALID_RESOURCE_KEY', 'resourceKey must be a non-empty string');
    }
    if (!workerId || typeof workerId !== 'string') {
      throw makeStoreError('INVALID_WORKER_ID', 'workerId must be a non-empty string');
    }
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      const lk = scopedKey(tid, resourceKey);
      const existing = Object.hasOwn(state.leases, lk) ? state.leases[lk] : null;

      if (existing && !forceTakeover && existing.expires_at_ms > nowMs && existing.worker_id !== workerId) {
        return {
          ok: false,
          code: 'LEASE_HELD',
          holder: {
            worker_id: existing.worker_id,
            fencing_token: existing.fencing_token,
            expires_at_ms: existing.expires_at_ms,
          },
        };
      }

      state.fencing_seq += 1;
      const newLease = {
        tenant_id: tid,
        resource_key: resourceKey,
        worker_id: workerId,
        fencing_token: state.fencing_seq,
        acquired_at_ms: nowMs,
        expires_at_ms: nowMs + Math.max(50, Number(ttlMs)),
      };
      state.leases[lk] = newLease;
      this._saveStateLocked(state, { op: 'ACQUIRE_LEASE', tenant_id: tid, resource_key: resourceKey, worker_id: workerId, fencing_token: newLease.fencing_token });
      return { ok: true, lease: { ...newLease } };
    });
  }

  validateFencingToken({ tenantId, resourceKey, fencingToken }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      const lk = scopedKey(tid, resourceKey);
      const lease = Object.hasOwn(state.leases, lk) ? state.leases[lk] : null;
      const tok = fencingToken;
      if (!isStrictFencingToken(tok) || !lease || tok !== lease.fencing_token) {
        return {
          ok: false,
          code: 'STALE_FENCING_TOKEN',
          highest_token: lease ? lease.fencing_token : 0,
        };
      }
      return { ok: true, highest_token: lease.fencing_token };
    });
  }

  reserveBudgetAtomic({
    tenantId,
    resourceKey,
    idempotencyKey,
    amount,
    limit,
    fencingToken,
    workerId,
    nowMs = Date.now(),
  }) {
    const tid = validateTenantId(tenantId);
    const amt = Number(amount);
    const lim = Number(limit);
    if (!idempotencyKey || typeof idempotencyKey !== 'string') {
      throw makeStoreError('INVALID_IDEMPOTENCY_KEY', 'idempotencyKey must be a non-empty string');
    }
    if (!Number.isFinite(amt) || amt < 0 || !Number.isFinite(lim) || lim < 0) {
      throw makeStoreError('INVALID_BUDGET_PARAMS', 'amount and limit must be non-negative finite numbers');
    }

    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      this._assertFencingLocked(state, tid, resourceKey, fencingToken);

      const tk = txKey(tid, idempotencyKey);
      if (Object.hasOwn(state.transactions, tk)) {
        return {
          ok: false,
          code: 'DUPLICATE_IDEMPOTENCY_KEY',
          existing: { ...state.transactions[tk] },
        };
      }

      const bk = scopedKey(tid, resourceKey);
      const budget = Object.hasOwn(state.budgets, bk)
        ? state.budgets[bk]
        : { tenant_id: tid, resource_key: resourceKey, limit: lim, reserved: 0, spent: 0 };

      // Enforce the stricter (minimum) limit if already initialized
      const effectiveLimit = Object.hasOwn(state.budgets, bk) ? budget.limit : lim;
      const available = effectiveLimit - budget.reserved - budget.spent;
      if (amt > available) {
        return {
          ok: false,
          code: 'BUDGET_EXCEEDED',
          available,
          requested: amt,
          limit: effectiveLimit,
        };
      }

      budget.limit = effectiveLimit;
      budget.reserved += amt;
      state.budgets[bk] = budget;

      const tx = {
        tenant_id: tid,
        resource_key: resourceKey,
        idempotency_key: idempotencyKey,
        amount: amt,
        status: 'IN_FLIGHT',
        worker_id: workerId,
        fencing_token: Number(fencingToken),
        created_at_ms: nowMs,
        updated_at_ms: nowMs,
        external_ref: null,
      };
      state.transactions[tk] = tx;

      this._saveStateLocked(state, {
        op: 'RESERVE_BUDGET',
        tenant_id: tid,
        resource_key: resourceKey,
        idempotency_key: idempotencyKey,
        amount: amt,
        fencing_token: Number(fencingToken),
      });
      return {
        ok: true,
        tx: { ...tx },
        budget: { ...budget, available: budget.limit - budget.reserved - budget.spent },
      };
    });
  }

  markUnknown({ tenantId, resourceKey, idempotencyKey, fencingToken, reason = 'upstream_timeout' }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      this._assertFencingLocked(state, tid, resourceKey, fencingToken);
      const tk = txKey(tid, idempotencyKey);
      const tx = Object.hasOwn(state.transactions, tk) ? state.transactions[tk] : null;
      if (!tx) {
        throw makeStoreError('TX_NOT_FOUND', 'Transaction not found', { tenant_id: tid, idempotency_key: idempotencyKey });
      }
      if (tx.status === 'IN_FLIGHT') {
        tx.status = 'UNKNOWN';
        tx.reason = reason;
        tx.updated_at_ms = Date.now();
        this._saveStateLocked(state, {
          op: 'MARK_UNKNOWN',
          tenant_id: tid,
          idempotency_key: idempotencyKey,
          fencing_token: Number(fencingToken),
          reason,
        });
      }
      return { ok: true, tx: { ...tx } };
    });
  }

  reconcileCommit({ tenantId, resourceKey, idempotencyKey, fencingToken, externalRef = null }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      this._assertFencingLocked(state, tid, resourceKey, fencingToken);
      const tk = txKey(tid, idempotencyKey);
      const tx = Object.hasOwn(state.transactions, tk) ? state.transactions[tk] : null;
      if (!tx) {
        throw makeStoreError('TX_NOT_FOUND', 'Transaction not found', { tenant_id: tid, idempotency_key: idempotencyKey });
      }
      if (tx.status === 'COMMITTED') {
        return { ok: true, tx: { ...tx }, idempotent_noop: true };
      }
      if (tx.status === 'RELEASED') {
        throw makeStoreError('TX_ALREADY_RELEASED', 'Cannot commit an already released transaction');
      }
      const bk = scopedKey(tid, tx.resource_key);
      const budget = state.budgets[bk];
      budget.reserved = Math.max(0, budget.reserved - tx.amount);
      budget.spent += tx.amount;
      tx.status = 'COMMITTED';
      tx.external_ref = externalRef;
      tx.committed_by_token = Number(fencingToken);
      tx.updated_at_ms = Date.now();
      this._saveStateLocked(state, {
        op: 'RECONCILE_COMMIT',
        tenant_id: tid,
        idempotency_key: idempotencyKey,
        fencing_token: Number(fencingToken),
        external_ref: externalRef,
      });
      return { ok: true, tx: { ...tx }, budget: { ...budget } };
    });
  }

  reconcileRelease({ tenantId, resourceKey, idempotencyKey, fencingToken, reason = 'not_executed' }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      this._assertFencingLocked(state, tid, resourceKey, fencingToken);
      const tk = txKey(tid, idempotencyKey);
      const tx = Object.hasOwn(state.transactions, tk) ? state.transactions[tk] : null;
      if (!tx) {
        throw makeStoreError('TX_NOT_FOUND', 'Transaction not found', { tenant_id: tid, idempotency_key: idempotencyKey });
      }
      if (tx.status === 'RELEASED') {
        return { ok: true, tx: { ...tx }, idempotent_noop: true };
      }
      if (tx.status === 'COMMITTED') {
        throw makeStoreError('TX_ALREADY_COMMITTED', 'Cannot release an already committed transaction');
      }
      const bk = scopedKey(tid, tx.resource_key);
      const budget = state.budgets[bk];
      budget.reserved = Math.max(0, budget.reserved - tx.amount);
      tx.status = 'RELEASED';
      tx.reason = reason;
      tx.released_by_token = Number(fencingToken);
      tx.updated_at_ms = Date.now();
      this._saveStateLocked(state, {
        op: 'RECONCILE_RELEASE',
        tenant_id: tid,
        idempotency_key: idempotencyKey,
        fencing_token: Number(fencingToken),
        reason,
      });
      return { ok: true, tx: { ...tx }, budget: { ...budget } };
    });
  }

  getTransaction({ tenantId, idempotencyKey }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      const tk = txKey(tid, idempotencyKey);
      return Object.hasOwn(state.transactions, tk) ? { ...state.transactions[tk] } : null;
    });
  }

  getBudget({ tenantId, resourceKey }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      const bk = scopedKey(tid, resourceKey);
      if (!Object.hasOwn(state.budgets, bk)) return null;
      const b = state.budgets[bk];
      return { ...b, available: b.limit - b.reserved - b.spent };
    });
  }

  listUnknown({ tenantId }) {
    const tid = validateTenantId(tenantId);
    return this._withExclusiveLock(() => {
      const state = this._loadStateLocked();
      return Object.values(state.transactions)
        .filter((tx) => tx.tenant_id === tid && (tx.status === 'UNKNOWN' || tx.status === 'IN_FLIGHT'))
        .map((tx) => ({ ...tx }));
    });
  }
}

/**
 * Parameterized PostgreSQL contract adapter matching docs/POSTGRESQL-SCHEMA.sql.
 * Uses SERIALIZABLE isolation, SELECT ... FOR UPDATE, monotonic broker_fencing_token_seq,
 * and ON CONFLICT (tenant_id, idempotency_key) DO NOTHING.
 * Zero external npm dependencies: accepts any { query(sql, params) } driver.
 */
export class PostgresDistributedStoreContract extends DistributedStore {
  constructor({ driver }) {
    super();
    if (!driver || typeof driver.query !== 'function') {
      throw makeStoreError('INVALID_CONFIG', 'driver with query(sql, params) is required');
    }
    this.driver = driver;
  }

  async _withSerializableTx(fn) {
    await this.driver.query('BEGIN ISOLATION LEVEL SERIALIZABLE', []);
    try {
      const res = await fn();
      await this.driver.query('COMMIT', []);
      return res;
    } catch (err) {
      try {
        await this.driver.query('ROLLBACK', []);
      } catch {}
      throw err;
    }
  }

  async acquireLease({ tenantId, resourceKey, workerId, ttlMs = 5000, nowMs = Date.now() }) {
    const tid = validateTenantId(tenantId);
    return this._withSerializableTx(async () => {
      const seqRes = await this.driver.query(
        "SELECT nextval('broker_fencing_token_seq') AS fencing_token",
        [],
      );
      const token = Number(seqRes.rows[0].fencing_token);
      const expiresAt = nowMs + Math.max(50, Number(ttlMs));
      const upsertRes = await this.driver.query(
        `INSERT INTO leases (tenant_id, resource_key, worker_id, fencing_token, acquired_at_ms, expires_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, resource_key) DO UPDATE
           SET worker_id = EXCLUDED.worker_id,
               fencing_token = EXCLUDED.fencing_token,
               acquired_at_ms = EXCLUDED.acquired_at_ms,
               expires_at_ms = EXCLUDED.expires_at_ms
           WHERE leases.expires_at_ms <= $5 OR leases.worker_id = $3
         RETURNING tenant_id, resource_key, worker_id, fencing_token, acquired_at_ms, expires_at_ms`,
        [tid, resourceKey, workerId, token, nowMs, expiresAt],
      );
      if (upsertRes.rows.length === 0) {
        return { ok: false, code: 'LEASE_HELD' };
      }
      return { ok: true, lease: upsertRes.rows[0] };
    });
  }

  async reserveBudgetAtomic({
    tenantId,
    resourceKey,
    idempotencyKey,
    amount,
    limit,
    fencingToken,
    workerId,
    nowMs = Date.now(),
  }) {
    const tid = validateTenantId(tenantId);
    return this._withSerializableTx(async () => {
      const leaseRes = await this.driver.query(
        'SELECT fencing_token FROM leases WHERE tenant_id = $1 AND resource_key = $2 FOR UPDATE',
        [tid, resourceKey],
      );
      const highest = leaseRes.rows.length > 0 ? Number(leaseRes.rows[0].fencing_token) : 0;
      if (!isStrictFencingToken(fencingToken) || highest === 0 || fencingToken !== highest) {
        throw makeStoreError('STALE_FENCING_TOKEN', 'Stale or forged fencing token in PostgreSQL reservation', {
          provided_token: fencingToken,
          highest_token: highest,
        });
      }

      const txInsert = await this.driver.query(
        `INSERT INTO transactions (tenant_id, resource_key, idempotency_key, amount, status, worker_id, fencing_token, created_at_ms, updated_at_ms)
         VALUES ($1, $2, $3, $4, 'IN_FLIGHT', $5, $6, $7, $7)
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
         RETURNING *`,
        [tid, resourceKey, idempotencyKey, Number(amount), workerId, Number(fencingToken), nowMs],
      );
      if (txInsert.rows.length === 0) {
        return { ok: false, code: 'DUPLICATE_IDEMPOTENCY_KEY' };
      }

      const budgetRes = await this.driver.query(
        'SELECT limit_amount, reserved_amount, spent_amount FROM budget_accounts WHERE tenant_id = $1 AND resource_key = $2 FOR UPDATE',
        [tid, resourceKey],
      );
      if (budgetRes.rows.length === 0) {
        await this.driver.query(
          'INSERT INTO budget_accounts (tenant_id, resource_key, limit_amount, reserved_amount, spent_amount) VALUES ($1, $2, $3, 0, 0)',
          [tid, resourceKey, Number(limit)],
        );
      }
      const updateBudget = await this.driver.query(
        `UPDATE budget_accounts
         SET reserved_amount = reserved_amount + $3
         WHERE tenant_id = $1 AND resource_key = $2
           AND (limit_amount - reserved_amount - spent_amount) >= $3
         RETURNING limit_amount, reserved_amount, spent_amount`,
        [tid, resourceKey, Number(amount)],
      );
      if (updateBudget.rows.length === 0) {
        throw makeStoreError('BUDGET_EXCEEDED', 'Insufficient budget in PostgreSQL account');
      }
      return { ok: true, tx: txInsert.rows[0], budget: updateBudget.rows[0] };
    });
  }

  async reconcileCommit({ tenantId, resourceKey, idempotencyKey, fencingToken, externalRef = null }) {
    const tid = validateTenantId(tenantId);
    return this._withSerializableTx(async () => {
      const leaseRes = await this.driver.query(
        'SELECT fencing_token FROM leases WHERE tenant_id = $1 AND resource_key = $2 FOR UPDATE',
        [tid, resourceKey],
      );
      const highest = leaseRes.rows.length > 0 ? Number(leaseRes.rows[0].fencing_token) : 0;
      if (!isStrictFencingToken(fencingToken) || highest === 0 || fencingToken !== highest) {
        throw makeStoreError('STALE_FENCING_TOKEN', 'Stale or forged fencing token on PostgreSQL commit', {
          provided_token: fencingToken,
          highest_token: highest,
        });
      }
      const upd = await this.driver.query(
        `UPDATE transactions
         SET status = 'COMMITTED', external_ref = $4, updated_at_ms = $5
         WHERE tenant_id = $1 AND idempotency_key = $2 AND status IN ('IN_FLIGHT', 'UNKNOWN')
         RETURNING *`,
        [tid, idempotencyKey, Number(fencingToken), externalRef, Date.now()],
      );
      return { ok: true, tx: upd.rows[0] || null };
    });
  }
}
