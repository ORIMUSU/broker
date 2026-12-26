// ORIMUSU Broker Stage C-1: Distributed Lease & Fencing Token Coordinator
// Enforces monotonic fencing_token at BOTH the store boundary AND the external
// adapter/actuator boundary, preventing zombie workers from executing or mutating
// state after lease loss, GC pause, or network partition.
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { validateTenantId } from './tenant-isolation.mjs';
import { isStrictFencingToken } from './distributed-store.mjs';

function makeCoordError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function sleepSyncMs(ms) {
  const sab = new SharedArrayBuffer(4);
  const ia = new Int32Array(sab);
  Atomics.wait(ia, 0, 0, ms);
}

/**
 * External adapter/actuator boundary guard that strictly enforces monotonic fencing_token.
 * Optionally persists highestSeenToken + executed ledger to a shared file so multiple OS
 * processes share the exact same actuator-side fencing state.
 */
export class FencedExternalAdapter {
  constructor({ innerAdapter = null, statePath = null, leaseVerifier = null } = {}) {
    this.innerAdapter = innerAdapter;
    this.statePath = statePath ? resolve(statePath) : null;
    this.leaseVerifier = typeof leaseVerifier === 'function' ? leaseVerifier : null;
    this._highestTokens = new Map();
    this._executed = new Map();
    if (this.statePath) {
      mkdirSync(dirname(this.statePath), { recursive: true, mode: 0o700 });
    }
  }

  _withFileLock(fn) {
    if (!this.statePath) return fn();
    const lockPath = this.statePath + '.lock';
    const deadline = Date.now() + 10_000;
    while (true) {
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        writeSync(fd, String(process.pid) + '\n');
        fsyncSync(fd);
        closeSync(fd);
        break;
      } catch (e) {
        if (e && e.code === 'EEXIST') {
          if (Date.now() > deadline) {
            throw makeCoordError('ADAPTER_LOCK_TIMEOUT', 'Timed out locking fenced adapter state');
          }
          sleepSyncMs(2 + (process.pid % 5));
        } else {
          throw e;
        }
      }
    }
    try {
      return fn();
    } finally {
      try { unlinkSync(lockPath); } catch {}
    }
  }

  _load() {
    if (!this.statePath) {
      return {
        highestTokens: Object.fromEntries(this._highestTokens),
        executed: Object.fromEntries(this._executed),
      };
    }
    if (!existsSync(this.statePath)) {
      return { highestTokens: {}, executed: {} };
    }
    return JSON.parse(readFileSync(this.statePath, 'utf8'));
  }

  _save(data) {
    if (!this.statePath) {
      this._highestTokens = new Map(Object.entries(data.highestTokens));
      this._executed = new Map(Object.entries(data.executed));
      return;
    }
    const tmp = this.statePath + `.tmp.${process.pid}.${Date.now()}`;
    const fd = openSync(tmp, 'w', 0o600);
    try {
      writeSync(fd, JSON.stringify(data, null, 2) + '\n');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, this.statePath);
  }

  bindLeaseVerifier(verifier) {
    this.leaseVerifier = typeof verifier === 'function' ? verifier : null;
  }

  _assertIssuedLeaseToken(tenantId, resourceKey, tok) {
    if (!this.leaseVerifier) return;
    let verdict;
    try {
      verdict = this.leaseVerifier({ tenantId, resourceKey, fencingToken: tok });
    } catch (err) {
      throw makeCoordError('STALE_FENCING_TOKEN', 'Lease verifier rejected fencing_token', {
        tenant_id: tenantId,
        resource_key: resourceKey,
        provided_token: tok,
        cause: err && err.code ? err.code : 'verifier_error',
      });
    }
    if (!verdict || verdict.ok !== true) {
      throw makeCoordError(
        'STALE_FENCING_TOKEN',
        'Actuator rejected fencing_token that is not the issued active lease token',
        { tenant_id: tenantId, resource_key: resourceKey, provided_token: tok },
      );
    }
  }

  /**
   * Advance the actuator's known fencing watermark (e.g., on lease handoff).
   */
  observeFencingToken(tenantId, resourceKey, fencingToken) {
    const tid = validateTenantId(tenantId);
    const key = `${tid}::${resourceKey}`;
    const tok = fencingToken;
    if (!isStrictFencingToken(tok)) {
      throw makeCoordError('STALE_FENCING_TOKEN', 'Actuator requires a positive safe-integer fencing_token');
    }
    this._assertIssuedLeaseToken(tid, resourceKey, tok);
    return this._withFileLock(() => {
      const data = this._load();
      const prev = Number(data.highestTokens[key] || 0);
      if (tok < prev) {
        throw makeCoordError('STALE_FENCING_TOKEN', `Actuator rejected stale fencing_token ${tok} < ${prev}`, {
          tenant_id: tid,
          resource_key: resourceKey,
          provided_token: tok,
          highest_token: prev,
        });
      }
      data.highestTokens[key] = tok;
      this._save(data);
      return tok;
    });
  }

  async execute({ tenantId, resourceKey, idempotencyKey, fencingToken, amount, payload = {} }) {
    const tid = validateTenantId(tenantId);
    const scopeKey = `${tid}::${resourceKey}`;
    const execKey = `${tid}::${idempotencyKey}`;
    const tok = fencingToken;
    if (!isStrictFencingToken(tok)) {
      throw makeCoordError('STALE_FENCING_TOKEN', 'Actuator requires a positive safe-integer fencing_token');
    }
    // [M-C1-1] When bound to the authoritative lease, reject forged future tokens BEFORE
    // advancing highestSeen so they cannot DoS the legitimate lease holder.
    this._assertIssuedLeaseToken(tid, resourceKey, tok);

    // Atomic fencing check + watermark update + idempotency check
    const precheck = this._withFileLock(() => {
      const data = this._load();
      const prev = Number(data.highestTokens[scopeKey] || 0);
      if (tok < prev) {
        throw makeCoordError(
          'STALE_FENCING_TOKEN',
          `Actuator boundary rejected stale fencing_token ${tok} (highest seen: ${prev})`,
          { tenant_id: tid, resource_key: resourceKey, provided_token: tok, highest_token: prev },
        );
      }
      data.highestTokens[scopeKey] = tok;
      if (Object.hasOwn(data.executed, execKey)) {
        this._save(data);
        return { alreadyExecuted: true, record: data.executed[execKey] };
      }
      this._save(data);
      return { alreadyExecuted: false };
    });

    if (precheck.alreadyExecuted) {
      throw makeCoordError('DUPLICATE_EXECUTION_PREVENTED', 'Actuator rejected duplicate execution for idempotency_key', {
        tenant_id: tid,
        idempotency_key: idempotencyKey,
      });
    }

    let externalResult;
    if (this.innerAdapter && typeof this.innerAdapter.execute === 'function') {
      externalResult = await this.innerAdapter.execute({
        tenantId: tid,
        resourceKey,
        idempotencyKey,
        fencingToken: tok,
        amount,
        payload,
      });
    } else {
      externalResult = {
        ok: true,
        external_ref: `ext:${tid}:${idempotencyKey}:tok${tok}`,
      };
    }

    this._withFileLock(() => {
      const data = this._load();
      data.executed[execKey] = {
        tenant_id: tid,
        resource_key: resourceKey,
        idempotency_key: idempotencyKey,
        fencing_token: tok,
        amount,
        external_ref: externalResult.external_ref || `ext:${idempotencyKey}`,
        executed_at_ms: Date.now(),
      };
      this._save(data);
    });

    return externalResult;
  }

  async readBack({ tenantId, idempotencyKey }) {
    const tid = validateTenantId(tenantId);
    const execKey = `${tid}::${idempotencyKey}`;
    if (this.innerAdapter && typeof this.innerAdapter.readBack === 'function') {
      return this.innerAdapter.readBack({ tenantId: tid, idempotencyKey });
    }
    return this._withFileLock(() => {
      const data = this._load();
      if (Object.hasOwn(data.executed, execKey)) {
        return {
          executed: true,
          idempotency_key: idempotencyKey,
          external_ref: data.executed[execKey].external_ref,
        };
      }
      return { executed: false, idempotency_key: idempotencyKey, external_ref: null };
    });
  }

  getExecutionCount(tenantId = null) {
    return this._withFileLock(() => {
      const data = this._load();
      const vals = Object.values(data.executed);
      if (!tenantId) return vals.length;
      return vals.filter((v) => v.tenant_id === tenantId).length;
    });
  }
}

/**
 * Distributed Transaction Coordinator combining strongly consistent lease/budget store
 * with a FencedExternalAdapter.
 */
export class DistributedTxCoordinator {
  constructor({ store, adapter, workerId }) {
    if (!store || !adapter || !workerId) {
      throw makeCoordError('INVALID_CONFIG', 'store, adapter, and workerId are required');
    }
    this.store = store;
    this.adapter = adapter;
    this.workerId = workerId;
    if (typeof adapter.bindLeaseVerifier === 'function' && typeof store.validateFencingToken === 'function') {
      adapter.bindLeaseVerifier(({ tenantId, resourceKey, fencingToken }) =>
        store.validateFencingToken({ tenantId, resourceKey, fencingToken }),
      );
    }
  }

  async acquireLease({ tenantId, resourceKey, ttlMs = 5000, forceTakeover = false }) {
    const res = await this.store.acquireLease({
      tenantId,
      resourceKey,
      workerId: this.workerId,
      ttlMs,
      forceTakeover,
    });
    if (res.ok && typeof this.adapter.observeFencingToken === 'function') {
      this.adapter.observeFencingToken(tenantId, resourceKey, res.lease.fencing_token);
    }
    return res;
  }

  async executeFenced({
    tenantId,
    resourceKey,
    idempotencyKey,
    amount,
    limit,
    fencingToken,
    payload = {},
  }) {
    const reservation = await this.store.reserveBudgetAtomic({
      tenantId,
      resourceKey,
      idempotencyKey,
      amount,
      limit,
      fencingToken,
      workerId: this.workerId,
    });
    if (!reservation.ok) {
      return reservation;
    }

    try {
      const execRes = await this.adapter.execute({
        tenantId,
        resourceKey,
        idempotencyKey,
        fencingToken,
        amount,
        payload,
      });
      if (execRes && execRes.timeout) {
        await this.store.markUnknown({
          tenantId,
          resourceKey,
          idempotencyKey,
          fencingToken,
          reason: 'adapter_timeout',
        });
        return { ok: false, status: 'UNKNOWN', code: 'EXECUTION_OUTCOME_UNKNOWN', idempotency_key: idempotencyKey };
      }
      const committed = await this.store.reconcileCommit({
        tenantId,
        resourceKey,
        idempotencyKey,
        fencingToken,
        externalRef: execRes?.external_ref || null,
      });
      return { ok: true, status: 'COMMITTED', tx: committed.tx, budget: committed.budget };
    } catch (err) {
      if (err && err.code === 'STALE_FENCING_TOKEN') {
        throw err;
      }
      // Outcome is uncertain on transport/timeout error -> preserve reservation in UNKNOWN state
      await this.store.markUnknown({
        tenantId,
        resourceKey,
        idempotencyKey,
        fencingToken,
        reason: err?.code || err?.message || 'execution_error',
      });
      return { ok: false, status: 'UNKNOWN', code: 'EXECUTION_OUTCOME_UNKNOWN', idempotency_key: idempotencyKey };
    }
  }

  async reconcileUnknown({ tenantId, resourceKey, idempotencyKey, fencingToken }) {
    const rb = await this.adapter.readBack({ tenantId, idempotencyKey });
    if (!rb || typeof rb.executed !== 'boolean' || rb.idempotency_key !== idempotencyKey) {
      return { ok: false, status: 'UNKNOWN', code: 'READBACK_AMBIGUOUS' };
    }
    if (rb.executed) {
      const res = await this.store.reconcileCommit({
        tenantId,
        resourceKey,
        idempotencyKey,
        fencingToken,
        externalRef: rb.external_ref || null,
      });
      return { ok: true, status: 'COMMITTED', tx: res.tx, budget: res.budget };
    }
    const res = await this.store.reconcileRelease({
      tenantId,
      resourceKey,
      idempotencyKey,
      fencingToken,
      reason: 'readback_not_executed',
    });
    return { ok: true, status: 'RELEASED', tx: res.tx, budget: res.budget };
  }
}
