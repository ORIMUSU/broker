// ORIMUSU Broker Stage C-2: Multi-Tenant Isolation
// Enforces strict tenant_id validation, prototype-pollution immunity, filesystem
// realpath containment, and cross-tenant Fail-Closed isolation for policies,
// budgets, leases, witness/audit chains, and state directories.
// Zero external dependencies (Node.js built-ins only).
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';

export const TENANT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export const FORBIDDEN_TENANT_KEYS = Object.freeze(
  new Set([
    '__proto__',
    'constructor',
    'prototype',
    'tostring',
    'valueof',
    'hasownproperty',
    'isprototypeof',
    'propertyisenumerable',
    'tolocalestring',
    '__definegetter__',
    '__definesetter__',
    '__lookupgetter__',
    '__lookupsetter__',
  ]),
);

function makeTenantError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

/**
 * Strictly validate a tenant_id.
 * Rejects non-strings, path traversal, separators, null bytes, uppercase,
 * URL-encoded traversal, and JavaScript prototype property names.
 */
export function validateTenantId(tenantId) {
  if (typeof tenantId !== 'string' || tenantId.length === 0 || tenantId.length > 64) {
    throw makeTenantError('INVALID_TENANT_ID', 'tenant_id must be a non-empty string (1..64 chars)', {
      tenant_id: typeof tenantId === 'string' ? tenantId.slice(0, 80) : typeof tenantId,
    });
  }
  if (
    tenantId.includes('..') ||
    tenantId.includes('/') ||
    tenantId.includes('\\') ||
    tenantId.includes('\0') ||
    tenantId.includes('%')
  ) {
    throw makeTenantError('INVALID_TENANT_ID', 'tenant_id contains forbidden path or encoding characters', {
      tenant_id: tenantId,
    });
  }
  if (FORBIDDEN_TENANT_KEYS.has(tenantId.toLowerCase())) {
    throw makeTenantError('INVALID_TENANT_ID', 'tenant_id is a forbidden prototype key', {
      tenant_id: tenantId,
    });
  }
  if (!TENANT_ID_RE.test(tenantId)) {
    throw makeTenantError(
      'INVALID_TENANT_ID',
      'tenant_id must match ^[a-z0-9][a-z0-9_-]{0,63}$',
      { tenant_id: tenantId },
    );
  }
  return tenantId;
}

/**
 * Assert that a target record or request belongs to the caller's tenant.
 * Fails closed with CROSS_TENANT_ACCESS_DENIED on mismatch.
 */
export function assertTenantBoundary(callerTenantId, targetTenantId, context = 'operation') {
  const caller = validateTenantId(callerTenantId);
  const target = validateTenantId(targetTenantId);
  if (caller !== target) {
    throw makeTenantError(
      'CROSS_TENANT_ACCESS_DENIED',
      `Cross-tenant ${context} denied: caller=${caller} target=${target}`,
      { caller_tenant_id: caller, target_tenant_id: target, context },
    );
  }
  return caller;
}

/**
 * Resolve and verify a tenant's isolated state directory using realpathSync containment.
 * Prevents symlink escapes or path traversal outside <baseDir>/tenants/<tenantId>.
 */
export function verifyTenantDirNoEscape(baseDir, tenantId) {
  const tid = validateTenantId(tenantId);
  const absBase = resolve(baseDir);
  const tenantsRoot = join(absBase, 'tenants');
  mkdirSync(tenantsRoot, { recursive: true, mode: 0o700 });
  const realTenantsRoot = realpathSync(tenantsRoot);

  const candidateDir = join(realTenantsRoot, tid);
  if (!existsSync(candidateDir)) {
    mkdirSync(candidateDir, { recursive: false, mode: 0o700 });
  }
  const realTenantDir = realpathSync(candidateDir);

  const expectedPrefix = realTenantsRoot.endsWith(sep) ? realTenantsRoot : realTenantsRoot + sep;
  if (!realTenantDir.startsWith(expectedPrefix) || realTenantDir !== join(realTenantsRoot, tid)) {
    throw makeTenantError(
      'TENANT_PATH_ESCAPE',
      'Tenant directory escaped containment boundary (possible symlink attack)',
      { tenant_id: tid, real_dir: realTenantDir, expected_root: realTenantsRoot },
    );
  }
  return realTenantDir;
}

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Per-tenant hash-chained audit log + witness file, completely isolated inside the tenant dir.
 */
export class TenantAuditChain {
  constructor(tenantDir, tenantId) {
    this.tenantId = validateTenantId(tenantId);
    this.tenantDir = tenantDir;
    this.auditPath = join(tenantDir, 'audit-chain.jsonl');
    this.witnessPath = join(tenantDir, 'audit-witness.json');
  }

  _readEntries() {
    if (!existsSync(this.auditPath)) return [];
    const raw = readFileSync(this.auditPath, 'utf8').trim();
    if (!raw) return [];
    return raw.split('\n').map((line, idx) => {
      try {
        return JSON.parse(line);
      } catch {
        throw makeTenantError('TENANT_AUDIT_CORRUPTED', `Corrupted JSON at audit line ${idx + 1}`, {
          tenant_id: this.tenantId,
          line: idx + 1,
        });
      }
    });
  }

  verify() {
    const entries = this._readEntries();
    let prevHash = '0'.repeat(64);
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      if (e.tenant_id !== this.tenantId) {
        throw makeTenantError('CROSS_TENANT_ACCESS_DENIED', 'Audit chain contains foreign tenant record', {
          expected_tenant_id: this.tenantId,
          found_tenant_id: e.tenant_id,
          seq: i + 1,
        });
      }
      if (e.prev_hash !== prevHash) {
        throw makeTenantError('TENANT_AUDIT_CORRUPTED', 'Audit chain prev_hash mismatch', {
          tenant_id: this.tenantId,
          seq: i + 1,
        });
      }
      const { entry_hash: recorded, ...body } = e;
      const computed = sha256Hex(JSON.stringify(body));
      if (computed !== recorded) {
        throw makeTenantError('TENANT_AUDIT_CORRUPTED', 'Audit chain entry_hash mismatch', {
          tenant_id: this.tenantId,
          seq: i + 1,
        });
      }
      prevHash = recorded;
    }
    if (existsSync(this.witnessPath)) {
      let witness;
      try {
        witness = JSON.parse(readFileSync(this.witnessPath, 'utf8'));
      } catch {
        throw makeTenantError('TENANT_AUDIT_CORRUPTED', 'Corrupted tenant witness file', {
          tenant_id: this.tenantId,
        });
      }
      if (witness.tenant_id !== this.tenantId || witness.count !== entries.length || witness.head_hash !== prevHash) {
        throw makeTenantError('TENANT_AUDIT_CORRUPTED', 'Tenant audit witness mismatch', {
          tenant_id: this.tenantId,
          witness_count: witness.count,
          actual_count: entries.length,
        });
      }
    } else if (entries.length > 0) {
      throw makeTenantError('TENANT_AUDIT_CORRUPTED', 'Missing tenant audit witness for non-empty chain', {
        tenant_id: this.tenantId,
      });
    }
    return { ok: true, tenant_id: this.tenantId, count: entries.length, head_hash: prevHash };
  }

  append(eventType, payload = {}) {
    const state = this.verify();
    const body = {
      seq: state.count + 1,
      tenant_id: this.tenantId,
      event_type: String(eventType),
      ts_ms: Date.now(),
      payload,
      prev_hash: state.head_hash,
    };
    const entryHash = sha256Hex(JSON.stringify(body));
    const entry = { ...body, entry_hash: entryHash };
    appendFileSync(this.auditPath, JSON.stringify(entry) + '\n', { encoding: 'utf8', mode: 0o600 });
    writeFileSync(
      this.witnessPath,
      JSON.stringify({ tenant_id: this.tenantId, count: body.seq, head_hash: entryHash }, null, 2) + '\n',
      { encoding: 'utf8', mode: 0o600 },
    );
    return entry;
  }
}

/**
 * Multi-tenant namespace manager.
 * Uses Map (immune to Object.prototype collisions) and enforces strict isolation
 * across policies, budgets, leases, records, and filesystem state directories.
 */
export class TenantIsolationManager {
  constructor({ baseDir }) {
    if (!baseDir || typeof baseDir !== 'string') {
      throw makeTenantError('INVALID_CONFIG', 'baseDir is required for TenantIsolationManager');
    }
    this.baseDir = resolve(baseDir);
    this._tenants = new Map();
  }

  registerTenant(tenantId, { policy = {}, budgetLimit = 1000 } = {}) {
    const tid = validateTenantId(tenantId);
    if (this._tenants.has(tid)) {
      throw makeTenantError('TENANT_ALREADY_EXISTS', `Tenant already registered: ${tid}`, { tenant_id: tid });
    }
    const dir = verifyTenantDirNoEscape(this.baseDir, tid);
    const audit = new TenantAuditChain(dir, tid);
    const state = {
      tenant_id: tid,
      dir,
      policy: Object.assign(Object.create(null), policy),
      budget: {
        limit: Number(budgetLimit),
        reserved: 0,
        spent: 0,
      },
      leases: new Map(),
      records: new Map(),
      audit,
    };
    this._tenants.set(tid, state);
    audit.append('TENANT_REGISTERED', { budget_limit: state.budget.limit });
    return { tenant_id: tid, dir };
  }

  _requireTenant(tenantId) {
    const tid = validateTenantId(tenantId);
    if (!this._tenants.has(tid)) {
      throw makeTenantError('TENANT_NOT_FOUND', `Tenant not registered: ${tid}`, { tenant_id: tid });
    }
    return this._tenants.get(tid);
  }

  /**
   * Create a scoped handle bound to a single tenant_id.
   * Any attempt to pass a different targetTenantId fails closed with CROSS_TENANT_ACCESS_DENIED.
   */
  forTenant(callerTenantId) {
    const tid = validateTenantId(callerTenantId);
    this._requireTenant(tid);
    const mgr = this;

    return Object.freeze({
      tenantId: tid,
      getPolicy(targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'policy_read');
        const t = mgr._requireTenant(tid);
        return { ...t.policy };
      },
      getBudget(targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'budget_read');
        const t = mgr._requireTenant(tid);
        return { ...t.budget, available: t.budget.limit - t.budget.reserved - t.budget.spent };
      },
      reserveBudget(idempotencyKey, amount, targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'budget_reserve');
        const t = mgr._requireTenant(tid);
        const amt = Number(amount);
        if (!Number.isFinite(amt) || amt < 0) {
          throw makeTenantError('INVALID_AMOUNT', 'Budget amount must be non-negative finite number');
        }
        if (t.records.has(idempotencyKey)) {
          throw makeTenantError('DUPLICATE_IDEMPOTENCY_KEY', 'Duplicate idempotency key in tenant', {
            tenant_id: tid,
            idempotency_key: idempotencyKey,
          });
        }
        const available = t.budget.limit - t.budget.reserved - t.budget.spent;
        if (amt > available) {
          throw makeTenantError('BUDGET_EXCEEDED', 'Tenant budget exceeded', {
            tenant_id: tid,
            requested: amt,
            available,
          });
        }
        t.budget.reserved += amt;
        const rec = {
          tenant_id: tid,
          idempotency_key: idempotencyKey,
          amount: amt,
          status: 'RESERVED',
        };
        t.records.set(idempotencyKey, rec);
        t.audit.append('BUDGET_RESERVED', { idempotency_key: idempotencyKey, amount: amt });
        return { ...rec };
      },
      reconcileRecord(idempotencyKey, action, targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'reconcile');
        const t = mgr._requireTenant(tid);
        const rec = t.records.get(idempotencyKey);
        if (!rec) {
          // [I-C2-1] Uniform Fail-Closed response: do not reveal whether the key exists in another tenant.
          throw makeTenantError(
            'CROSS_TENANT_OR_NOT_FOUND',
            'Transaction record not found for caller tenant',
            { tenant_id: tid, idempotency_key: idempotencyKey },
          );
        }
        if (rec.tenant_id !== tid) {
          throw makeTenantError('CROSS_TENANT_ACCESS_DENIED', 'Record tenant_id mismatch');
        }
        if (rec.status !== 'RESERVED') {
          return { ...rec, idempotent_noop: true };
        }
        if (action === 'commit') {
          t.budget.reserved -= rec.amount;
          t.budget.spent += rec.amount;
          rec.status = 'COMMITTED';
        } else if (action === 'release') {
          t.budget.reserved -= rec.amount;
          rec.status = 'RELEASED';
        } else {
          throw makeTenantError('INVALID_ACTION', 'action must be commit or release');
        }
        t.audit.append('RECORD_RECONCILED', { idempotency_key: idempotencyKey, status: rec.status });
        return { ...rec };
      },
      readRecord(idempotencyKey, targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'record_read');
        const t = mgr._requireTenant(tid);
        const rec = t.records.get(idempotencyKey);
        if (!rec) {
          // [I-C2-1] Same response whether the key is absent or owned by another tenant.
          return null;
        }
        return { ...rec };
      },
      verifyAudit(targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'audit_verify');
        const t = mgr._requireTenant(tid);
        return t.audit.verify();
      },
      getStateDir(targetTenantId = tid) {
        assertTenantBoundary(tid, targetTenantId, 'state_dir');
        return verifyTenantDirNoEscape(mgr.baseDir, tid);
      },
    });
  }
}
