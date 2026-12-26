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
  lstatSync, realpathSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { atomicWriteFsync } from './process-lock.mjs';
import { TxCoordinator } from './tx-coordinator.mjs';
import { explainPolicyDecision } from './policy-migration.mjs';
import {
  appendSignedWitnessEntry,
  defaultRotationLogPath,
  extractPublicWitnessKeyring,
  initSignedWitnessKeyring,
  verifySignedWitnessChainOffline,
} from './witness-anchor.mjs';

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
function ensureSafeSubdir(realParent, childName, detail = {}) {
  const candidate = join(realParent, childName);
  let st = null;
  try {
    st = lstatSync(candidate);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (st) {
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw makeTenantError(
        'TENANT_PATH_ESCAPE',
        `Containment path segment must be a real directory (not symlink): ${childName}`,
        { ...detail, segment: childName, path: candidate },
      );
    }
  } else {
    mkdirSync(candidate, { recursive: false, mode: 0o700 });
  }
  const realCandidate = realpathSync(candidate);
  const expected = join(realParent, childName);
  const expectedPrefix = realParent.endsWith(sep) ? realParent : realParent + sep;
  if (!realCandidate.startsWith(expectedPrefix) || realCandidate !== expected) {
    throw makeTenantError(
      'TENANT_PATH_ESCAPE',
      'Directory escaped containment boundary (possible symlink attack)',
      { ...detail, segment: childName, real_dir: realCandidate, expected_dir: expected },
    );
  }
  return realCandidate;
}

export function verifyTenantDirNoEscape(baseDir, tenantId) {
  const tid = validateTenantId(tenantId);
  const absBase = resolve(baseDir);
  let baseSt = null;
  try {
    baseSt = lstatSync(absBase);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (baseSt) {
    if (baseSt.isSymbolicLink() || !baseSt.isDirectory()) {
      throw makeTenantError(
        'TENANT_PATH_ESCAPE',
        'Base directory must be a real directory (not symlink)',
        { tenant_id: tid, base_dir: absBase },
      );
    }
  } else {
    mkdirSync(absBase, { recursive: true, mode: 0o700 });
  }
  const realBase = realpathSync(absBase);
  const realTenantsRoot = ensureSafeSubdir(realBase, 'tenants', { tenant_id: tid, stage: 'tenants_root' });
  const realTenantDir = ensureSafeSubdir(realTenantsRoot, tid, { tenant_id: tid, stage: 'tenant_dir' });
  if (realTenantDir !== join(realBase, 'tenants', tid)) {
    throw makeTenantError(
      'TENANT_PATH_ESCAPE',
      'Tenant directory escaped baseDir containment boundary',
      { tenant_id: tid, real_dir: realTenantDir, expected_root: join(realBase, 'tenants') },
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

// ---------------------------------------------------------------------------
// v0.9 Wave 4: Multi-Tenant / Multi-Workspace / Multi-Principal Broker Host
// Strict Fail-Closed isolation over TxCoordinator, Policy, Budget,
// Idempotency Key Space, and Ed25519 Signed Witness Chains.
// ---------------------------------------------------------------------------

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function validateScopeIdentifier(value, fieldName) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64) {
    throw makeTenantError(
      'INVALID_TENANT_SCOPE',
      `${fieldName} must be a non-empty string (1..64 chars)`,
      { field: fieldName, value: typeof value === 'string' ? value.slice(0, 80) : typeof value },
    );
  }
  if (
    value.includes('..') ||
    value.includes('/') ||
    value.includes('\\') ||
    value.includes('%') ||
    CONTROL_CHAR_RE.test(value)
  ) {
    throw makeTenantError(
      'INVALID_TENANT_SCOPE',
      `${fieldName} contains forbidden path, encoding, or control characters`,
      { field: fieldName, value: value.slice(0, 80) },
    );
  }
  if (FORBIDDEN_TENANT_KEYS.has(value.toLowerCase())) {
    throw makeTenantError(
      'INVALID_TENANT_SCOPE',
      `${fieldName} is a forbidden prototype key`,
      { field: fieldName, value },
    );
  }
  if (!TENANT_ID_RE.test(value)) {
    throw makeTenantError(
      'INVALID_TENANT_SCOPE',
      `${fieldName} must match ^[a-z0-9][a-z0-9_-]{0,63}$`,
      { field: fieldName, value },
    );
  }
  return value;
}

/**
 * Validate a full { tenantId, workspaceId, principalId } scope tuple fail-closed.
 */
export function validateTenantScope(scope) {
  if (!scope || typeof scope !== 'object') {
    throw makeTenantError('INVALID_TENANT_SCOPE', 'Tenant scope object is required');
  }
  const tenantId = validateScopeIdentifier(scope.tenantId, 'tenantId');
  const workspaceId = validateScopeIdentifier(scope.workspaceId, 'workspaceId');
  const principalId =
    scope.principalId !== undefined && scope.principalId !== null
      ? validateScopeIdentifier(scope.principalId, 'principalId')
      : null;
  return { tenantId, workspaceId, principalId };
}

/**
 * Assert that a target scope matches the caller's tenantId and workspaceId.
 * Fails closed with CROSS_TENANT_ACCESS_DENIED on any mismatch.
 */
export function assertScopeBoundary(callerScope, targetScope, context = 'operation') {
  const caller = validateTenantScope(callerScope);
  if (!targetScope) return caller;
  const target = validateTenantScope(targetScope);
  if (caller.tenantId !== target.tenantId || caller.workspaceId !== target.workspaceId) {
    throw makeTenantError(
      'CROSS_TENANT_ACCESS_DENIED',
      `Cross-tenant/workspace ${context} denied: caller=${caller.tenantId}:${caller.workspaceId} target=${target.tenantId}:${target.workspaceId}`,
      {
        caller_tenant_id: caller.tenantId,
        caller_workspace_id: caller.workspaceId,
        target_tenant_id: target.tenantId,
        target_workspace_id: target.workspaceId,
        context,
      },
    );
  }
  return caller;
}

/**
 * Construct a strictly namespaced idempotency key: "<tenantId>:<workspaceId>:<idempotencyKey>".
 * Rejects keys attempting to embed foreign tenant/workspace prefixes or control characters.
 */
export function scopedIdempotencyKey({ tenantId, workspaceId, idempotencyKey }) {
  const scope = validateTenantScope({ tenantId, workspaceId });
  if (
    typeof idempotencyKey !== 'string' ||
    idempotencyKey.length === 0 ||
    idempotencyKey.length > 256 ||
    CONTROL_CHAR_RE.test(idempotencyKey)
  ) {
    throw makeTenantError('INVALID_TENANT_SCOPE', 'idempotencyKey must be a non-empty string (1..256 chars, no control chars)');
  }
  // Reject attempts to smuggle another tenant/workspace prefix via colon-separated spoofing
  const colonParts = idempotencyKey.split(':');
  if (colonParts.length >= 3 && (colonParts[0] !== scope.tenantId || colonParts[1] !== scope.workspaceId)) {
    throw makeTenantError(
      'CROSS_TENANT_ACCESS_DENIED',
      'Idempotency key contains foreign tenant/workspace namespace prefix',
      { caller_tenant_id: scope.tenantId, caller_workspace_id: scope.workspaceId },
    );
  }
  const prefix = `${scope.tenantId}:${scope.workspaceId}:`;
  return idempotencyKey.startsWith(prefix) ? idempotencyKey : prefix + idempotencyKey;
}

/**
 * Create and verify an isolated 0700 workspace directory under <baseDir>/tenants/<tenantId>/workspaces/<workspaceId>.
 */
export function verifyWorkspaceDirNoEscape(baseDir, tenantId, workspaceId) {
  const scope = validateTenantScope({ tenantId, workspaceId });
  const realTenantDir = verifyTenantDirNoEscape(baseDir, scope.tenantId);
  const realWorkspacesRoot = ensureSafeSubdir(realTenantDir, 'workspaces', {
    tenant_id: scope.tenantId,
    workspace_id: scope.workspaceId,
    stage: 'workspaces_root',
  });
  const realWorkspaceDir = ensureSafeSubdir(realWorkspacesRoot, scope.workspaceId, {
    tenant_id: scope.tenantId,
    workspace_id: scope.workspaceId,
    stage: 'workspace_dir',
  });
  if (realWorkspaceDir !== join(realTenantDir, 'workspaces', scope.workspaceId)) {
    throw makeTenantError(
      'TENANT_PATH_ESCAPE',
      'Workspace directory escaped tenant containment boundary',
      { tenant_id: scope.tenantId, workspace_id: scope.workspaceId, real_dir: realWorkspaceDir },
    );
  }
  return realWorkspaceDir;
}

/**
 * Multi-Tenant / Multi-Workspace Broker Host.
 * Isolates each (tenantId, workspaceId) into its own physical 0700 directory with independent
 * TxCoordinator (budget, idempotency ledger, process lock), policy bundle, principal allowlist,
 * and Ed25519 signed witness chain.
 */
export class MultiTenantBrokerHost {
  constructor({ baseDir }) {
    if (!baseDir || typeof baseDir !== 'string') {
      throw makeTenantError('INVALID_CONFIG', 'baseDir is required for MultiTenantBrokerHost');
    }
    this.baseDir = resolve(baseDir);
    mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    this._partitions = new Map();
  }

  _partitionKey(tenantId, workspaceId) {
    const scope = validateTenantScope({ tenantId, workspaceId });
    return `${scope.tenantId}:${scope.workspaceId}`;
  }

  registerWorkspace({
    tenantId,
    workspaceId,
    policy = { default_decision: 'DENY', rules: {} },
    budgetLimit = 1000,
    approverPublicKeyPem,
    adapter,
    principals = null,
    delegations = null,
    argRules = {},
    dlpConfig = { enabled: true, mode: 'block', check_secrets: true, check_pii: false },
    ifcEnabled = true,
  }) {
    const scope = validateTenantScope({ tenantId, workspaceId });
    const pKey = `${scope.tenantId}:${scope.workspaceId}`;
    if (this._partitions.has(pKey)) {
      throw makeTenantError('WORKSPACE_ALREADY_EXISTS', `Workspace already registered: ${pKey}`, scope);
    }
    if (!approverPublicKeyPem || !adapter) {
      throw makeTenantError('INVALID_CONFIG', 'approverPublicKeyPem and adapter are required');
    }
    let allowedPrincipals = null;
    if (Array.isArray(principals)) {
      allowedPrincipals = new Set(principals.map((p) => validateScopeIdentifier(p, 'principalId')));
    }

    const wsDir = verifyWorkspaceDirNoEscape(this.baseDir, scope.tenantId, scope.workspaceId);
    const txDir = join(wsDir, 'tx');
    const witnessDir = join(wsDir, 'witness');
    mkdirSync(txDir, { recursive: true, mode: 0o700 });
    mkdirSync(witnessDir, { recursive: true, mode: 0o700 });

    const policyCopy = JSON.parse(JSON.stringify(policy || { default_decision: 'DENY', rules: {} }));
    const policyPath = join(wsDir, 'policy.json');
    atomicWriteFsync(policyPath, JSON.stringify(policyCopy, null, 2) + '\n', { mode: 0o600 });

    const keyringPath = join(witnessDir, 'signed-keyring.json');
    const rotationLogPath = defaultRotationLogPath(keyringPath);
    const witnessLogPath = join(witnessDir, 'signed-chain.jsonl');
    if (!existsSync(keyringPath)) {
      initSignedWitnessKeyring(keyringPath, { rotationLogPath });
    }

    let resolvedDelegations = delegations;
    if (!resolvedDelegations && allowedPrincipals) {
      resolvedDelegations = {};
      for (const p of allowedPrincipals) {
        resolvedDelegations[p] = { allowed_tools: ['*'], max_single_cost: Number(budgetLimit) };
      }
    }
    const coordinator = new TxCoordinator({
      stateDir: txDir,
      witnessDir: join(witnessDir, 'tx-witness'),
      approverPublicKeyPem,
      budgetLimit,
      argRules,
      dlpConfig,
      ifcEnabled,
      delegations: resolvedDelegations || {},
      adapter,
    });

    const partition = {
      tenantId: scope.tenantId,
      workspaceId: scope.workspaceId,
      wsDir,
      txDir,
      witnessDir,
      policyPath,
      policy: policyCopy,
      allowedPrincipals,
      keyringPath,
      rotationLogPath,
      witnessLogPath,
      coordinator,
    };
    this._partitions.set(pKey, partition);
    appendSignedWitnessEntry(
      witnessLogPath,
      keyringPath,
      { event: 'WORKSPACE_REGISTERED', tenant_id: scope.tenantId, workspace_id: scope.workspaceId, budget_limit: Number(budgetLimit) },
      { rotationLogPath },
    );

    return {
      tenantId: scope.tenantId,
      workspaceId: scope.workspaceId,
      workspaceDir: wsDir,
      policyPath,
      keyringPath,
      witnessLogPath,
    };
  }

  _requirePartition(tenantId, workspaceId) {
    const pKey = this._partitionKey(tenantId, workspaceId);
    const part = this._partitions.get(pKey);
    if (!part) {
      throw makeTenantError('TENANT_NOT_FOUND', `Workspace partition not registered: ${pKey}`);
    }
    return part;
  }

  forScope({ tenantId, workspaceId, principalId }) {
    const scope = validateTenantScope({ tenantId, workspaceId, principalId });
    if (!scope.principalId) {
      throw makeTenantError('INVALID_TENANT_SCOPE', 'principalId is required for scoped broker handle');
    }
    const part = this._requirePartition(scope.tenantId, scope.workspaceId);
    if (part.allowedPrincipals && !part.allowedPrincipals.has(scope.principalId)) {
      throw makeTenantError(
        'CROSS_TENANT_ACCESS_DENIED',
        `Principal '${scope.principalId}' is not authorized for ${scope.tenantId}:${scope.workspaceId}`,
        { tenant_id: scope.tenantId, workspace_id: scope.workspaceId, principal_id: scope.principalId },
      );
    }

    const callerScope = Object.freeze({
      tenantId: scope.tenantId,
      workspaceId: scope.workspaceId,
      principalId: scope.principalId,
    });

    return Object.freeze({
      scope: callerScope,

      getWorkspaceDir(targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'workspace_dir');
        return part.wsDir;
      },

      getPolicy(targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'policy_read');
        return JSON.parse(JSON.stringify(part.policy));
      },

      getBudget(targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'budget_read');
        return part.coordinator._withLock(() => {
          part.coordinator._verifyAndLoadLocked();
          const b = part.coordinator.ledger.budget;
          return {
            limit: b.total_limit,
            reserved: b.reserved,
            spent: b.committed,
            committed: b.committed,
            available: b.total_limit - b.reserved - b.committed,
          };
        });
      },

      explainAction(action, targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'policy_explain');
        const budget = this.getBudget();
        return explainPolicyDecision(part.policy, action, {
          tenantId: callerScope.tenantId,
          workspaceId: callerScope.workspaceId,
          principalId: callerScope.principalId,
          budgetRemaining: budget.available,
        });
      },

      async executeAction({
        idempotencyKey,
        server = 'broker',
        tool,
        target = '',
        args = {},
        cost = 0,
        approval,
        targetScope = null,
      }) {
        assertScopeBoundary(callerScope, targetScope, 'action_execute');
        const scopedKey = scopedIdempotencyKey({
          tenantId: callerScope.tenantId,
          workspaceId: callerScope.workspaceId,
          idempotencyKey,
        });

        const budget = this.getBudget();
        const explained = explainPolicyDecision(
          part.policy,
          { op: tool, args, cost },
          {
            tenantId: callerScope.tenantId,
            workspaceId: callerScope.workspaceId,
            principalId: callerScope.principalId,
            budgetRemaining: budget.available,
          },
        );
        if (explained.decision === 'DENY') {
          const isBudget = explained.reasons.some((r) => r.code === 'BUDGET_EXCEEDED' || r.code === 'BUDGET_LIMIT_EXCEEDED');
          const errCode = isBudget ? 'TENANT_QUOTA_EXCEEDED' : (explained.reasons[0]?.code || 'POLICY_DENIED');
          return {
            ok: false,
            code: errCode,
            decision: 'DENY',
            explanation: explained,
          };
        }

        const res = await part.coordinator.executeTransaction({
          idempotency_key: scopedKey,
          server,
          tool,
          target,
          args,
          cost,
          principal_id: callerScope.principalId,
          approval,
        });

        if (!res.ok && res.code === 'BUDGET_EXCEEDED') {
          return { ...res, code: 'TENANT_QUOTA_EXCEEDED', tx_code: 'BUDGET_EXCEEDED' };
        }

        appendSignedWitnessEntry(
          part.witnessLogPath,
          part.keyringPath,
          {
            event: res.ok ? 'ACTION_COMMITTED' : 'ACTION_REJECTED',
            tenant_id: callerScope.tenantId,
            workspace_id: callerScope.workspaceId,
            principal_id: callerScope.principalId,
            scoped_idempotency_key: scopedKey,
            tool,
            cost,
            ok: Boolean(res.ok),
            code: res.code || null,
          },
          { rotationLogPath: part.rotationLogPath },
        );

        return { ...res, scoped_idempotency_key: scopedKey, explanation: explained };
      },

      readReceipt(idempotencyKey, targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'receipt_read');
        const scopedKey = scopedIdempotencyKey({
          tenantId: callerScope.tenantId,
          workspaceId: callerScope.workspaceId,
          idempotencyKey,
        });
        const tx = part.coordinator.getTransaction(scopedKey);
        if (!tx) return null;
        return { ...tx, tenant_id: callerScope.tenantId, workspace_id: callerScope.workspaceId };
      },

      verifyWitness(targetScope = null) {
        assertScopeBoundary(callerScope, targetScope, 'witness_verify');
        const pubKr = extractPublicWitnessKeyring(part.keyringPath);
        const rotLines = readFileSync(part.rotationLogPath, 'utf8').split('\n').filter(Boolean);
        const logLines = existsSync(part.witnessLogPath)
          ? readFileSync(part.witnessLogPath, 'utf8').split('\n').filter(Boolean)
          : [];
        return verifySignedWitnessChainOffline(logLines, pubKr, rotLines);
      },
    });
  }
}
