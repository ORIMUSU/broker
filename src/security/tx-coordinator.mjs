// ORIMUSU Broker Stage A-2: Minimal 10-Stage Transaction Control & Reconciliation Coordinator
// Guarantees:
// 1. Propose -> 2. Admissibility (Arg Policy + IFC Taint + DLP) -> 3. Auth/Delegation ->
// 4. Ed25519 Signed Approval (single-use nonce) -> 5. Durable Budget Reserve ->
// 6. External Adapter Execute -> 7. Unknown/Timeout Preserves Reservation (NEVER auto-release) ->
// 8. Crash/Restart Recovery Replay -> 9. Duplicate Execution Rejection ->
// 10. Independent Read-Back Reconciliation (Commit/Release) + Hash-Chained Witnessed Audit Log.
// Zero external dependencies (Node.js built-ins + Broker internal modules only).
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { evaluateArgPolicy } from '../mcp/arg-policy.mjs';
import { inspectOutboundDlp } from './dlp.mjs';
import { SessionTaintTracker } from './ifc-taint.mjs';
import { readWitnessAnchor, writeWitnessAnchor } from './witness-anchor.mjs';

export const TX_APPROVAL_DOMAIN = 'orimusu-broker-tx-v1';
export const GENESIS_AUDIT_HASH = '0'.repeat(64);

function sha256Hex(str) {
  return createHash('sha256').update(str).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function atomicWriteFsync(filePath, content) {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, '.tx-tmp-' + process.pid + '-' + randomBytes(6).toString('hex'));
  const fd = openSync(tmp, 'w', 0o600);
  try {
    writeSync(fd, content, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}

/**
 * Generate an Ed25519 key pair for signing and verifying transaction approvals.
 */
export function generateApproverKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

/**
 * Compute canonical digest of a transaction proposal.
 */
export function computeProposalDigest({ idempotency_key, server, tool, target, args, cost, principal_id }) {
  return sha256Hex(
    canonicalJson({
      idempotency_key,
      server,
      tool,
      target: target ?? '',
      args: args ?? {},
      cost: Number(cost ?? 0),
      principal_id,
    })
  );
}

/**
 * Create an Ed25519-signed approval bound to a specific proposal digest, idempotency key,
 * single-use nonce, approver identity, and expiry timestamp.
 */
export function signTxApproval({
  proposal_digest,
  idempotency_key,
  nonce = randomBytes(16).toString('hex'),
  approver_id = 'owner-1',
  expires_at,
  privateKeyPem,
}) {
  const payload = {
    domain: TX_APPROVAL_DOMAIN,
    proposal_digest,
    idempotency_key,
    nonce,
    approver_id,
    expires_at,
  };
  const msg = Buffer.from(canonicalJson(payload), 'utf8');
  const sig = cryptoSign(null, msg, privateKeyPem).toString('base64');
  return { ...payload, signature_b64: sig };
}

/**
 * Verify an Ed25519-signed approval against expected proposal digest & clock.
 */
export function verifyTxApproval(approval, { expectedDigest, expectedIdempotencyKey, publicKeyPem, nowMs = Date.now() }) {
  if (!approval || typeof approval !== 'object') {
    return { ok: false, code: 'APPROVAL_MISSING', reason: 'signed approval is required' };
  }
  if (approval.domain !== TX_APPROVAL_DOMAIN) {
    return { ok: false, code: 'APPROVAL_DOMAIN_MISMATCH', reason: 'invalid approval domain' };
  }
  if (approval.proposal_digest !== expectedDigest || approval.idempotency_key !== expectedIdempotencyKey) {
    return { ok: false, code: 'APPROVAL_DIGEST_MISMATCH', reason: 'approval does not match proposal' };
  }
  if (typeof approval.nonce !== 'string' || approval.nonce.length < 8) {
    return { ok: false, code: 'APPROVAL_NONCE_INVALID', reason: 'approval nonce invalid' };
  }
  if (!Number.isFinite(approval.expires_at) || approval.expires_at <= nowMs) {
    return { ok: false, code: 'APPROVAL_EXPIRED', reason: 'approval expired' };
  }
  if (typeof approval.signature_b64 !== 'string' || !approval.signature_b64) {
    return { ok: false, code: 'APPROVAL_SIGNATURE_INVALID', reason: 'missing signature' };
  }
  const payload = {
    domain: approval.domain,
    proposal_digest: approval.proposal_digest,
    idempotency_key: approval.idempotency_key,
    nonce: approval.nonce,
    approver_id: approval.approver_id,
    expires_at: approval.expires_at,
  };
  let valid = false;
  try {
    valid = cryptoVerify(
      null,
      Buffer.from(canonicalJson(payload), 'utf8'),
      publicKeyPem,
      Buffer.from(approval.signature_b64, 'base64')
    );
  } catch {
    valid = false;
  }
  if (!valid) {
    return { ok: false, code: 'APPROVAL_SIGNATURE_INVALID', reason: 'Ed25519 verification failed' };
  }
  return { ok: true };
}

/**
 * Deterministic stateful mock external adapter backed by a disk file so external state
 * survives OS process crashes (SIGKILL) and supports independent read-back verification.
 * Fault modes: 'normal' | 'timeout_after_commit' | 'disconnect_before_commit' | 'permanent_reject'
 */
export class MockExternalAdapter {
  constructor({ statePath, faultMode = 'normal' } = {}) {
    if (!statePath) throw new Error('MockExternalAdapter requires statePath');
    this.statePath = statePath;
    this.faultMode = faultMode;
    this._ensureFile();
  }

  _ensureFile() {
    if (!existsSync(this.statePath)) {
      atomicWriteFsync(
        this.statePath,
        JSON.stringify({ v: 1, committed: {}, execute_calls: 0, readback_calls: 0 }) + '\n'
      );
    }
  }

  _read() {
    this._ensureFile();
    return JSON.parse(readFileSync(this.statePath, 'utf8'));
  }

  _write(data) {
    atomicWriteFsync(this.statePath, JSON.stringify(data) + '\n');
  }

  setFaultMode(mode) {
    this.faultMode = mode;
  }

  getStats() {
    const data = this._read();
    return {
      committedCount: Object.keys(data.committed).length,
      committedKeys: Object.keys(data.committed),
      executeCalls: data.execute_calls,
      readbackCalls: data.readback_calls,
      committed: data.committed,
    };
  }

  async execute({ idempotency_key, server, tool, target, args, cost }) {
    const data = this._read();
    data.execute_calls += 1;

    if (this.faultMode === 'disconnect_before_commit') {
      this._write(data);
      const err = new Error('Simulated ECONNRESET before external commit');
      err.code = 'ECONNRESET';
      throw err;
    }

    if (this.faultMode === 'permanent_reject') {
      this._write(data);
      return { ok: false, definite_not_executed: true, code: 'EXTERNAL_BUSINESS_REJECT', reason: 'rejected by upstream' };
    }

    // Record side effect on external service (if called twice with same key, track duplicate count explicitly!)
    const prev = data.committed[idempotency_key];
    const extId = prev ? prev.external_tx_id : 'ext-' + sha256Hex(idempotency_key).slice(0, 12);
    data.committed[idempotency_key] = {
      external_tx_id: extId,
      server,
      tool,
      target,
      args,
      cost,
      executions: (prev ? prev.executions : 0) + 1,
      committed_at: Date.now(),
    };
    this._write(data);

    if (this.faultMode === 'timeout_after_commit') {
      const err = new Error('Simulated ETIMEDOUT after external commit');
      err.code = 'ETIMEDOUT';
      throw err;
    }

    return { ok: true, external_tx_id: extId };
  }

  async readBack(idempotency_key) {
    const data = this._read();
    data.readback_calls += 1;
    this._write(data);
    const rec = data.committed[idempotency_key];
    if (!rec) {
      return { ok: true, executed: false, idempotency_key };
    }
    return {
      ok: true,
      executed: true,
      idempotency_key,
      external_tx_id: rec.external_tx_id,
      executions: rec.executions,
      cost: rec.cost,
    };
  }
}

/**
 * 10-Stage Transaction Coordinator with fail-closed persistence, Ed25519 approval verification,
 * durable Reserve/Commit/Release budget accounting, crash recovery, and independent read-back.
 */
export class TxCoordinator {
  constructor({
    stateDir,
    witnessDir = null,
    approverPublicKeyPem,
    budgetLimit = 10000,
    argRules = {},
    dlpConfig = { enabled: true, mode: 'block', check_secrets: true, check_pii: false },
    ifcEnabled = true,
    delegations = {},
    adapter,
    nowMs = () => Date.now(),
  }) {
    if (!stateDir) throw new Error('TxCoordinator requires stateDir');
    if (!approverPublicKeyPem) throw new Error('TxCoordinator requires approverPublicKeyPem');
    if (!adapter) throw new Error('TxCoordinator requires adapter');

    this.stateDir = stateDir;
    this.witnessDir = witnessDir || join(stateDir, 'witness');
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    mkdirSync(this.witnessDir, { recursive: true, mode: 0o700 });

    this.ledgerPath = join(this.stateDir, 'tx-ledger.json');
    this.ledgerWitnessPath = join(this.witnessDir, 'tx-ledger.witness.json');
    this.auditPath = join(this.stateDir, 'tx-audit.jsonl');
    this.auditWitnessPath = join(this.witnessDir, 'tx-audit.witness.json');
    this.ifcStatePath = join(this.stateDir, 'ifc-taint.json');

    this.approverPublicKeyPem = approverPublicKeyPem;
    this.defaultBudgetLimit = Number(budgetLimit);
    this.argRules = argRules;
    this.dlpConfig = dlpConfig;
    this.delegations = delegations;
    this.adapter = adapter;
    this.nowMs = nowMs;

    this.ifc = new SessionTaintTracker({ enabled: ifcEnabled, statePath: this.ifcStatePath });
    this.corrupted = null;
    this.ledger = null;
    // [H-A2-1] Per-idempotency-key promise chain serializing reconcile() calls.
    this._reconcileLocks = new Map();

    this._loadAndRecover();
  }

  _defaultLedger() {
    return {
      v: 1,
      budget: {
        total_limit: this.defaultBudgetLimit,
        committed: 0,
        reserved: 0,
      },
      transactions: {},
      consumed_nonces: {},
    };
  }

  _verifyLedgerIntegrity() {
    const exists = existsSync(this.ledgerPath);
    let raw = null;
    if (exists) {
      try { raw = readFileSync(this.ledgerPath, 'utf8'); } catch { raw = null; }
    }
    const w = readWitnessAnchor(this.ledgerWitnessPath);
    if (!w.ok) {
      return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger witness invalid: ' + w.reason };
    }
    if (!w.missing) {
      if (raw === null) {
        return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger file missing while witness exists' };
      }
      if (sha256Hex(raw) !== w.record.state_sha256) {
        return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger hash mismatch against external witness' };
      }
    } else if (exists && raw !== null) {
      // Ledger exists without witness -> fail closed if non-empty
      return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger exists without external witness anchor' };
    }

    if (raw === null) {
      return { ok: true, ledger: this._defaultLedger(), fresh: true };
    }
    try {
      const parsed = JSON.parse(raw);
      if (
        !parsed ||
        typeof parsed !== 'object' ||
        !parsed.budget ||
        typeof parsed.budget.total_limit !== 'number' ||
        typeof parsed.budget.committed !== 'number' ||
        typeof parsed.budget.reserved !== 'number' ||
        !parsed.transactions ||
        typeof parsed.transactions !== 'object' ||
        !parsed.consumed_nonces ||
        typeof parsed.consumed_nonces !== 'object'
      ) {
        return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger schema invalid' };
      }
      return { ok: true, ledger: parsed, fresh: false };
    } catch {
      return { ok: false, code: 'TX_STATE_CORRUPTED', reason: 'ledger JSON corrupted' };
    }
  }

  verifyAuditChain() {
    const exists = existsSync(this.auditPath);
    let raw = null;
    if (exists) {
      try { raw = readFileSync(this.auditPath, 'utf8'); } catch { raw = null; }
    }
    const w = readWitnessAnchor(this.auditWitnessPath);
    if (!w.ok) {
      return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'audit witness invalid: ' + w.reason };
    }
    if (!w.missing && raw === null) {
      return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'audit log deleted while witness exists' };
    }
    if (w.missing && exists && raw && raw.trim().length > 0) {
      return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'audit log exists without witness anchor' };
    }

    const lines = raw ? raw.split('\n').filter(Boolean) : [];
    let prevHash = GENESIS_AUDIT_HASH;
    for (let i = 0; i < lines.length; i++) {
      let entry;
      try {
        entry = JSON.parse(lines[i]);
      } catch {
        return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'corrupted JSON at audit line ' + (i + 1) };
      }
      if (entry.seq !== i + 1 || entry.prev_hash !== prevHash) {
        return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'hash chain broken at audit line ' + (i + 1) };
      }
      const { entry_hash, ...body } = entry;
      const expected = sha256Hex(canonicalJson(body));
      if (entry_hash !== expected) {
        return { ok: false, code: 'AUDIT_INTEGRITY_VIOLATION', reason: 'entry digest tampered at audit line ' + (i + 1) };
      }
      prevHash = entry_hash;
    }

    if (!w.missing) {
      if (w.record.count !== lines.length || w.record.head_hash !== prevHash) {
        return {
          ok: false,
          code: 'AUDIT_INTEGRITY_VIOLATION',
          reason: 'audit log truncated or modified vs witness (expected count=' + w.record.count + ', got ' + lines.length + ')',
        };
      }
    }
    return { ok: true, count: lines.length, head_hash: prevHash };
  }

  _persistLedger() {
    if (this.corrupted) {
      throw Object.assign(new Error(this.corrupted.reason), { code: this.corrupted.code });
    }
    const raw = JSON.stringify(this.ledger, null, 2) + '\n';
    atomicWriteFsync(this.ledgerPath, raw);
    writeWitnessAnchor(this.ledgerWitnessPath, { state_sha256: sha256Hex(raw) });
  }

  _appendAudit(eventType, details = {}) {
    const chk = this.verifyAuditChain();
    if (!chk.ok) {
      this.corrupted = chk;
      throw Object.assign(new Error(chk.reason), { code: chk.code });
    }
    const seq = chk.count + 1;
    const prev_hash = chk.head_hash;
    const body = {
      seq,
      at: this.nowMs(),
      event: eventType,
      prev_hash,
      ...details,
    };
    const entry_hash = sha256Hex(canonicalJson(body));
    const fullEntry = { ...body, entry_hash };
    const prevRaw = existsSync(this.auditPath) ? readFileSync(this.auditPath, 'utf8') : '';
    const nextRaw = prevRaw + JSON.stringify(fullEntry) + '\n';
    atomicWriteFsync(this.auditPath, nextRaw);
    writeWitnessAnchor(this.auditWitnessPath, { count: seq, head_hash: entry_hash });
    return fullEntry;
  }

  _loadAndRecover() {
    const lChk = this._verifyLedgerIntegrity();
    if (!lChk.ok) {
      this.corrupted = lChk;
      return;
    }
    const aChk = this.verifyAuditChain();
    if (!aChk.ok) {
      this.corrupted = aChk;
      return;
    }
    // [M-A2-2] Cross-check ledger freshness against audit history. If the ledger and its
    // witness were both deleted while the audit log (or its witness) still records history,
    // refuse to start from a fresh empty ledger (which would allow replay of consumed keys/nonces).
    if (lChk.fresh) {
      const auditHasHistory =
        aChk.count > 0 || existsSync(this.auditPath) || existsSync(this.auditWitnessPath);
      if (auditHasHistory) {
        this.corrupted = {
          ok: false,
          code: 'TX_STATE_CORRUPTED',
          reason: 'ledger and ledger witness missing while audit history exists',
        };
        return;
      }
    } else {
      const txCount = Object.keys(lChk.ledger.transactions).length;
      const nonceCount = Object.keys(lChk.ledger.consumed_nonces).length;
      const auditEmpty = aChk.count === 0 && !existsSync(this.auditWitnessPath);
      if (auditEmpty && (txCount > 0 || nonceCount > 0 || lChk.ledger.budget.committed > 0 || lChk.ledger.budget.reserved > 0)) {
        this.corrupted = {
          ok: false,
          code: 'AUDIT_INTEGRITY_VIOLATION',
          reason: 'ledger records transactions but audit log history is missing',
        };
        return;
      }
    }
    this.ledger = lChk.ledger;
    if (lChk.fresh) {
      this._persistLedger();
    }

    // Stage 8: Crash recovery — any transaction left in RESERVED or IN_FLIGHT on disk
    // after a crash/restart is promoted to UNKNOWN while preserving its budget reservation.
    let recoveredCount = 0;
    for (const tx of Object.values(this.ledger.transactions)) {
      if (tx.state === 'IN_FLIGHT' || tx.state === 'RESERVED') {
        tx.state = 'UNKNOWN';
        tx.recovered_after_restart = true;
        tx.updated_at = this.nowMs();
        recoveredCount += 1;
        this._appendAudit('TX_CRASH_RECOVERED_TO_UNKNOWN', {
          idempotency_key: tx.idempotency_key,
          cost: tx.cost,
          reservation_held: true,
        });
      }
    }
    if (recoveredCount > 0) {
      this._persistLedger();
    }
  }

  _checkHealthy() {
    if (this.corrupted) {
      return { ok: false, code: this.corrupted.code, reason: this.corrupted.reason };
    }
    const lChk = this._verifyLedgerIntegrity();
    if (!lChk.ok) {
      this.corrupted = lChk;
      return lChk;
    }
    const aChk = this.verifyAuditChain();
    if (!aChk.ok) {
      this.corrupted = aChk;
      return aChk;
    }
    return { ok: true };
  }

  getBudgetSnapshot() {
    if (!this.ledger) return null;
    const { total_limit, committed, reserved } = this.ledger.budget;
    return {
      total_limit,
      committed,
      reserved,
      available: total_limit - committed - reserved,
    };
  }

  getTransaction(idempotency_key) {
    if (!this.ledger) return null;
    return this.ledger.transactions[idempotency_key] || null;
  }

  listPendingRecovery() {
    if (!this.ledger) return [];
    return Object.values(this.ledger.transactions).filter((t) => t.state === 'UNKNOWN');
  }

  /**
   * Execute Stages 1–7 (Propose -> Admissibility -> Auth/Delegation -> Ed25519 Signed Approval ->
   * Budget Reserve -> External Execute -> Unknown/Commit/Release handling).
   */
  async executeTransaction({
    idempotency_key,
    server,
    tool,
    target = '',
    args = {},
    cost = 0,
    principal_id,
    session_id = null,
    approval,
    simulateCrashBeforeResponse = null,
  }) {
    const health = this._checkHealthy();
    if (!health.ok) return health;

    if (typeof idempotency_key !== 'string' || !idempotency_key) {
      return { ok: false, code: 'IDEMPOTENCY_KEY_REQUIRED', reason: 'idempotency_key is required' };
    }
    if (!Number.isFinite(cost) || cost < 0) {
      return { ok: false, code: 'INVALID_COST', reason: 'cost must be a non-negative finite number' };
    }

    // Stage 9: Duplicate execution / replay rejection by idempotency_key
    const existing = Object.hasOwn(this.ledger.transactions, idempotency_key) ? this.ledger.transactions[idempotency_key] : undefined;
    if (existing) {
      if (existing.state === 'UNKNOWN' || existing.state === 'IN_FLIGHT') {
        this._appendAudit('TX_DUPLICATE_REJECTED', { idempotency_key, state: existing.state, code: 'TX_IN_FLIGHT_UNKNOWN' });
        return {
          ok: false,
          code: 'TX_IN_FLIGHT_UNKNOWN',
          state: existing.state,
          reason: 'transaction outcome is UNKNOWN; reconcile via read-back before any retry',
        };
      }
      if (existing.state === 'COMMITTED' || existing.state === 'RESERVED') {
        this._appendAudit('TX_DUPLICATE_REJECTED', { idempotency_key, state: existing.state, code: 'DUPLICATE_IDEMPOTENCY_KEY' });
        return {
          ok: false,
          code: 'DUPLICATE_IDEMPOTENCY_KEY',
          state: existing.state,
          reason: 'idempotency_key already committed or reserved',
        };
      }
      // If previously RELEASED (verified non-executed), require a fresh idempotency_key for audit clarity.
      this._appendAudit('TX_DUPLICATE_REJECTED', { idempotency_key, state: existing.state, code: 'IDEMPOTENCY_KEY_ALREADY_CLOSED' });
      return {
        ok: false,
        code: 'IDEMPOTENCY_KEY_ALREADY_CLOSED',
        state: existing.state,
        reason: 'idempotency_key already closed as RELEASED; issue a new idempotency_key for retry',
      };
    }

    // Stage 1: Propose (canonical digest)
    const proposal_digest = computeProposalDigest({ idempotency_key, server, tool, target, args, cost, principal_id });
    this._appendAudit('TX_PROPOSED', { idempotency_key, server, tool, principal_id, cost, proposal_digest });

    // Stage 2: Admissibility (Arg Policy + IFC Taint + DLP)
    const toolKey = server + '/' + tool;
    if (this.argRules && typeof this.argRules === 'object' && Object.hasOwn(this.argRules, toolKey) && this.argRules[toolKey]) {
      const argRes = evaluateArgPolicy(this.argRules[toolKey], args, 'DENY');
      if (argRes.action === 'DENY') {
        this._appendAudit('TX_ADMISSIBILITY_DENIED', { idempotency_key, stage: 'arg_policy', code: argRes.code || 'ARG_POLICY_DENY' });
        return { ok: false, code: argRes.code || 'ARG_POLICY_DENY', reason: argRes.reason || 'denied by arg policy' };
      }
    }
    const dlpRes = inspectOutboundDlp(args, this.dlpConfig);
    if (dlpRes.blocked) {
      this._appendAudit('TX_ADMISSIBILITY_DENIED', { idempotency_key, stage: 'dlp', code: dlpRes.code || 'DLP_BLOCKED' });
      return { ok: false, code: dlpRes.code || 'DLP_BLOCKED', reason: 'blocked by outbound DLP' };
    }
    const ifcKey = principal_id;
    const ifcRes = this.ifc.checkEgress(ifcKey, { tool, server });
    if (ifcRes.blocked) {
      this._appendAudit('TX_ADMISSIBILITY_DENIED', { idempotency_key, stage: 'ifc', code: ifcRes.code });
      return { ok: false, code: ifcRes.code, reason: ifcRes.reason };
    }
    if (session_id) {
      const sessIfc = this.ifc.checkEgress(session_id, { tool, server });
      if (sessIfc.blocked) {
        this._appendAudit('TX_ADMISSIBILITY_DENIED', { idempotency_key, stage: 'ifc_session', code: sessIfc.code });
        return { ok: false, code: sessIfc.code, reason: sessIfc.reason };
      }
    }

    // Stage 3: Auth & Delegation
    // [M-A2-1] Own-property lookup only: prototype keys ('toString', 'constructor', ...) are never delegations.
    const delegation =
      typeof principal_id === 'string' &&
      this.delegations &&
      typeof this.delegations === 'object' &&
      Object.hasOwn(this.delegations, principal_id)
        ? this.delegations[principal_id]
        : null;
    if (!delegation || typeof delegation !== 'object') {
      this._appendAudit('TX_AUTH_DENIED', { idempotency_key, principal_id, code: 'PRINCIPAL_NOT_AUTHORIZED' });
      return { ok: false, code: 'PRINCIPAL_NOT_AUTHORIZED', reason: 'principal has no active delegation' };
    }
    if (Number.isFinite(delegation.expires_at) && delegation.expires_at <= this.nowMs()) {
      this._appendAudit('TX_AUTH_DENIED', { idempotency_key, principal_id, code: 'DELEGATION_EXPIRED' });
      return { ok: false, code: 'DELEGATION_EXPIRED', reason: 'principal delegation expired' };
    }
    if (Array.isArray(delegation.allowed_tools) && !delegation.allowed_tools.includes(toolKey) && !delegation.allowed_tools.includes('*')) {
      this._appendAudit('TX_AUTH_DENIED', { idempotency_key, principal_id, toolKey, code: 'DELEGATION_SCOPE_DENIED' });
      return { ok: false, code: 'DELEGATION_SCOPE_DENIED', reason: 'tool outside delegation scope' };
    }
    if (Number.isFinite(delegation.max_single_cost) && cost > delegation.max_single_cost) {
      this._appendAudit('TX_AUTH_DENIED', { idempotency_key, principal_id, cost, code: 'DELEGATION_COST_EXCEEDED' });
      return { ok: false, code: 'DELEGATION_COST_EXCEEDED', reason: 'cost exceeds delegation cap' };
    }

    // Stage 4: Ed25519 Signed Approval & single-use nonce consumption
    const appChk = verifyTxApproval(approval, {
      expectedDigest: proposal_digest,
      expectedIdempotencyKey: idempotency_key,
      publicKeyPem: this.approverPublicKeyPem,
      nowMs: this.nowMs(),
    });
    if (!appChk.ok) {
      this._appendAudit('TX_APPROVAL_DENIED', { idempotency_key, code: appChk.code });
      return appChk;
    }
    if (Object.hasOwn(this.ledger.consumed_nonces, approval.nonce)) {
      this._appendAudit('TX_APPROVAL_REPLAY_REJECTED', { idempotency_key, nonce: approval.nonce, code: 'APPROVAL_ALREADY_CONSUMED' });
      return { ok: false, code: 'APPROVAL_ALREADY_CONSUMED', reason: 'approval nonce already consumed' };
    }

    // Stage 5: Durable Budget Reserve BEFORE external execution
    const available = this.ledger.budget.total_limit - this.ledger.budget.committed - this.ledger.budget.reserved;
    if (cost > available) {
      this._appendAudit('TX_BUDGET_DENIED', { idempotency_key, cost, available, code: 'BUDGET_INSUFFICIENT' });
      return { ok: false, code: 'BUDGET_INSUFFICIENT', reason: 'insufficient available budget' };
    }

    this.ledger.consumed_nonces[approval.nonce] = { idempotency_key, consumed_at: this.nowMs() };
    this.ledger.budget.reserved += cost;
    const txRec = {
      idempotency_key,
      server,
      tool,
      target,
      cost,
      principal_id,
      proposal_digest,
      approval_nonce: approval.nonce,
      approver_id: approval.approver_id,
      state: 'RESERVED',
      external_tx_id: null,
      created_at: this.nowMs(),
      updated_at: this.nowMs(),
    };
    this.ledger.transactions[idempotency_key] = txRec;
    this._persistLedger();
    this._appendAudit('TX_BUDGET_RESERVED', {
      idempotency_key,
      cost,
      reserved: this.ledger.budget.reserved,
      available: this.ledger.budget.total_limit - this.ledger.budget.committed - this.ledger.budget.reserved,
    });

    // Stage 6: External Adapter Execute (mark IN_FLIGHT durably before invoking external side effect)
    txRec.state = 'IN_FLIGHT';
    txRec.updated_at = this.nowMs();
    this._persistLedger();
    this._appendAudit('TX_EXECUTE_DISPATCHED', { idempotency_key, server, tool });

    let extRes;
    try {
      extRes = await this.adapter.execute({ idempotency_key, server, tool, target, args, cost });
    } catch (err) {
      // Stage 7: Timeout / disconnect / unknown error -> MUST preserve budget reservation!
      txRec.state = 'UNKNOWN';
      txRec.last_error = err && err.code ? String(err.code) : (err ? err.message : 'UNKNOWN_ERROR');
      txRec.updated_at = this.nowMs();
      this._persistLedger();
      this._appendAudit('TX_OUTCOME_UNKNOWN', {
        idempotency_key,
        error_code: txRec.last_error,
        reservation_held: true,
        reserved: this.ledger.budget.reserved,
      });
      return {
        ok: false,
        code: 'TX_OUTCOME_UNKNOWN',
        state: 'UNKNOWN',
        idempotency_key,
        reservation_held: true,
        error_code: txRec.last_error,
      };
    }

    // Optional hook for real child-process crash test right after external execute, before local commit
    if (typeof simulateCrashBeforeResponse === 'function') {
      simulateCrashBeforeResponse();
    }

    if (extRes && extRes.ok) {
      // Normal deterministic success -> Commit
      txRec.state = 'COMMITTED';
      txRec.external_tx_id = extRes.external_tx_id || null;
      txRec.updated_at = this.nowMs();
      this.ledger.budget.reserved -= cost;
      this.ledger.budget.committed += cost;
      this._persistLedger();
      this._appendAudit('TX_COMMITTED', {
        idempotency_key,
        external_tx_id: txRec.external_tx_id,
        cost,
        committed: this.ledger.budget.committed,
        reserved: this.ledger.budget.reserved,
      });
      return {
        ok: true,
        state: 'COMMITTED',
        idempotency_key,
        external_tx_id: txRec.external_tx_id,
        budget: this.getBudgetSnapshot(),
      };
    }

    if (extRes && extRes.definite_not_executed === true) {
      // Definite business rejection (verified non-executed) -> Release reservation
      txRec.state = 'RELEASED';
      txRec.updated_at = this.nowMs();
      this.ledger.budget.reserved -= cost;
      this._persistLedger();
      this._appendAudit('TX_RELEASED_DEFINITE_REJECT', {
        idempotency_key,
        cost,
        code: extRes.code || 'EXTERNAL_REJECT',
        reserved: this.ledger.budget.reserved,
      });
      return {
        ok: false,
        state: 'RELEASED',
        code: extRes.code || 'EXTERNAL_REJECT',
        idempotency_key,
        reservation_held: false,
        budget: this.getBudgetSnapshot(),
      };
    }

    // Ambiguous adapter response -> Fail closed to UNKNOWN and hold reservation
    txRec.state = 'UNKNOWN';
    txRec.updated_at = this.nowMs();
    this._persistLedger();
    this._appendAudit('TX_OUTCOME_UNKNOWN', { idempotency_key, reason: 'ambiguous_response', reservation_held: true });
    return { ok: false, code: 'TX_OUTCOME_UNKNOWN', state: 'UNKNOWN', idempotency_key, reservation_held: true };
  }

  /**
   * Stage 10: Independent Read-Back Reconciliation for an UNKNOWN transaction.
   * Queries external ground truth and transitions deterministically to COMMITTED or RELEASED.
   */
  /**
   * [H-A2-1] Serialize reconcile() per idempotency_key so concurrent callers cannot both
   * observe UNKNOWN and both apply the budget transition.
   */
  async reconcile(idempotency_key) {
    const lockKey = typeof idempotency_key === 'string' ? idempotency_key : String(idempotency_key);
    const prev = this._reconcileLocks.get(lockKey) || Promise.resolve();
    let release;
    const gate = new Promise((r) => { release = r; });
    const tail = prev.then(() => gate);
    this._reconcileLocks.set(lockKey, tail);
    await prev;
    try {
      return await this._reconcileLocked(idempotency_key);
    } finally {
      release();
      if (this._reconcileLocks.get(lockKey) === tail) this._reconcileLocks.delete(lockKey);
    }
  }

  _readbackFailClosed(idempotency_key, detail) {
    try {
      this._appendAudit('TX_READBACK_FAILED', { idempotency_key, detail, reservation_held: true });
    } catch {
      // Audit append failure must not turn into a release; state stays UNKNOWN.
    }
    return {
      ok: false,
      code: 'READBACK_INVALID_OR_UNAVAILABLE',
      idempotency_key,
      state: 'UNKNOWN',
      reservation_held: true,
      detail,
    };
  }

  async _reconcileLocked(idempotency_key) {
    const health = this._checkHealthy();
    if (!health.ok) return health;

    const txRec = Object.hasOwn(this.ledger.transactions, idempotency_key) ? this.ledger.transactions[idempotency_key] : null;
    if (!txRec) {
      return { ok: false, code: 'TX_NOT_FOUND', reason: 'transaction not found: ' + idempotency_key };
    }
    if (txRec.state !== 'UNKNOWN' && txRec.state !== 'IN_FLIGHT') {
      return { ok: true, idempotency_key, state: txRec.state, already_final: true, budget: this.getBudgetSnapshot() };
    }
    if (txRec.state === 'IN_FLIGHT') {
      // Still executing in this process; do not reconcile an in-progress call.
      return { ok: false, code: 'TX_IN_FLIGHT_UNKNOWN', idempotency_key, state: 'IN_FLIGHT', reservation_held: true };
    }

    // [H-A2-2] Any thrown error or malformed response keeps UNKNOWN and the reservation.
    let rb;
    try {
      rb = await this.adapter.readBack(idempotency_key);
    } catch (err) {
      return this._readbackFailClosed(idempotency_key, 'readback_threw:' + (err && err.code ? String(err.code) : 'ERROR'));
    }

    // Re-verify state after the await before any transition.
    if (txRec.state !== 'UNKNOWN') {
      return { ok: true, idempotency_key, state: txRec.state, already_final: true, budget: this.getBudgetSnapshot() };
    }
    const health2 = this._checkHealthy();
    if (!health2.ok) return health2;

    if (
      !rb ||
      typeof rb !== 'object' ||
      rb.ok !== true ||
      typeof rb.executed !== 'boolean' ||
      rb.idempotency_key !== idempotency_key
    ) {
      return this._readbackFailClosed(idempotency_key, 'readback_response_invalid');
    }

    if (rb.executed) {
      txRec.state = 'COMMITTED';
      txRec.external_tx_id = rb.external_tx_id || null;
      txRec.reconciled_via_readback = true;
      txRec.updated_at = this.nowMs();
      this.ledger.budget.reserved -= txRec.cost;
      this.ledger.budget.committed += txRec.cost;
      this._persistLedger();
      this._appendAudit('TX_RECONCILED_COMMIT', {
        idempotency_key,
        external_tx_id: txRec.external_tx_id,
        cost: txRec.cost,
        committed: this.ledger.budget.committed,
        reserved: this.ledger.budget.reserved,
      });
      return {
        ok: true,
        idempotency_key,
        state: 'COMMITTED',
        external_tx_id: txRec.external_tx_id,
        reconciled: true,
        budget: this.getBudgetSnapshot(),
      };
    }

    txRec.state = 'RELEASED';
    txRec.reconciled_via_readback = true;
    txRec.updated_at = this.nowMs();
    this.ledger.budget.reserved -= txRec.cost;
    this._persistLedger();
    this._appendAudit('TX_RECONCILED_RELEASE', {
      idempotency_key,
      cost: txRec.cost,
      committed: this.ledger.budget.committed,
      reserved: this.ledger.budget.reserved,
    });
    return {
      ok: true,
      idempotency_key,
      state: 'RELEASED',
      reconciled: true,
      budget: this.getBudgetSnapshot(),
    };
  }

  async reconcileAll() {
    const health = this._checkHealthy();
    if (!health.ok) return health;
    const pending = this.listPendingRecovery();
    const results = [];
    for (const tx of pending) {
      results.push(await this.reconcile(tx.idempotency_key));
    }
    return { ok: true, count: results.length, results };
  }
}
