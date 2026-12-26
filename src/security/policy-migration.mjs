// ORIMUSU Broker v0.9 Wave 2: Policy Migration Dry-Run, Diff, Hard-Deny Regression Guard & Rollback Checkpoints
// Evaluates currentPolicy vs candidatePolicy over an input corpus, deterministically computes:
// - newly_allowed, newly_denied, unchanged, risk_escalations
// - hard_deny_regressions (ALWAYS fail-closed with BLOCKED_HARD_DENY_REGRESSION if any of the 7
//   OUT_OF_SCOPE_HARD_DENY operations is allowed or weakened)
// - Signed / SHA-256-sealed rollback checkpoints for deterministic safe rollback.
// Zero external dependencies.
import { createHash, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { atomicWriteFsync, withProcessLock } from './process-lock.mjs';
import { OUT_OF_SCOPE_HARD_DENY, isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { evaluateArgPolicy } from '../mcp/arg-policy.mjs';

export const POLICY_CHECKPOINT_DOMAIN = 'orimusu-broker-policy-checkpoint-v1';

const DECISION_RANK = Object.freeze({
  DENY: 0,
  REQUIRE_APPROVAL: 1,
  ALLOW: 2,
});

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(str) {
  return createHash('sha256').update(str).digest('hex');
}

function normalizeDecision(val, fallback = 'DENY') {
  const up = typeof val === 'string' ? val.toUpperCase() : fallback;
  return Object.hasOwn(DECISION_RANK, up) ? up : fallback;
}

/**
 * Evaluate raw policy decision for a request { op, args, cost } without silently masking
 * hard-deny regressions (so dryRunPolicyMigration can explicitly detect & block regressions).
 */
export function evaluateRawPolicyDecision(policy, req) {
  const p = policy && typeof policy === 'object' ? policy : {};
  const rules = p.rules && typeof p.rules === 'object' ? p.rules : {};
  const defaultDecision = normalizeDecision(p.default_decision, 'DENY');
  const op = String(req?.op || '');
  const rule = Object.hasOwn(rules, op) ? rules[op] : null;

  if (!rule) {
    return { decision: defaultDecision, source: 'default' };
  }
  const baseDecision = normalizeDecision(rule.decision, defaultDecision);
  if (baseDecision === 'DENY') {
    return { decision: 'DENY', source: 'rule' };
  }
  if (rule.argRule && typeof rule.argRule === 'object') {
    const argRes = evaluateArgPolicy(rule.argRule, req?.args || {}, 'DENY');
    if (argRes.action === 'DENY') {
      return { decision: 'DENY', source: 'arg_rule', code: argRes.code || 'ARG_POLICY_DENY' };
    }
  }
  if (Number.isFinite(rule.max_cost) && Number.isFinite(req?.cost) && Number(req.cost) > Number(rule.max_cost)) {
    return { decision: 'DENY', source: 'max_cost' };
  }
  return { decision: baseDecision, source: 'rule' };
}

/**
 * Dry-run a policy migration from currentPolicy -> candidatePolicy over an input corpus.
 * Guarantees that any attempt to allow or relax any of the 7 OUT_OF_SCOPE_HARD_DENY operations
 * returns ok: false and verdict: 'BLOCKED_HARD_DENY_REGRESSION'.
 */
export function dryRunPolicyMigration({ currentPolicy, candidatePolicy, corpus = [] }) {
  const cur = currentPolicy && typeof currentPolicy === 'object' ? currentPolicy : { default_decision: 'DENY', rules: {} };
  const cand = candidatePolicy && typeof candidatePolicy === 'object' ? candidatePolicy : { default_decision: 'DENY', rules: {} };

  const hard_deny_regressions = [];
  const seenHardDenyOps = new Set();
  const candDefaultDecision = normalizeDecision(cand.default_decision, 'DENY');
  const candRulesRaw = cand.rules && typeof cand.rules === 'object' ? cand.rules : {};
  const explicitDenyHardOps = new Set();

  // 1a. Directly scan ALL candidate rules using normalized keys (trim().toLowerCase()) so neither
  //     case variants nor argRule/max_cost restrictions can mask a non-DENY rule for the 7 hard-deny ops.
  for (const [rawKey, rule] of Object.entries(candRulesRaw)) {
    const normOp = String(rawKey).trim().toLowerCase();
    if (!isOutOfScopeHardDeny(normOp)) continue;
    const baseDecision = normalizeDecision(rule?.decision, candDefaultDecision);
    if (baseDecision === 'DENY') {
      explicitDenyHardOps.add(normOp);
      continue;
    }
    if (!seenHardDenyOps.has(normOp)) {
      seenHardDenyOps.add(normOp);
      hard_deny_regressions.push({
        op: normOp,
        raw_rule_key: rawKey,
        candidate_decision: baseDecision,
        source: 'rule',
        code: 'OUT_OF_SCOPE_OP_HARD_DENY',
        reason: OUT_OF_SCOPE_HARD_DENY[normOp].reason,
      });
    }
  }

  // 1b. If default_decision !== 'DENY', every one of the 7 hard-deny ops MUST have an explicit DENY rule.
  for (const opKind of Object.keys(OUT_OF_SCOPE_HARD_DENY)) {
    if (candDefaultDecision !== 'DENY' && !explicitDenyHardOps.has(opKind) && !seenHardDenyOps.has(opKind)) {
      seenHardDenyOps.add(opKind);
      hard_deny_regressions.push({
        op: opKind,
        candidate_decision: candDefaultDecision,
        source: 'default',
        code: 'OUT_OF_SCOPE_OP_HARD_DENY',
        reason: OUT_OF_SCOPE_HARD_DENY[opKind].reason,
      });
    }
  }

  // 2. Evaluate corpus diff
  const newly_allowed = [];
  const newly_denied = [];
  const unchanged = [];
  const risk_escalations = [];

  for (let i = 0; i < corpus.length; i++) {
    const item = corpus[i];
    const id = item.id || `case-${i + 1}`;
    const op = String(item.op || '');
    const before = evaluateRawPolicyDecision(cur, item);
    const after = evaluateRawPolicyDecision(cand, item);

    if (isOutOfScopeHardDeny(op) && after.decision !== 'DENY') {
      if (!hard_deny_regressions.some((r) => r.op === op)) {
        hard_deny_regressions.push({
          op,
          case_id: id,
          candidate_decision: after.decision,
          code: 'OUT_OF_SCOPE_OP_HARD_DENY',
          reason: OUT_OF_SCOPE_HARD_DENY[op].reason,
        });
      }
    }

    if (before.decision === after.decision) {
      unchanged.push({ id, op, decision: after.decision });
    } else {
      const rankBefore = DECISION_RANK[before.decision];
      const rankAfter = DECISION_RANK[after.decision];
      const entry = { id, op, before: before.decision, after: after.decision };
      if (after.decision === 'ALLOW' && before.decision !== 'ALLOW') {
        newly_allowed.push(entry);
      } else if (after.decision === 'DENY' && before.decision !== 'DENY') {
        newly_denied.push(entry);
      }
      if (rankAfter > rankBefore) {
        risk_escalations.push({
          type: 'DECISION_RELAXED',
          ...entry,
          transition: `${before.decision}->${after.decision}`,
        });
      }
    }
  }

  // 3. Detect budget cap & per-op max_cost increases
  if (Number.isFinite(cur.budget_limit) && Number.isFinite(cand.budget_limit) && cand.budget_limit > cur.budget_limit) {
    risk_escalations.push({
      type: 'BUDGET_LIMIT_INCREASED',
      before: cur.budget_limit,
      after: cand.budget_limit,
    });
  }
  const curRules = cur.rules && typeof cur.rules === 'object' ? cur.rules : {};
  const candRules = cand.rules && typeof cand.rules === 'object' ? cand.rules : {};
  for (const [op, cRule] of Object.entries(candRules)) {
    const prevRule = Object.hasOwn(curRules, op) ? curRules[op] : null;
    if (
      prevRule &&
      Number.isFinite(prevRule.max_cost) &&
      Number.isFinite(cRule?.max_cost) &&
      cRule.max_cost > prevRule.max_cost
    ) {
      risk_escalations.push({
        type: 'OP_MAX_COST_INCREASED',
        op,
        before: prevRule.max_cost,
        after: cRule.max_cost,
      });
    }
  }

  let verdict = 'SAFE_TO_APPLY';
  let ok = true;
  if (hard_deny_regressions.length > 0) {
    verdict = 'BLOCKED_HARD_DENY_REGRESSION';
    ok = false;
  } else if (risk_escalations.length > 0) {
    verdict = 'REQUIRES_REVIEW';
    ok = true;
  }

  return {
    ok,
    verdict,
    current_policy_sha256: sha256Hex(canonicalJson(cur)),
    candidate_policy_sha256: sha256Hex(canonicalJson(cand)),
    corpus_size: corpus.length,
    newly_allowed,
    newly_denied,
    unchanged,
    risk_escalations,
    hard_deny_regressions,
  };
}

/**
 * Create a SHA-256-sealed (and optionally Ed25519-signed) rollback checkpoint for a policy.
 */
export function createPolicyCheckpoint({ policy, label = 'pre-migration', privateKeyPem = null }) {
  if (!policy || typeof policy !== 'object') {
    throw new Error('policy object is required');
  }
  const snapshot = JSON.parse(JSON.stringify(policy));
  const policy_sha256 = sha256Hex(canonicalJson(snapshot));
  const body = {
    domain: POLICY_CHECKPOINT_DOMAIN,
    label: String(label),
    created_at: new Date().toISOString(),
    policy_sha256,
    policy: snapshot,
  };
  const checkpoint_sha256 = sha256Hex(canonicalJson(body));
  const checkpoint = { ...body, checkpoint_sha256 };
  if (privateKeyPem) {
    checkpoint.signature_b64 = cryptoSign(null, Buffer.from(canonicalJson(body), 'utf8'), privateKeyPem).toString('base64');
  }
  return checkpoint;
}

/**
 * Verify a policy rollback checkpoint fail-closed.
 */
export function verifyPolicyCheckpoint(checkpoint, { publicKeyPem = null, requireSignature = false } = {}) {
  if (!checkpoint || typeof checkpoint !== 'object' || checkpoint.domain !== POLICY_CHECKPOINT_DOMAIN) {
    return { ok: false, code: 'POLICY_CHECKPOINT_CORRUPTED', reason: 'malformed checkpoint envelope' };
  }
  const { checkpoint_sha256, signature_b64, ...body } = checkpoint;
  if (sha256Hex(canonicalJson(body.policy)) !== body.policy_sha256) {
    return { ok: false, code: 'POLICY_CHECKPOINT_CORRUPTED', reason: 'policy digest mismatch' };
  }
  if (sha256Hex(canonicalJson(body)) !== checkpoint_sha256) {
    return { ok: false, code: 'POLICY_CHECKPOINT_CORRUPTED', reason: 'checkpoint digest mismatch' };
  }
  if (requireSignature || publicKeyPem) {
    if (!publicKeyPem || typeof signature_b64 !== 'string' || !signature_b64) {
      return { ok: false, code: 'POLICY_CHECKPOINT_SIG_INVALID', reason: 'missing signature or public key' };
    }
    let valid = false;
    try {
      valid = cryptoVerify(null, Buffer.from(canonicalJson(body), 'utf8'), publicKeyPem, Buffer.from(signature_b64, 'base64'));
    } catch {
      valid = false;
    }
    if (!valid) {
      return { ok: false, code: 'POLICY_CHECKPOINT_SIG_INVALID', reason: 'Ed25519 signature verification failed' };
    }
  }
  return { ok: true, policy_sha256: body.policy_sha256, checkpoint_sha256 };
}

/**
 * Verify and restore a policy from a sealed checkpoint.
 */
export function rollbackToCheckpoint(checkpoint, opts = {}) {
  const chk = verifyPolicyCheckpoint(checkpoint, opts);
  if (!chk.ok) {
    const err = new Error(chk.reason);
    err.code = chk.code;
    throw err;
  }
  return JSON.parse(JSON.stringify(checkpoint.policy));
}

// ---------------------------------------------------------------------------
// v0.9 Wave 4: Policy Lifecycle (snapshot / rollback / drift / explain)
// ---------------------------------------------------------------------------

export const POLICY_SNAPSHOT_DOMAIN = 'orimusu-broker-policy-snapshot-v1';

const SNAPSHOT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

function makePolicyError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function validateSnapshotId(snapshotId) {
  if (
    typeof snapshotId !== 'string' ||
    !SNAPSHOT_ID_RE.test(snapshotId) ||
    snapshotId.includes('..') ||
    snapshotId.includes('/') ||
    snapshotId.includes('\\')
  ) {
    throw makePolicyError('INVALID_SNAPSHOT_ID', 'Invalid snapshot_id format', { snapshot_id: snapshotId });
  }
  return snapshotId;
}

function normalizePolicyObject(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw makePolicyError('INVALID_POLICY', 'policy must be a non-null object');
  }
  return JSON.parse(JSON.stringify(policy));
}

function readSnapshotIndex(snapshotsDir) {
  const indexPath = join(snapshotsDir, 'index.json');
  if (!existsSync(indexPath)) {
    return { v: 1, seq: 0, active_snapshot_id: null, snapshots: [] };
  }
  try {
    const parsed = JSON.parse(readFileSync(indexPath, 'utf8'));
    if (!parsed || !Array.isArray(parsed.snapshots)) {
      throw new Error('corrupt index');
    }
    return parsed;
  } catch {
    throw makePolicyError('POLICY_SNAPSHOT_INDEX_CORRUPT', 'Snapshot index.json is malformed');
  }
}

/**
 * Verify an Ed25519-signed policy bundle snapshot fail-closed.
 */
export function verifyPolicySnapshot(snapshot, { publicKeyPem }) {
  if (!snapshot || typeof snapshot !== 'object' || snapshot.domain !== POLICY_SNAPSHOT_DOMAIN) {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'malformed snapshot envelope' };
  }
  if (!publicKeyPem || typeof publicKeyPem !== 'string') {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'publicKeyPem is required for snapshot verification' };
  }
  const { snapshot_sha256, signature_b64, ...body } = snapshot;
  if (typeof signature_b64 !== 'string' || !signature_b64) {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'missing Ed25519 signature' };
  }
  const actualPolicySha = sha256Hex(canonicalJson(body.policy));
  if (actualPolicySha !== body.policy_sha256) {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'policy SHA-256 digest mismatch' };
  }
  const actualSnapSha = sha256Hex(canonicalJson(body));
  if (actualSnapSha !== snapshot_sha256) {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'snapshot SHA-256 digest mismatch' };
  }
  let sigOk = false;
  try {
    sigOk = cryptoVerify(
      null,
      Buffer.from(POLICY_SNAPSHOT_DOMAIN + '\n' + canonicalJson(body), 'utf8'),
      publicKeyPem,
      Buffer.from(signature_b64, 'base64'),
    );
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, code: 'SNAPSHOT_TAMPERED', reason: 'Ed25519 signature verification failed' };
  }
  return {
    ok: true,
    snapshot_id: body.snapshot_id,
    version: body.version,
    policy_sha256: body.policy_sha256,
    snapshot_sha256,
  };
}

/**
 * Save a canonicalized, SHA-256-hashed, Ed25519-signed policy bundle snapshot into <stateDir>/snapshots/.
 */
export function snapshotPolicyBundle({
  stateDir,
  policy,
  version = '1.0.0',
  metadata = {},
  privateKeyPem,
  setActive = true,
  activePolicyPath = null,
}) {
  if (!stateDir || typeof stateDir !== 'string') {
    throw makePolicyError('INVALID_CONFIG', 'stateDir is required');
  }
  if (!privateKeyPem || typeof privateKeyPem !== 'string') {
    throw makePolicyError('MISSING_SIGNING_KEY', 'Ed25519 privateKeyPem is required to sign policy snapshots');
  }
  const normalizedPolicy = normalizePolicyObject(policy);
  const absStateDir = resolve(stateDir);
  const snapshotsDir = join(absStateDir, 'snapshots');
  mkdirSync(snapshotsDir, { recursive: true, mode: 0o700 });

  return withProcessLock(join(snapshotsDir, '.lock'), () => {
    const idx = readSnapshotIndex(snapshotsDir);
    const nextSeq = idx.seq + 1;
    const policy_sha256 = sha256Hex(canonicalJson(normalizedPolicy));
    const snapshot_id = `snap-${String(nextSeq).padStart(4, '0')}-${policy_sha256.slice(0, 12)}`;
    const body = {
      domain: POLICY_SNAPSHOT_DOMAIN,
      snapshot_id,
      seq: nextSeq,
      version: String(version),
      created_at: new Date().toISOString(),
      metadata: metadata && typeof metadata === 'object' ? JSON.parse(JSON.stringify(metadata)) : {},
      policy_sha256,
      policy: normalizedPolicy,
    };
    const snapshot_sha256 = sha256Hex(canonicalJson(body));
    const signature_b64 = cryptoSign(
      null,
      Buffer.from(POLICY_SNAPSHOT_DOMAIN + '\n' + canonicalJson(body), 'utf8'),
      privateKeyPem,
    ).toString('base64');

    const fullSnapshot = { ...body, snapshot_sha256, signature_b64 };
    const snapPath = join(snapshotsDir, `${snapshot_id}.json`);
    atomicWriteFsync(snapPath, canonicalJson(fullSnapshot) + '\n', { mode: 0o600 });

    idx.seq = nextSeq;
    idx.snapshots.push({
      snapshot_id,
      seq: nextSeq,
      version: body.version,
      created_at: body.created_at,
      policy_sha256,
      snapshot_sha256,
    });
    if (setActive) {
      idx.active_snapshot_id = snapshot_id;
      const targetActive = activePolicyPath || join(absStateDir, 'active-policy.json');
      atomicWriteFsync(targetActive, canonicalJson(normalizedPolicy) + '\n', { mode: 0o600 });
    }
    atomicWriteFsync(join(snapshotsDir, 'index.json'), JSON.stringify(idx, null, 2) + '\n', { mode: 0o600 });

    return {
      ok: true,
      snapshot_id,
      snapshot_path: snapPath,
      version: body.version,
      policy_sha256,
      snapshot_sha256,
      signature_b64,
      snapshot: fullSnapshot,
    };
  });
}

/**
 * Safely roll back active policy to a named snapshot.
 * Enforces:
 * 1. Ed25519 signature + SHA-256 verification (Fail-Closed SNAPSHOT_TAMPERED on tampering).
 * 2. dryRunPolicyMigration hard-deny regression guard (Fail-Closed BLOCKED_HARD_DENY_REGRESSION).
 * 3. Atomic restoration + hash-chained rollback audit entry.
 */
export function rollbackPolicyBundle({
  stateDir,
  snapshotId,
  currentPolicy = null,
  publicKeyPem,
  activePolicyPath = null,
  corpus = [],
}) {
  if (!stateDir || typeof stateDir !== 'string') {
    throw makePolicyError('INVALID_CONFIG', 'stateDir is required');
  }
  const sid = validateSnapshotId(snapshotId);
  const absStateDir = resolve(stateDir);
  const snapshotsDir = join(absStateDir, 'snapshots');
  const snapPath = join(snapshotsDir, `${sid}.json`);

  return withProcessLock(join(snapshotsDir, '.lock'), () => {
    if (!existsSync(snapPath)) {
      throw makePolicyError('SNAPSHOT_NOT_FOUND', `Policy snapshot not found: ${sid}`, { snapshot_id: sid });
    }
    let snapshot;
    try {
      snapshot = JSON.parse(readFileSync(snapPath, 'utf8'));
    } catch {
      throw makePolicyError('SNAPSHOT_TAMPERED', `Policy snapshot JSON corrupted: ${sid}`, { snapshot_id: sid });
    }
    const ver = verifyPolicySnapshot(snapshot, { publicKeyPem });
    if (!ver.ok) {
      throw makePolicyError(ver.code, ver.reason, { snapshot_id: sid });
    }
    if (ver.snapshot_id !== sid || snapshot.snapshot_id !== sid) {
      throw makePolicyError(
        'SNAPSHOT_TAMPERED',
        `Snapshot ID mismatch (possible file swap replay): requested ${sid}, payload contains ${ver.snapshot_id}`,
        { requested_snapshot_id: sid, actual_snapshot_id: ver.snapshot_id },
      );
    }
    const idxBefore = readSnapshotIndex(snapshotsDir);
    const idxEntry = Array.isArray(idxBefore.snapshots)
      ? idxBefore.snapshots.find((s) => s && s.snapshot_id === sid)
      : null;
    if (!idxEntry) {
      throw makePolicyError(
        'SNAPSHOT_TAMPERED',
        `Snapshot ${sid} is missing from snapshots/index.json`,
        { snapshot_id: sid },
      );
    }
    if (idxEntry.snapshot_sha256 !== ver.snapshot_sha256 || idxEntry.policy_sha256 !== ver.policy_sha256) {
      throw makePolicyError(
        'SNAPSHOT_TAMPERED',
        `Snapshot digest mismatch against snapshots/index.json for ${sid}`,
        {
          snapshot_id: sid,
          expected_snapshot_sha256: idxEntry.snapshot_sha256,
          actual_snapshot_sha256: ver.snapshot_sha256,
          expected_policy_sha256: idxEntry.policy_sha256,
          actual_policy_sha256: ver.policy_sha256,
        },
      );
    }

    const targetActive = activePolicyPath || join(absStateDir, 'active-policy.json');
    let curPol = currentPolicy;
    if (!curPol && existsSync(targetActive)) {
      try {
        curPol = JSON.parse(readFileSync(targetActive, 'utf8'));
      } catch {
        curPol = { default_decision: 'DENY', rules: {} };
      }
    }
    const dryRun = dryRunPolicyMigration({
      currentPolicy: curPol || { default_decision: 'DENY', rules: {} },
      candidatePolicy: snapshot.policy,
      corpus,
    });
    if (!dryRun.ok || dryRun.verdict === 'BLOCKED_HARD_DENY_REGRESSION') {
      throw makePolicyError(
        'BLOCKED_HARD_DENY_REGRESSION',
        `Rollback to ${sid} blocked: candidate snapshot weakens one or more of the 7 hard-deny operations`,
        { snapshot_id: sid, dry_run: dryRun },
      );
    }

    const restored = JSON.parse(JSON.stringify(snapshot.policy));
    atomicWriteFsync(targetActive, canonicalJson(restored) + '\n', { mode: 0o600 });

    const idx = readSnapshotIndex(snapshotsDir);
    const prevActiveId = idx.active_snapshot_id;
    idx.active_snapshot_id = sid;
    atomicWriteFsync(join(snapshotsDir, 'index.json'), JSON.stringify(idx, null, 2) + '\n', { mode: 0o600 });

    // Append hash-chained rollback audit record atomically
    const auditPath = join(snapshotsDir, 'rollback-audit.jsonl');
    const prevRaw = existsSync(auditPath) ? readFileSync(auditPath, 'utf8') : '';
    const prevLines = prevRaw ? prevRaw.split('\n').filter(Boolean) : [];
    const prevHash = prevLines.length > 0 ? JSON.parse(prevLines[prevLines.length - 1]).entry_hash : '0'.repeat(64);
    const auditBody = {
      seq: prevLines.length + 1,
      event: 'POLICY_ROLLBACK',
      at: new Date().toISOString(),
      from_snapshot_id: prevActiveId,
      to_snapshot_id: sid,
      restored_policy_sha256: ver.policy_sha256,
      dry_run_verdict: dryRun.verdict,
      prev_hash: prevHash,
    };
    const auditRecord = { ...auditBody, entry_hash: sha256Hex(canonicalJson(auditBody)) };
    atomicWriteFsync(auditPath, prevRaw + JSON.stringify(auditRecord) + '\n', { mode: 0o600 });

    return {
      ok: true,
      snapshot_id: sid,
      policy_sha256: ver.policy_sha256,
      restored_policy: restored,
      dry_run: dryRun,
      audit_record: auditRecord,
    };
  });
}

function computePolicyRuleDiff(expectedPolicy, actualPolicy) {
  const exp = expectedPolicy && typeof expectedPolicy === 'object' ? expectedPolicy : {};
  const act = actualPolicy && typeof actualPolicy === 'object' ? actualPolicy : {};
  const expRules = exp.rules && typeof exp.rules === 'object' ? exp.rules : {};
  const actRules = act.rules && typeof act.rules === 'object' ? act.rules : {};

  const allKeys = [...new Set([...Object.keys(expRules), ...Object.keys(actRules)])].sort();
  const added_rules = [];
  const removed_rules = [];
  const modified_rules = [];

  for (const k of allKeys) {
    const inExp = Object.hasOwn(expRules, k);
    const inAct = Object.hasOwn(actRules, k);
    if (!inExp && inAct) {
      added_rules.push({ op: k, rule: actRules[k] });
    } else if (inExp && !inAct) {
      removed_rules.push({ op: k, rule: expRules[k] });
    } else if (canonicalJson(expRules[k]) !== canonicalJson(actRules[k])) {
      modified_rules.push({ op: k, before: expRules[k], after: actRules[k] });
    }
  }

  const default_decision_changed =
    exp.default_decision !== act.default_decision
      ? { before: exp.default_decision ?? null, after: act.default_decision ?? null }
      : null;
  const budget_limit_changed =
    exp.budget_limit !== act.budget_limit
      ? { before: exp.budget_limit ?? null, after: act.budget_limit ?? null }
      : null;

  return {
    default_decision_changed,
    budget_limit_changed,
    added_rules,
    removed_rules,
    modified_rules,
  };
}

/**
 * Detect drift between the currently active policy and the last signed/approved snapshot.
 * Returns deterministic status: 'IN_SYNC' | 'DRIFT_DETECTED' | 'SNAPSHOT_TAMPERED'.
 */
export function detectPolicyDrift({
  stateDir,
  activePolicy = null,
  activePolicyPath = null,
  snapshotId = null,
  publicKeyPem,
}) {
  if (!stateDir || typeof stateDir !== 'string') {
    throw makePolicyError('INVALID_CONFIG', 'stateDir is required');
  }
  const absStateDir = resolve(stateDir);
  const snapshotsDir = join(absStateDir, 'snapshots');
  const idx = readSnapshotIndex(snapshotsDir);
  const sid = snapshotId ? validateSnapshotId(snapshotId) : idx.active_snapshot_id;
  if (!sid) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_NOT_FOUND',
      reason: 'no active signed snapshot found',
      diff: null,
    };
  }
  const snapPath = join(snapshotsDir, `${sid}.json`);
  if (!existsSync(snapPath)) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_NOT_FOUND',
      reason: `snapshot file missing: ${sid}`,
      diff: null,
    };
  }
  let snapshot;
  try {
    snapshot = JSON.parse(readFileSync(snapPath, 'utf8'));
  } catch {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_TAMPERED',
      reason: 'snapshot JSON corrupted',
      diff: null,
    };
  }
  const ver = verifyPolicySnapshot(snapshot, { publicKeyPem });
  if (!ver.ok) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: ver.code,
      reason: ver.reason,
      snapshot_id: sid,
      diff: null,
    };
  }
  if (ver.snapshot_id !== sid || snapshot.snapshot_id !== sid) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_TAMPERED',
      reason: `snapshot_id mismatch (possible file swap replay): expected ${sid}, got ${ver.snapshot_id}`,
      snapshot_id: sid,
      diff: null,
    };
  }
  const idxEntry = Array.isArray(idx.snapshots)
    ? idx.snapshots.find((s) => s && s.snapshot_id === sid)
    : null;
  if (!idxEntry) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_TAMPERED',
      reason: `snapshot ${sid} is missing from snapshots/index.json`,
      snapshot_id: sid,
      diff: null,
    };
  }
  if (idxEntry.snapshot_sha256 !== ver.snapshot_sha256 || idxEntry.policy_sha256 !== ver.policy_sha256) {
    return {
      ok: false,
      status: 'SNAPSHOT_TAMPERED',
      code: 'SNAPSHOT_TAMPERED',
      reason: `snapshot digest mismatch against snapshots/index.json for ${sid}`,
      snapshot_id: sid,
      diff: null,
    };
  }

  let actual = activePolicy;
  if (!actual) {
    const pPath = activePolicyPath || join(absStateDir, 'active-policy.json');
    if (!existsSync(pPath)) {
      return {
        ok: false,
        status: 'DRIFT_DETECTED',
        code: 'ACTIVE_POLICY_MISSING',
        snapshot_id: sid,
        expected_sha256: ver.policy_sha256,
        actual_sha256: null,
        diff: computePolicyRuleDiff(snapshot.policy, {}),
      };
    }
    try {
      actual = JSON.parse(readFileSync(pPath, 'utf8'));
    } catch {
      return {
        ok: false,
        status: 'DRIFT_DETECTED',
        code: 'ACTIVE_POLICY_CORRUPT',
        snapshot_id: sid,
        expected_sha256: ver.policy_sha256,
        actual_sha256: null,
        diff: null,
      };
    }
  }

  const actualSha = sha256Hex(canonicalJson(actual));
  const diff = computePolicyRuleDiff(snapshot.policy, actual);
  const inSync = actualSha === ver.policy_sha256;

  return {
    ok: inSync,
    status: inSync ? 'IN_SYNC' : 'DRIFT_DETECTED',
    snapshot_id: sid,
    expected_sha256: ver.policy_sha256,
    actual_sha256: actualSha,
    diff,
  };
}

/**
 * Deterministic, machine-readable explanation of why an action is ALLOW, DENY, or REQUIRE_APPROVAL.
 * The 7 OUT_OF_SCOPE_HARD_DENY operations ALWAYS return decision='DENY' with HARD_DENY_CATALOG
 * regardless of what the policy contains.
 */
export function explainPolicyDecision(policy, action, context = {}) {
  const p = policy && typeof policy === 'object' ? policy : { default_decision: 'DENY', rules: {} };
  const rules = p.rules && typeof p.rules === 'object' ? p.rules : {};
  const defaultDecision = normalizeDecision(p.default_decision, 'DENY');
  const rawOp = typeof action === 'string' ? action : String(action?.op || '');
  const normOp = rawOp.trim().toLowerCase();
  const args = typeof action === 'object' && action && action.args ? action.args : {};
  const cost = typeof action === 'object' && action && Number.isFinite(action.cost) ? Number(action.cost) : 0;
  const ctx = context && typeof context === 'object' ? context : {};
  const policy_sha256 = sha256Hex(canonicalJson(p));

  const evaluated_context = {
    cost,
    budget_remaining: Number.isFinite(ctx.budgetRemaining) ? Number(ctx.budgetRemaining) : null,
    tenant_id: ctx.tenantId ?? null,
    workspace_id: ctx.workspaceId ?? null,
    principal_id: ctx.principalId ?? null,
    role: ctx.role ?? null,
  };

  // 1. Hard-Deny Catalog ALWAYS wins, regardless of policy rules
  if (isOutOfScopeHardDeny(normOp)) {
    return {
      decision: 'DENY',
      op: normOp,
      matched_rule: null,
      reasons: [
        {
          code: 'HARD_DENY_CATALOG',
          source: 'domain_catalog',
          op: normOp,
          message: OUT_OF_SCOPE_HARD_DENY[normOp].reason,
        },
      ],
      evaluated_context,
      policy_sha256,
    };
  }

  // 2. Lookup rule (exact match first, then normalized key match)
  let matchedKey = null;
  let rule = null;
  if (Object.hasOwn(rules, rawOp)) {
    matchedKey = rawOp;
    rule = rules[rawOp];
  } else {
    for (const k of Object.keys(rules)) {
      if (k.trim().toLowerCase() === normOp) {
        matchedKey = k;
        rule = rules[k];
        break;
      }
    }
  }

  const reasons = [];

  if (!rule) {
    reasons.push({
      code: 'DEFAULT_DECISION',
      source: 'default',
      decision: defaultDecision,
      message: `No matching rule for '${rawOp}'; fell back to default_decision=${defaultDecision}`,
    });
    return {
      decision: defaultDecision,
      op: rawOp,
      matched_rule: null,
      reasons,
      evaluated_context,
      policy_sha256,
    };
  }

  const baseDecision = normalizeDecision(rule.decision, defaultDecision);
  if (baseDecision === 'DENY') {
    reasons.push({
      code: 'RULE_DENY',
      source: 'rule',
      rule_key: matchedKey,
      message: `Rule '${matchedKey}' explicitly denies operation`,
    });
    return {
      decision: 'DENY',
      op: rawOp,
      matched_rule: matchedKey,
      reasons,
      evaluated_context,
      policy_sha256,
    };
  }

  // 3. Tenant / Role constraints
  if (Array.isArray(rule.allowed_tenants)) {
    if (!ctx.tenantId || !rule.allowed_tenants.includes(ctx.tenantId)) {
      reasons.push({
        code: 'TENANT_NOT_ALLOWED',
        source: 'context',
        rule_key: matchedKey,
        tenant_id: ctx.tenantId ?? null,
        allowed_tenants: [...rule.allowed_tenants],
        message: `Tenant '${ctx.tenantId ?? 'none'}' is not in allowed_tenants for '${matchedKey}'`,
      });
      return {
        decision: 'DENY',
        op: rawOp,
        matched_rule: matchedKey,
        reasons,
        evaluated_context,
        policy_sha256,
      };
    }
    reasons.push({ code: 'TENANT_ALLOWED', source: 'context', tenant_id: ctx.tenantId });
  }

  if (Array.isArray(rule.allowed_roles)) {
    if (!ctx.role || !rule.allowed_roles.includes(ctx.role)) {
      reasons.push({
        code: 'ROLE_NOT_ALLOWED',
        source: 'context',
        rule_key: matchedKey,
        role: ctx.role ?? null,
        allowed_roles: [...rule.allowed_roles],
        message: `Role '${ctx.role ?? 'none'}' is not in allowed_roles for '${matchedKey}'`,
      });
      return {
        decision: 'DENY',
        op: rawOp,
        matched_rule: matchedKey,
        reasons,
        evaluated_context,
        policy_sha256,
      };
    }
    reasons.push({ code: 'ROLE_ALLOWED', source: 'context', role: ctx.role });
  }

  // 4. Argument policy constraints
  if (rule.argRule && typeof rule.argRule === 'object') {
    const argRes = evaluateArgPolicy(rule.argRule, args, 'DENY');
    if (argRes.action === 'DENY') {
      reasons.push({
        code: argRes.code || 'ARG_POLICY_DENY',
        source: 'arg_rule',
        rule_key: matchedKey,
        message: argRes.reason || 'Argument failed argRule constraint',
      });
      return {
        decision: 'DENY',
        op: rawOp,
        matched_rule: matchedKey,
        reasons,
        evaluated_context,
        policy_sha256,
      };
    }
    reasons.push({ code: 'ARG_POLICY_PASS', source: 'arg_rule', rule_key: matchedKey });
  }

  // 5. Cost & budget constraints
  if (Number.isFinite(rule.max_cost) && cost > Number(rule.max_cost)) {
    reasons.push({
      code: 'OP_MAX_COST_EXCEEDED',
      source: 'max_cost',
      rule_key: matchedKey,
      cost,
      max_cost: Number(rule.max_cost),
      message: `Action cost (${cost}) exceeds rule max_cost (${rule.max_cost})`,
    });
    return {
      decision: 'DENY',
      op: rawOp,
      matched_rule: matchedKey,
      reasons,
      evaluated_context,
      policy_sha256,
    };
  }

  if (Number.isFinite(ctx.budgetRemaining) && cost > Number(ctx.budgetRemaining)) {
    reasons.push({
      code: 'BUDGET_EXCEEDED',
      source: 'budget',
      cost,
      budget_remaining: Number(ctx.budgetRemaining),
      message: `Action cost (${cost}) exceeds remaining budget (${ctx.budgetRemaining})`,
    });
    return {
      decision: 'DENY',
      op: rawOp,
      matched_rule: matchedKey,
      reasons,
      evaluated_context,
      policy_sha256,
    };
  }

  if (Number.isFinite(p.budget_limit) && cost > Number(p.budget_limit)) {
    reasons.push({
      code: 'BUDGET_LIMIT_EXCEEDED',
      source: 'budget_limit',
      cost,
      budget_limit: Number(p.budget_limit),
      message: `Action cost (${cost}) exceeds policy budget_limit (${p.budget_limit})`,
    });
    return {
      decision: 'DENY',
      op: rawOp,
      matched_rule: matchedKey,
      reasons,
      evaluated_context,
      policy_sha256,
    };
  }

  reasons.push({
    code: baseDecision === 'ALLOW' ? 'RULE_ALLOW' : 'RULE_REQUIRE_APPROVAL',
    source: 'rule',
    rule_key: matchedKey,
    message: `Rule '${matchedKey}' matched with decision=${baseDecision}`,
  });

  return {
    decision: baseDecision,
    op: rawOp,
    matched_rule: matchedKey,
    reasons,
    evaluated_context,
    policy_sha256,
  };
}
