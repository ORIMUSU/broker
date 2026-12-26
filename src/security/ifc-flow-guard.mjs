// ORIMUSU Broker v0.9 Wave 5: Multi-Step Information Flow Control (IFC) & Taint Propagation
// Tracks transitive confidentiality, integrity, and tenant-scoping labels across multi-step
// execution graphs (tool outputs, derived variables, intermediate steps) and blocks:
//   - Out-of-scope hard-denied operations
//   - Cross-tenant data exfiltration (TENANT:<A> -> TENANT:<B> or multi-tenant mixing)
//   - Untrusted-to-privileged / approval-escalation flows (UNTRUSTED_EXTERNAL -> privileged/approval)
//   - Sensitive data (SECRET / PII) flowing to external egress sinks without signed declassification
// Zero external dependencies (Node.js built-ins only).
import { createHash, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { isExternalEgress } from './ifc-taint.mjs';
import { atomicWriteFsync } from './process-lock.mjs';
import { validateTenantId } from './tenant-isolation.mjs';

export const IFC_DECLASSIFICATION_DOMAIN = 'orimusu-broker-ifc-declassification-v1';

export const CORE_IFC_LABELS = Object.freeze([
  'SECRET',
  'PII',
  'UNTRUSTED_EXTERNAL',
]);

const CORE_LABEL_SET = new Set(CORE_IFC_LABELS);
const VALID_SINK_TYPES = new Set([
  'internal',
  'external_egress',
  'privileged_op',
  'approval_escalation',
]);

function makeIfcError(code, message, detail = {}) {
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

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

export function validateIfcLabel(label) {
  if (typeof label !== 'string' || label.length === 0) {
    throw makeIfcError('INVALID_IFC_LABEL', 'IFC label must be a non-empty string', { label });
  }
  if (CORE_LABEL_SET.has(label)) return label;
  if (label.startsWith('TENANT:')) {
    const tid = label.slice('TENANT:'.length);
    try {
      validateTenantId(tid, 'tenant_label');
    } catch {
      throw makeIfcError('INVALID_IFC_LABEL', `Invalid tenant IFC label: ${label}`, { label });
    }
    return label;
  }
  throw makeIfcError('INVALID_IFC_LABEL', `Unsupported IFC label: ${label}`, { label });
}

export function tenantLabel(tenantId) {
  validateTenantId(tenantId, 'tenantId');
  return `TENANT:${tenantId}`;
}

function extractTenantLabels(labels) {
  const tenants = new Set();
  for (const l of labels) {
    if (l.startsWith('TENANT:')) tenants.add(l.slice('TENANT:'.length));
  }
  return [...tenants].sort();
}

/**
 * Create an Ed25519-signed explicit declassification token for SECRET / PII external egress.
 * Note: Declassification NEVER overrides hard-deny operations, cross-tenant isolation, or
 * UNTRUSTED_EXTERNAL -> privileged/approval escalation blocks.
 */
export function signDeclassification({
  privateKeyPem,
  opKind,
  allowedLabels = ['PII'],
  tenantId = null,
  expiresAtMs,
  nonce = randomBytes(12).toString('hex'),
  issuer = 'broker-security-officer',
  nowMs = Date.now(),
}) {
  if (!privateKeyPem) throw makeIfcError('INVALID_DECLASSIFICATION', 'privateKeyPem is required');
  if (typeof opKind !== 'string' || !opKind.trim()) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'opKind is required');
  }
  if (isOutOfScopeHardDeny(opKind.trim().toLowerCase())) {
    throw makeIfcError('OUT_OF_SCOPE_OP_HARD_DENY', `Cannot declassify hard-denied op '${opKind}'`);
  }
  if (!Array.isArray(allowedLabels) || allowedLabels.length === 0) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'allowedLabels must be a non-empty array');
  }
  const normalizedLabels = [...new Set(allowedLabels.map((l) => validateIfcLabel(l)))].sort();
  for (const l of normalizedLabels) {
    if (l !== 'SECRET' && l !== 'PII') {
      throw makeIfcError(
        'INVALID_DECLASSIFICATION',
        `Only SECRET or PII may be declassified (got '${l}')`,
        { label: l },
      );
    }
  }
  if (typeof expiresAtMs !== 'number' || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'expiresAtMs must be a finite future timestamp');
  }
  if (tenantId !== null) validateTenantId(tenantId, 'tenantId');

  const payload = {
    domain: IFC_DECLASSIFICATION_DOMAIN,
    op_kind: opKind.trim(),
    allowed_labels: normalizedLabels,
    tenant_id: tenantId,
    expires_at_ms: expiresAtMs,
    nonce: String(nonce),
    issuer: String(issuer),
  };
  const sig = cryptoSign(null, Buffer.from(canonicalJson(payload), 'utf8'), privateKeyPem).toString('base64');
  return { payload, signature: sig };
}

export function verifyDeclassification(token, { publicKeyPem, nowMs = Date.now() } = {}) {
  if (!token || typeof token !== 'object' || !token.payload || typeof token.signature !== 'string') {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'Malformed declassification token');
  }
  if (!publicKeyPem) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'publicKeyPem is required to verify declassification');
  }
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'nowMs must be a finite number >= 0');
  }
  const p = token.payload;
  if (p.domain !== IFC_DECLASSIFICATION_DOMAIN) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'Invalid declassification domain');
  }
  if (typeof p.expires_at_ms !== 'number' || !Number.isFinite(p.expires_at_ms) || nowMs >= p.expires_at_ms) {
    throw makeIfcError('DECLASSIFICATION_EXPIRED', 'Declassification token has expired');
  }
  let ok = false;
  try {
    ok = cryptoVerify(
      null,
      Buffer.from(canonicalJson(p), 'utf8'),
      publicKeyPem,
      Buffer.from(token.signature, 'base64'),
    );
  } catch {
    ok = false;
  }
  if (!ok) {
    throw makeIfcError('INVALID_DECLASSIFICATION', 'Declassification Ed25519 signature verification failed');
  }
  return { ok: true, payload: p };
}

export class MultiStepIfcFlowGuard {
  constructor({
    statePath = null,
    declassificationPublicKeyPem = null,
    maxGraphDepth = 64,
  } = {}) {
    if (!Number.isInteger(maxGraphDepth) || maxGraphDepth < 1 || maxGraphDepth > 1024) {
      throw makeIfcError('INVALID_CONFIG', 'maxGraphDepth must be an integer in [1, 1024]');
    }
    this.statePath = statePath ? resolve(statePath) : null;
    this.declassificationPublicKeyPem = declassificationPublicKeyPem;
    this.maxGraphDepth = maxGraphDepth;
    this.steps = new Map(); // stepId -> { step_id, source, direct_labels, parents, ts_ms }
    this.variables = new Map(); // varName -> { var_name, direct_labels, from_vars, from_steps, ts_ms }
    this.usedDeclassificationNonces = new Set();

    if (this.statePath && existsSync(this.statePath)) {
      this._loadState();
    }
  }

  _loadState() {
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.statePath, 'utf8'));
    } catch (err) {
      throw makeIfcError('IFC_STATE_CORRUPTED', `Failed to parse IFC state: ${err.message}`);
    }
    if (!parsed || typeof parsed !== 'object' || typeof parsed.state_sha256 !== 'string') {
      throw makeIfcError('IFC_STATE_CORRUPTED', 'IFC state missing integrity seal');
    }
    const { state_sha256: recorded, ...body } = parsed;
    const computed = sha256Hex(canonicalJson(body));
    if (computed !== recorded) {
      throw makeIfcError('IFC_STATE_CORRUPTED', 'IFC state SHA-256 mismatch');
    }
    this.steps = new Map(Object.entries(body.steps || {}));
    this.variables = new Map(Object.entries(body.variables || {}));
    this.usedDeclassificationNonces = new Set(Array.isArray(body.used_nonces) ? body.used_nonces : []);
  }

  _persistState() {
    if (!this.statePath) return;
    const body = {
      schema: 'orimusu-ifc-flow-state-v1',
      steps: Object.fromEntries(this.steps.entries()),
      variables: Object.fromEntries(this.variables.entries()),
      used_nonces: [...this.usedDeclassificationNonces].sort(),
    };
    const sealed = { ...body, state_sha256: sha256Hex(canonicalJson(body)) };
    atomicWriteFsync(this.statePath, JSON.stringify(sealed, null, 2) + '\n', { mode: 0o600 });
  }

  /**
   * Record a tool/step output and bind any output variables to its labels.
   */
  recordStepOutput({
    stepId,
    source = 'tool',
    labels = [],
    tenantId = null,
    parentSteps = [],
    fromVars = [],
    outputVars = [],
    nowMs = Date.now(),
  }) {
    if (typeof stepId !== 'string' || !stepId.trim()) {
      throw makeIfcError('INVALID_IFC_STEP', 'stepId must be a non-empty string');
    }
    const direct = new Set();
    for (const l of labels) direct.add(validateIfcLabel(l));
    if (tenantId !== null && tenantId !== undefined) {
      direct.add(tenantLabel(tenantId));
    }
    const existing = this.steps.get(stepId);
    const mergedDirect = new Set(existing ? existing.direct_labels : []);
    for (const l of direct) mergedDirect.add(l);
    const mergedParents = new Set(existing ? existing.parent_steps : []);
    for (const p of parentSteps) mergedParents.add(String(p));
    const mergedFromVars = new Set(existing ? existing.from_vars : []);
    for (const v of fromVars) mergedFromVars.add(String(v));
    const rec = {
      step_id: stepId,
      source: existing ? existing.source : String(source),
      direct_labels: [...mergedDirect].sort(),
      parent_steps: [...mergedParents].sort(),
      from_vars: [...mergedFromVars].sort(),
      ts_ms: nowMs,
    };
    this.steps.set(stepId, rec);

    for (const varName of outputVars) {
      this.deriveVariable({
        varName,
        fromSteps: [stepId],
        fromVars: [],
        extraLabels: [],
        nowMs,
      });
    }
    this._persistState();
    return { step_id: stepId, effective_labels: this.getStepLabels(stepId) };
  }

  /**
   * Derive a new intermediate variable from one or more upstream variables and/or steps.
   */
  deriveVariable({
    varName,
    fromVars = [],
    fromSteps = [],
    extraLabels = [],
    tenantId = null,
    nowMs = Date.now(),
  }) {
    if (typeof varName !== 'string' || !varName.trim()) {
      throw makeIfcError('INVALID_IFC_VAR', 'varName must be a non-empty string');
    }
    const direct = new Set();
    for (const l of extraLabels) direct.add(validateIfcLabel(l));
    if (tenantId !== null && tenantId !== undefined) {
      direct.add(tenantLabel(tenantId));
    }
    const existing = this.variables.get(varName);
    const mergedDirect = new Set(existing ? existing.direct_labels : []);
    for (const l of direct) mergedDirect.add(l);
    const mergedFromVars = new Set(existing ? existing.from_vars : []);
    for (const v of fromVars) mergedFromVars.add(String(v));
    const mergedFromSteps = new Set(existing ? existing.from_steps : []);
    for (const s of fromSteps) mergedFromSteps.add(String(s));

    this.variables.set(varName, {
      var_name: varName,
      direct_labels: [...mergedDirect].sort(),
      from_vars: [...mergedFromVars].sort(),
      from_steps: [...mergedFromSteps].sort(),
      ts_ms: nowMs,
    });
    this._persistState();
    return { var_name: varName, effective_labels: this.getVariableLabels(varName) };
  }

  _collectTransitiveLabels({ inputSteps = [], inputVars = [] }) {
    const labels = new Set();
    const visitedSteps = new Set();
    const visitedVars = new Set();

    const walkStep = (sid, depth) => {
      if (depth > this.maxGraphDepth) {
        throw makeIfcError('IFC_GRAPH_DEPTH_EXCEEDED', `IFC graph depth exceeded ${this.maxGraphDepth}`, { step_id: sid });
      }
      if (visitedSteps.has(sid)) return;
      visitedSteps.add(sid);
      const rec = this.steps.get(sid);
      if (!rec) return;
      for (const l of rec.direct_labels) labels.add(l);
      for (const ps of rec.parent_steps) walkStep(ps, depth + 1);
      for (const fv of rec.from_vars) walkVar(fv, depth + 1);
    };

    const walkVar = (vn, depth) => {
      if (depth > this.maxGraphDepth) {
        throw makeIfcError('IFC_GRAPH_DEPTH_EXCEEDED', `IFC graph depth exceeded ${this.maxGraphDepth}`, { var_name: vn });
      }
      if (visitedVars.has(vn)) return;
      visitedVars.add(vn);
      const rec = this.variables.get(vn);
      if (!rec) return;
      for (const l of rec.direct_labels) labels.add(l);
      for (const fs of rec.from_steps) walkStep(fs, depth + 1);
      for (const fv of rec.from_vars) walkVar(fv, depth + 1);
    };

    for (const s of inputSteps) walkStep(String(s), 0);
    for (const v of inputVars) walkVar(String(v), 0);
    return [...labels].sort();
  }

  getStepLabels(stepId) {
    return this._collectTransitiveLabels({ inputSteps: [stepId] });
  }

  getVariableLabels(varName) {
    return this._collectTransitiveLabels({ inputVars: [varName] });
  }

  /**
   * Evaluate whether a multi-step flow into a sink is permitted.
   * Throws IFC_FLOW_VIOLATION (or OUT_OF_SCOPE_OP_HARD_DENY) when fail-closed blocking triggers,
   * unless throwOnViolation: false is explicitly passed.
   */
  evaluateSink({
    opKind,
    sinkType = 'internal',
    targetTenantId = null,
    inputSteps = [],
    inputVars = [],
    extraLabels = [],
    declassification = null,
    nowMs = Date.now(),
    throwOnViolation = true,
  }) {
    if (typeof opKind !== 'string' || !opKind.trim()) {
      throw makeIfcError('INVALID_IFC_SINK', 'opKind must be a non-empty string');
    }
    if (!VALID_SINK_TYPES.has(sinkType)) {
      throw makeIfcError('INVALID_IFC_SINK', `Invalid sinkType: ${sinkType}`, { sinkType });
    }
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
      throw makeIfcError('INVALID_IFC_SINK', 'nowMs must be a finite number >= 0');
    }
    if (targetTenantId !== null && targetTenantId !== undefined) {
      validateTenantId(targetTenantId, 'targetTenantId');
    }

    const normalizedOp = opKind.trim().toLowerCase();
    if (isOutOfScopeHardDeny(normalizedOp)) {
      const err = makeIfcError(
        'OUT_OF_SCOPE_OP_HARD_DENY',
        `Operation '${opKind}' is out-of-scope and hard-denied`,
        { op_kind: opKind },
      );
      if (throwOnViolation) throw err;
      return { allowed: false, code: err.code, reason: 'HARD_DENY_OP', labels: [] };
    }

    const labelsSet = new Set(this._collectTransitiveLabels({ inputSteps, inputVars }));
    for (const l of extraLabels) labelsSet.add(validateIfcLabel(l));
    const labels = [...labelsSet].sort();

    const fail = (reason, message) => {
      const err = makeIfcError('IFC_FLOW_VIOLATION', message, {
        reason,
        op_kind: opKind,
        sink_type: sinkType,
        target_tenant_id: targetTenantId,
        labels,
      });
      if (throwOnViolation) throw err;
      return { allowed: false, code: 'IFC_FLOW_VIOLATION', reason, message, labels };
    };

    // 1. Cross-tenant isolation (never declassifiable)
    const sourceTenants = extractTenantLabels(labels);
    if (sourceTenants.length > 1) {
      return fail(
        'CROSS_TENANT_FLOW',
        `Multi-tenant taint mixing detected (${sourceTenants.join(', ')}) flowing into '${opKind}'`,
      );
    }
    if (sourceTenants.length === 1 && targetTenantId && sourceTenants[0] !== targetTenantId) {
      return fail(
        'CROSS_TENANT_FLOW',
        `Cross-tenant data flow blocked: TENANT:${sourceTenants[0]} -> target tenant '${targetTenantId}'`,
      );
    }

    // 2. Untrusted external data flowing into privileged operation or approval escalation (never declassifiable)
    if (
      labelsSet.has('UNTRUSTED_EXTERNAL') &&
      (sinkType === 'privileged_op' || sinkType === 'approval_escalation')
    ) {
      return fail(
        'UNTRUSTED_PRIVILEGE_ESCALATION',
        `Untrusted external data (UNTRUSTED_EXTERNAL) cannot influence ${sinkType} ('${opKind}')`,
      );
    }

    // 3. Sensitive data (SECRET / PII) flowing into external egress sink
    const isEgress = sinkType === 'external_egress' || isExternalEgress({ op_kind: opKind });
    const sensitivePresent = [];
    if (labelsSet.has('SECRET')) sensitivePresent.push('SECRET');
    if (labelsSet.has('PII')) sensitivePresent.push('PII');

    if (isEgress && sensitivePresent.length > 0) {
      if (declassification && this.declassificationPublicKeyPem) {
        let verified = null;
        try {
          verified = verifyDeclassification(declassification, {
            publicKeyPem: this.declassificationPublicKeyPem,
            nowMs,
          });
        } catch (err) {
          return fail('INVALID_DECLASSIFICATION', err.message);
        }
        const p = verified.payload;
        if (this.usedDeclassificationNonces.has(p.nonce)) {
          return fail('DECLASSIFICATION_REPLAY', `Declassification nonce '${p.nonce}' already consumed`);
        }
        const opMatches = p.op_kind.trim().toLowerCase() === normalizedOp;
        const tenantMatches = p.tenant_id === null || p.tenant_id === targetTenantId;
        const coversAll = sensitivePresent.every((l) => p.allowed_labels.includes(l));
        if (opMatches && tenantMatches && coversAll) {
          this.usedDeclassificationNonces.add(p.nonce);
          this._persistState();
          return {
            allowed: true,
            code: 'IFC_DECLASSIFIED_ALLOW',
            labels,
            declassification_nonce: p.nonce,
          };
        }
        return fail(
          'DECLASSIFICATION_SCOPE_MISMATCH',
          `Declassification token does not cover op='${opKind}', tenant='${targetTenantId}', labels=[${sensitivePresent.join(',')}]`,
        );
      }

      return fail(
        'SENSITIVE_EXTERNAL_EGRESS',
        `Blocked external egress of [${sensitivePresent.join(', ')}] via '${opKind}'`,
      );
    }

    return { allowed: true, code: 'IFC_FLOW_ALLOWED', labels };
  }
}
