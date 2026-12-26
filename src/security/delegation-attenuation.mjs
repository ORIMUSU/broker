// ORIMUSU Broker v0.9 Wave 5: Ed25519-Signed Monotonically Attenuated Delegation Chains
// Supports root -> sub1 -> sub2 ... delegation for sub-agents with strict monotonic narrowing:
//   - Child allowed_actions MUST be a non-empty subset of parent allowed_actions
//   - Out-of-scope 7 hard-denied operations can NEVER be delegated or exercised
//   - Child max_budget <= parent max_budget (finite, >= 0)
//   - Child expires_at_ms <= parent expires_at_ms (and > now)
//   - Child tenant_id === parent tenant_id; workspace_id can only narrow ('*' -> concrete), never widen
//   - Chain depth <= root max_depth and verifier maxDepth
//   - Revoking root or any intermediate token immediately invalidates all descendants
// Zero external dependencies (Node.js built-ins only).
import { createHash, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { atomicWriteFsync } from './process-lock.mjs';
import { validateTenantId } from './tenant-isolation.mjs';

export const DELEGATION_CHAIN_DOMAIN = 'orimusu-broker-attenuated-delegation-v1';
export const DEFAULT_MAX_CHAIN_DEPTH = 4;

function makeDelegationError(code, message, detail = {}) {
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

function normalizeActions(actions) {
  if (!Array.isArray(actions) || actions.length === 0) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'allowedActions must be a non-empty array');
  }
  const out = new Set();
  for (const raw of actions) {
    if (typeof raw !== 'string' || !raw.trim()) {
      throw makeDelegationError('INVALID_DELEGATION_PARAM', 'Each allowed action must be a non-empty string');
    }
    const norm = raw.trim().toLowerCase();
    if (norm.includes('*')) {
      throw makeDelegationError(
        'DELEGATION_WILDCARD_FORBIDDEN',
        `Wildcard action '${raw}' is not permitted in attenuated delegation tokens`,
        { action: raw },
      );
    }
    if (isOutOfScopeHardDeny(norm)) {
      throw makeDelegationError(
        'DELEGATION_HARD_DENY_FORBIDDEN',
        `Hard-denied operation '${norm}' cannot be delegated`,
        { action: norm },
      );
    }
    out.add(norm);
  }
  return [...out].sort();
}

function validateWorkspaceScope(workspaceId) {
  if (workspaceId === '*') return '*';
  validateTenantId(workspaceId, 'workspaceId');
  return workspaceId;
}

function computeTokenDigest(token) {
  return sha256Hex(canonicalJson({ payload: token.payload, signature: token.signature }));
}

export class DelegationRevocationRegistry {
  constructor({ statePath = null } = {}) {
    this.statePath = statePath ? resolve(statePath) : null;
    this.revoked = new Map();
    if (this.statePath && existsSync(this.statePath)) {
      this._loadState();
    }
  }

  _loadState() {
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.statePath, 'utf8'));
    } catch (err) {
      throw makeDelegationError(
        'DELEGATION_REVOCATION_CORRUPTED',
        `Failed to parse revocation registry: ${err.message}`,
      );
    }
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      typeof parsed.state_sha256 !== 'string' ||
      parsed.schema !== 'orimusu-delegation-revocations-v1' ||
      !parsed.revoked ||
      typeof parsed.revoked !== 'object' ||
      Array.isArray(parsed.revoked)
    ) {
      throw makeDelegationError(
        'DELEGATION_REVOCATION_CORRUPTED',
        'Delegation revocation registry missing valid schema or integrity seal',
      );
    }
    const { state_sha256: recorded, ...body } = parsed;
    const computed = sha256Hex(canonicalJson(body));
    if (computed !== recorded) {
      throw makeDelegationError(
        'DELEGATION_REVOCATION_CORRUPTED',
        'Delegation revocation registry SHA-256 mismatch',
      );
    }
    this.revoked = new Map(Object.entries(body.revoked));
  }

  revoke(tokenId, { reason = 'revoked', revokedAtMs = Date.now() } = {}) {
    if (typeof tokenId !== 'string' || !tokenId.trim()) {
      throw makeDelegationError('INVALID_DELEGATION_PARAM', 'tokenId is required to revoke');
    }
    if (typeof revokedAtMs !== 'number' || !Number.isFinite(revokedAtMs) || revokedAtMs < 0) {
      throw makeDelegationError('INVALID_DELEGATION_PARAM', 'revokedAtMs must be a finite number >= 0');
    }
    if (this.statePath && existsSync(this.statePath)) {
      this._loadState();
    }
    this.revoked.set(tokenId, { reason: String(reason), revoked_at_ms: revokedAtMs });
    if (this.statePath) {
      const body = {
        schema: 'orimusu-delegation-revocations-v1',
        revoked: Object.fromEntries(this.revoked),
      };
      const sealed = { ...body, state_sha256: sha256Hex(canonicalJson(body)) };
      atomicWriteFsync(
        this.statePath,
        JSON.stringify(sealed, null, 2) + '\n',
        { mode: 0o600 },
      );
    }
  }

  isRevoked(tokenId) {
    if (this.statePath && existsSync(this.statePath)) {
      this._loadState();
    }
    return this.revoked.has(tokenId);
  }
}

export function issueRootDelegation({
  issuerId,
  delegateId,
  delegatePublicKeyPem,
  issuerPrivateKeyPem,
  allowedActions,
  maxBudget,
  expiresAtMs,
  tenantId,
  workspaceId = '*',
  maxDepth = DEFAULT_MAX_CHAIN_DEPTH,
  tokenId = 'del-' + randomBytes(12).toString('hex'),
  nowMs = Date.now(),
}) {
  if (!issuerId || !delegateId || !delegatePublicKeyPem || !issuerPrivateKeyPem) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'issuerId, delegateId, delegatePublicKeyPem, and issuerPrivateKeyPem are required');
  }
  validateTenantId(tenantId, 'tenantId');
  const ws = validateWorkspaceScope(workspaceId);
  const actions = normalizeActions(allowedActions);
  if (typeof maxBudget !== 'number' || !Number.isFinite(maxBudget) || maxBudget < 0) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'maxBudget must be a finite number >= 0');
  }
  if (typeof expiresAtMs !== 'number' || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'expiresAtMs must be a finite future timestamp');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 16) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'maxDepth must be an integer in [1, 16]');
  }

  const payload = {
    domain: DELEGATION_CHAIN_DOMAIN,
    token_id: String(tokenId),
    depth: 0,
    max_depth: maxDepth,
    issuer_id: String(issuerId),
    delegate_id: String(delegateId),
    delegate_public_key_pem: String(delegatePublicKeyPem),
    parent_token_id: null,
    parent_sha256: null,
    allowed_actions: actions,
    max_budget: maxBudget,
    expires_at_ms: expiresAtMs,
    issued_at_ms: nowMs,
    tenant_id: tenantId,
    workspace_id: ws,
  };
  const signature = cryptoSign(null, Buffer.from(canonicalJson(payload), 'utf8'), issuerPrivateKeyPem).toString('base64');
  return { payload, signature };
}

export function attenuateDelegation({
  parentToken,
  parentPrivateKeyPem,
  delegateId,
  delegatePublicKeyPem,
  allowedActions,
  maxBudget,
  expiresAtMs,
  tenantId,
  workspaceId,
  tokenId = 'del-' + randomBytes(12).toString('hex'),
  nowMs = Date.now(),
}) {
  if (!parentToken || !parentToken.payload || typeof parentToken.signature !== 'string') {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'Valid parentToken is required');
  }
  if (!parentPrivateKeyPem || !delegateId || !delegatePublicKeyPem) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'parentPrivateKeyPem, delegateId, and delegatePublicKeyPem are required');
  }
  const p = parentToken.payload;
  const nextDepth = p.depth + 1;
  if (nextDepth > p.max_depth) {
    throw makeDelegationError(
      'DELEGATION_DEPTH_EXCEEDED',
      `Cannot attenuate beyond max_depth ${p.max_depth} (attempted depth ${nextDepth})`,
      { depth: nextDepth, max_depth: p.max_depth },
    );
  }

  const childActions = normalizeActions(allowedActions);
  const parentActionSet = new Set(p.allowed_actions);
  for (const act of childActions) {
    if (!parentActionSet.has(act)) {
      throw makeDelegationError(
        'DELEGATION_PRIVILEGE_ESCALATION',
        `Child action '${act}' is not permitted by parent delegation`,
        { action: act },
      );
    }
  }

  if (typeof maxBudget !== 'number' || !Number.isFinite(maxBudget) || maxBudget < 0) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'maxBudget must be a finite number >= 0');
  }
  if (maxBudget > p.max_budget) {
    throw makeDelegationError(
      'DELEGATION_BUDGET_ESCALATION',
      `Child maxBudget (${maxBudget}) exceeds parent maxBudget (${p.max_budget})`,
      { child_budget: maxBudget, parent_budget: p.max_budget },
    );
  }

  if (typeof expiresAtMs !== 'number' || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'expiresAtMs must be a finite future timestamp');
  }
  if (expiresAtMs > p.expires_at_ms) {
    throw makeDelegationError(
      'DELEGATION_TTL_ESCALATION',
      `Child expiresAtMs (${expiresAtMs}) exceeds parent expiresAtMs (${p.expires_at_ms})`,
      { child_exp: expiresAtMs, parent_exp: p.expires_at_ms },
    );
  }

  const childTenant = tenantId ?? p.tenant_id;
  validateTenantId(childTenant, 'tenantId');
  if (childTenant !== p.tenant_id) {
    throw makeDelegationError(
      'DELEGATION_SCOPE_ESCALATION',
      `Child tenant '${childTenant}' does not match parent tenant '${p.tenant_id}'`,
    );
  }

  const childWs = validateWorkspaceScope(workspaceId ?? p.workspace_id);
  if (p.workspace_id !== '*' && childWs !== p.workspace_id) {
    throw makeDelegationError(
      'DELEGATION_SCOPE_ESCALATION',
      `Child workspace '${childWs}' widens or diverges from parent workspace '${p.workspace_id}'`,
    );
  }

  const payload = {
    domain: DELEGATION_CHAIN_DOMAIN,
    token_id: String(tokenId),
    depth: nextDepth,
    max_depth: p.max_depth,
    issuer_id: p.delegate_id,
    delegate_id: String(delegateId),
    delegate_public_key_pem: String(delegatePublicKeyPem),
    parent_token_id: p.token_id,
    parent_sha256: computeTokenDigest(parentToken),
    allowed_actions: childActions,
    max_budget: maxBudget,
    expires_at_ms: expiresAtMs,
    issued_at_ms: nowMs,
    tenant_id: childTenant,
    workspace_id: childWs,
  };
  const signature = cryptoSign(null, Buffer.from(canonicalJson(payload), 'utf8'), parentPrivateKeyPem).toString('base64');
  return { payload, signature };
}

export function verifyDelegationChain({
  chain,
  rootPublicKeyPem,
  action,
  cost = 0,
  tenantId,
  workspaceId,
  revocationRegistry = null,
  nowMs = Date.now(),
  maxDepth = DEFAULT_MAX_CHAIN_DEPTH,
}) {
  if (!Array.isArray(chain) || chain.length === 0) {
    throw makeDelegationError('DELEGATION_EMPTY_CHAIN', 'Delegation chain must be a non-empty array');
  }
  if (!rootPublicKeyPem) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'rootPublicKeyPem is required');
  }
  if (typeof action !== 'string' || !action.trim()) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'action is required');
  }
  const normAction = action.trim().toLowerCase();
  if (isOutOfScopeHardDeny(normAction)) {
    throw makeDelegationError(
      'DELEGATION_HARD_DENY_FORBIDDEN',
      `Hard-denied operation '${normAction}' can never be authorized via delegation`,
      { action: normAction },
    );
  }
  if (typeof cost !== 'number' || !Number.isFinite(cost) || cost < 0) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'cost must be a finite number >= 0');
  }
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'nowMs must be a finite number >= 0');
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 16) {
    throw makeDelegationError('INVALID_DELEGATION_PARAM', 'maxDepth must be an integer in [1, 16]');
  }
  validateTenantId(tenantId, 'tenantId');
  validateTenantId(workspaceId, 'workspaceId');

  if (chain.length > maxDepth + 1) {
    throw makeDelegationError(
      'DELEGATION_DEPTH_EXCEEDED',
      `Delegation chain length (${chain.length}) exceeds verifier maxDepth+1 (${maxDepth + 1})`,
    );
  }

  const seenTokenIds = new Set();
  for (let i = 0; i < chain.length; i++) {
    const tok = chain[i];
    if (!tok || !tok.payload || typeof tok.signature !== 'string') {
      throw makeDelegationError('DELEGATION_MALFORMED', `Malformed token at index ${i}`);
    }
    const p = tok.payload;
    if (p.domain !== DELEGATION_CHAIN_DOMAIN) {
      throw makeDelegationError('DELEGATION_MALFORMED', `Invalid domain at index ${i}`);
    }
    if (typeof p.token_id !== 'string' || !p.token_id.trim()) {
      throw makeDelegationError('DELEGATION_MALFORMED', `Missing token_id at index ${i}`);
    }
    if (seenTokenIds.has(p.token_id)) {
      throw makeDelegationError(
        'DELEGATION_DUPLICATE_TOKEN_ID',
        `Duplicate token_id '${p.token_id}' in delegation chain at depth ${i}`,
        { token_id: p.token_id, depth: i },
      );
    }
    seenTokenIds.add(p.token_id);
    if (typeof p.max_budget !== 'number' || !Number.isFinite(p.max_budget) || p.max_budget < 0) {
      throw makeDelegationError(
        'DELEGATION_MALFORMED',
        `Invalid max_budget at depth ${i}`,
        { token_id: p.token_id, depth: i },
      );
    }
    if (p.depth !== i) {
      throw makeDelegationError('DELEGATION_DEPTH_MISMATCH', `Expected depth ${i}, got ${p.depth}`);
    }
    if (i === 0 && (!Number.isInteger(p.max_depth) || p.max_depth < 1 || p.max_depth > 16)) {
      throw makeDelegationError('DELEGATION_MALFORMED', 'Invalid root max_depth');
    }
    if (i > p.max_depth || chain.length - 1 > chain[0].payload.max_depth) {
      throw makeDelegationError('DELEGATION_DEPTH_EXCEEDED', 'Delegation chain exceeds root max_depth');
    }

    // Revocation check on EVERY link in the chain (revoking root/parent invalidates descendants)
    if (revocationRegistry && revocationRegistry.isRevoked(p.token_id)) {
      throw makeDelegationError(
        'DELEGATION_REVOKED',
        `Delegation token '${p.token_id}' at depth ${i} has been revoked`,
        { token_id: p.token_id, depth: i },
      );
    }

    // Expiry check on every link
    if (typeof p.expires_at_ms !== 'number' || !Number.isFinite(p.expires_at_ms) || nowMs >= p.expires_at_ms) {
      throw makeDelegationError(
        'DELEGATION_EXPIRED',
        `Delegation token '${p.token_id}' at depth ${i} is expired`,
        { token_id: p.token_id, depth: i },
      );
    }

    // Actions & hard-deny validation
    const normActions = normalizeActions(p.allowed_actions);

    // Signature verification
    const verifyKey = i === 0 ? rootPublicKeyPem : chain[i - 1].payload.delegate_public_key_pem;
    let sigOk = false;
    try {
      sigOk = cryptoVerify(
        null,
        Buffer.from(canonicalJson(p), 'utf8'),
        verifyKey,
        Buffer.from(tok.signature, 'base64'),
      );
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      throw makeDelegationError(
        'DELEGATION_INVALID_SIGNATURE',
        `Invalid Ed25519 signature at delegation depth ${i}`,
        { token_id: p.token_id, depth: i },
      );
    }

    // Monotonic attenuation re-verification against parent
    if (i > 0) {
      const parent = chain[i - 1];
      const pp = parent.payload;
      if (p.parent_token_id !== pp.token_id || p.parent_sha256 !== computeTokenDigest(parent)) {
        throw makeDelegationError('DELEGATION_CHAIN_BROKEN', `Parent link mismatch at depth ${i}`);
      }
      const parentSet = new Set(pp.allowed_actions);
      for (const act of normActions) {
        if (!parentSet.has(act)) {
          throw makeDelegationError(
            'DELEGATION_PRIVILEGE_ESCALATION',
            `Action '${act}' at depth ${i} escalates beyond parent`,
          );
        }
      }
      if (typeof p.max_budget !== 'number' || !Number.isFinite(p.max_budget) || p.max_budget < 0 || p.max_budget > pp.max_budget) {
        throw makeDelegationError('DELEGATION_BUDGET_ESCALATION', `Budget escalated at depth ${i}`);
      }
      if (p.expires_at_ms > pp.expires_at_ms) {
        throw makeDelegationError('DELEGATION_TTL_ESCALATION', `TTL extended at depth ${i}`);
      }
      if (p.tenant_id !== pp.tenant_id) {
        throw makeDelegationError('DELEGATION_SCOPE_ESCALATION', `Tenant changed at depth ${i}`);
      }
      if (pp.workspace_id !== '*' && p.workspace_id !== pp.workspace_id) {
        throw makeDelegationError('DELEGATION_SCOPE_ESCALATION', `Workspace widened at depth ${i}`);
      }
    }
  }

  // Leaf authorization check
  const leaf = chain[chain.length - 1].payload;
  if (leaf.tenant_id !== tenantId) {
    throw makeDelegationError('DELEGATION_SCOPE_ESCALATION', `Leaf tenant '${leaf.tenant_id}' != '${tenantId}'`);
  }
  if (leaf.workspace_id !== '*' && leaf.workspace_id !== workspaceId) {
    throw makeDelegationError('DELEGATION_SCOPE_ESCALATION', `Leaf workspace '${leaf.workspace_id}' != '${workspaceId}'`);
  }
  if (!leaf.allowed_actions.includes(normAction)) {
    throw makeDelegationError(
      'DELEGATION_ACTION_DENIED',
      `Action '${normAction}' is not permitted by leaf delegation '${leaf.token_id}'`,
    );
  }
  if (cost > leaf.max_budget) {
    throw makeDelegationError(
      'DELEGATION_BUDGET_EXCEEDED',
      `Requested cost (${cost}) exceeds leaf max_budget (${leaf.max_budget})`,
    );
  }

  return {
    ok: true,
    chain_depth: chain.length - 1,
    leaf_token_id: leaf.token_id,
    delegate_id: leaf.delegate_id,
    effective_max_budget: leaf.max_budget,
    effective_expires_at_ms: leaf.expires_at_ms,
  };
}
