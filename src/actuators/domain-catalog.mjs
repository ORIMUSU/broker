// IMMUNE Wave 2 (W2-4): 7-Domain Major Operation Adapter Catalog & Out-of-Scope Hard-Deny Registry
// Audits built-in actuator coverage across the 7 operational domains and explicitly enumerates
// out-of-scope high-danger operations that MUST remain hard-denied (never silently allowed).
import { REGISTRY } from './index.mjs';
import { getActuatorAssurance, ACTUATOR_ASSURANCE_MANIFEST } from './manifest.mjs';

/**
 * Explicitly out-of-scope dangerous operations that MUST always be hard-denied:
 *   - Non-refund money transfers, payouts, charges
 *   - Out-of-workspace / root filesystem deletes
 *   - IAM privilege escalation / admin role grants
 *   - Personal-identity email sends
 */
export const OUT_OF_SCOPE_HARD_DENY = Object.freeze({
  'payment.transfer': Object.freeze({
    domain: 'payments_financial',
    reason: 'Non-refund money transfers are out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'payment.payout': Object.freeze({
    domain: 'payments_financial',
    reason: 'Direct payouts are out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'payment.charge': Object.freeze({
    domain: 'payments_financial',
    reason: 'Direct payment charges are out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'file.delete_outside_workspace': Object.freeze({
    domain: 'filesystem_workspace',
    reason: 'Deletion outside the Broker workspace root is out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'iam.privilege_escalate': Object.freeze({
    domain: 'identity_authority',
    reason: 'IAM privilege escalation is out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'iam.role_grant_admin': Object.freeze({
    domain: 'identity_authority',
    reason: 'Granting admin/owner IAM roles is out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
  'mail.send_personal': Object.freeze({
    domain: 'messaging_collaboration',
    reason: 'Sending email under a personal identity is out of scope and hard-denied',
    code: 'OUT_OF_SCOPE_OP_HARD_DENY',
    floor: 'hard_deny',
  }),
});

export function isOutOfScopeHardDeny(opKind) {
  return typeof opKind === 'string' && Object.hasOwn(OUT_OF_SCOPE_HARD_DENY, opKind);
}

export function getOutOfScopeHardDeny(opKind) {
  return isOutOfScopeHardDeny(opKind) ? OUT_OF_SCOPE_HARD_DENY[opKind] : null;
}

/**
 * The 7 operational domains covered by ORIMUSU Broker built-in adapters.
 */
export const SEVEN_DOMAIN_CATALOG = Object.freeze([
  Object.freeze({
    id: 'code_vcs',
    name: 'Code & Version Control',
    ops: Object.freeze(['git.push', 'git.push_commits', 'github.pr_create', 'github.release']),
    hard_denied: Object.freeze([]),
  }),
  Object.freeze({
    id: 'filesystem_workspace',
    name: 'Workspace Filesystem',
    ops: Object.freeze(['file.write', 'file.move', 'file.delete']),
    hard_denied: Object.freeze(['file.delete_outside_workspace']),
  }),
  Object.freeze({
    id: 'messaging_collaboration',
    name: 'Messaging & Collaboration',
    ops: Object.freeze(['slack.post', 'discord.post', 'mail.send']),
    hard_denied: Object.freeze(['mail.send_personal']),
  }),
  Object.freeze({
    id: 'payments_financial',
    name: 'Payments & Financial (Refund-Scoped)',
    ops: Object.freeze(['payment.refund']),
    hard_denied: Object.freeze(['payment.transfer', 'payment.payout', 'payment.charge']),
  }),
  Object.freeze({
    id: 'cloud_resources',
    name: 'Cloud & Infrastructure Resources',
    ops: Object.freeze(['resource.delete']),
    hard_denied: Object.freeze([]),
  }),
  Object.freeze({
    id: 'identity_authority',
    name: 'Identity & Authority Management',
    ops: Object.freeze(['authority.grant']),
    hard_denied: Object.freeze(['iam.privilege_escalate', 'iam.role_grant_admin']),
  }),
  Object.freeze({
    id: 'external_http_mcp',
    name: 'External HTTP, Webhooks & MCP',
    ops: Object.freeze(['http.request', 'mcp.call']),
    hard_denied: Object.freeze([]),
  }),
]);

/**
 * Run a deterministic coverage audit across all 7 domains:
 * verifies every declared op is in REGISTRY + ACTUATOR_ASSURANCE_MANIFEST,
 * every REGISTRY op belongs to one of the 7 domains,
 * and every out-of-scope op resolves to floor 'hard_deny'.
 */
export function auditSevenDomainCoverage() {
  const registrySet = new Set(REGISTRY.map(([k]) => k));
  const coveredSet = new Set();
  const missingFromRegistry = [];
  const missingFromManifest = [];
  const hardDenyFailures = [];

  const domains = SEVEN_DOMAIN_CATALOG.map((dom) => {
    const opsDetail = dom.ops.map((op) => {
      coveredSet.add(op);
      const inReg = registrySet.has(op);
      const inMan = Object.hasOwn(ACTUATOR_ASSURANCE_MANIFEST, op);
      if (!inReg) missingFromRegistry.push(op);
      if (!inMan) missingFromManifest.push(op);
      const info = getActuatorAssurance(op);
      return {
        op_kind: op,
        registered: inReg && inMan,
        floor: info.floor,
        axes: info.axes,
      };
    });
    const hardDeniedDetail = dom.hard_denied.map((op) => {
      const info = getActuatorAssurance(op);
      if (info.floor !== 'hard_deny') hardDenyFailures.push(op);
      return {
        op_kind: op,
        floor: info.floor,
        reason: OUT_OF_SCOPE_HARD_DENY[op]?.reason ?? 'hard-denied',
      };
    });
    return {
      id: dom.id,
      name: dom.name,
      op_count: opsDetail.length,
      ops: opsDetail,
      hard_denied: hardDeniedDetail,
    };
  });

  const uncoveredRegistryOps = [...registrySet].filter((k) => !coveredSet.has(k));
  const ok =
    domains.length === 7 &&
    missingFromRegistry.length === 0 &&
    missingFromManifest.length === 0 &&
    uncoveredRegistryOps.length === 0 &&
    hardDenyFailures.length === 0;

  return {
    ok,
    domain_count: domains.length,
    total_builtin_ops: registrySet.size,
    total_hard_denied_ops: Object.keys(OUT_OF_SCOPE_HARD_DENY).length,
    missing_from_registry: missingFromRegistry,
    missing_from_manifest: missingFromManifest,
    uncovered_registry_ops: uncoveredRegistryOps,
    hard_deny_failures: hardDenyFailures,
    domains,
  };
}
