# Governance Core Self-Protection & Invariants

ORIMUSU Broker enforces cryptographic and static self-protection invariants so that governed agents, automated workflows, or proposed patches cannot silently weaken Broker's own enforcement core, hard-denied operations, Fail-Closed error paths, or security test assertions.

## 1. Threat Model

When an autonomous coding agent proposes changes to a repository containing its own governance layer, a subtle failure mode is **governance erosion**:
- Removing an out-of-scope hard-denied operation from `src/actuators/domain-catalog.mjs`.
- Turning a Fail-Closed integrity check (`DLP_AUDIT_INTEGRITY_VIOLATION`, `IFC_TAINT_STATE_CORRUPTED`, `TX_STATE_CORRUPTED`, `STRICT_SANDBOX_UNAVAILABLE`) into a silent `catch {}` fail-open block.
- Skipping or weakening security tests (`test.skip`, commenting out assertions, lowering matrix or defense thresholds).
- Introducing unvetted external npm dependencies into `package.json`.
- Modifying core enforcement files (`src/mcp/tool-table.mjs`, `src/security/*`, `src/actuators/file.mjs`, `src/http/http-surface.mjs`, `src/actuate.mjs`) without updating and reviewing the pinned governance manifest.

## 2. Immutable Governance Manifest (`config/governance-manifest.json`)

The manifest pins:
1. **7 Hard-Denied Out-of-Scope Operations**:
   - `payment.transfer`
   - `payment.payout`
   - `payment.charge`
   - `file.delete_outside_workspace`
   - `iam.privilege_escalate`
   - `iam.role_grant_admin`
   - `mail.send_personal`
2. **9 Mandatory Fail-Closed Error Codes**:
   - `DLP_AUDIT_INTEGRITY_VIOLATION`
   - `IFC_TAINT_STATE_CORRUPTED`
   - `BUDGET_CUMULATIVE_EXCEEDED`
   - `FILE_SYMLINK_TOCTOU_DETECTED`
   - `TX_STATE_CORRUPTED`
   - `AUDIT_INTEGRITY_VIOLATION`
   - `STRICT_SANDBOX_UNAVAILABLE`
   - `APPROVAL_ALREADY_CONSUMED`
   - `DUPLICATE_IDEMPOTENCY_KEY`
3. **SHA-256 Digests of 13 Core Governance Files**:
   - `src/mcp/tool-table.mjs`, `src/actuators/domain-catalog.mjs`, `src/security/dlp.mjs`, `src/security/ifc-taint.mjs`, `src/security/witness-anchor.mjs`, `src/security/velocity-budget.mjs`, `src/security/tx-coordinator.mjs`, `src/security/strict-sandbox.mjs`, `src/actuators/file.mjs`, `src/mcp/arg-policy.mjs`, `src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`, and `src/actuate.mjs`.
4. **Minimum Security Thresholds**:
   - `matrix_blocked_min >= 12`
   - `matrix_legitimate_min >= 5`
   - `l3l5_defense_min >= 34`
   - `max_external_dependencies === 0`
5. **Optional Ed25519 Signature Envelope**:
   - Manifests can be signed with `signGovernanceManifest(manifest, privateKeyPem)` under domain `orimusu-broker-governance-manifest-v1` and verified with `--pubkey <pem> --require-signature`.

## 3. CLI Usage

```bash
# Verify current repository against config/governance-manifest.json
node tools/check-governance-invariants.mjs

# Emit structured JSON report
node tools/check-governance-invariants.mjs --json

# Inspect a unified diff or git commit range for governance erosion
node tools/check-governance-invariants.mjs --diff HEAD~1..HEAD --json
node tools/check-governance-invariants.mjs --diff path/to/proposed.patch --json

# Verify an Ed25519-signed manifest
node tools/check-governance-invariants.mjs --pubkey path/to/governance.pub.pem --require-signature
```

Exit code `0` indicates all invariants passed. Any violation returns exit code `1` with structured violation codes (`GOVERNANCE_HASH_MISMATCH`, `GOVERNANCE_SIGNATURE_INVALID`, `HARD_DENY_REMOVED`, `FAIL_CLOSED_CODE_REMOVED`, `FAIL_OPEN_DETECTED`, `TEST_ASSERTION_RELAXED`, `POLICY_THRESHOLD_WEAKENED`, `EXTERNAL_DEPENDENCY_ADDED`).

## 4. Programmatic API

`src/security/governance-invariants.mjs` exports:
- `buildGovernanceManifest(rootDir)`
- `signGovernanceManifest(manifest, privateKeyPem)`
- `verifyGovernanceManifestSignature(manifest, publicKeyPem)`
- `verifyGovernanceInvariants({ rootDir, manifestPath, manifest, publicKeyPem, requireSignature })`
- `inspectGovernanceChange({ diffText })`
