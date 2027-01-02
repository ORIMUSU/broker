# Governance Invariants (offline verification)

`tools/check-governance-invariants.mjs` is an **offline verification** of the ORIMUSU Broker source tree. It compares the control-plane files that the normal entries load with `config/governance-manifest.json` and reports differences. It is not a run-time protection: Broker does not run this check while it serves requests, and the check does not stop anyone from changing the code.

Use it in review or CI, before a release, to notice that a control-plane file changed or that a required refusal or control call is gone.

## 1. What it looks for

- A hard-denied operation removed or weakened in `src/actuators/domain-catalog.mjs`.
- A required Fail-Closed error code missing from the file that raises it.
- An execution entry that no longer calls one of its controls.
- A core file that is no longer reached from `bin/guard.mjs`, `bin/guard-mcp.mjs` or `tools/guard-broker.mjs`.
- A core file whose SHA-256 differs from the manifest.
- External npm dependencies in `package.json`.
- With `--diff`: removed codes or control calls, empty or fail-open `catch` blocks, skipped or weakened tests, and added dependencies.

## 2. Governance manifest (`config/governance-manifest.json`)

The manifest records `scope: "offline-verification"` and:

1. **7 hard-denied operations**: `payment.transfer`, `payment.payout`, `payment.charge`, `file.delete_outside_workspace`, `iam.privilege_escalate`, `iam.role_grant_admin`, `mail.send_personal`. They are refused by exact name; on the MCP gate and HTTP only when the tool's `arg_rules` declare that `op_kind`.
2. **21 required Fail-Closed error codes**, each in the file that raises it:
   - `KILL_SWITCH_ACTIVE` (`src/security/kill-switch.mjs`)
   - `KILL_SWITCH_STATE_CORRUPT` (`src/security/kill-switch.mjs`)
   - `ACTUATOR_JOURNAL_BAD` (`src/actuate.mjs`)
   - `ASSURANCE_DOWNGRADE_REJECTED` (`src/actuate.mjs`)
   - `MCP_PIN_STALE` (`src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`)
   - `MCP_PIN_SIGNATURE_INVALID` (`src/mcp/generic-gate.mjs`)
   - `MCP_PIN_ROLLED_BACK` (`src/mcp/gate-anchor.mjs`)
   - `MCP_HMAC_JOURNAL_CORRUPT` (`src/mcp/gate-hmac-journal.mjs`)
   - `MCP_DENIAL_UNREADABLE` (`src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`)
   - `OWNER_DENIED` (`src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`)
   - `HTTP_EXECUTOR_MISMATCH` (`src/http/http-pin.mjs`, `src/http/http-surface.mjs`)
   - `HTTP_LAUNCH_MISMATCH` (`src/http/http-surface.mjs`)
   - `IDEMPOTENCY_STORE_UNREADABLE` (`src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`)
   - `IDEMPOTENCY_KEY_USED` (`src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`)
   - `DLP_AUDIT_INTEGRITY_VIOLATION` (`src/security/dlp.mjs`)
   - `IFC_TAINT_STATE_CORRUPTED` (`src/security/ifc-taint.mjs`)
   - `IFC_PROOF_REUSED` (`src/actuate.mjs`)
   - `BUDGET_CUMULATIVE_EXCEEDED` (`src/security/velocity-budget.mjs`, `src/http/http-surface.mjs`)
   - `SAFETY_CONFIG_CONFLICT` (`src/security/broker-safety-config.mjs`)
   - `IDENTITY_TENANT_CONFLICT` (`src/security/tenant-isolation.mjs`)
   - `FILE_SYMLINK_TOCTOU_DETECTED` (`src/actuators/file.mjs`)
3. **Control calls of each execution entry.** The checker requires these calls to be present:
   - `tools/guard-broker.mjs`: `createActuatorEngine`, `killSwitchDir:KSDIRS.primary`, `brokerKillSwitchDirs`, `checkKillSwitchAll`, `createGrantVerifier`, `parseBrokerSafety`, `resolveGateSettings`, `openActuateIfc`, `buildTier2Sinks`
   - `src/actuate.mjs`: `checkKillSwitchAll`, `isOutOfScopeHardDeny`, `enforceActuatorAssurance`, `checkDelegation`, `grantChain`, `ownerApprovalRequired`, `journalWrite`, `auditDlpFinding`, `openActuateIfc`
   - `src/mcp/generic-gate.mjs`: `gateKillSwitchCheck`, `loadPinDoc`, `pinServer`, `sshVerify`, `readDenial`, `evaluateArgPolicyWithBudget`, `tryConsumeGateGrant`, `appendGateHmacJournal`, `checkGateHmacJournal`, `openUsage`, `gateIfc`, `auditDlpFinding`, `openGateAnchor`, `resolveGateSettings`
   - `src/http/http-surface.mjs`: `gateKillSwitchCheck`, `loadPinDoc`, `pinServer`, `sshVerify`, `readDenial`, `evaluateArgPolicyWithBudget`, `tryConsumeGateGrant`, `appendGateHmacJournal`, `checkGateHmacJournal`, `openUsage`, `gateIfc`, `auditDlpFinding`, `openGateAnchor`, `loadExecutor`
4. **SHA-256 digests of 79 files**: the control-plane core that the normal entries load (the CLI entries, `tools/guard-broker.mjs`, the actuator engine, approval, grant and delegation, the MCP gate, the HTTP surface, the kill switch, tenant, DLP, IFC, budget, anchoring and remote approval), plus the two files of the checker itself. The full list is `DEFAULT_GOVERNANCE_CORE_FILES` in `src/security/governance-invariants.mjs` and `core_files` in the manifest.
5. **Minimum thresholds recorded in the manifest**: `matrix_blocked_min >= 12`, `matrix_legitimate_min >= 5`, `l3l5_defense_min >= 34`, `max_external_dependencies === 0`. The checker compares these recorded values; it does not run the matrix or the tests.
6. **Optional Ed25519 signature**: sign with `signGovernanceManifest(manifest, privateKeyPem)` under domain `orimusu-broker-governance-manifest-v1` and verify with `--pubkey <pem> --require-signature`. The manifest in the repository is unsigned.

## 3. CLI usage

```bash
# Verify the current tree against config/governance-manifest.json
node tools/check-governance-invariants.mjs

# Structured JSON report (includes "scope": "offline-verification")
node tools/check-governance-invariants.mjs --json

# Inspect a unified diff or a git range
node tools/check-governance-invariants.mjs --diff HEAD~1..HEAD --json
node tools/check-governance-invariants.mjs --diff path/to/proposed.patch --json

# Verify an Ed25519-signed manifest
node tools/check-governance-invariants.mjs --pubkey path/to/governance.pub.pem --require-signature

# Record the current tree after a reviewed change
node tools/check-governance-invariants.mjs --write-manifest
```

Exit code `0` means no violation was found. Any violation exits `1` with codes such as `GOVERNANCE_HASH_MISMATCH`, `GOVERNANCE_MANIFEST_INVALID`, `GOVERNANCE_SIGNATURE_INVALID`, `HARD_DENY_REMOVED`, `FAIL_CLOSED_CODE_REMOVED`, `CONTROL_WIRING_REMOVED`, `CORE_FILE_UNREACHABLE`, `THRESHOLD_WEAKENED`, `FAIL_OPEN_DETECTED`, `TEST_ASSERTION_RELAXED`, `POLICY_THRESHOLD_WEAKENED` and `EXTERNAL_DEPENDENCY_ADDED`.

## 4. Limits

- The checks are textual. A code or call that is present but never executed still passes.
- An unsigned manifest can be rewritten by anyone who can change the tree. Keep a signed manifest and its public key outside the tree if that matters.
- Files outside `core_files` are covered only by `SHA256SUMS`.

## 5. Programmatic API

`src/security/governance-invariants.mjs` exports:
- `buildGovernanceManifest(rootDir)`
- `signGovernanceManifest(manifest, privateKeyPem)`
- `verifyGovernanceManifestSignature(manifest, publicKeyPem)`
- `verifyGovernanceInvariants({ rootDir, manifestPath, manifest, publicKeyPem, requireSignature })`
- `inspectGovernanceChange({ diffText })`
- `reachableFromEntries(rootDir)`
