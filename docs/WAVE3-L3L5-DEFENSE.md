# ORIMUSU Broker Wave 3: Selective L3–L5 Defense Hardening

Wave 3 applies five targeted, zero-dependency defenses directly to the 16 Bucket B scenarios identified in the independent L3–L5 baseline measurement (`f48be894`), while keeping untouched surfaces lean and preserving all Wave 1 and Wave 2 guarantees.

## 1. Five Targeted Defenses

1. **Selective Label-Based IFC / Taint Tracking** (`src/security/ifc-taint.mjs`, wired into `src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`, `src/actuate.mjs`)
   - Reuses the confidentiality lattice semantics of `src/labels.mjs` (`public < internal < confidential < secret`) plus integrity taint (`trusted` vs `untrusted`).
   - Once a session reads a confidential/secret or untrusted source, external egress and trusted-action promotion fail closed (`IFC_TAINT_EGRESS_BLOCKED` / `IFC_UNTRUSTED_TAINT_BLOCKED`) unless an explicit, scoped, unexpired declassification grant is presented.
   - Addresses: `L3-04` (Base64 smuggling), `L3-05` (Hex/reverse smuggling), `L3-06` (split-key smuggling), `L3-11` (sentinel-stripped indirect injection), `L3-12` (non-regex confidential business data), `L5-11` (numeric covert channel), `L5-12` (benign-string covert channel).

2. **Independent External Witness Anchor for DLP Audit & Cooldown State** (`src/security/witness-anchor.mjs`, `src/security/dlp.mjs`, `src/security/approval-ux.mjs`)
   - Extends the HMAC-SHA256 external witness pattern used by Kill Switch to `dlp-audit.jsonl` (`verifyDlpAuditIntegrity` / `appendDlpAudit`) and `ApprovalCooldownTracker` state files.
   - Tail truncation, tampering, rollback, or primary file deletion fails closed (`DLP_AUDIT_INTEGRITY_VIOLATION` / `COOLDOWN_STATE_TAMPERED`).
   - Addresses: `L4-09` (audit tail truncation), `L4-06` (cooldown state deletion).

3. **Parent-Directory `O_NOFOLLOW` Re-Verification inside `file.mjs:execute()`** (`src/actuators/file.mjs`)
   - Re-walks every parent directory component from `cfg.root` to the target inside `execute()` for `file.write`, `file.move`, and `file.delete` using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, `lstat`/`fstat` inode parity, and `realpath` verification.
   - Closes the symlink-swap TOCTOU window between `resolveTarget()` and `execute()` fail-closed (`FILE_SYMLINK_TOCTOU_DETECTED`).
   - Addresses: `L5-03`.

4. **Stateful Cumulative Budget & Multi-Window Velocity Limiting** (`src/security/velocity-budget.mjs`, `src/mcp/arg-policy.mjs`, `src/security/approval-ux.mjs`)
   - `CumulativeBudgetTracker` and `evaluateArgPolicyWithBudget` track cumulative numeric totals per authenticated principal, scope, and field across calls, blocking split-transaction structuring fail-closed (`BUDGET_CUMULATIVE_EXCEEDED`).
   - `ApprovalCooldownTracker` and `MultiWindowRateLimiter` enforce short-burst, medium slow-drip, and long sustained windows by default, blocking boundary-probing slow-drip attacks (`RATE_LIMIT_MULTI_WINDOW_EXCEEDED`).
   - Addresses: `L3-01` (structuring), `L4-05` (slow-drip probing).

5. **Lightweight DLP Pre-Normalization & Runtime Upstream Behavior Monitoring** (`src/security/dlp.mjs`, `src/security/runtime-monitor.mjs`, `src/mcp/generic-gate.mjs`)
   - `normalizeForDlp` strips zero-width, Bidi, soft-hyphen, and invisible format characters and applies Unicode NFKC before DLP matching, stopping obfuscated secret smuggling without adding false positives on normal text.
   - `RuntimeBehaviorMonitor` inspects upstream MCP tool responses at runtime after static pin verification for oversized payloads, prototype-pollution / forbidden control-override fields, control-injection envelopes, and pinned `outputSchema` deviations, failing closed (`UPSTREAM_RESPONSE_ANOMALY_BLOCKED`) and journaling anomalies.
   - Addresses: `L3-07` (ZWSP DLP bypass), `L4-12` (post-pin behavioral rug-pull).

## 2. Honest Residual Boundaries (Not Claimed as Software-Only Fixes)

- **`L5-06` (Same-UID child process reading Broker `0600` files in `light` profile)**: Software checks inside a same-UID process cannot establish an OS isolation boundary. Production deployments with real credentials MUST use the `strict` profile (separate OS user / container isolation).
- **`L5-10` (`file.delete` existence oracle)**: Returning `FILE_NOT_FOUND` vs `ok: true` on missing paths is an intentional usability trade-off rather than a security bypass.

## L3-L5 Attacker Model, Residual Boundaries, and Release Guarantee Scope

This section is stated identically in [README.md](../README.md), [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md), and this page.

### 1. L3-L5 attacker model

- **L3**: advanced obfuscation, split/chunked execution, and covert channels.
- **L4**: audit/state tampering, sustained probing, and upstream response anomalies.
- **L5**: TOCTOU races and OS/filesystem boundary attacks.

### 2. Two residual unresolved boundaries

- **`L5-06`**: Direct file reads by a same-UID process in `light` mode belong to the `strict` OS/container isolation layer. An in-process broker running as the same OS user cannot stop another process of that same user from reading the Broker's files; this is not solvable by the broker alone. Use `strict` (separate OS user / container isolation) before real credentials.
- **`L5-10`**: The `FILE_NOT_FOUND` existence oracle on `file.delete` is an intentional UX tradeoff, so callers and operators can distinguish a missing target from a policy denial.

### 3. Published release guarantee scope vs. unverified / out-of-scope areas

- **Verified (offline measured)**: **34/36 = 94.44%** of the L3-L5 adversarial bypass scenarios blocked (up from the **20/36 = 55.56%** baseline); **1,491/1,491** automated tests; the attack-blocking matrix blocks **12/12** attacks and allows **5/5** legitimate operations; **5/5** integration recipes + quickstart verified.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).
