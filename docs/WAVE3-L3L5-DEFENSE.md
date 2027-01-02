# ORIMUSU Broker Wave 3: Selective L3–L5 Defense Hardening

Wave 3 introduced five targeted, zero-dependency defenses for the 16 scenarios left open by the L3–L5 baseline measurement on `f48be894`. They are now connected to the normal execution entries. Some are on by default and some are opt-in.

| Defense | Default | Where it applies | Measured through normal entries |
|---|---|---|---|
| Information-flow tracking | on | actuate, MCP gate, HTTP | default group on all three; owner-named sources in the opt-in group on the MCP gate and HTTP |
| Witness for DLP audit, cooldown and budget | off (`witness_path`) | actuate, MCP gate, HTTP | opt-in group: budget witness on the MCP gate and HTTP, DLP audit witness on the MCP gate |
| File actuator parent-directory recheck | on | `file.write`, `file.move`, `file.delete` | opt-in group covers the execute-time refusal of a symlinked `.trash`; the parent-directory swap itself is tested by calling `execute` directly |
| Cumulative budget | MCP gate and HTTP: on for matched upper limits; actuate: off | actuate, MCP gate, HTTP | opt-in group on the MCP gate and HTTP |
| Multi-window velocity | off (part of `approval_ux.cooldown`) | actuate, MCP gate, HTTP | opt-in group on the MCP gate and HTTP |
| DLP pre-normalization | on | actuate, MCP gate, HTTP | default group on the MCP gate |
| Upstream response monitor | on | MCP gate only | default group |

Entries not named in the last column are covered by the repository's test suites rather than the matrix. See [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md) and [defaults and entries](WAVE2-ADOPTION.md#defaults-and-entries).

## 1. Five Targeted Defenses

1. **Information-Flow Tracking** (`src/security/ifc-taint.mjs`, wired into `src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs`, `src/actuate.mjs`)
   - On by default. DLP findings and sources the owner names give an agent the label `SECRET`, `PII` or `UNTRUSTED`. Outward calls by that agent then fail closed (`IFC_TAINT_EGRESS_BLOCKED` / `IFC_UNTRUSTED_TAINT_BLOCKED`) whatever the payload encoding, until the label expires or the owner signs a release. See [MCP-ARG-POLICY](MCP-ARG-POLICY.md#information-flow-tracking).
   - Addresses: `L3-04` (Base64 smuggling), `L3-05` (Hex/reverse smuggling), `L3-06` (split-key smuggling), `L3-11` (sentinel-stripped indirect injection), `L3-12` (non-regex confidential business data), `L5-11` (numeric covert channel), `L5-12` (benign-string covert channel), for sources that were observed or that the owner named.
   - The separate output-fence taint check (`TAINTED_OUTPUT_PROMOTION_BLOCKED`) only catches input that still carries the fence marker or taint metadata; input with the marker removed is not recognized ([limit](WAVE1-SAFETY.md#3-runtime-tool-poisoning--rug-pull-defense--output-taintfence-w1-3)).

2. **Independent External Witness Anchor for DLP Audit & Cooldown State** (`src/security/witness-anchor.mjs`, `src/security/dlp.mjs`, `src/security/approval-ux.mjs`)
   - Opt-in. Extends the HMAC-SHA256 external witness pattern used by Kill Switch to `dlp-audit.jsonl` (`verifyDlpAuditIntegrity` / `appendDlpAudit`) and `ApprovalCooldownTracker` state files.
   - Tail truncation, tampering, rollback, or primary file deletion fails closed (`DLP_AUDIT_INTEGRITY_VIOLATION` / `COOLDOWN_STATE_TAMPERED`).
   - Enable it with `witness_path` under `dlp`, `approval_ux.cooldown` or `cumulative_budget`: at the top of `broker/guard-broker.json` for actuate, and under `gate_safety` there or in `gate.json` for the MCP gate and HTTP. The witness file and its `.key` sit beside each other; deleting a witnessed budget fails with `BUDGET_STATE_TAMPERED`. See [defaults and entries](WAVE2-ADOPTION.md#defaults-and-entries).
   - Addresses: `L4-09` (audit tail truncation), `L4-06` (cooldown state deletion).

3. **Parent-Directory `O_NOFOLLOW` Re-Verification inside `file.mjs:execute()`** (`src/actuators/file.mjs`)
   - Re-walks every parent directory component from `cfg.root` to the target inside `execute()` for `file.write`, `file.move`, and `file.delete` using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, `lstat`/`fstat` inode parity, and `realpath` verification.
   - Closes the symlink-swap TOCTOU window between `resolveTarget()` and `execute()` fail-closed (`FILE_SYMLINK_TOCTOU_DETECTED`).
   - Addresses: `L5-03`.

4. **Stateful Cumulative Budget & Multi-Window Velocity Limiting** (`src/security/velocity-budget.mjs`, `src/mcp/arg-policy.mjs`, `src/security/approval-ux.mjs`)
   - `CumulativeBudgetTracker` and `evaluateArgPolicyWithBudget` track cumulative numeric totals per authenticated principal, scope, and field across calls, blocking split-transaction structuring fail-closed (`BUDGET_CUMULATIVE_EXCEEDED`).
   - `ApprovalCooldownTracker` (enabled through `approval_ux.cooldown`) enforces short-burst, medium slow-drip, and long sustained windows unless `multi_window` is `false`, blocking boundary-probing slow-drip attacks (`RATE_LIMIT_MULTI_WINDOW_EXCEEDED`).
   - The MCP gate and the HTTP surface of one workspace share one budget and one cooldown (`mcp-gate/cumulative-budget.json`, `mcp-gate/approval-cooldown.json`), keyed by the workspace's configured identity, including a tenant taken from `broker/guard-broker.json`. Both survive restarts, are updated under a lock, and an unreadable or unwritable state refuses the request. Usage recorded by an earlier version under per-run keys is carried over.
   - `arg_rules.<tool>.cumulative_budget.field` names the numeric argument to meter on automatic calls and on calls run by approval minimization; without it, each numeric upper limit of the matched rule is metered. A missing or invalid declared field is refused with `BUDGET_AMOUNT_INVALID`.
   - Issuing or repeating a review card for an `UNDECIDED` tool does not spend budget. When the approved review card executes, it spends the budget of the automatic decision the call would otherwise get, once. A call over the limit is refused when the card would be issued and again when it would execute.
   - On actuate the cumulative budget is off until `cumulative_budget` in `broker/guard-broker.json` enables it with `max_cumulative`. For the MCP gate and HTTP, set it in `gate.json` or under `gate_safety`.
   - Addresses: `L3-01` (structuring), `L4-05` (slow-drip probing).

5. **Lightweight DLP Pre-Normalization & Runtime Upstream Behavior Monitoring** (`src/security/dlp.mjs`, `src/security/runtime-monitor.mjs`, `src/mcp/generic-gate.mjs`)
   - `normalizeForDlp` strips zero-width, Bidi, soft-hyphen, and invisible format characters and applies Unicode NFKC before DLP matching, stopping obfuscated secret smuggling without adding false positives on normal text.
   - On the MCP gate, `RuntimeBehaviorMonitor` inspects upstream MCP tool responses at runtime after static pin verification for oversized payloads, prototype-pollution / forbidden control-override fields, control-injection envelopes, and pinned `outputSchema` deviations, failing closed (`UPSTREAM_RESPONSE_ANOMALY_BLOCKED`) and journaling anomalies.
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

- **Verified (offline measured on Linux through the normal entries)**: the attack matrix blocks **90/90** cases with the default configuration and **37/37** with opt-in protections or added operations, and passes **30/30** legitimate operations and control checks. The conformance kit built on that matrix passed **13/13** suites from an extracted npm package. The earlier **34/36** L3-L5 figure and the **1,491/1,491** test count were measured on the Wave 3 tree before these defenses were connected to the normal entries; they are history and do not describe the current tree.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).
