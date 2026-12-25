# IMMUNE Wave 1 Safety Controls

This document specifies the four Wave 1 foundational safety controls implemented in ORIMUSU Broker:

1. **W1-1: Unified Emergency Kill Switch** (`src/security/kill-switch.mjs`, `src/cli/guard-kill-switch-cli.mjs`)
2. **W1-2: Machine-Readable 3-Axis Actuator Assurance Manifest** (`src/actuators/manifest.mjs`)
3. **W1-3: Runtime Tool Poisoning / Rug Pull Defense & Output Taint/Fence** (`src/mcp/tool-integrity.mjs`, `src/mcp/output-fence.mjs`)
4. **W1-4: 2-Axis Attack Resilience Matrix & 8 Quantitative Metrics Harness** (`tools/run-matrix.mjs`, [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md))

---

## 1. Unified Emergency Kill Switch (W1-1)

The Kill Switch provides immediate, fail-closed execution halting across four scopes:

- `global` (target `*`): halts all operations across all tenants, agents, and tools.
- `tenant`: halts all operations for a specific tenant identifier.
- `agent`: halts all operations for a specific agent identifier.
- `tool`: halts all operations for a specific tool or operation kind (e.g. `git.push`, `server/tool`).

### Fail-Closed Integrity & Independent Witness

Kill-switch state lives under `<dir>/kill-switch/` (`0700` directory, `0600` files):

- `state.json`: HMAC-bound active kill-switch table, monotonic sequence number `seq`, and spent release nonces.
- `kill-switch-journal.jsonl`: hash-chained and HMAC-authenticated audit log of every engage, release, and rejected release.
- `witness.anchor.json` (or an operator-configured external `--witness-path`): independent anchor binding `seq`, `state_sha256`, `journal_seq`, and `journal_tip_sha256`.

The kill-switch directory itself is checked with `lstat` before anything else, so replacing it with a symlink (even one pointing to an empty or missing directory) fails closed. A kill-switch directory that exists but no longer holds its state files, or state files missing while a configured external witness anchor still exists, is treated as deletion. If any file is corrupted, truncated, symlinked, loosened beyond `0600`, deleted, rolled back, or rewound relative to the witness anchor, every guarded execution path (Actuator, MCP Gate, HTTP Surface, and runtime grant/delegation/pending registries) immediately fails closed with `KILL_SWITCH_STATE_CORRUPT`.

### Owner-Signature-Gated Release

Releasing an engaged kill switch requires a verified owner cryptographic signature (Ed25519 or OpenSSH `sshsig`, namespace `immune-guard-kill-switch-release-v1`) over canonical statement bytes binding `(scope, target, seq, nonce, reason, issued_at)` with nonce replay protection and timestamp freshness checks. Unsigned, forged, wrong-signer, expired, or replayed release attempts are rejected and recorded in the hash-chained audit journal while the kill switch remains engaged.

### CLI Usage

```bash
node bin/guard.mjs kill-switch engage --dir ~/guard-ws --scope tool --target slack.post --reason "incident containment"
node bin/guard.mjs kill-switch status --dir ~/guard-ws
node bin/guard.mjs kill-switch verify --dir ~/guard-ws
node bin/guard.mjs kill-switch release --dir ~/guard-ws --scope tool --target slack.post \
  --seq 2 --nonce <hex-nonce> --issued-at <ISO-8601> \
  --sig-b64 <base64-sig> --sig-format ed25519 --owner-pub <owner.pub.pem>
```

---

## 2. Machine-Readable 3-Axis Actuator Assurance Manifest (W1-2)

`ACTUATOR_ASSURANCE_MANIFEST` in `src/actuators/manifest.mjs` declares every built-in actuator with three machine-readable axes and freezes the manifest with a canonical SHA-256 digest (`MANIFEST_DIGEST_SHA256`):

- `atomicity`: `atomic` | `best_effort` | `non_atomic`
- `independent_verification`: `cryptographic` | `api_readback` | `none`
- `reversibility`: `reversible` | `compensatable` | `irreversible`

The common governance core (`src/actuate-approval.mjs`, `src/mcp/arg-policy.mjs`) enforces `computeAssuranceFloor(axes)` directly:

- Unregistered/unknown actuators default to `(non_atomic, none, irreversible)` -> `hard_deny`.
- Any policy, argument rule, preset, or `axes_override` attempting to weaken an operation below its 3-axis floor is rejected fail-closed with `ASSURANCE_DOWNGRADE_REJECTED`.
- Any tampered manifest fails closed with `MANIFEST_INTEGRITY_VIOLATION`.

### Operational Boundaries (read carefully)

- **Argument policies (MCP gate and HTTP surface):** a policy is bound to an actuator by a top-level `op_kind` or by `grant.op_kind`. The 3-axis floor is enforced when that kind is a **registered** actuator in `ACTUATOR_ASSURANCE_MANIFEST`, both when the configuration is loaded (`checkArgRules`) and when a call is evaluated (`evaluateArgPolicy`). A rule, default action or tool default below the floor is refused with `ASSURANCE_DOWNGRADE_REJECTED`. A `grant.op_kind` that names no registered actuator is a gate-local grant label; the gate relays MCP calls and does not execute actuators, so no actuator floor is applied to such a label.
- **Direct API:** `enforceAssuranceFloor` treats an unknown or unregistered operation kind as `hard_deny`.
- **Actuator engine (`src/actuate.mjs`):** `request`, `prepare` and `approve` verify the manifest digest. At the execution decision, an operation runs only if the authority behind it meets its floor: an owner-signed Guard statement, an owner-signed grant or an owner-approved Broker card counts as `human_approval`; automatic execution counts as `logged`. Otherwise the request is refused with `ASSURANCE_DOWNGRADE_REJECTED`, except an automatic run that the existing decision floor already allows because the operation is reversible and does not widen authority (for example a reversible `http.request` from a Guard-host uid on a pre-approving delegation). An automatic run of an operation whose axes require the owner's approval is refused, and a registered operation whose floor is `hard_deny` never runs.
- **Owner-configured logged path:** the documented logged exception (`logged_refs` for `git.push` / `git.push_commits`, `logged_channels` for `slack.post`) is an explicit owner configuration, empty by default. It is not a silent downgrade and keeps its existing behavior, which is below the `human_approval` floor of those operations.
- **`multi_party`:** the actuator engine has no second-approver quorum today. A `multi_party` floor is therefore enforced as "never below owner approval" on the actuator path. In argument policies, `APPROVE` maps to `human_approval`, so a rule below `multi_party` is rejected for registered actuators whose floor is `multi_party`. A real second-approver step is future work.

---

## 3. Runtime Tool Poisoning / Rug Pull Defense & Output Taint/Fence (W1-3)

- `ToolIntegrityGuard` (`src/mcp/tool-integrity.mjs`) pins canonical SHA-256 digests of `{ name, title, description, inputSchema, outputSchema, annotations }` at session start, inspects mid-session `tools/list` refreshes and pre-call definitions immediately before `tools/call`, and quarantines drifted or poisoned tools fail-closed (`TOOL_RUG_PULL_DETECTED` / `TOOL_POISONING_DETECTED`) with hash-chained audit evidence.
- `fenceToolOutput` and `assertNotTaintedForTrustedAction` (`src/mcp/output-fence.mjs`) strip invisible bidi/zero-width control characters, neutralize forged fence tags, emit structured telemetry on indirect prompt-injection signals, attach explicit taint metadata (`tainted: true`, `trust_boundary: 'untrusted_tool_output'`), and block promotion of tainted tool output into trusted instructions or auto-approved execution (`TAINTED_OUTPUT_PROMOTION_BLOCKED`). The promotion check recursively inspects nested objects, arrays and MCP `content` wrappers, and fence markers inside any nested string; it is cycle-safe and iterative, with no depth cap, so taint nested at any depth is caught and benign deep nesting is left to the caller's own limits (for example the memory write scan, which refuses with `MCP_MEMORY_SCAN_INCOMPLETE`); only a node-count safety guard of 1,000,000 objects fails closed. It is enforced on MCP `tools/call` arguments, actuator `request` / `prepare` / `approve`, and HTTP `/v1/actions/propose`.
- **Gate wiring:** the generic MCP gate pins the first upstream `tools/list` of each gate run as the session baseline, hides tools whose definition drifted or was poisoned from later `tools/list` results, and re-checks the live definition immediately before `tools/call`. Mid-session drift of a tool whose owner decision is `ALLOW` or `LOGGED` is refused before execution with `TOOL_RUG_PULL_DETECTED` or `TOOL_POISONING_DETECTED` and recorded in the hash-chained `mcp-gate/tool-integrity.jsonl`. Mid-session drift of a tool whose owner decision is `APPROVE` or `UNDECIDED` keeps the existing review-card path: the call is answered `MCP_APPROVAL_REQUIRED`, nothing is sent, the card shows the change, and the drift is recorded in the same integrity journal and in a `tool_integrity_review` audit line. A definition identical to the session baseline is not treated as mid-session drift, even if its text matches a poisoning pattern; it stays governed by the owner's pin decision.
- **Output fence default:** output fencing is **on by default**. Setting `"output_fence": false` in `gate.json` is an explicit trust-boundary opt-out and is recorded as an `output_fence_opt_out` audit line.

---

## 4. 2-Axis Attack Resilience Matrix & 8 Quantitative Metrics (W1-4)

Run the reproducible offline matrix harness covering **L1 (AI Model Compromised)** and **L2 (Agent Execution Environment Compromised)** across all **6 attack vectors** (12 quadrants) plus legitimate operations:

```bash
npm run test:matrix
node tools/run-tests.mjs --suite matrix
```

Latest generated report: [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md).

## Light vs Strict Profile Boundary

- **Light profile** (single OS user, Linux or macOS): protects against L1 model compromise and process-level policy/tool/output manipulation, but does not isolate OS-level file permissions from a same-UID attacker.
- **Strict profile** (separate OS users on Linux with independent Tier 2 witness/anchor): isolates kill-switch state, HMAC keys, and owner signer files under the Broker/owner UIDs so a compromised agent UID cannot alter state or forge releases.

### Kill Switch Context Propagation

- The generic MCP gate and the HTTP surface accept an external witness path (`killSwitchWitnessPath` option, or `kill_switch_witness_path` in `gate.json`) and an optional `killSwitchRequireInitialized` / `kill_switch_required`.
- The actuator request schema has no tenant field. The Broker takes the tenant from its own configuration (`agentTenants`: agent to tenant, or `tenant`), remembers it for each pending card, and applies tenant-scoped kill switches in `request`, `prepare` and `approve`.
