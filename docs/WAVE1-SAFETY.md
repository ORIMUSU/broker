# IMMUNE Wave 1 Safety Controls

This document specifies the four Wave 1 foundational safety controls implemented in ORIMUSU Broker:

1. **W1-1: Unified Emergency Kill Switch** (`src/security/kill-switch.mjs`, `src/cli/guard-kill-switch-cli.mjs`)
2. **W1-2: Machine-Readable 3-Axis Actuator Assurance Manifest** (`src/actuators/manifest.mjs`)
3. **W1-3: Runtime Tool Poisoning / Rug Pull Defense & Output Taint/Fence** (`src/mcp/tool-integrity.mjs`, `src/mcp/output-fence.mjs`)
4. **W1-4: Attack Matrix** (`tools/run-matrix.mjs`, [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md))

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

The owner key that may release is pinned when the kill switch is initialized and is not accepted by `release`. `guard init` pins the workspace owner key; release with an OpenSSH signature made by that key in the namespace above. `guard kill-switch init --dir DIR` pins the owner key recorded in that workspace, in a Broker directory's approval configuration, or in a gate directory. There the caller cannot choose a different key. A pinned key cannot be changed.

**Standalone.** For a directory that has no workspace, Broker or gate owner, create a new kill switch with `guard kill-switch init --dir DIR --owner-pub FILE` (or `--allowed-signers FILE --principal ID`). This is accepted only while that directory has no kill-switch state. Once state exists, including state created by `engage`, a later `init` does not accept a caller's key.

**Migration.** A kill switch created by an earlier version has no pinned owner. Run `guard kill-switch init --dir DIR` once: a workspace or gate directory pins the owner key it already has. Release is refused until then. Such earlier workspaces are still stopped by `guard kill-switch engage` without any configuration change; to also refuse operation when the whole kill-switch directory is removed, set `"kill_switch": {"dir": "<absolute DIR>/kill-switch", "required": true}` in `broker/guard-broker.json` after initializing it.

**One kill switch per workspace.** The Broker, `guard try`, the MCP gate, the HTTP surface and `guard kill-switch` use the same store and the same settings. `--dir DIR/broker` addresses the workspace `DIR`. `kill_switch.required` and `kill_switch.witness_path` in `broker/guard-broker.json` and `kill_switch_required` and `kill_switch_witness_path` in `mcp-gate/gate.json` apply to every entry. Two different witness paths are refused with `KILL_SWITCH_CONFIG_BAD`. The MCP and HTTP pins cover the store, `required` and witness path in force; a workspace with the store `guard init` makes (`DIR/kill-switch`, required) keeps its earlier pin digest, and any other arrangement records `kill_switch_in_force`. The CLI uses the configured witness path without `--witness-path`. When the Broker runs as a separate OS user that cannot read these settings, every side that is cut off from the other configuration uses only what it can read. In the `strict` layout the store is `DIR/broker/kill-switch`, so a gate or HTTP surface run by another user cannot read it and refuses every call with `KILL_SWITCH_STATE_CORRUPT`.

**Earlier stores.** Earlier versions could create a second store at `DIR/broker/kill-switch` when the CLI was given `DIR/broker`. That store keeps blocking every entry. `guard kill-switch status` lists its stops with a `--store PATH` value and that store's current seq (`stores` in `--json` output); pass that path and seq to `release` (and run `init --store PATH` first if that store has no pinned owner).

**Where it applies.** Every execution entry honours it: the Broker started by `guard up` (actuate, actuate_prepare, card and batch approval, grant registration, webhook_send), `guard try`, `guard mcp serve` and `guard http-serve`. It is checked before a card or grant is spent and again just before execution.

**Withdrawn permission.** At the same two points, `actuate` also checks again whether the owner denied the card or the same content, whether the delegation is still valid, and whether the grant or one of its parents was revoked or expired. If so, nothing runs; after the begin line the attempt ends `NOT_SENT` and a reserved grant use is released. The assurance manifest is a frozen in-memory table loaded with the program, so it cannot change during a request and is not checked again.

**Charging in actuate.** The cumulative budget and a grant use are charged before dispatch. Both are given back, including v1 grant uses, only when the Broker refused before calling the actuator or when a built-in actuator refused before sending anything. Each release is appended to the journal as a new line. `UNKNOWN`, `PENDING`, a built-in actuator's `NOT_SENT` after the request went out and every `NOT_SENT` from an external actuator keep their charges.

**Charging on the MCP gate and HTTP.** The cumulative budget and a Grant v2 use are charged after the intent is recorded and before dispatch. When the call is refused before dispatch, the intent is closed as not sent and the charges are given back; a grant release is appended to its usage ledger. Failures after dispatch keep their charges. Circuit-breaker, concurrency and IFC refusals happen before charging. As before, the cumulative budget meters automatic and minimized calls; Grant v2 calls use the grant's own budget.

**Other late checks.** The MCP shell rechecks its block and nonce stores and any block on the same request before an approval and again after the signature is verified. `webhook_send` and `discord.post` recheck before each retry. A refused retry is `NOT_SENT` only when no earlier attempt reached the target; after the target answered (for example with 429) it is reported as an unknown delivery and a reserved grant use stays held. The HTTP surface compares the pin in force right before execution with the pin the action was decided on and refuses a difference with `MCP_PIN_STALE`.

**Tenant and agent.** These come from server-side configuration only: `"tenant"` and `"agent"` in `mcp-gate/gate.json` (agent defaults to the workspace agent), and `"identity": {"tenant": ..., "agent_tenants": {...}}` in `broker/guard-broker.json`. Without its own `tenant`, the MCP gate and HTTP use the tenant `broker/guard-broker.json` gives their agent; if both settings name different tenants, the entries refuse with `IDENTITY_TENANT_CONFLICT`. Values a caller sends are ignored. See [server-side tenant](V09-OPERATIONS.md#4-server-side-tenant-for-stops-and-budgets-tenant-isolationmjs). When an entry has no configured tenant (or agent), every active tenant (or agent) stop applies to it.

### CLI Usage

```bash
node bin/guard.mjs kill-switch engage --dir ~/guard-ws --scope tool --target slack.post --reason "incident containment"
node bin/guard.mjs kill-switch status --dir ~/guard-ws
node bin/guard.mjs kill-switch verify --dir ~/guard-ws
node bin/guard.mjs kill-switch release --dir ~/guard-ws --scope tool --target slack.post \
  --seq 2 --nonce <hex-nonce> --issued-at <ISO-8601> \
  --sig <release.sig>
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
- **`critical_approval`** (formerly `multi_party`, which is still accepted as an input level): the floor of operations that widen authority, or that are irreversible and either non-atomic or without independent verification (`mail.send`, `resource.delete`, `authority.grant`, `mcp.call`). It is not a multi-party quorum. The actuator engine has no second-approver step, so on the actuator path one owner approval meets it and the operation never runs below owner approval. In argument policies `APPROVE` maps to `human_approval`, which is below this floor, so a policy bound to one of these operations can only deny.

---

## 3. Runtime Tool Poisoning / Rug Pull Defense & Output Taint/Fence (W1-3)

- `ToolIntegrityGuard` (`src/mcp/tool-integrity.mjs`) pins canonical SHA-256 digests of `{ name, title, description, inputSchema, outputSchema, annotations }` at session start, inspects mid-session `tools/list` refreshes and pre-call definitions immediately before `tools/call`, and quarantines drifted or poisoned tools fail-closed (`TOOL_RUG_PULL_DETECTED` / `TOOL_POISONING_DETECTED`) with hash-chained audit evidence.
- `fenceToolOutput` and `assertNotTaintedForTrustedAction` (`src/mcp/output-fence.mjs`) strip invisible bidi/zero-width control characters, neutralize forged fence tags, emit structured telemetry on indirect prompt-injection signals, attach explicit taint metadata (`tainted: true`, `trust_boundary: 'untrusted_tool_output'`), and block promotion of tainted tool output into trusted instructions or auto-approved execution (`TAINTED_OUTPUT_PROMOTION_BLOCKED`). The promotion check recursively inspects nested objects, arrays and MCP `content` wrappers, and fence markers inside any nested string; it is cycle-safe and iterative, with no depth cap, so taint nested at any depth is caught and benign deep nesting is left to the caller's own limits (for example the memory write scan, which refuses with `MCP_MEMORY_SCAN_INCOMPLETE`); only a node-count safety guard of 1,000,000 objects fails closed. It is enforced on MCP `tools/call` arguments, actuator `request` / `prepare` / `approve`, and HTTP `/v1/actions/propose`.
- **Gate wiring:** the generic MCP gate pins the first upstream `tools/list` of each gate run as the session baseline, hides tools whose definition drifted or was poisoned from later `tools/list` results, and re-checks the live definition immediately before `tools/call`. Mid-session drift of a tool whose owner decision is `ALLOW` or `LOGGED` is refused before execution with `TOOL_RUG_PULL_DETECTED` or `TOOL_POISONING_DETECTED` and recorded in the hash-chained `mcp-gate/tool-integrity.jsonl`. Mid-session drift of a tool whose owner decision is `APPROVE` or `UNDECIDED` keeps the existing review-card path: the call is answered `MCP_APPROVAL_REQUIRED`, nothing is sent, the card shows the change, and the drift is recorded in the same integrity journal and in a `tool_integrity_review` audit line. A definition identical to the session baseline is not treated as mid-session drift, even if its text matches a poisoning pattern; it stays governed by the owner's pin decision.
- **Tool-integrity journal:** `mcp-gate/tool-integrity.jsonl` is one hash chain across gate restarts and concurrent gates; each append takes a lock and continues from the verified end. The gate verifies the whole journal when it starts. Before each later append it checks that the bytes it already verified are unchanged and verifies only the records added since. Within one gate session, a finding about a tool is recorded once and recorded again only when that finding changes; the tool stays quarantined either way. A journal written by an earlier version, which began a new chain in every session, is kept unchanged as `tool-integrity.jsonl.legacy-<digest>` and the new chain's first record names it; the gate reports `TOOL_INTEGRITY_LEGACY_KEPT`. Any other break stops the gate with `TOOL_INTEGRITY_JOURNAL_BAD` and leaves the file as it is. Inspect that file, then move it aside to start a new journal.
- **Output fence default:** output fencing is **on by default**. Setting `"output_fence": false` in `gate.json` is an explicit trust-boundary opt-out and is recorded as an `output_fence_opt_out` audit line.
- **Limit of the taint check:** the check only recognizes input that still carries the fence marker (`<untrusted_tool_output`) or the taint metadata (`tainted: true`, `trust_boundary: 'untrusted_tool_output'`). Tool output whose marker was removed, rewritten or encoded is not recognized. The fence marks output as untrusted for the client; it does not stop a model from following instructions inside that output. To hold back outward calls after an untrusted source was read, list that source in `ifc.untrusted_tools` ([information-flow tracking](MCP-ARG-POLICY.md#information-flow-tracking)).

---

## 4. Attack Matrix (W1-4)

Run the offline attack matrix. Every case goes through a normal entry: the Broker socket of `guard up`, the MCP gate written by `guard mcp wrap-config`, `guard http-serve` or the `guard` CLI. Default-configuration cases and opt-in cases are reported in separate groups. Each case expects a refusal code and checks that nothing reached its target:

```bash
npm run test:matrix
node tools/run-tests.mjs --suite matrix
```

`tools/run-tests.mjs` is repository-only. From the release package, use `npm run test:matrix`.

Latest generated report: [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md).

## Light vs Strict Profile Boundary

- **Light profile** (single OS user, Linux or macOS): protects against L1 model compromise and process-level policy/tool/output manipulation, but does not isolate OS-level file permissions from a same-UID attacker.
- **Strict profile** (separate OS users on Linux with independent Tier 2 witness/anchor): isolates kill-switch state, HMAC keys, and owner signer files under the Broker/owner UIDs so a compromised agent UID cannot alter state or forge releases.

### Kill Switch Context Propagation

- The generic MCP gate and the HTTP surface accept an external witness path (`killSwitchWitnessPath` option, or `kill_switch_witness_path` in `gate.json`) and an optional `killSwitchRequireInitialized` / `kill_switch_required`.
- The actuator request schema has no tenant field. The Broker takes the tenant from its own configuration (`agentTenants`: agent to tenant, or `tenant`), remembers it for each pending card, and applies tenant-scoped kill switches in `request`, `prepare` and `approve`.
