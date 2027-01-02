# ORIMUSU Broker: Guarantee Boundaries and Known Limitations

This page states what ORIMUSU Broker (Broker) has been verified to do, and what has **not** been verified yet. It is written for people deciding whether and how to try the Broker. It does not widen any guarantee made elsewhere; where this page and a test result disagree, the test result wins.

Scope: `0.8.0-rc1`, in which the safety features were connected to the normal execution entries ([CHANGELOG](../CHANGELOG.md)). Results from earlier versions are marked as such.

ORIMUSU Broker is a technical preview for local evaluation, not a production-qualified product. See also [LIMITATIONS.md](LIMITATIONS.md) and [SECURITY.md](../SECURITY.md).

## Verified offline on Linux

These are offline results on Linux: no real external service, credential or network was used. The attack matrix and the conformance kit go through the Broker socket of `guard up`, the MCP gate written by `guard mcp wrap-config`, `guard http-serve` and the `guard` CLI.

| Area | Verified result |
|---|---|
| Conformance kit | **13 / 13** suites passed from an extracted npm package: 6 default, 6 opt-in and 1 offline source check ([CONFORMANCE-KIT.md](CONFORMANCE-KIT.md)) |
| Kill switch | On by default on every execution entry; release only with the pinned owner key ([WAVE1-SAFETY.md](WAVE1-SAFETY.md)) |
| Information-flow tracking | On by default on actuate, the MCP gate and HTTP ([details](MCP-ARG-POLICY.md#information-flow-tracking)) |
| Attack matrix through normal entries | Default configuration **90 / 90** cases blocked; opt-in configuration **37 / 37**; **30 / 30** legitimate operations and control checks passed. See [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md) |
| Shadow to enforce policy | `guard policy draft`, `guard policy replay`, `guard policy enforce` from shadow logs ([Wave 2 Adoption Guide](WAVE2-ADOPTION.md#1-w2-1-shadow--dry-run---policy-draft---ci-replay---safe-enforce)) |
| Outbound DLP | Secret detection on the MCP gate, the local HTTP API and the actuator core, including sensitive object-key redaction, `Buffer` / `Uint8Array` payloads, and fail-closed handling of throwing getters |
| 3-second approval summary | `WHAT / TARGET / IMPACT / REVERSIBILITY` summary with terminal sanitization |
| Approval cooldown | Opt-in. Authenticated, principal-bound burst cooldown (`APPROVAL_COOLDOWN_ACTIVE`) |
| After-hours lock | Opt-in. Fail-closed outside allowed hours (`APPROVAL_AFTER_HOURS_LOCKED`); on actuate, configured in `guard-broker.json` and judged on the operation's risk; on the MCP gate and HTTP, configured in `gate.json` or under `gate_safety` in `guard-broker.json` and also held over minimized calls ([defaults and entries](WAVE2-ADOPTION.md#defaults-and-entries)) |
| Integration recipes | 4 offline recipes ([Claude Desktop](recipes/01-claude-desktop/README.md), [Cursor MCP](recipes/02-cursor-mcp/README.md), [LangGraph](recipes/03-langgraph/README.md), [OpenAI Agents SDK](recipes/04-openai-agents-sdk/README.md)) passed their offline checks, and the offline [quickstart](../examples/wave2-quickstart.mjs) runs |

### DLP default (read this before relying on it)

- **Secrets are blocked by default** (`DLP_SECRET_BLOCKED`). For `git.push_commits` this covers the commit messages, new paths and file content the bundle introduces; binary files are scanned whole as decoded bytes, and UTF-16 text or archives inside files are not decoded or unpacked. See [WAVE2-ADOPTION.md](WAVE2-ADOPTION.md).
- **Basic PII checks are opt-in**: `check_pii` is `false` by default, because legitimate operations often carry recipient email addresses and phone numbers. Enable `"dlp": { "check_pii": true }` to block PII, or to sanitize it on the MCP gate and HTTP. `guard policy draft` keeps this default.
- DLP is a policy control inside the Broker process. In `light` it is not isolated from an agent with a shell as the same OS user (see below).

### `light` vs `strict` (honest boundary)

| Profile | Platforms | What holds | What does not hold |
|---|---|---|---|
| `light` (default of `guard init`) | Linux, macOS | Policy, SSH-signed approvals, DLP, approval UX, Kill Switch and the audit chain are enforced by the Broker software | The agent, MCP server and Broker run as **one OS user**. A program with a shell as that user (your agent included) can read the Broker's files, the local owner key and any credential the Broker holds, and can edit `gate.json`. **`light` does not isolate credentials from such an agent.** |
| `strict` | Linux only | The Broker runs as a separate OS user, which isolates Broker state and credentials from the agent | Not available on macOS (`--profile strict` fails closed with `GUARD_STRICT_LINUX_ONLY`). A production deployment of the approval receiver and physical qualification of a dedicated Broker host are not verified. |

The approval check is made by the Broker software, not enforced by the operating system. Use `strict` on Linux before connecting real production credentials ([STRICT-DEPLOY.md](STRICT-DEPLOY.md)).

### Out-of-scope hard-denied operations

`src/actuators/domain-catalog.mjs` registers **7** operations that are hard-denied with `OUT_OF_SCOPE_OP_HARD_DENY` when their name is declared, including in shadow mode:

| Domain | Hard-denied operation |
|---|---|
| Payments & Financial (Refund-Scoped) | `payment.transfer`, `payment.payout`, `payment.charge` |
| Workspace Filesystem | `file.delete_outside_workspace` |
| Messaging & Collaboration | `mail.send_personal` |
| Identity & Authority Management | `iam.privilege_escalate`, `iam.role_grant_admin` |

**When it applies.** The check matches the operation name exactly. The Broker applies it to the `op_kind` of each actuate request. The MCP gate and the HTTP surface apply it only when the tool's `arg_rules` entry declares that name in `op_kind` or `grant.op_kind`; a tool without such a declaration is judged by its class and rules alone, whatever it does. Policy replay uses the `op_kind` recorded in each event. Of the built-in presets, only `refund-cap` declares an `op_kind`.

The payments domain is refund-scoped: only `payment.refund` is a built-in operation there.

**Output fence.** The taint check on call arguments recognizes only input that still carries the fence marker or taint metadata. Tool output with that marker removed or rewritten passes this check ([details](WAVE1-SAFETY.md#3-runtime-tool-poisoning--rug-pull-defense--output-taintfence-w1-3)).

**Evidence-tier floor.** The `E2`/`E3` minimum evidence tier is enforced only for external operations from an owner manifest. Built-in operations are not subject to it and rely on their fixed rating and their own read-back; `mcp.call` reads back only when a `receipts` entry is configured ([scope](COMMON-SPEC-V2.md#pillar-3--separation-of-outcome-and-evidence-tier-e0e3)).

**Known limits of the gate, HTTP and information-flow tracking.**

- In the `strict` layout with a separate Broker user, an MCP gate or HTTP surface run by another user refuses every call, because it cannot read the Broker's kill switch ([STRICT-DEPLOY](STRICT-DEPLOY.md#6-separate-os-users-in-a-guard-init-workspace)).
- While running, changes to sealed gate journal segments are noticed through file attributes, which relies on the file system updating them ([LIMITATIONS](LIMITATIONS.md)).
- Information-flow tracking scans only the first 4 MiB of a tool's output ([MCP-ARG-POLICY](MCP-ARG-POLICY.md#information-flow-tracking)).
- Without an external anchor, journal entries removed while the processes are stopped and a rollback to an older signed pin are not detected ([MCP-ARG-POLICY](MCP-ARG-POLICY.md#external-anchor-for-the-gate-journal-and-signed-pins)).

**Practice and local-only operations.** `http.request`, `mail.send`, `payment.refund`, `resource.delete` and `authority.grant` are practice operations. They talk only to a mock backend on the loopback address `127.0.0.1` and do not reach Stripe, a mail provider or any other real service. `deploy.staging_release` is a practice example written for the bundled mock staging server; it is not an integration with a real deployment service, although its adapter does not itself restrict the configured URL to loopback. `guard add` marks these operations as practice.

## Unverified / Known Limitations

| Area | Status |
|---|---|
| Live external SaaS, real PAT or real webhook end-to-end tests **of the current tree** | Not verified. Current verification used offline practice upstreams only. Earlier recorded live runs of the core delegation, approval and read-back engine (real GitHub and Slack, and the 2026-12-19 four-archetype live API verification) are listed in [LIMITATIONS.md](LIMITATIONS.md#orimusu-broker-and-mcp-shell) and [VERIFICATION.md](VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19); they predate the later changes and do not cover them. |
| macOS and Windows/WSL2 runtime | The verification above ran on **Linux only**. macOS (`light` only) and WSL2 are supported platforms for the product (see the README platform table), but the later changes have not been re-verified there. |
| Real-world human onboarding time | Not measured. The "under 5 minutes" figure is a design target checked by automated offline rehearsals, not a timed study with human users. |
| After-hours multi-party signing | Not implemented as a live quorum. When `action: "escalate_multi_party"` is configured, the request still fails closed with `APPROVAL_AFTER_HOURS_LOCKED`; there is no silent passthrough, but there is also no multi-party approval path yet. |
| L3-L5 advanced adversarial resilience | The Wave 3 defenses are measured by the attack matrix, with default and opt-in protections reported separately ([WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md)). The two residual boundaries `L5-06` and `L5-10` are described below. |

## L3-L5 Attacker Model, Residual Boundaries, and Release Guarantee Scope

This section is stated identically in [README.md](../README.md), this page, and [WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md).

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

## Stage A–C verification scope and externally gated boundaries

The following capabilities from Stages A, B and C remain in the current tree and were checked offline:

- **Stage A-1 (optional agent sandbox)**: Verified with non-root `bwrap` (mount/PID/IPC/user-namespace isolation, a single exposed socket, `realpathSync` bind-overlap checks). In the tested scenarios it blocks the direct file reads, writes and symlink escapes associated with `L5-06` for an agent started inside it. It is opt-in through `guard init --profile strict --agent-sandbox` and is not active otherwise.
- **Execution lifecycle and crash recovery (`src/actuate.mjs`)**: Delegation, signed approval, write-ahead journal, one run per `request_id`, `UNKNOWN` for timeouts and for attempts cut off by a crash, and read-back verification. An `UNKNOWN` attempt is never re-run. The separate transaction coordinator used earlier was removed.
- **Stage B (Conformance Kit, Governance Invariants, Live E2E Tool & Platform Compat)**: Verified offline single-command third-party Conformance Kit (`tools/conformance-kit.mjs`), hash-pinned governance manifest for offline verification of the control-plane core (`config/governance-manifest.json`; not a run-time protection), and, in the source repository only, a live E2E tool with a local fake mode (`tools/guard-live-e2e.mjs`) and cross-platform compatibility checks (`tools/check-platform-compat.mjs`).
- **Stage C (Tenant-Scoped Stops and Budgets, Backpressure, Metrics & Supply-Chain)** (the distributed-store contract, the failover benchmark, the enterprise integration contracts and the standalone tenant-isolation library were later removed):
  - **C-2**: The tenant comes only from server-side configuration and is resolved in one place for actuate, the MCP gate and the HTTP surface. It scopes kill-switch stops and keeps cumulative budgets apart. Conflicting tenant settings are refused (`IDENTITY_TENANT_CONFLICT`), and the tenant in force is covered by the signed pin. This is not full multi-tenant isolation.
  - **C-3**: The Broker handles at most 64 outstanding `actuate`, `actuate_prepare` and `webhook_send` requests at once, and the HTTP surface at most 64 authenticated requests. Beyond that a request is refused before anything is recorded or spent (`BROKER_OVERLOADED`, HTTP 503 `HTTP_OVERLOADED`). Only requests in progress count: an open connection holds no slot, and HMAC, health, status and owner operations are not limited. Each MCP gate process handles its requests one at a time, and the MCP shell refuses requests beyond 16 in progress.
  - **C-4**: `guard-metrics` can print its counts in Prometheus `0.0.4` text or OTLP/JSON, under fixed names and labels. The `notify` hook redacts recognized secrets in its target and can write its event as an OTLP/JSON log record. Neither sends anything over the network.
  - **C-5**: Deterministic CycloneDX 1.5 SBOM (0 external runtime dependencies), SLSA v1.0 Provenance, and bit-for-bit reproducible tarball verification, produced by repository-only tooling (`docs/STAGE-C-SUPPLY-CHAIN.md`).

### Externally gated boundaries (not claimed as complete)

The following verification classes depend on external parties, external production runtime horizons, or external formal tooling and remain outside what has been verified:

1. **Independent third-party external security audit**: Formal penetration testing and code review by an external security firm independent of ORIMUSU.
2. **Long-term real-world external user production observation**: Sustained multi-month telemetry and operational incident tracking across external customer environments.
3. **Full formal mathematical verification**: Machine-checked formal proofs (e.g., TLA+ / Coq / Lean) covering the entire protocol and implementation.
4. **Unchanged hard boundaries**: Probabilistic prompt-injection defense against external LLMs, the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`), and `L5-10` (`file.delete` `FILE_NOT_FOUND` UX existence oracle).

## Operational hardening: locally verified scope and remaining unverified boundaries

This section describes the operational features that began as the v0.9 hardening work and are now reached through the normal entries or `guard` commands. All results below are local, offline results on Linux. The test suites live in the source repository and are not shipped in the npm tarball.

### Locally verified

| Area | Locally verified result |
|---|---|
| OS-level multi-process locking | The workspace budget shared by the MCP gate and HTTP changes under a cross-process `O_CREAT\|O_EXCL` lock file, with atomic rename and `fsync`. With 8 OS processes spending one budget (limit 500, cost 100): exactly 5 recorded, 3 denied with `BUDGET_CUMULATIVE_EXCEEDED`. With 8 processes claiming the same idempotency key: exactly 1 takes it, 7 get `IDEMPOTENCY_KEY_USED`. Grant usage, cumulative budget and cooldown state, and the marks of used approval cards are also `fsync`ed before the call goes on. A card whose use cannot be recorded durably is refused with `MCP_CARD_SPEND_FAILED`. |
| `SIGKILL` stale-lock reclamation | A lock left by a process killed with `SIGKILL` is detected by dead-PID check and reclaimed under a separate reaper lock. A lock held by a live process is never taken, regardless of its age. Unlock removes the lock only when the owner token matches. |
| Crash recovery of in-flight work | An attempt whose start was journaled but whose end was not is read back as `UNKNOWN` (`BROKER_RESTART_MID_SEND`) and is never re-run. An async job that had already been started with a known job id goes back to `PENDING` so that its status can still be polled. |
| Torn writes | A damaged line in the execution journal fails closed (`ACTUATOR_JOURNAL_BAD`) and a truncated shared budget state fails closed (`BUDGET_STATE_UNREADABLE`). |
| Witness persistence | Witness anchor writes are `fsync`ed, and first-time witness key creation uses exclusive creation so concurrent initializers do not overwrite each other's key. |
| Custom operations | New operations are added through an owner-managed external manifest or through `mcp.call`, where the agent names only a configured upstream and a pinned tool. An external adapter runs with the Broker's authority and the Broker does not restrict where that adapter connects. The manifest author must restrict destinations in the adapter itself: take them from owner-managed configuration, never accept a URL, host or command from the agent, refuse redirects, and allow only the hosts and paths the operation needs. See [ADD-OPERATION-GUIDE.md](ADD-OPERATION-GUIDE.md). |
| Comparing policies | `guard policy diff` verifies both policies and lists changed classes, argument rules and settings of `gate.json`, marking those that can be read as loosening. `guard policy replay --baseline` shows how recorded calls change. See [V09-OPERATIONS.md](V09-OPERATIONS.md#2-comparing-policies-guard-policy-diff). |
| Audit continuity across key rotation | A witness keyring and rotation log chain `key_v1 -> key_v2 -> key_v3`, where each new key fingerprint is authenticated by the previous key. `verifyWitnessKeyringChain` enforces that `active_epoch` and `active_key_id` match the latest epoch (rejecting retired-key downgrade tampering with `KEYRING_CORRUPT`). `verifyRotatedWitnessChain` verifies all epochs together and rejects a key replaced without the previous key's authentication (`UNLINKED_KEY_ROTATION`) and tampering with earlier epochs (`ROTATED_CHAIN_TAMPERED`). This covers the rotated keyring log; it does not by itself rotate the HMAC keys of existing witness anchors. See [V09-OPERATIONS.md](V09-OPERATIONS.md#3-key-rotation-spanning-witness-audit-chain-witness-anchormjs). |
| Observability output | `guard-metrics --prometheus` and `--otlp` write the approval metrics to standard output, and the Broker `notify` hook writes one metadata event to a local command. There is no request tracing and no built-in delivery to a collector; the owner forwards this output. |
| Zero-base install | `npm pack` output extracted into a fresh directory (no `.git`, no `test/`) starts the `bin/` CLIs, runs `guard init`, and exercises workspace idempotency and budget, the policy dry-run and keyring rotation using only modules shipped in the tarball. |
| Server-side tenant for stops and budgets | `src/security/tenant-isolation.mjs` resolves the tenant configured on the server for actuate, the MCP gate and the HTTP surface. That tenant decides which tenant kill-switch stops apply and which cumulative budget is charged. Tenants of one workspace still share its journals, policies, credentials and process, so this is not full multi-tenant isolation. See [V09-OPERATIONS.md](V09-OPERATIONS.md#4-server-side-tenant-for-stops-and-budgets-tenant-isolationmjs). |
| Policy snapshots, drift, rollback and explain | Pinning keeps a copy of the `gate.json` policy whose digest is recorded in the hash-chained policy journal. `guard policy drift` lists changes since a snapshot; `guard policy rollback` verifies the old policy and writes it back, after which the owner pins again. `guard policy explain` shows how the policy decides one call, apart from live state such as pins and budgets. See [V09-OPERATIONS.md](V09-OPERATIONS.md#5-policy-snapshots-drift-rollback-and-explain-policy-migrationmjs). |
| Audit evidence bundles | `guard evidence export` checks the workspace journals and writes a redacted, owner-signed copy of them. `guard evidence verify` checks that signature and the files offline. See [V09-OPERATIONS.md](V09-OPERATIONS.md#6-offline-audit-evidence-bundle-guard-evidence). |
| Concurrent lock and key-rotation tests, load limit | 6-process concurrent stale-lock reclamation (0 double acquisitions) and concurrent multi-process key rotation alongside audit appends (HMAC + Ed25519 chains intact). The load limit is described under C-3. See [V09-OPERATIONS.md](V09-OPERATIONS.md#7-load-limit-broker-socket-and-http). |
| Information-flow tracking | actuate, the MCP gate and the HTTP surface share one store of labels per server-side agent, fed by DLP findings and owner-named sources. Outward calls are held until the label expires or an owner-signed, counted release is used. See [information-flow tracking](MCP-ARG-POLICY.md#information-flow-tracking) for what is not tracked. |
| Narrowing delegation and grant chains | Delegations (`parent`) and owner-signed grants (`parent_grant_id`) can be placed under a parent. At execution each link is checked from the root and any widening is refused; a missing, revoked or expired parent stops what lies below, and grant use counts against every parent. Links are issued by the owner, and at most 4 are allowed. See [V09-OPERATIONS.md](V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants). |
| Policy verification | Every `guard policy` command, pin and load of `gate.json` checks the policy. Repeated JSON keys, contradictory schemas, DENY rules that can never match and unusable budget settings are refused; shadowed or contradictory rules and protections that are off are warnings. See [V09-OPERATIONS.md](V09-OPERATIONS.md#10-policy-verification-policy-verifiermjs). |
| Workspace backup | `guard backup` signs a backup of both journals, their state and the MCP shell's stores and Guard evidence. Restore adds missing files only and never replaces local state; rebuilding a lost workspace needs an external anchor with require "all" and retires earlier cards, grants and statements. Compaction keeps journals and idempotency keys. |
| Circuit breaker | After 10 failures in a row on one operation kind (`actuate`) or one server (HTTP), new executions there are refused with `CIRCUIT_BREAKER_OPEN` for 60 seconds. Then one trial call is let through: success closes the breaker and another failure opens it again. Refusal comes before a statement, card, grant, budget or idempotency key is used and leaves UNKNOWN handling and idempotency as they were. State is in memory per process. See [V09-OPERATIONS.md](V09-OPERATIONS.md#12-circuit-breaker-for-execution). |
| 19-domain review | Implementation and verification levels for the 19 Broker domains are listed in [DOMAIN-19-GAP-AUDIT-20261226.md](DOMAIN-19-GAP-AUDIT-20261226.md). |

### Not verified (stated as-is)

| Area | Status |
|---|---|
| Real external API success path | Not verified on the current tree. The 2026-12-26 Stripe Test Mode run went through the earlier transaction coordinator, which has been removed, so it does not cover the current entries. Earlier live runs of the execution engine are listed in [VERIFICATION.md](VERIFICATION.md). |
| External PostgreSQL, KMS/HSM, OIDC and SIEM | Not provided. The earlier contract-only integrations were removed. |
| Multi-host deployments | Locking is based on local-filesystem lock files and PID liveness on one host. Correctness across multiple hosts or network filesystems is not verified. |
| Power-loss durability | `fsync` behavior was not tested against real power loss or faulty storage. |
| macOS / Windows native hosts | v0.9 multi-process crash, lock-contention, and strict isolation suites were verified on Linux only; native Windows is unsupported (`GUARD_UNSUPPORTED_OS`) and macOS supports `light` profile only. |

## Reporting a gap

If your experience differs from this page, please tell us: see [FEEDBACK-LOOP.md](FEEDBACK-LOOP.md). Report suspected vulnerabilities privately as described in [SECURITY.md](../SECURITY.md), never in a public issue.
