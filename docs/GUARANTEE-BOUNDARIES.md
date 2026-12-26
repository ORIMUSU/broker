# ORIMUSU Broker: Guarantee Boundaries and Known Limitations

This page states what ORIMUSU Broker (Broker) has been independently verified to do, and what has **not** been verified yet. It is written for people deciding whether and how to try the Broker. It does not widen any guarantee made elsewhere; where this page and a test result disagree, the test result wins.

Baseline: the Wave 2 complete-GO commit `f48be8948dd6e9d664cb800770b8aaff14f001b4` (package version `0.6.0-rc1`). The current `0.7.0-rc1` release candidate builds on the `0.6.0-rc2` baseline with Wave 3 L3-L5 defenses (see [WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md)), Stages A–C, and the local v0.9 GA hardening work documented in the sections below.

ORIMUSU Broker is a technical preview for local evaluation, not a production-qualified product. See also [LIMITATIONS.md](LIMITATIONS.md) and [SECURITY.md](../SECURITY.md).

## Verified (independently tested on `f48be894`)

These results come from independent adversarial security and zero-base onboarding verification on Linux. They are offline results: no real external service, credential or network was used.

| Area | Verified result |
|---|---|
| Offline automated tests (Wave 2 baseline `f48be894`) | **1,475 / 1,475 passed** (0 fail, 0 skip); expanded to **1,491 / 1,491** in Wave 3 below, plus the Stage A–C and v0.9 suites |
| Attack-blocking matrix (Wave 1, L1-L2) | **12 / 12** L1-L2 attack quadrants blocked; **5 / 5** legitimate operations passed. Unauthorized execution 0%, credential leak 0%, privilege bypass 0%, legitimate pass 100%, max blast radius 0 |
| Shadow to enforce policy | `guard policy draft`, `guard policy replay`, `guard policy enforce` from shadow logs ([Wave 2 Adoption Guide](WAVE2-ADOPTION.md#1-w2-1-shadow--dry-run---policy-draft---ci-replay---safe-enforce)) |
| Outbound DLP | Secret detection on the MCP gate, the local HTTP API and the actuator core, including sensitive object-key redaction, `Buffer` / `Uint8Array` payloads, and fail-closed handling of throwing getters |
| 3-second approval summary | `WHAT / TARGET / IMPACT / REVERSIBILITY` summary with terminal sanitization |
| Approval cooldown | Authenticated, principal-bound burst cooldown (`APPROVAL_COOLDOWN_ACTIVE`) |
| After-hours lock | Fail-closed outside allowed hours (`APPROVAL_AFTER_HOURS_LOCKED`) |
| Integration recipes | 4 offline recipes ([Claude Desktop](recipes/01-claude-desktop/README.md), [Cursor MCP](recipes/02-cursor-mcp/README.md), [LangGraph](recipes/03-langgraph/README.md), [OpenAI Agents SDK](recipes/04-openai-agents-sdk/README.md)) plus the offline [quickstart](../examples/wave2-quickstart.mjs) |

### DLP default (read this before relying on it)

- **Secrets are blocked by default** (`DLP_SECRET_BLOCKED`).
- **Basic PII checks are opt-in**: `check_pii` is `false` by default, because legitimate operations often carry recipient email addresses and phone numbers. Enable `"dlp": { "check_pii": true }` to block or sanitize PII.
- DLP is a policy control inside the Broker process. In `light` it is not isolated from an agent with a shell as the same OS user (see below).

### `light` vs `strict` (honest boundary)

| Profile | Platforms | What holds | What does not hold |
|---|---|---|---|
| `light` (default of `guard init`) | Linux, macOS | Policy, SSH-signed approvals, DLP, approval UX, Kill Switch and the audit chain are enforced by the Broker software | The agent, MCP server and Broker run as **one OS user**. A program with a shell as that user (your agent included) can read the Broker's files, the local owner key and any credential the Broker holds, and can edit `gate.json`. **`light` does not isolate credentials from such an agent.** |
| `strict` | Linux only | The Broker runs as a separate OS user, which isolates Broker state and credentials from the agent | Not available on macOS (`--profile strict` fails closed with `GUARD_STRICT_LINUX_ONLY`). A production deployment of the approval receiver and physical qualification of a dedicated Broker host are not verified. |

The approval check is made by the Broker software, not enforced by the operating system. Use `strict` on Linux before connecting real production credentials ([STRICT-DEPLOY.md](STRICT-DEPLOY.md)).

### Out-of-scope hard-denied operations

`src/actuators/domain-catalog.mjs` registers **7** operations that are always hard-denied with `OUT_OF_SCOPE_OP_HARD_DENY`, across the MCP gate, HTTP surface, actuator core and policy replay, including in shadow mode:

| Domain | Hard-denied operation |
|---|---|
| Payments & Financial (Refund-Scoped) | `payment.transfer`, `payment.payout`, `payment.charge` |
| Workspace Filesystem | `file.delete_outside_workspace` |
| Messaging & Collaboration | `mail.send_personal` |
| Identity & Authority Management | `iam.privilege_escalate`, `iam.role_grant_admin` |

The payments domain is refund-scoped: only `payment.refund` is a built-in operation there.

## Unverified / Known Limitations

| Area | Status |
|---|---|
| Live external SaaS, real PAT or real webhook end-to-end tests **of the Wave 2 features** | Not verified. Wave 2 verification used offline practice upstreams only. Earlier recorded live runs of the core delegation, approval and read-back engine (real GitHub and Slack, and the 2026-12-19 four-archetype live API verification) are listed in [LIMITATIONS.md](LIMITATIONS.md#linux-broker-pack-and-mcp-shell-040-rc1) and [VERIFICATION.md](VERIFICATION.md#live-api-verification-of-the-four-archetypes-2026-12-19); they predate Wave 2 and do not cover the Wave 2 additions. |
| macOS and Windows/WSL2 runtime | The Wave 2 verification above ran on **Linux only**. macOS (`light` only) and WSL2 are supported platforms for the product (see the README platform table), but the Wave 2 additions have not been independently re-verified there. |
| Real-world human onboarding time | Not measured. The "under 5 minutes" figure is a design target checked by automated offline rehearsals, not a timed study with human users. |
| After-hours multi-party signing | Not implemented as a live quorum. When `action: "escalate_multi_party"` is configured, the request still fails closed with `APPROVAL_AFTER_HOURS_LOCKED`; there is no silent passthrough, but there is also no multi-party approval path yet. |
| L3-L5 advanced adversarial resilience | Measured offline: 34/36 = 94.44% of L3-L5 adversarial bypass scenarios blocked after the Wave 3 defenses (baseline 20/36 = 55.56%). The two residual boundaries `L5-06` and `L5-10` are described below. |

## L3-L5 Attacker Model, Residual Boundaries, and Release Guarantee Scope

This section is stated identically in [README.md](../README.md), this page, and [WAVE3-L3L5-DEFENSE.md](WAVE3-L3L5-DEFENSE.md).

### 1. L3-L5 attacker model

- **L3**: advanced obfuscation, split/chunked execution, and covert channels.
- **L4**: audit/state tampering, sustained probing, and upstream response anomalies.
- **L5**: TOCTOU races and OS/filesystem boundary attacks.

### 2. Two residual unresolved boundaries

- **`L5-06`** (`light` profile residual boundary; closed in Linux `strict` profile by Stage A-1): Direct file reads by a same-UID process in `light` mode belong to the `strict` OS/container isolation layer. An in-process broker running as the same OS user cannot stop another process of that same user from reading the Broker's files; this is not solvable by the broker alone. Use `strict` (Linux namespace isolation via Stage A-1 `bwrap` / separate OS user) before real credentials.
- **`L5-10`**: The `FILE_NOT_FOUND` existence oracle on `file.delete` is an intentional UX tradeoff, so callers and operators can distinguish a missing target from a policy denial.

### 3. Published release guarantee scope vs. unverified / out-of-scope areas

- **Verified (offline measured)**: **34/36 = 94.44%** of the L3-L5 adversarial bypass scenarios blocked (up from the **20/36 = 55.56%** baseline); **1,491/1,491** automated tests; the attack-blocking matrix blocks **12/12** attacks and allows **5/5** legitimate operations; **5/5** integration recipes + quickstart verified.
- **Unverified / out of scope**: `strict` mode real OS/container isolation (not yet live-benchmarked in production containers); probabilistic prompt-injection defense against external LLMs; and the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`).

## Stage A–C Technical Verification Scope vs. Post-12/31 Externally Gated Boundaries

Across Stages A, B, and C, the following capabilities have been empirically verified offline in this repository:

- **Stage A-1 (`strict` Linux namespace isolation)**: Verified with non-root `bwrap` (mount/PID/IPC/user-namespace isolation, `--ro-bind` socket directory, `realpathSync` bind-overlap checks), closing **`L5-06`** (100% block of direct file reads/writes/symlink escapes from isolated agent processes) with reproducible latency/throughput benchmarks.
- **Stage A-2 (10-stage transaction control & fault injection)**: Verified end-to-end across propose, admissibility, delegation, Ed25519 approval, atomic budget reservation, `UNKNOWN` preservation on timeout/disconnect, crash/restart replay recovery, duplicate execution rejection, independent read-back reconciliation, and witness-backed audit chain integrity.
- **Stage B (Conformance Kit, Governance Core Self-Protection, Live E2E Harness & Platform Compat)**: Verified offline single-command third-party Conformance Kit (`tools/conformance-kit.mjs`), hash-pinned Immutable Governance Manifest (`config/governance-manifest.json`), local replay Live E2E harness (`tools/live-e2e-harness.mjs`), and cross-platform compatibility checks (`tools/check-platform-compat.mjs`).
- **Stage C (Distributed Fencing, Multi-Tenant Isolation, HA Backpressure, Enterprise Integrations & Supply-Chain)**:
  - **C-1**: Multi-process atomic file-lock/WAL store + PostgreSQL `SERIALIZABLE` / `SELECT ... FOR UPDATE` schema & contract (`docs/POSTGRESQL-SCHEMA.sql`) with monotonic `fencing_token` enforcement (`STALE_FENCING_TOKEN`) at both store and actuator boundaries (0 budget overrun, 0 duplicate executions under multi-process contention).
  - **C-2**: Strict `tenant_id` validation, prototype-pollution immunity, `realpathSync` directory containment, and Fail-Closed `CROSS_TENANT_ACCESS_DENIED` isolation across policies, budgets, leases, records, and audit chains.
  - **C-3**: Bounded concurrency/queue & per-tenant token-bucket load shedding (`BROKER_OVERLOADED`, 0 budget leaks) and real OS `SIGKILL` primary-to-secondary HA failover with zombie blocking and read-back reconciliation (`docs/STAGE-C-LOAD-AND-HA.md`).
  - **C-4**: Zero-dependency Prometheus `0.0.4` metrics, W3C `traceparent` + OTLP JSON tracing with automatic secret/PII redaction, OIDC JWT/JWKS verifier (RS256/ES256/EdDSA, `alg:none` and `HS*` confusion rejected), Local Ed25519 KMS + Vault/AWS KMS contracts, and SIEM CEF + hash-chained JSONL batch export.
  - **C-5**: Deterministic CycloneDX 1.5 SBOM (0 external runtime dependencies), SLSA v1.0 Provenance, and bit-for-bit reproducible tarball verification (`docs/STAGE-C-SUPPLY-CHAIN.md`).

### Post-12/31 Externally Gated Boundaries (Not Claimed as Complete)

The following verification classes depend on external parties, external production runtime horizons, or external formal tooling and remain explicitly outside the local Stage C technical-completion claim:

1. **Independent third-party external security audit**: Formal penetration testing and code review by an external security firm independent of ORIMUSU.
2. **Long-term real-world external user production observation**: Sustained multi-month telemetry and operational incident tracking across external customer environments.
3. **Full formal mathematical verification**: Machine-checked formal proofs (e.g., TLA+ / Coq / Lean) covering the entire distributed protocol and implementation.
4. **Unchanged hard boundaries**: Probabilistic prompt-injection defense against external LLMs, the 7 hard-denied out-of-scope operations (`src/actuators/domain-catalog.mjs`), and `L5-10` (`file.delete` `FILE_NOT_FOUND` UX existence oracle).

## v0.9 GA Hardening: Locally Verified Scope and Remaining Unverified Boundaries

This section records what the v0.9 GA hardening work verified locally on Linux on top of `0.6.0-rc2`. These hardening layers ship in the `0.7.0-rc1` release candidate. All results below are local, offline results unless stated otherwise. The relevant local verification suites live in the source repository (Waves 1–5 and R2 remediation suites; not shipped in the npm tarball).

### Locally verified

| Area | Locally verified result |
|---|---|
| OS-level multi-process locking | `TxCoordinator` and `FileAtomicDistributedStore` serialize state changes with a cross-process `O_CREAT\|O_EXCL` lock file, atomic rename and `fsync` (including a best-effort parent-directory `fsync`). With 8 independent OS processes sharing one budget (limit 500, cost 100): exactly 5 committed, 3 denied with `BUDGET_INSUFFICIENT`, 0 budget overrun, 0 lost updates. With 8 processes submitting the same idempotency key: exactly 1 execution, 7 deterministic rejections. The `tx-audit.jsonl` hash chain stayed intact. |
| Three-phase `TxCoordinator` lock discipline | Each transaction takes the lock, reloads state and reserves durably; releases the lock during the external call; then re-acquires the lock, reloads state and finalizes. External calls do not block other processes, and concurrent processes cannot overwrite each other's ledger updates. |
| `SIGKILL` stale-lock reclamation | A lock left by a process killed with `SIGKILL` is detected by dead-PID check and reclaimed under a separate reaper lock. A lock held by a live process is never taken, even when its age exceeds `staleLockMs`. Unlock removes the lock only when the owner token matches. |
| Crash recovery of in-flight work | Transactions record their owner PID. After a restart, only `RESERVED` / `IN_FLIGHT` records whose owner process is dead are moved to `UNKNOWN` with the reservation kept; records owned by a live process are left alone. After real `SIGKILL` during execution, 4 concurrent reconciler processes converged each `UNKNOWN` transaction exactly once through independent read-back (`COMMITTED` or `RELEASED`), with 0 reservation leak. |
| Torn writes | A truncated trailing line in the distributed-store WAL is recovered and recorded as a `WAL_TORN_TAIL_RECOVERED` entry with the discarded byte count and SHA-256. Corruption in the middle of the WAL fails closed with `STORE_WAL_CORRUPTED`. A truncated ledger, truncated store state, or partial trailing audit line fails closed (`TX_STATE_CORRUPTED`, `STORE_STATE_CORRUPTED`, `AUDIT_INTEGRITY_VIOLATION`). Temporary files left by dead processes are removed. |
| Witness persistence | Witness anchor writes are `fsync`ed, and first-time witness key creation uses exclusive creation so concurrent initializers do not overwrite each other's key. |
| Generic HTTP/REST and webhook adapter | `GenericHttpActionAdapter` denies loopback, RFC 1918, link-local, cloud metadata, and reserved/embedded-IPv4 IPv6 addresses (normalized 128-bit checks across `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, ULA, link-local, multicast, etc.) by default; loopback is allowed only with the explicit test option `allowLoopbackForTest: true` (and plaintext HTTP requires `allowHttpForTest: true`). Host names are resolved and every resolved address is checked, and the connection is pinned to the checked address (including Node.js 24 `autoSelectFamily` `lookup({ all: true })`). Redirects (3xx) are rejected. Host, method and `/`-bounded path-prefix allowlists, an idle + wall-clock hard timeout, a response byte cap and automatic `Idempotency-Key` injection are enforced. It plugs into `TxCoordinator` with `execute` and independent `GET` `readBack`. Verified against a loopback server only. See [V09-OPERATIONS.md](V09-OPERATIONS.md#1-generic-httprest-adapter-generichttpactionadapter--txcoordinator). |
| Generic local/internal tool adapter | `GenericLocalToolAdapter` runs `spawn(..., { shell: false, detached: true })` with an allowlist of absolute executable paths, separates read-only inherited environment keys (`inheritedEnvKeys`, preventing caller `PATH` override by default) from opt-in caller-overridable keys (`allowedArgEnvKeys`), and enforces a hard timeout and output byte caps by killing the entire detached process group (`SIGKILL` to `-child.pid`, 0 surviving grandchildren). Verified with local Node.js scripts. See [V09-OPERATIONS.md](V09-OPERATIONS.md#localinternal-cli-tool-adapter-genericlocaltooladapter). |
| Policy change dry-run and rollback | `dryRunPolicyMigration` compares the current and candidate policy on a corpus and reports `newly_allowed`, `newly_denied`, `unchanged` and `risk_escalations`. It directly scans normalized candidate rule keys and `default_decision`; if any of the 7 hard-denied operations has a non-`DENY` rule (with or without `argRule` or `max_cost`, any casing), the result is `BLOCKED_HARD_DENY_REGRESSION`. Otherwise the verdict is `SAFE_TO_APPLY` or `REQUIRES_REVIEW`. Rollback checkpoints are SHA-256 sealed and optionally Ed25519 signed; tampering is rejected. See [V09-OPERATIONS.md](V09-OPERATIONS.md#2-policy-migration-dry-run--rollback-checkpoints-dryrunpolicymigration). |
| Audit continuity across key rotation | A witness keyring and rotation log chain `key_v1 -> key_v2 -> key_v3`, where each new key fingerprint is authenticated by the previous key. `verifyWitnessKeyringChain` enforces that `active_epoch` and `active_key_id` match the latest epoch (rejecting retired-key downgrade tampering with `KEYRING_CORRUPT`). `verifyRotatedWitnessChain` verifies all epochs together and rejects a key replaced without the previous key's authentication (`UNLINKED_KEY_ROTATION`) and tampering with earlier epochs (`ROTATED_CHAIN_TAMPERED`). This covers the rotated keyring log; it does not by itself rotate the HMAC keys of existing `tx-audit` witness anchors. See [V09-OPERATIONS.md](V09-OPERATIONS.md#3-key-rotation-spanning-witness-audit-chain-witness-anchormjs). |
| OTLP HTTP and SIEM delivery | OTLP JSON over HTTP (with W3C `traceparent`) and SIEM JSONL/CEF batches were delivered over HTTP to a local loopback collector, with secret redaction checked on the received payloads (0 leaked test secrets). Collector HTTP 500 responses and timeouts are reported as structured failures with bounded retries and Prometheus diagnostic counters, without throwing into the caller. |
| Zero-base install and upgrade continuity | `npm pack` output extracted into a fresh directory (no `.git`, no `test/`) starts the `bin/` CLIs, runs `guard init`, and completes an HTTP adapter transaction through `TxCoordinator` (`COMMITTED`, independent read-back, duplicate replay rejected), the policy dry-run and keyring rotation, using only modules shipped in the tarball (reproducible step-by-step via [V09-OPERATIONS.md](V09-OPERATIONS.md)). `0.6.0-rc2`-format transaction state (records without `owner_pid`) opens with the v0.9 `TxCoordinator`: existing `COMMITTED` keys stay protected, legacy in-flight records recover to `UNKNOWN`, the audit history is preserved as a prefix, and the budget carries over exactly. |
| Multi-tenant / multi-workspace / multi-principal isolation | `MultiTenantBrokerHost` enforces fail-closed scope validation (`INVALID_TENANT_SCOPE`), physical `0700` workspace containment with `realpathSync` escape checks, namespaced idempotency keys (`<tenant>:<workspace>:<key>`), principal allowlists, isolated `TxCoordinator` budgets/ledgers, and independent Ed25519 witness chains per workspace. Cross-tenant receipt reads, prefix spoofing, and unauthorized principals fail closed with `CROSS_TENANT_ACCESS_DENIED`; exhausting one tenant's budget (`TENANT_QUOTA_EXCEEDED`) has 0 impact on other tenants. See [V09-OPERATIONS.md](V09-OPERATIONS.md#4-multi-tenant--multi-workspace-isolation-multitenantbrokerhost). |
| Policy lifecycle (`snapshot` / `rollback` / `drift` / `explain`) | `snapshotPolicyBundle` writes canonical, SHA-256-hashed, Ed25519-signed policy snapshots (`0600`). `rollbackPolicyBundle` verifies snapshot signatures (`SNAPSHOT_TAMPERED`) and runs `dryRunPolicyMigration` (`BLOCKED_HARD_DENY_REGRESSION`) before restoring and appending a hash-chained rollback audit entry. `detectPolicyDrift` reports `IN_SYNC` / `DRIFT_DETECTED` (with deterministic rule-level diff) / `SNAPSHOT_TAMPERED`. `explainPolicyDecision` returns deterministic `ALLOW` / `DENY` / `REQUIRE_APPROVAL` with machine-readable `reasons[]` (the 7 hard-denied operations always return `DENY` + `HARD_DENY_CATALOG`). See [V09-OPERATIONS.md](V09-OPERATIONS.md#5-policy-lifecycle-snapshot-safe-rollback-drift-detection--explain-policy-migrationmjs). |
| Offline audit evidence bundles | `exportEvidenceBundle` and `tools/evidence-bundle.mjs` emit a self-contained bundle with public keys only (zero private keys or symmetric secrets), rotation history, witness chain, secret-redacted receipts, policy metadata, and SHA-256 (+ optional Ed25519) `bundle-manifest.json`. `verifyEvidenceBundle` verifies manifest hashes, bundle signatures, public keyring continuity, witness chain signatures across rotations, and zero secret/private-key leakage completely offline after deleting production state. See [V09-OPERATIONS.md](V09-OPERATIONS.md#6-offline-audit-evidence-bundle-toolsevidence-bundlemjs). |
| Real OS crash matrix & backpressure | Verified across real OS child processes: concurrent `SIGKILL` + restart recovery (0 lost commits, 0 double executions, 0 budget overruns), WAL unterminated tail recovery vs newline-terminated tamper fail-closed (`STORE_WAL_CORRUPTED`), 6-process concurrent stale-lock reclamation (0 double acquisitions), concurrent multi-process key rotation alongside audit appends (HMAC + Ed25519 chains intact), and `BackpressureGuard` fail-closed shedding (`BACKPRESSURE_QUEUE_FULL`, `RATE_LIMIT_EXCEEDED`) with 100% ledger integrity. Also expanded SSRF IPv4/embedded-IPv6 blocking with RFC 6890 (`192.0.0.0/24`) and RFC 2544 (`198.18.0.0/15`). See [V09-OPERATIONS.md](V09-OPERATIONS.md#7-fail-closed-backpressure-guard-backpressureguard). |
| Multi-step IFC & transitive taint propagation | `MultiStepIfcFlowGuard` tracks `SECRET`, `PII`, `UNTRUSTED_EXTERNAL`, and `TENANT:<id>` across multi-hop step/variable graphs; blocks sensitive external egress, untrusted privilege/approval escalation, and cross-tenant flows fail-closed (`IFC_FLOW_VIOLATION`); enforces single-use Ed25519 declassification tokens and SHA-256-sealed state persistence. See [V09-OPERATIONS.md](V09-OPERATIONS.md#8-multi-step-information-flow-control-multistepifcflowguard). |
| Monotonically attenuated sub-agent delegation | `delegation-attenuation.mjs` enforces Ed25519-signed `root -> sub1 -> sub2` delegation chains with strict monotonic narrowing of actions, budget, TTL, and workspace scope; rejects hard-denied ops, wildcards, depth overflow, and revoked ancestors fail-closed. See [V09-OPERATIONS.md](V09-OPERATIONS.md#9-attenuated-sub-agent-delegation-chains-delegation-attenuationmjs). |
| Static policy invariant & contradiction verification | `policy-verifier.mjs` deterministically detects hard-deny loopholes (direct & wildcard), normalized and raw-JSON duplicate/contradictory rules, shadowed rules, impossible cost ranges, invalid budgets, and relaxed `default_decision` (`POLICY_INVARIANT_VIOLATION`). See [V09-OPERATIONS.md](V09-OPERATIONS.md#10-static-policy-invariant--contradiction-verifier-policy-verifiermjs). |
| Atomic WAL compaction & signed backup/restore | `backup-compaction.mjs` compacts `FileAtomicDistributedStore` WALs under exclusive process locks while preserving 100% of committed keys, unknown txs, and budgets, and creates/restores Ed25519-signed SHA-256 backups rejecting 1-byte tampering, wrong keys, symlinks, and path escapes with zero target writes. See [V09-OPERATIONS.md](V09-OPERATIONS.md#11-atomic-wal-compaction--signed-backuprestore-backup-compactionmjs). |
| Persistent adaptive circuit breaker | `AdaptiveCircuitBreaker` trips `OPEN` (`CIRCUIT_BREAKER_OPEN`) on consecutive failures, failure-rate spikes, denial spikes, and budget burn-rate anomalies, persists state across restarts with SHA-256 integrity, and recovers via bounded `HALF_OPEN` probes. See [V09-OPERATIONS.md](V09-OPERATIONS.md#12-persistent-adaptive-circuit-breaker-adaptivecircuitbreaker). |
| 19-domain full gap audit | Complete Category A (verified locally) vs Category B (external/human-deferred) classification across all 19 Broker domains is documented in [DOMAIN-19-GAP-AUDIT-20261226.md](DOMAIN-19-GAP-AUDIT-20261226.md). |

### Not verified (stated as-is)

| Area | Status |
|---|---|
| Real external API success path (`2xx -> independent read-back -> COMMITTED`) | Verified only against the Stripe Test Mode Sandbox (2026-12-26). The GitHub success path was not demonstrated in that run. Real external production or testbed write success paths for GitHub, Slack, AWS S3 and other services remain unverified and require credentials and separate approval. |
| Production PostgreSQL cluster | Not verified over a network. Only the SQL contract and local checks exist. |
| External KMS/HSM | Not verified over a network. Only the local Ed25519 provider and the Vault/AWS KMS contracts exist. |
| Generic HTTP adapter against real internet hosts | Verified against loopback only. DNS rebinding and redirect behavior against real external hosts was exercised with injected DNS results and a loopback redirect, not against the public internet. |
| Multi-host deployments | Locking is based on local-filesystem lock files and PID liveness on one host. Correctness across multiple hosts or network filesystems is not verified. |
| Power-loss durability | `fsync` behavior was not tested against real power loss or faulty storage. |
| macOS / Windows native hosts | v0.9 multi-process crash, lock-contention, and strict isolation suites were verified on Linux only; native Windows is unsupported (`GUARD_UNSUPPORTED_OS`) and macOS supports `light` profile only. |

## Reporting a gap

If your experience differs from this page, please tell us: see [FEEDBACK-LOOP.md](FEEDBACK-LOOP.md). Report suspected vulnerabilities privately as described in [SECURITY.md](../SECURITY.md), never in a public issue.
