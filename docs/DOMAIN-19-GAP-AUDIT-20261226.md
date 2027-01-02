# ORIMUSU Broker — 19-Domain Review

This review rates 19 operational and security domains of ORIMUSU Broker on two separate scales: how far a capability is **implemented** on the normal entries, and how far it has been **verified**. The file name and the domain numbers are kept from the review of 2026-12-26. That earlier review cited several modules that no normal entry reached; this version replaces it and describes `0.8.0-rc1`.

Normal entries are the Broker socket of `guard up` (`actuate`, `actuate_prepare`), the MCP gate command written by `guard mcp wrap-config`, `guard http-serve`, and the `guard` CLI.

## Scales

**Implementation**

| Level | Meaning |
|---|---|
| Default | Active on the normal entries of a workspace created by `guard init`. |
| Opt-in | Reached through a normal entry or a `guard` command once the owner configures or runs it. |
| Partial | Reached through a normal entry, but only on some entries or only in part of the domain's scope. |
| Repository only | Available in the source repository and not in the package. |
| Not provided | Not implemented. |

**Verification**

| Level | Meaning |
|---|---|
| Measured | Cases in the [attack matrix](WAVE1-MATRIX-REPORT.md) and the [conformance kit](CONFORMANCE-KIT.md), which run through the normal entries. |
| Entry test | A test in the source repository drives the `guard` CLI, the Broker process or another normal entry. |
| Component test | A test in the source repository calls a module or the actuator engine directly. |
| Not verified | No result for this tree. |

All results are offline results on Linux. The measured figures are default **90 / 90**, opt-in **37 / 37** and legitimate **30 / 30** in the attack matrix, and **13 / 13** conformance suites from an extracted npm package. The `test/` files named below are in the source repository only and are not shipped in the package. A domain can have several levels; the table gives the main one and the notes below give the rest.

## Summary

| # | Domain | Implementation | Verification | Main remaining gap |
|---|---|---|---|---|
| 1 | Entry Admission & Argument Policy | Default; argument rules opt-in | Measured | Operators write their own rules |
| 2 | Actuator Catalog & 7 Hard-Deny Operations | Partial | Measured for one added operation; component test for hard-deny | Hard-deny on the gate and HTTP needs a declared `op_kind` |
| 3 | Delegation, Approval & Narrowed Authority | Default; chains and remote approval opt-in | Measured; chains by entry and component tests | No live multi-party quorum |
| 4 | Information-Flow Control | Default; named sources opt-in | Measured | Tool-name estimate; first 4 MiB of output |
| 5 | Outbound DLP | Default; PII opt-in | Measured | Pattern-based detection |
| 6 | Execution Lifecycle, Idempotency & Read-Back | Default | Measured; crash and `UNKNOWN` by entry and component tests | No live external service run on this tree |
| 7 | Strict Process Isolation & Credential Containment | Opt-in (Linux) | Measured for the agent sandbox; entry test for strict setup | No run with two real OS users or production containers |
| 8 | Multi-Process Crash Recovery, Locking & Durable State | Default (one host) | Measured for restarts; component test for locking | Network filesystems and power loss |
| 9 | Backup, Restore & Compaction | Opt-in (`guard backup`) | Entry test | Recovery needs an external anchor |
| 10 | Tenant Scoping | Opt-in, partial | Measured | Not full multi-tenant isolation |
| 11 | Policy Lifecycle & Verification | Default verification; lifecycle commands opt-in | Entry test | Shadowed or contradictory rules only warn |
| 12 | Witness Anchoring, Key Rotation & Evidence | Opt-in | Measured for witnesses; entry and component tests otherwise | No external witness under a dedicated user |
| 13 | Load Limits, Budgets & Circuit Breaker | Default load limit and breaker; budgets opt-in | Measured; breaker by entry test | Breaker state is in memory; no breaker on the MCP gate |
| 14 | Runtime Monitoring & Kill Switch | Default | Measured | HTTP results are not monitored |
| 15 | Custom Operations | Opt-in | Entry test | External adapters are not restricted in where they connect |
| 16 | Metrics & Notifications | Opt-in | Measured for `guard-metrics`; entry test for `notify` | No collector delivery, tracing, KMS, OIDC or SIEM |
| 17 | Governance Invariants & Supply Chain | Opt-in check; supply-chain output repository only | Measured (source check); component test for supply chain | No signed release attestation |
| 18 | Conformance Kit, Attack Matrix & Onboarding | Opt-in tools; default onboarding | Measured | Human onboarding time not measured |
| 19 | Production Deployment & Release | Partial | Entry test for kit wiring | No production deployment or release of this tree |

## Domains

### 1. Entry Admission & Argument Policy

- **Implementation.** Default: unknown tools and operations, HTTP authentication, signed pins and prototype keys are enforced by `src/mcp/generic-gate.mjs`, `src/http/http-surface.mjs` and `src/actuate.mjs`. Opt-in: `arg_rules` (`src/mcp/arg-policy.mjs`) and the assurance floor. `src/nonoverridable.mjs` belongs to the Guard of the MCP shell.
- **Verification.** Measured: `default_policy_approval` (`D.unknown.*`, `D.unknown-op.actuate`, `D.http-auth.http`, `D.pin-*`, `D.unpinned.*`), `D.proto*`, and `opt_in_arg_rules_budget` (`O.rule*`, `O.downgrade.*`). Entry tests: `test/mcp/gate-prototype-keys.test.mjs`, `test/http/pin-safety-settings.test.mjs`.
- **Gap.** The quality of argument rules depends on what the operator writes.

### 2. Actuator Catalog & 7 Hard-Deny Operations

- **Implementation.** Built-in operations are registered in `src/actuators/index.mjs`; `guard init` enables `git.push_commits` and `guard add` enables others. The 7 hard-denied names in `src/actuators/domain-catalog.mjs` are refused on `actuate` by `op_kind`. The MCP gate and HTTP refuse them only when a tool's `arg_rules` entry declares that name ([scope](GUARANTEE-BOUNDARIES.md#out-of-scope-hard-denied-operations)).
- **Verification.** Measured: `file.delete` added with `guard add` (`opt_in_file_operations`). Entry tests: `test/guard-add-op.test.mjs`, and the Broker process case that `test/conformance/conformance.test.mjs` runs for every registered operation; the other cases of that suite call the actuator engine directly. Component test: `OUT_OF_SCOPE_OP_HARD_DENY` is checked on the actuator engine and an in-process HTTP server in `test/wave2-adoption.test.mjs`, and through policy explanation in `test/v09-wave4-tenant-policy-evidence.test.mjs`.
- **Gap.** The check matches the declared name only. A gate or HTTP tool without a declaration is judged by its class and rules alone.

### 3. Delegation, Approval & Narrowed Authority

- **Implementation.** Default: delegations (`src/delegation.mjs`), approval cards and owner-signed grants (`src/grant.mjs`, `src/mcp/gate-grant.mjs`). Opt-in: narrowing chains through `parent` and `parent_grant_id` ([V09-OPERATIONS section 9](V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants)), cooldown and after-hours lock (`src/security/approval-ux.mjs`), and remote approval (`src/remote/`, `src/mcp/remote-card.mjs`).
- **Verification.** Measured: `D.approve.*`, `D.no-grant.actuate`, `D.grant-*`, `D.delegation.actuate`, `D.card-*`, `O.cooldown.*`, `O.after-hours.*`. Entry tests: `test/broker-safety-config.test.mjs` (chained grant and chained delegation through `guard up`, cooldown and after-hours on actuate), `test/remote/remote-execution.test.mjs`. Component tests: refusal of widening delegation chains in `test/approval-ux.test.mjs`, chained Grant v2 use in `test/http/workspace-backup.test.mjs`.
- **Gap.** Each chain link is written or signed by the owner. `escalate_multi_party` still fails closed; there is no live multi-party quorum.

### 4. Information-Flow Control

- **Implementation.** Default: `src/security/ifc-taint.mjs`, using `src/labels.mjs` and `src/flow.mjs`, labels the server-side agent on actuate, the MCP gate and HTTP. Opt-in: named sources and owner-signed releases through `guard ifc` ([details](MCP-ARG-POLICY.md#information-flow-tracking)).
- **Verification.** Measured: `D.ifc.*`, `O.sensitive.*`, `O.untrusted.*`. Entry test: `test/http/ifc-shared.test.mjs`.
- **Gap.** Whether a tool sends outward is estimated from its name unless `egress_tools` or `internal_tools` says so. Only the first 4 MiB of a tool's output is scanned. Sharing labels across entries needs one OS user.

### 5. Outbound DLP

- **Implementation.** Default: secret detection (`src/security/dlp.mjs`) on all three entries, including the content of `git.push_commits` bundles (`src/actuators/git-push-scan.mjs`). Opt-in: `check_pii` and sanitizing on the gate and HTTP.
- **Verification.** Measured: `D.dlp*`, `O.pii.*`, `O.sanitize*`. Entry tests: `test/git-push-commits-dlp.test.mjs`, `test/broker-safety-config.test.mjs`, `test/http/dlp-audit-failure.test.mjs`.
- **Gap.** Detection is pattern-based. UTF-16 text and archives inside git files are not decoded or unpacked.

### 6. Execution Lifecycle, Idempotency & Read-Back

- **Implementation.** Default: `src/actuate.mjs` journals before sending, runs each `request_id` once, records `UNKNOWN` for uncertain outcomes and reads results back. The gate and HTTP take idempotency keys and journal an intent before execution (`src/mcp/gate-hmac-journal.mjs`).
- **Verification.** Measured: `default_lifecycle_journal` (`D.idem.*`, `D.replay.actuate`, `D.restart-*`, and a delivered push read back as `MATCH`). Entry tests: the SIGKILL case of `test/conformance/conformance.test.mjs` on the Broker process, `test/http/idempotency-keys.test.mjs`, `test/http/gate-journal.test.mjs`. Component tests: timeout and partial-failure cases of the same conformance suite.
- **Gap.** No live external service has been run with this tree. Built-in operations are outside the `E2`/`E3` evidence-tier floor.

### 7. Strict Process Isolation & Credential Containment

- **Implementation.** Opt-in on Linux: `guard init --profile strict` for a separate Broker user, the non-dumpable Broker process and peer-credential check (`src/set-nondumpable.c`, `src/broker-peercred.c`), and `guard agent-sandbox` (`src/security/strict-sandbox.mjs`).
- **Verification.** Measured: `opt_in_agent_sandbox`, which is skipped where `bwrap` cannot create an unprivileged namespace. Entry tests: `test/agent-sandbox.test.mjs`, `test/strict-agent-user.test.mjs`. Component test: `test/stageA-strict-isolation.test.mjs`.
- **Gap.** `light` does not isolate credentials from a same-user agent. A layout with two real OS users and production containers have not been run. In a strict layout with a separate Broker user, a gate or HTTP surface run by another user refuses every call. macOS supports `light` only.

### 8. Multi-Process Crash Recovery, Locking & Durable State

- **Implementation.** Default on one host: journals, `src/security/process-lock.mjs` and the shared usage state in `src/mcp/gate-usage.mjs`. There is no distributed store.
- **Verification.** Measured: restart cases and journal cut or edit cases (`D.restart-*`, `D.journal-*`, `D.gate-journal-*`). Entry tests: `test/http/usage-persistence.test.mjs`, `test/http/gate-journal.test.mjs`, and the SIGKILL case of `test/conformance/conformance.test.mjs`. Component tests: concurrent spending and lock recovery in `test/v09-wave1-multiprocess-crash.test.mjs` and `test/v09-wave6-empirical-soak.test.mjs`.
- **Gap.** Network filesystems, several hosts and real power loss are not verified. Changes to sealed gate journal segments are noticed through file attributes.

### 9. Backup, Restore & Compaction

- **Implementation.** Opt-in: `guard backup create|verify|restore|compact` (`src/security/workspace-backup.mjs`, [V09-OPERATIONS section 11](V09-OPERATIONS.md#11-signed-workspace-backup-and-restore-guard-backup)).
- **Verification.** Entry test: `test/http/workspace-backup.test.mjs`.
- **Gap.** Restore never replaces existing local state. Rebuilding a lost workspace needs an external anchor with `require: "all"` and does not recover denials recorded after the backup.

### 10. Tenant Scoping

- **Implementation.** Opt-in and partial: `src/security/tenant-isolation.mjs` resolves one server-configured tenant for actuate, the MCP gate and HTTP. It scopes kill-switch stops and cumulative budgets ([V09-OPERATIONS section 4](V09-OPERATIONS.md#4-server-side-tenant-for-stops-and-budgets-tenant-isolationmjs)).
- **Verification.** Measured: `O.tenant.*` on all three entries. Entry tests: `test/http/usage-persistence.test.mjs`, `test/broker-safety-config.test.mjs`.
- **Gap.** Tenants of one workspace share its journals, policies, credentials and process.

### 11. Policy Lifecycle & Verification

- **Implementation.** Default: `gate.json` is verified when it is pinned or loaded (`src/security/policy-verifier.mjs`). Opt-in: `guard policy` commands for drafts, replay, enforcement, diff, drift, rollback and explanation (`src/policy/shadow-replay.mjs`, `src/security/policy-migration.mjs`).
- **Verification.** Entry test: `test/policy-lifecycle.test.mjs`. Measured: shadow mode sends nothing (`O.shadow.*`). Entry test for shadow mode: `test/http/shadow-mode.test.mjs`.
- **Gap.** Shadowed or contradictory rules are warnings and do not stop a policy.

### 12. Witness Anchoring, Key Rotation & Evidence

- **Implementation.** Opt-in: witness files for audit and budget state (`src/security/witness-anchor.mjs`), the external anchor (`src/anchor/`, `src/mcp/gate-anchor.mjs`), witness key rotation with `guard-anchor-witness rotate-key`, and `guard evidence export|verify` (`src/security/evidence-bundle.mjs`).
- **Verification.** Measured: `O.budget-wiped.*`, `O.dlp-wiped.*`. Entry tests: `test/broker-safety-config.test.mjs`, `test/http/gate-journal.test.mjs` (anchored journal and pins), `test/evidence-bundle.test.mjs`, and the witness daemon and rotation commands in `test/anchor-tier2.test.mjs`, where the actuator engine is called directly. `appendRotatedWitnessEntry` and `verifyRotatedWitnessChain` are library functions that no entry calls.
- **Gap.** Without an external anchor, journal entries removed while processes are stopped and a rollback to an older signed pin are not detected. No witness under a dedicated OS user, WORM storage or public transparency log has been run.

### 13. Load Limits, Budgets & Circuit Breaker

- **Implementation.** Default: the in-flight limit on the Broker socket and HTTP (`src/security/backpressure.mjs`) and the circuit breaker on actuate and HTTP (`src/security/circuit-breaker.mjs`). Opt-in: cumulative budgets (`src/security/velocity-budget.mjs`) and multi-window velocity inside cooldown.
- **Verification.** Measured: `D.overload.*`, `O.budget.*`, `O.velocity.*`. Entry tests: `test/http/overload.test.mjs`, `test/http/usage-persistence.test.mjs`, `test/http/budget-release.test.mjs`, `test/http/circuit-breaker.test.mjs`, and the Broker socket case of `test/actuate-circuit-breaker.test.mjs`. Component test: `test/actuate-budget-release.test.mjs`.
- **Gap.** The breaker keeps its state in memory and starts closed after a restart. The MCP gate has no breaker.

### 14. Runtime Monitoring & Kill Switch

- **Implementation.** Default: the kill switch on every entry (`src/security/kill-switch.mjs`, `src/security/kill-switch-wiring.mjs`), and tool integrity and response monitoring on the MCP gate (`src/mcp/tool-integrity.mjs`, `src/security/runtime-monitor.mjs`).
- **Verification.** Measured: `default_kill_switch` and `default_tool_integrity`. Entry test: `test/mcp/tool-integrity-journal.test.mjs`.
- **Gap.** HTTP does not apply the output fence or the response monitor to its executor's results. The output fence is recognized only while its marker or taint metadata remains.

### 15. Custom Operations

- **Implementation.** Opt-in: an owner-managed external manifest (`src/actuators/manifest.mjs`) or `mcp.call` (`src/actuators/mcp-call.mjs`) ([V09-OPERATIONS section 1](V09-OPERATIONS.md#1-custom-operations-external-manifests-and-mcpcall)).
- **Verification.** Entry tests: an external manifest through `guard init` and `guard up` in `test/cli-fresh-e2e.test.mjs`, and the Broker process case for `mcp.call` in `test/conformance/conformance.test.mjs`.
- **Gap.** An external adapter runs with the Broker's authority and the Broker does not restrict where it connects. Real public-internet targets and DNS rebinding have not been tested.

### 16. Metrics & Notifications

- **Implementation.** Opt-in: `guard-metrics` (`tools/guard-metrics.mjs`) with Prometheus and OTLP/JSON output, and the `notify` hook of `guard-broker.json` (`src/notify-hook.mjs`).
- **Verification.** Measured: `default_load_metrics` runs `guard-metrics`. Entry tests: `test/guard-metrics.test.mjs` and the `notify` hook on the Broker process in `test/approval-ux-cli.test.mjs`. Component test: `test/stageC-observability-enterprise.test.mjs`.
- **Gap.** Neither sends anything over the network. There is no request tracing and there are no KMS, OIDC or SIEM adapters.

### 17. Governance Invariants & Supply Chain

- **Implementation.** Opt-in offline check: `tools/check-governance-invariants.mjs` against `config/governance-manifest.json`. `SHA256SUMS.dist` lets a user check an installed package. Repository only: SBOM, provenance and reproducible tarball tooling (`tools/generate-supply-chain.mjs`).
- **Verification.** Measured: `governance_core_invariants`, a check of source files. Component test: `test/stageC-supply-chain.test.mjs`.
- **Gap.** The governance manifest is not a run-time protection. Release attestation signing has not been done.

### 18. Conformance Kit, Attack Matrix & Onboarding

- **Implementation.** `guard init` and `guard up` for onboarding; `tools/conformance-kit.mjs` and `tools/run-matrix.mjs` for evaluation.
- **Verification.** Measured: the figures above. Entry tests: `test/cli-fresh-e2e.test.mjs`, and the extracted package in `test/v09-wave3-onboarding-upgrade.test.mjs`. The four integration recipes passed their offline checks.
- **Gap.** Human onboarding time has not been measured.

### 19. Production Deployment & Release

- **Implementation.** Partial: Docker and systemd kits and the strict preflight ([STRICT-DEPLOY.md](STRICT-DEPLOY.md)).
- **Verification.** Entry tests: `test/deploy/deploy-wiring.test.mjs` and `test/deploy/strict-preflight.test.mjs`, run without privileges. Component tests: `test/deploy/docker-compose-invariants.test.mjs`, `test/deploy/systemd-hardening.test.mjs`.
- **Gap.** No production deployment, release publication or real-counterpart pilot has been done for this tree.

## Outside this review

An independent third-party audit, long-term production observation and formal verification have not been done. Items that need external infrastructure or human approval are listed in [EMPIRICAL-VERIFICATION-CHECKLIST.md](EMPIRICAL-VERIFICATION-CHECKLIST.md). See also [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) and [LIMITATIONS.md](LIMITATIONS.md).
