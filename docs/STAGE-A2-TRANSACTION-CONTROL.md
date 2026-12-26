# ORIMUSU Broker Stage A-2: Minimal 10-Stage E2E Transaction Control & Compound Fault Injection

This document describes the Stage A-2 transaction control and reconciliation coordinator (`src/security/tx-coordinator.mjs`) and its empirical verification under compound fault injection (`test/stageA-tx-fault-injection.test.mjs`).

## Core Differentiator: Never Conflate Unknown Outcomes with Failure

In real-world external side effects (payments, webhooks, state mutations), a timeout or dropped connection does not prove whether the external service executed the operation. Treating an unknown outcome as a clean failure causes double execution or budget leaks.

`TxCoordinator` enforces a deterministic **10-stage end-to-end execution lifecycle** backed by atomic fsynced persistence, external HMAC witness anchors, and independent read-back reconciliation:

1. **Propose**: Computes a canonical SHA-256 `proposal_digest` bound to `{ idempotency_key, server, tool, target, args, cost, principal_id }`.
2. **Admissibility**: Evaluates `arg_rules` (`evaluateArgPolicy`), outbound DLP (`inspectOutboundDlp`), and label-based IFC taint tracking (`SessionTaintTracker`).
3. **Auth & Delegation**: Verifies principal authorization, allowed tool scope, per-action cost cap, and delegation expiry.
4. **Ed25519 Signed Approval**: Verifies a detached Ed25519 signature over the canonical approval payload (`orimusu-broker-tx-v1`), checks expiry, and durably records single-use `nonce` consumption.
5. **Durable Budget Reserve (`RESERVED`)**: Atomically reserves `cost` (`available = total_limit - committed - reserved`) and fsyncs `tx-ledger.json` + external witness anchor *before* any external call.
6. **External Adapter Execute (`IN_FLIGHT`)**: Marks the transaction `IN_FLIGHT` durably on disk, then invokes the external adapter (`MockExternalAdapter` in offline verification).
7. **Unknown / Timeout Handling (`UNKNOWN`)**: On timeout, disconnect, or ambiguous response, transitions to `UNKNOWN` and **retains the budget reservation** (never auto-releasing before ground-truth verification).
8. **Crash / Restart Recovery Replay**: On restart after a forced termination (proven via real OS child-process `SIGKILL`), reloads `tx-ledger.json` and `tx-audit.jsonl`, verifies both external witness anchors, and promotes any `IN_FLIGHT`/`RESERVED` transaction to `UNKNOWN` while preserving its budget reservation.
9. **Duplicate Execution Rejection**: Deterministically rejects any duplicate proposal or replay sharing an `idempotency_key` (`TX_IN_FLIGHT_UNKNOWN`, `DUPLICATE_IDEMPOTENCY_KEY`) or consumed approval `nonce` (`APPROVAL_ALREADY_CONSUMED`) with **0 duplicate external side effects**.
10. **Independent Read-Back Reconciliation & Audit Chain Verification**: Queries the external service's read-back endpoint for `idempotency_key`:
    - External confirms executed -> transitions `UNKNOWN -> COMMITTED` and finalizes budget (`reserved -> committed`).
    - External confirms not executed -> transitions `UNKNOWN -> RELEASED` and refunds reserved budget (**0 budget leak**).
    - `verifyAuditChain()` validates every SHA-256 hash link from genesis to head against the external HMAC witness anchor.

## Compound Fault Injection Results

Verified by `test/stageA-tx-fault-injection.test.mjs`:

| Scenario | Fault Injected | Observed Outcome |
|---|---|---|
| Happy Path | None (full 10-stage run) | `COMMITTED`, exact 1x budget deduction, duplicate rejected, audit chain verified |
| Scenario (a) | Post-commit OS child-process `SIGKILL` crash + explicit `timeout_after_commit` | Reservation retained across restart (`UNKNOWN`), pre/post-reconcile duplicates rejected (0 extra calls), read-back transitions to `COMMITTED` (exact 1x external execution, 1x budget) |
| Scenario (b) | `disconnect_before_commit` + restart | Reservation held (`UNKNOWN`) until read-back confirms non-execution -> `RELEASED` (0 budget leak) -> safe retry with new `idempotency_key` succeeds |
| Scenario (c) | Post-restart approval `nonce` replay + ledger tamper + audit log truncation + ledger deletion | Nonce replay blocked (`APPROVAL_ALREADY_CONSUMED`); all 3 state/audit tamperings fail closed (`TX_STATE_CORRUPTED` / `AUDIT_INTEGRITY_VIOLATION`) with 0 external calls |
| Admissibility & Auth Gates | Arg policy over-cap, DLP secret leak, IFC taint egress, forged Ed25519 signature | All 4 blocked prior to budget reservation (0 external calls, 0 budget reserved) |

## Reproduction

```bash
node --test test/stageA-tx-fault-injection.test.mjs
```
