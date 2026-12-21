# `ghstate.issue_update` — State Change Archetype (Broker Recheck)

Representative Archetype 2 for ORIMUSU Broker Common Spec v2: a reversible state-change operation protected by pre-write Broker Recheck (`GET` ETag verification before `PATCH`).

## Why `broker_recheck` instead of `remote_cas` (Real GitHub REST Finding `L-1`)

Real GitHub REST `PATCH /repos/{owner}/{repo}/issues/{issue_number}` **rejects `If-Match` with HTTP 400** (`"Conditional request headers are not allowed in unsafe requests unless supported by the endpoint"`).

Because GitHub does not provide server-atomic Compare-And-Swap on issue `PATCH`, this adapter honestly declares `precondition_mode: "broker_recheck"`:

- **Pre-PATCH live `GET` recheck:** `expected_etag` is bound into `plan.precondition`, `bind_sha256`, and `preview_sha256`. Immediately before issuing `PATCH`, the Broker sends a live `GET` for the issue and verifies that the current `ETag` matches `expected_etag`. On mismatch (or if `GET` fails), `execute()` stops fail-closed with `outcome: "NOT_SENT"` and `code: "PRECONDITION_FAILED"` without ever sending `PATCH`.
- **Non-atomic race window limitation:** Unlike true server-atomic `remote_cas` (such as AWS S3 `VersionId`-pinned deletes or conditional object writes), `broker_recheck` has a small non-atomic window between the Broker's `GET` and `PATCH`. If a policy requires true server-side atomicity, a Delegation v2 record can set `require_remote_cas: true`, which will fail-closed refuse `broker_recheck` operations (`PRECONDITION_CAS_REQUIRED`).
- **Attempt-keyed `E3` verification:** `verify()` queries `GET /v1/attempts/<attempt_id>` to distinguish confirmed commit (`found: true`), confirmed absence (`found: false, lookup_complete: true`), and unreachable counterparty.
- **Reversible state change:** `risk_class: "state_change"`, `reversible: true`.

## Run the Conformance Kit

```bash
TMPDIR=/tmp/ig-kit node tools/conformance-kit.mjs \
  --manifest examples/ops/ghstate-issue-update/actuators.json \
  --op ghstate.issue_update \
  --fixture examples/ops/ghstate-issue-update/conformance-fixture.mjs
```
