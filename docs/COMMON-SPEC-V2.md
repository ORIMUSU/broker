# ORIMUSU Broker Common Spec v2 — Public Specification

**Status:** Implemented and verified with 0-byte core edits required to add new external operations.  
**Developer guide:** [Add-Operation Guide](ADD-OPERATION-GUIDE.md)  
**Independent verifier:** `tools/conformance-kit.mjs`

---

## 1. Purpose and Scope

ORIMUSU Broker Common Spec v2 defines the security contract between the ORIMUSU Broker core (`guard-broker` + `guard-mcp`) and any external operation adapter loaded via an owner-managed static manifest (`actuators.json`).

Core design principle: **an untrusted or buggy external adapter cannot weaken Guard's security guarantees.** Risk classification, grant eligibility, budget accounting, precondition enforcement, evidence-tier ceilings, and critical approval-preview fields are anchored in the owner's static manifest and enforced by the core — never trusted from adapter self-claims.

Common Spec v2 preserves **100% backward compatibility** with all built-in operations (`git.push`, `git.push_commits`, `payment.refund`, `resource.delete`, `slack.post`, `mail.send`, `github.pr_create`, `github.release`, `discord.post`, `file.write`, `http.request`, `authority.grant`, `mcp.call`), delegation v1, grant v1, and existing approval statement formats. External operation manifests use schema `v: 2`.

---

## 2. The Four Pillars

### Pillar 1 — Owner-Managed Risk Classification & Grant v2 Accounting

- **Owner-pinned risk metadata:** Every external operation in `actuators.json` must declare:
  - `risk_class`: `"money" | "delete" | "send" | "state_change" | "other"`
  - `reversible`: `boolean`
  - If the adapter's exported `meta.reversible` or `meta.risk_class` disagrees with `actuators.json`, loading fails closed (`RISK_CLASS_MISMATCH`).
- **Grant policy (fail-closed by default, bounded Grant v2 opt-in for high-risk external ops):**
  - Operations with `widens_authority !== false` are **permanently forbidden** from grants (`GRANT_FORBIDDEN_OP`), even if `allow_high_risk: true` is set.
  - Built-in high-risk operations (`payment.refund`, `resource.delete`, `authority.grant`, `mcp.call`) and unclassified external operations (missing `ownerSpec`) remain forbidden from grants (`GRANT_FORBIDDEN_OP`).
  - External high-risk operations (`reversible !== true` or `risk_class` in `{"money", "delete"}`) fail closed (`GRANT_FORBIDDEN_OP`) for Grant v1, missing flags, or incomplete caps. They are permitted under a grant **only** when ALL of the following hold simultaneously:
    1. Owner-signed **Grant v2** (`IMMUNE-GUARD-GRANT-v2\n`, SSH namespace `immune-guard-grant-v2`, valid signature, not revoked by KRL, matching principal/op/target scope).
    2. Explicit `allow_high_risk: true` inside the canonical signed Grant v2 payload.
    3. Complete `budget` caps as positive safe integers: `budget.max_per_op`, `budget.max_total`, and `budget.per_window` (`window_s` + `max_amount`).
    4. Valid, finite, non-expired TTL (`issued_at` / `expires_at`).
    5. Owner-pinned `budget_source` in `actuators.json` so the core derives `amount` and `unit` directly from signed `bind`/`args`.
  - External operations with `reversible: true` and `risk_class` in `{"state_change", "send", "other"}` are eligible for Grant v1 (count limits) and Grant v2 (cumulative amount/unit limits).
- **Core-derived budget accounting (`budget_source`):**
  - When `budget_source` is declared in `actuators.json` (mandatory when `risk_class === "money"`), the core derives `{ amount, unit, exponent }` directly from the signed `plan.bind` / `args` fields (`amount_field`, `unit_field` or `unit_const`, `exponent` or `unit_exponents`).
  - `amount` must be a positive safe integer (`>= 1`). If `plan.facts` declares the same field or `amount_minor` with a conflicting value (e.g. under-reporting), the core rejects fail-closed (`GRANT_BUDGET_METRIC_BAD`).
- **Grant v2 format & write-ahead accounting:**
  - `guard init` writes `owner/grant_signers` with `namespaces="immune-guard-grant-v1,immune-guard-grant-v2"`; the grant verifier accepts only these two namespaces in that file, so signatures in any other namespace are refused.
  - Grant v2 uses a distinct header (`IMMUNE-GUARD-GRANT-v2\n`) and SSH signature namespace (`immune-guard-grant-v2`), separate from Grant v1 (`IMMUNE-GUARD-GRANT-v1\n` / `immune-guard-grant-v1`), so a v1 signature never verifies as v2.
  - Grant v2 carries `budget: { metric, unit, max_total, max_per_op, per_window? }` and optional `allow_high_risk: true` (all part of the canonical signed statement) in addition to `max_uses`.
  - Before calling `execute()`, the core writes a durable `grant-reserve` journal line. On `DELIVERED` (or verified `MATCH`), it writes `grant-commit`. When the core refuses before calling `execute()`, or a built-in actuator refuses before sending anything, it writes `grant-release`. A `NOT_SENT` from an external actuator keeps the reservation.
  - On `UNKNOWN` or `PENDING`, the reservation is **held indefinitely** (no automatic timeout release) and is released only on proven `E3` `not_executed` reconciliation or an explicit owner `not_delivered` resolution (`actuate_resolve`, owner-only socket; it may carry the owner's SSH signature `sig` over `IMMUNE-GUARD-RESOLVE-v1\n` + canonical JSON `{"attempt_id":...,"resolution":...,"v":1}` + newline, refused with `RESOLVE_BAD_SIGNATURE` when it does not verify and journaled as `signed: true` when it does). Journal replay on Broker restart restores all active reservations and committed totals deterministically.

### Pillar 2 — Preconditions & TOCTOU Protection

- Every external operation in `actuators.json` declares `precondition_mode`:
  - `"remote_cas"`: Server-side Compare-And-Swap (e.g. HTTP `ETag` / `If-Match`, expected state SHA). Stale-state rejections (HTTP `412` / `409`) map to `outcome: "NOT_SENT"`.
  - `"broker_recheck"`: Broker re-validates expected state/constraints before sending.
  - `"none"`: No precondition check. **Forbidden for `money` and `delete`** (`PRECONDITION_MODE_FORBIDDEN`), and requires explicit `precondition_required: false` in `actuators.json`.
- When `precondition_mode !== "none"`, `resolveTarget()` must return `plan.precondition = { enforced_by, kind, expected }` where `enforced_by === ownerSpec.precondition_mode`. Any omission or mismatch fails closed (`PRECONDITION_MISSING` / `PRECONDITION_MODE_MISMATCH`).
- `plan.precondition` is hashed into `plan_sha`, `bind_sha256`, and `preview_sha256`, binding the exact precondition value to the owner's signed approval card.
- A Delegation v2 record may set `require_remote_cas: true`, which denies any operation whose `precondition_mode !== "remote_cas"` (`PRECONDITION_CAS_REQUIRED`).

### Pillar 3 — Separation of Outcome and Evidence Tier (`E0`–`E3`)

Execution outcome (`NOT_EXECUTED | DELIVERED | NOT_SENT | OBSERVED | PENDING | UNKNOWN`) is strictly separated from verification evidence strength:

| Tier | Meaning | Typical Mechanism |
|---|---|---|
| `E0` | Unreachable / no usable evidence | Network failure, 5xx, timeout, unexhausted pagination |
| `E1` | Execution-time receipt only (no independent read-back) | One-way HTTP 202 webhook with no history API |
| `E2` | Counterparty read-back without strong attempt-key non-execution proof | Delivery history API, non-versioned object absence |
| `E3` | Authoritative attempt-keyed read-back (complete lookup) | Idempotency/attempt-keyed API record or versioned tombstone |

- **Owner ceiling (`max_evidence_tier`):** The core clamps any adapter-claimed `evidence_tier` to `min(adapterClaim, ownerSpec.max_evidence_tier)`. An adapter can never inflate its recorded evidence tier above the owner's manifest ceiling.
- **Evidence-tier floor (Delegation v2):**
  - **Scope:** the floor applies only to external operations loaded from an owner manifest, which carry an owner-pinned `ownerSpec`. It compares that operation's declared `max_evidence_tier` with the floor before execution. Built-in operations have no `ownerSpec`, so no minimum evidence tier is enforced for them, including `payment.refund` and `resource.delete`, and a Delegation v2 `min_evidence_tier` does not apply to them. Their risk rating is fixed in the Broker and their read-back is whatever each built-in adapter does. For `mcp.call`, read-back is optional: it happens only when the owner configures a read-back tool under `receipts` in the `mcp.call` configuration; otherwise the result is `NOT_FOUND`.
  - Default minimum evidence tier is `E2` for general operations (`state_change`, `send`, `other`) and `E3` for `money` and `delete`.
  - Allowing `E1` is forbidden for `money` and `delete`, and for other classes requires an explicit Delegation v2 record with `min_evidence_tier: "E1"` and a valid owner signature `allow_e1_sig` over `IMMUNE-DELEGATION-E1-v2\n` (namespace `immune-guard-delegation-e1-v2`).
- **Settling and pending windows:** `settle_delay_s` (minimum seconds after `begin` before `not_executed` auto-resolution is permitted) and `pending_max_s` (maximum seconds an attempt may stay `PENDING` before transitioning to `UNKNOWN`) are configured in `actuators.json`.
- **Absence proof asymmetry for `delete`:** Observing `NOT_FOUND` after a delete attempt does not prove the object was never deleted by this attempt (vs. never existing or deleted by another actor). For `risk_class: "delete"`, `NOT_FOUND` never auto-resolves to `not_executed` unless `tombstone_verified: true` is explicitly proven at `E3`. Non-versioned stores must cap evidence at `E2` and require owner resolution.

### Pillar 4 — Hybrid Core-Rendered Approval Preview & `preview_sha256` Binding

- The core builds the canonical preview object directly from signed `bind`/`args` and owner-pinned manifest fields:
  - `core_fields`: `op_kind`, `target_kind`, `target_id`, `risk_class`, `reversible`, optional `amount`/`unit`/`exponent`, optional `precondition`, optional `bound_fields`, `body_sha256`, `body_length`. `bound_fields` holds the `plan.bind` fields named by the owner-pinned `preview_fields` list of the manifest.
  - `adapter_note`: optional bounded string (`<= 256` chars) supplied by `plan.preview_note`.
- **Strict input hygiene (fail-closed, no silent truncation):**
  - C0 controls (except `\n`), DEL/C1, ANSI escape (`0x1b`), zero-width characters (`U+200B..U+200D`, `U+2060`, `U+FEFF`), and BiDi marks/overrides/isolates (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`) are rejected (`PREVIEW_FORBIDDEN_CHARS`).
  - `adapter_note` exceeding 256 characters is rejected (`PREVIEW_NOTE_TOO_LONG`).
  - `adapter_note` containing forged core field labels (e.g. `amount:`, `op_kind:`, `target_id:`, `risk_class:`, `precondition:`) is rejected (`PREVIEW_NOTE_FORGED_LABEL`).
- **Cryptographic binding:** `preview_sha256 = sha256(canon({ v: 2, core_fields, adapter_note }))` is bound into both the Broker approval statement and the MCP approval card (`guard-mcp` + `guard-approve-mcp`). Any mismatch is rejected fail-closed (`IFC_PROOF_MISMATCH`).
- **Signed preview fields:** the MCP Guard's approval statement also carries the same object as `preview_obj`, so CLI and Web UI cards show amount, unit, risk and reversibility from it. Verifiers reject a `preview_obj` that does not hash to `preview_sha256`. A statement with `preview_sha256` but no `preview_obj` (issued by an older Guard) still verifies, but its card is shown as high risk.

---

## 3. Manifest v2 Schema (`actuators.json`)

```json
{
  "v": 2,
  "base_dir": "/optional/abs/path/owned/by/broker",
  "operations": {
    "<namespace>.<action>": {
      "module": "relative/path/to/adapter.mjs",
      "risk_class": "money | delete | send | state_change | other",
      "reversible": true,
      "precondition_mode": "remote_cas | broker_recheck | none",
      "precondition_required": true,
      "max_evidence_tier": "E0 | E1 | E2 | E3",
      "settle_delay_s": 0,
      "pending_max_s": 3600,
      "reservation_review_after_s": 3600,
      "reconcile": { "lookup": "attempt_key | none" },
      "budget_source": {
        "amount_field": "amount_minor",
        "unit_field": "currency_code",
        "unit_exponents": { "JPY": 0, "USD": 2 }
      },
      "target_charset": "ascii | utf8",
      "preview_fields": ["<bind field>"]
    }
  }
}
```

Security rules enforced by `src/actuators/manifest.mjs` at Broker startup (loaded once, no hot reload, no directory scanning):
- Manifest file, parent directory, optional `base_dir`, and adapter module files must be owned by the Broker UID, non-symlink, non-group/world-writable (`mode & 0o022 === 0`), and within size limits (`<= 64 KB` manifest, `<= 256 KB` per module, `<= 32` operations).
- `module` must be a relative `.mjs` path with no `..` traversal.
- Operation names must match `/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/` and cannot collide with built-in operations.

---

## 4. Representative Archetypes

All four representative archetypes live under `examples/ops/`, run 100% offline against included mock servers, and pass `tools/conformance-kit.mjs` with **0 bytes of edits to `src/`**:

| # | Archetype | Operation | Directory | Key Properties Exercised |
|---|---|---|---|---|
| 1 | Money | `stripetest.refund` | [`examples/ops/stripe-test-refund/`](../examples/ops/stripe-test-refund/) | `money`, `reversible: false` (grant only via D2=B bounded Grant v2), core-derived `budget_source`, `broker_recheck`, `E3` attempt-keyed verify |
| 2 | State Change | `ghstate.issue_update` | [`examples/ops/ghstate-issue-update/`](../examples/ops/ghstate-issue-update/) | `state_change`, `reversible: true`, `broker_recheck` (pre-PATCH live `GET` ETag check; real GitHub REST `PATCH` rejects `If-Match` with HTTP 400), `E3` |
| 3 | Delete | `objstore.delete` | [`examples/ops/objstore-delete/`](../examples/ops/objstore-delete/) | `delete`, `reversible: false` (grant only via D2=B bounded Grant v2), `remote_cas` (`expected_state_sha`), versioned tombstones vs. non-versioned `E2` absence proof asymmetry |
| 4 | Send | `webhook.send` | [`examples/ops/webhook-send/`](../examples/ops/webhook-send/) | `send`, `precondition_mode: "none"`, `E2` history API vs. `E1` owner-signed opt-in, count-based Grant v2 `budget_source` |

### Real-Service Connection Patterns (4 Archetypes)

| Archetype | Real-Service Pattern | Precondition Mode | Verification & Grant Profile |
|---|---|---|---|
| **State Change** | GitHub REST `PATCH /repos/{owner}/{repo}/issues/{n}` | `broker_recheck` (pre-PATCH live `GET` ETag check; `If-Match` returns HTTP 400 on GitHub REST; non-atomic `GET`→`PATCH` window) | Live `GET` read-back `MATCH`; reversible |
| **Send** | Outbound Webhook (e.g. Discord Webhook `?wait=true`) | `none` (explicit `precondition_required: false`) | `E2` message-ID/history read-back or owner-signed `E1` opt-in; count Grant v2 |
| **Money** | Stripe Test Mode Refunds (`POST /v1/refunds`) | `broker_recheck` (pre-refund intent/balance check + idempotency key) | `E3` refund-ID read-back `MATCH`; D2=B bounded Grant v2 (`allow_high_risk: true`, minor-unit `max_per_op`/`max_total`/`per_window`/TTL) |
| **Delete** | AWS S3 Versioned Object Delete (`DeleteObject` with `VersionId`) | `remote_cas` (true server-atomic `VersionId` targeting) | `E3` versioned tombstone read-back `MATCH` (non-versioned stores cap absence proof at `E2`); D2=B bounded Grant v2 |

---

## 5. Independent Conformance Kit

Run the independent Conformance Kit against any external operation:

```bash
node tools/conformance-kit.mjs \
  --manifest <path/to/actuators.json> \
  --op <op_kind> \
  --fixture <path/to/conformance-fixture.mjs> [--json]
```

Run the full conformance & falsifiability mutation suite (all 4 archetypes + boundary tests + mutation meta-tests):

```bash
node --test test/conformance/suite.mjs
```

---

## 6. Async / Long-Running Jobs and Independent Read-Back Verification

Some external operations start work that finishes later (for example a staging deployment). Common Spec v2 supports them without changing the synchronous contract of the four representative archetypes.

### 6.1 Declaring an async operation

An owner may add `"execution_mode": "async"` to an operation in `actuators.json`. The default is `"sync"`, so every existing manifest keeps its current behaviour. Any other value is refused at Broker startup (`ACTUATOR_MANIFEST_EXECUTION_MODE_BAD`). If the adapter's `meta.execution_mode` is present and differs from the manifest, loading fails closed (`EXECUTION_MODE_MISMATCH`).

`resolveTarget` must stay synchronous: an asynchronous answer at `actuate` time is refused (`RESOLVE_ASYNC_UNDECLARED`). Live precondition checks belong in `execute()`.

### 6.2 Lifecycle

1. The MCP tool call returns `pending_approval` and a `pending_id`, exactly as for synchronous operations. Owner SSH-key approval, target binding, non-TTY `GUARD_TTY_REQUIRED`, high-risk confirmation, Grant v2 budgets and a durable human rejection (`OWNER_DENIED` / `do_not_retry`) are enforced before anything is sent. A rejected request never starts a job.
2. After approval, `execute()` starts the remote job and returns promptly with `outcome: "PENDING"` and `record_ref` set to the counterparty `job_id`. The Broker journals the `begin` and `end` lines (the end line carries `job_status: "started"`). The approval answer is `started`; the synchronous MCP call does not wait for the job.
3. `guard_status` with the `pending_id` asks the Broker's read-only `actuate_status` operation, which is bound to the same agent and delegation that started the attempt (another agent or delegation gets `ATTEMPT_UNKNOWN`). While the job is not final, `verify()` reports `pending: true` and `guard_status` returns `started` or `running` with `verification: "PENDING"`.
4. When the job reports success, `verify()` performs an **independent** read-back of the target environment's current state (not the job submission response) and returns `observed: { env, artifact_sha }`. The core compares it with the approved claims recorded at `begin`:
   - exact match: `verification: "MATCH"`, `guard_status` `status: "succeeded"` (E3 when the lookup is attempt-keyed and within the owner ceiling);
   - different artifact SHA: `verification: "MISMATCH"`, `code: "ARTIFACT_SHA_MISMATCH"`, `guard_status` `status: "mismatch"` with `isError: true`;
   - different environment: `code: "ENVIRONMENT_MISMATCH"`, same `mismatch` status;
   - other claim difference: `code: "READBACK_MISMATCH"`.
   A mismatch is never reported as success and never resolves the attempt as delivered.
5. A job that ends `failed` or `timed_out` is reported honestly: `verification: "FAILED"`, `guard_status` `status: "failed"`, `code: "JOB_FAILED"` or `"JOB_TIMED_OUT"`, `isError: true`. Fail-closed Grant v2 reservation rule: on `timed_out` (completion uncertain) and on any `failed` job without independent proof of zero side effects, the Broker **retains** the Grant v2 reservation (leaving the attempt unresolved for owner inspection/reconciliation). A held Grant v2 reservation is auto-released **only** when `job_status !== "timed_out"` and the adapter independently verifies `side_effect_free: true` and `not_executed: true` under the same strict criteria as `NOT_FOUND` auto-release (`lookup: "attempt_key"`, `lookup_complete: true`, effective tier `E3`, `settle_ok: true`).
6. If the read-back cannot be reached, `guard_status` returns `unknown` with `verification: "UNREACHABLE"`; it never claims `MATCH`.

The journal `verify` line records `job_status`, `expected_env`, `observed_env`, `expected_artifact_sha`, `observed_artifact_sha`, `readback_at`, and `mismatch_code` or `error_code` when applicable. An accepted async job (end line `PENDING` with a job id) stays `PENDING` across a Broker restart, so polling can continue; a send interrupted before its end line is still recovered as `UNKNOWN`.

### 6.3 Idempotency

The attempt's `request_id` is the idempotency key sent to the counterparty. Repeating the same `request_id` with the same request returns the existing `job_id` (`duplicate: true`) and starts no second job. Reusing a `request_id` for a different request is refused (`REQUEST_ID_REUSED`).

### 6.4 Reference implementation

[`examples/ops/staging-deploy/`](../examples/ops/staging-deploy/) implements `deploy.staging_release` against an offline loopback staging server with fault injection (`match`, `mismatch`, `failed`, `failed_not_executed`, `timed_out`). It is a practice example and is not integrated with a real deployment service. Enable it in any workspace in one command (Linux or macOS `light` + Cursor MCP) with `node bin/guard.mjs add deploy.staging_release --dir <ws>`, configure `broker/actuator-config/deploy.staging_release.json` (or `GUARD_STAGING_DEPLOY_URL` / `GUARD_STAGING_DEPLOY_TOKEN`), and verify with `node bin/guard.mjs doctor --dir <ws>`. End-to-end coverage: `node --test test/staging-deploy-async.test.mjs test/guard-add-op.test.mjs`.
