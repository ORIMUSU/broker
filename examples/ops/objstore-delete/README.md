# `objstore.delete` — Delete Archetype (Versioned Tombstones & Absence Proof Asymmetry)

Representative Archetype 3 for ORIMUSU Broker Common Spec v2: an irreversible object deletion protected by state-hash CAS (`expected_state_sha`) and versioned delete tombstones.

## Properties Demonstrated

- **High-risk, irreversible classification:** `risk_class: "delete"`, `reversible: false`, with `budget_source` (`object_count` / `OBJECTS`). Grant v1 and unbounded Grant v2 are rejected fail-closed (`GRANT_FORBIDDEN_OP`); deletes require either a per-call owner approval card or an owner-signed Grant v2 with explicit `allow_high_risk: true`, `max_per_op`, `max_total`, `per_window`, and finite TTL.
- **State-pinned Remote CAS:** `precondition_mode: "remote_cas"` binds `expected_state_sha` into `plan.precondition`, `bind_sha256`, and `preview_sha256`, and sends it as `If-Match`. Stale or missing objects return HTTP `412` -> `NOT_SENT`.
- **Absence proof asymmetry:**
  - In **versioned mode** (default), deletes write an attempt-keyed tombstone so `verify()` can prove execution at `E3`. On `NOT_FOUND` after `lost_before_commit`, the core still refuses to auto-resolve a `delete` attempt to `not_executed` unless tombstone non-execution is explicitly proven — owner resolution is required.
  - In **non-versioned mode** (`versioned: false`), mere object absence cannot distinguish "deleted by this attempt" from "never existed" or "deleted by another actor", so evidence is capped at `E2` and never auto-resolved.
- **Destructive hybrid preview:** Core renders `risk_class: delete`, `reversible: false`, `precondition`, and `body_sha256` directly, with the adapter note adding a bounded summary.

## Run the Conformance Kit

```bash
node tools/conformance-kit.mjs \
  --manifest examples/ops/objstore-delete/actuators.json \
  --op objstore.delete \
  --fixture examples/ops/objstore-delete/conformance-fixture.mjs
```
