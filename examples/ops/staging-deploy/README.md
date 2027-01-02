# Staging Deploy Example (`deploy.staging_release`)

Offline reference implementation of an **async / long-running** Common Spec v2 external operation with **independent post-completion environment & artifact SHA read-back verification**. It is a practice example for the mock server in this folder and is not an integration with a real deployment service. The adapter accepts any `http` or `https` `api_base`, so keep it pointed at the local mock.

## Lifecycle

1. **Request & Approval**: The MCP client calls `deploy_staging_release` with `{ env, artifact_sha, expected_current_sha, note }`. The Broker runs `broker_recheck` against `GET /environments/:env/current` and returns `pending_approval`.
2. **Async Start (no sync timeout)**: After owner SSH-key approval (or a valid Grant), `execute()` submits `POST /deployments` with `idempotency_key = request_id`, receives HTTP `202 Accepted` with a durable `job_id`, and returns `outcome: "PENDING"` immediately.
3. **Status Polling (`guard_status`)**: Calling `guard_status({ pending_id })` queries the Broker's read-only `actuate_status` op, tracking honest transitions `started` -> `running` -> terminal state.
4. **Independent Read-Back Verification (fail-closed)**:
   - Once the deployment job reports `succeeded`, `verify()` performs an **independent** `GET /environments/:env/current` read-back and compares the observed `{ env, artifact_sha }` against the approved claims anchored in the Broker journal.
   - **Exact match**: `status: "succeeded"`, `verification: "MATCH"`, `evidence_tier: "E3"`.
   - **Artifact SHA mismatch** (e.g., concurrent deploy race or rollback): `status: "mismatch"`, `code: "ARTIFACT_SHA_MISMATCH"`, `verification: "MISMATCH"`, `isError: true`, returning both `expected_artifact_sha` and `observed_artifact_sha`. Never reports silent success.
   - **Job failure / timeout (fail-closed Grant retention)**: `status: "failed"`, `code: "JOB_FAILED"` or `"JOB_TIMED_OUT"`, `verification: "FAILED"`, `isError: true`. On `timed_out` or mid-deploy `failed`, the Broker retains any Grant v2 reservation (`side_effect_free: false`). Only when the server confirms pre-start rejection (`failed_not_executed`) AND an independent live environment read-back confirms zero side effects does the adapter return `side_effect_free: true, not_executed: true, lookup_complete: true` so the Broker may release a Grant v2 reservation.

## Files

- `actuators.json` — Common Spec v2 manifest declaring `execution_mode: "async"`, `precondition_mode: "broker_recheck"`, `max_evidence_tier: "E3"`, and `reconcile: { lookup: "attempt_key" }`.
- `staging-deploy.mjs` — External actuator adapter (`resolveTarget`, `execute`, `verify`).
- `mock-staging-server.mjs` — Loopback HTTP mock staging environment server with fault-injection modes (`match`, `mismatch`, `failed`, `failed_not_executed`, `timed_out`).

## One-Command Workspace Setup (Linux & macOS `light` + Cursor MCP)

```bash
node bin/guard.mjs init --dir ~/guard-ws --profile light --client cursor
node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"
node bin/guard.mjs doctor --dir ~/guard-ws
```

Configure the mock staging endpoint either in `~/guard-ws/broker/actuator-config/deploy.staging_release.json` (`api_base` and `token_file`, which take precedence) or via environment variables when starting the Broker (`GUARD_STAGING_DEPLOY_URL`, plus `GUARD_STAGING_DEPLOY_TOKEN_FILE` or `GUARD_STAGING_DEPLOY_TOKEN`).

## Run the E2E Tests

```bash
node --test test/staging-deploy-async.test.mjs test/guard-add-op.test.mjs
```

## Approval card

`preview_fields` in `actuators.json` puts `env`, `artifact_sha` and `expected_current_sha` into the signed structured preview, so the CLI and Web UI approval cards show the artifact digest from there. A manifest for this operation written before `preview_fields` existed gets the same three fields; set `preview_fields` to `[]` to turn that off.
