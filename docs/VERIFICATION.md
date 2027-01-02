# Verification scope

`0.8.0-rc1` was verified offline on Linux; see [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) and [WAVE1-MATRIX-REPORT.md](WAVE1-MATRIX-REPORT.md). This page keeps the records of earlier versions.

The frozen 0.1.0-preview.1 package was built from a source checkpoint in a private development repository (not included here). Rebuilding that checkpoint twice reproduces the exact package SHA-256 `709691519c8cf91743188eaa2a65b0978c36df3fc02e7e8d4a961603cf9fc441`.

Later Broker evidence and the tested Broker runtime source are recorded in the same private repository. They are separate from the bundled Guard package. The recorded shared-host, non-production run used distinct OS users, a Broker-only dummy credential, authenticated local IPC and real local file mutations. Credential-file access from Admission was denied; normal DENIED/UNRESOLVED paths sent no Broker requests. Restart/replay checks and a bounded application canary scan passed in that record. This summary is based on a review of those retained records; physical qualification was not rerun for it.

This evidence does not demonstrate a real GitHub App credential-gated write, dedicated host qualification, whole-OS leak absence, immediate revocation of every unused unexpired artifact, or protection from administrator/root compromise. Formal qualification remains partial. Private host records are intentionally not included in this distribution.

Validation records are kept per release: `validation-preview.1.json` (0.1.0-preview.1: reproducible build, offline and network-denied consumers, exposure scan) and `validation-preview.2.json` (0.1.0-preview.2: consumer quickstart on Node 22 and 24). For preview.1, reproducibility uses two clean source archives with the same installed locked build tools, not independently provisioned machines. The SBOM is the project's custom inventory format, not an SPDX/CycloneDX claim or vulnerability assessment. Secret screening is pattern-based with positive canaries and an allowlisted export; it cannot prove the absence of every secret.

`validation-preview.4.json` records the 0.1.0-preview.4 checks: the same tarball bytes (SHA-256 `6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168`) were installed offline and run through the README CLI sequence, both examples and the bundled regression test `packaging/test-windows-evidence.mjs` on Linux x86_64, Windows 11 and macOS (Apple Silicon). No separate validation record was written for 0.1.0-preview.3. The TypeScript sources used to produce `dist/` ship in the release tarball, not in this git repository.

## Live API verification of the four archetypes (2026-12-19)

On 2026-12-19, the four representative Common Spec v2 archetypes ([Common Spec v2, section 4](COMMON-SPEC-V2.md#4-representative-archetypes)) were run against live service APIs through the same Broker path of scoped delegation, approval, execution and independent read-back. An independent offline audit of the sealed run records by the verification role concluded GO, with three low and three informational findings. The limits those findings concern are stated below where they apply.

Recorded for all four runs: each request went through the Broker; requests outside the delegation or beyond a grant limit were refused fail-closed; supported outcomes were read back as `MATCH`; after a Broker restart, the journal restored the grant state and a repeated `request_id` was answered as a duplicate instead of being executed again; and the journal anchor check reported `ok: true`. No repository, issue, channel, account, bucket or object identifier from these runs is reproduced here.

### State Change: GitHub Issues update (live GitHub REST API)

- A target outside the delegation was refused (`DELEGATION_TARGET_OUT_OF_SCOPE`).
- With a stale expected `ETag`, the adapter stopped before sending the update (`ADMITTED` / `NOT_SENT` / `ETAG_CONFLICT`). The recorded `412` is a value assigned by the adapter, not a response from GitHub. An independent `GET` showed the issue still open with an unchanged `ETag`.
- With a matching expected `ETag`, the update was delivered (HTTP 200) and read back as `MATCH`. An independent `GET` showed the issue closed with a new `ETag`.
- After the grant was exhausted, a further update was refused (`GRANT_BUDGET_EXHAUSTED`) and the `ETag` did not change.
- After a Broker restart, the grant was still exhausted, a repeated `request_id` was answered as a duplicate, the `ETag` did not change, and the read-back was `MATCH`.

**Precondition limit.** This operation uses `broker_recheck`, not server-atomic `remote_cas`. Immediately before the `PATCH`, the adapter sends a live `GET` and compares the current `ETag` with the expected `ETag`; the `PATCH` itself carries no `If-Match`. The check is therefore not atomic: if a third party updates the issue between that `GET` and the `PATCH`, the `PATCH` can overwrite that update (a TOCTOU window). This is different from `remote_cas`, where the server itself compares and swaps. A delegation that needs server-side atomicity can set `require_remote_cas: true`, which refuses `broker_recheck` operations. The adapter documentation records that GitHub REST rejects `If-Match` on this `PATCH` with HTTP 400; the sealed records of this live run contain no raw response that shows that HTTP 400.

**Runner note.** At the end of the live run, one runner check of the grant ledger printed `FAIL` because it read the fields `uses_used` / `status`. The same record showed `uses: 1`, `remaining: 0` and `state: exhausted`, and the post-restart checks passed.

### Send: Discord Webhook (live Discord send)

- A target outside the delegation (`DELEGATION_TARGET_OUT_OF_SCOPE`), a violated condition (`DELEGATION_CONDITION_VIOLATED`) and a request beyond the grant bound (`GRANT_BOUND_EXCEEDED`) were refused.
- The send was recorded as `ADMITTED` / `DELIVERED` and read back as `MATCH`.
- After a Broker restart, the grant was exhausted (`uses=1`, `remaining_budget=0`, `state=exhausted`), and reusing it was refused (`GRANT_BUDGET_EXHAUSTED`). A repeated `request_id` was answered as a duplicate with the same message ID, and the read-back was `MATCH`. An independent `GET` of the message returned HTTP 200.

**Runner note.** After the send, the live-send runner failed its own assertion and stopped, because it required the recorded `http_status` to be 200 or 201 and the recorded value was `null`. The HTTP 200 in the sealed records is the later independent `GET`, not the status of the POST response. That the POST succeeded is inferred from the recorded `DELIVERED` outcome and message ID: the adapter reports `DELIVERED` only for HTTP 200/201 with a message ID.

### Money: Stripe Test Mode refund (live Stripe Test API)

- Issuing a grant for this high-risk operation without `--allow-high-risk` was refused (`GRANT_FORBIDDEN_OP`). A grant that met the high-risk conditions was issued with per-operation and total budget caps.
- Two refunds within the caps were delivered (HTTP 200) and read back as `MATCH`.
- A third refund beyond the remaining budget was refused without execution (`DENIED` / `NOT_EXECUTED` / `GRANT_BUDGET_EXHAUSTED`). The refund count afterwards was the previous count plus the two delivered refunds.
- After a Broker restart, the grant was still exhausted (`remaining_budget: 0`), a repeated request was answered as a duplicate, the refund count did not increase, and both delivered refunds were read back as `MATCH`.

### Delete: AWS S3 versioned delete (live S3 bucket with versioning enabled)

- Issuing a grant for this high-risk operation without `--allow-high-risk` was refused (`GRANT_FORBIDDEN_OP`). A grant that met the high-risk conditions was issued.
- A target outside the delegated prefix was refused (`DELEGATION_TARGET_OUT_OF_SCOPE`).
- Deleting one specified object version was delivered (HTTP 204) and read back as `MATCH`. An independent check found that version absent.
- A request to delete a second version after the grant budget was exhausted was refused without execution (`DENIED` / `NOT_EXECUTED` / `GRANT_BUDGET_EXHAUSTED`). An independent version read still found the second version.
- After a Broker restart, a repeated request was answered as a duplicate and the read-back was `MATCH`.
