# ORIMUSU Broker — Empirical Verification Checklist & Offline Dry-Run Playbook

This playbook consolidates:

1. **Local / Offline Empirical Verification** (zero external credentials, zero network egress, zero cost): real OS multi-process soak testing, `SIGKILL` recovery, WAL compaction + signed backup/restore, circuit breaker restart recovery, and loopback HTTP external-API dry runs.
2. **External Live Verification Prerequisites (Category B)**: the minimum credentials, isolated sandbox environments, and explicit human approvals required before running against real external SaaS APIs, multi-host infrastructure, or publishing a release.

All local verification steps below execute strictly on loopback / local filesystem and leave zero residual locks, sockets, or temporary files.

---

## 1. Offline Local Empirical Verification (Category A / Zero Credentials)

The published npm tarball does **not** include the `test/` directory. Use the mode that matches the artifact you have.

### 1.0 Two verification modes

#### Source Checkout Verification

Run these only from a git source checkout (or an extracted source archive that still contains `test/`).

```bash
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-empirical-soak.test.mjs
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-external-api-dryrun.test.mjs
sha256sum -c SHA256SUMS
node tools/check-governance-invariants.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/conformance-kit.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/run-matrix.mjs --json
```

Expected results for a source checkout:

- Soak markers `W6-SOAK-1-METRICS` through `W6-SOAK-4-METRICS`.
- Dry-run marker `W6-DRYRUN-OK`.
- `sha256sum -c SHA256SUMS`: 100% `OK`.
- Governance invariants: `ok: true`, `checked_files: 20`, `violations: []`.
- Conformance Kit: `7/7` passed, zero `.tmp-run` residue.
- Attack Matrix: `12/12` + `5/5` passed, zero `.tmp-run` residue.

The soak, dry-run, conformance, and regression-test counts reported for Wave 6 are **source-checkout measurements**. They are not commands that an extracted npm tarball can run, because the tarball ships no `test/` directory and no conformance-kit test sources.

#### Standalone npm Tarball Verification

Run these from an extracted `orimusu-broker-*.tgz` (the `package/` directory). Do not expect `node --test test/...` or the conformance kit to be present.

```bash
sha256sum -c --ignore-missing SHA256SUMS
node tools/check-governance-invariants.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/run-matrix.mjs --json
node tools/guard-webhook-owner.mjs --help
node tools/guard-anchor.mjs --help
node tools/guard-anchor-witness.mjs --help
node tools/guard-charter.mjs --help
node tools/guard-broker.mjs --help
node tools/guard-broker.mjs --version
```

Expected results for a standalone tarball:

- `sha256sum -c --ignore-missing SHA256SUMS`: every file that is present matches; files omitted from the tarball (including `test/`) are ignored rather than reported missing.
- Governance invariants: `ok: true`, `checked_files: 20`, `violations: []`.
- Attack Matrix: `12/12` + `5/5` passed.
- Each of the five `bin` helper commands prints a short usage line for `--help` and exits `0`.
- `guard-broker --version` prints the `package.json` version (`0.7.0-rc1`) and exits `0`.

### 1.1 Real OS Multi-Process Soak & Fault Injection (source checkout only)

Exercises 6 concurrent OS worker processes contending on `TxCoordinator` and `FileAtomicDistributedStore`, real `SIGKILL` mid-lock hold with automatic stale-lock reclaim, WAL compaction + Ed25519-signed backup/restore into a clean directory, and multi-process `AdaptiveCircuitBreaker` `OPEN -> HALF_OPEN -> CLOSED` recovery.

```bash
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-empirical-soak.test.mjs
```

Expected output markers:

- `W6-SOAK-1-METRICS` — 6 workers, 108 total ops (40 committed / 20 budget-denied / 48 store committed), 0 budget overrun, 0 lock/tmp residue.
- `W6-SOAK-2-METRICS` — real `SIGKILL` lock recovery latency (ms), post-kill commit succeeds, 0 stale lock residue.
- `W6-SOAK-3-METRICS` — WAL compaction (30 committed + 1 UNKNOWN preserved), Ed25519-signed backup, clean restore, 1-byte tamper rejected (`BACKUP_FILE_TAMPERED`) with 0 target writes.
- `W6-SOAK-4-METRICS` — cross-process `OPEN` persistence, cooldown transition to `HALF_OPEN`, probe recovery to `CLOSED`, 0 residue.

### 1.2 External API Offline Loopback Dry Run (GitHub / Slack / Stripe) (source checkout only)

Starts an ephemeral `127.0.0.1:0` HTTP server emulating GitHub Issues Comments, Slack `chat.postMessage`, and Stripe Test Refunds, and runs the full Broker control path: static policy verification -> multi-step IFC -> adaptive circuit breaker -> Ed25519-signed `TxCoordinator` -> HTTP POST + independent GET read-back -> signed witness chain -> offline evidence bundle export & verification -> zero dummy-token plaintext leakage.

```bash
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-external-api-dryrun.test.mjs
```

Expected output marker:

- `W6-DRYRUN-OK {"providers":["github","slack","stripe"],"committed":3,"readBackVerified":3,"denyPathsVerified":["policy_hard_deny","ifc_secret_egress","forged_approval","circuit_breaker_open"],"secretLeakageCount":0}`

### 1.3 Baseline Integrity, Conformance & Governance Verification

See section 1.0. Source checkouts verify `SHA256SUMS` with `sha256sum -c SHA256SUMS` and run the conformance kit. Standalone npm tarballs verify present files with `sha256sum -c --ignore-missing SHA256SUMS`, verify the governance manifest, and run `node tools/run-matrix.mjs`.

---

## 2. External Live Verification Prerequisites (Minimum Scope)

Before executing any live external run, verify that all offline dry runs in Section 1 pass on the exact target commit, then obtain explicit human authorization for the specific target environment below.

| Target Provider | Minimum Credential (Scoped) | Isolated Test Environment | Verified Success & Read-Back Path | Mandatory Post-Run Cleanup |
|---|---|---|---|---|
| **GitHub Testbed** | Fine-grained PAT scoped strictly to 1 dedicated non-production test repo (`issues:write` or `contents:write` on a non-main branch) | Private test repository (never a public or production repo) | `POST` issue comment or test-branch commit + independent `GET` read-back + offline evidence bundle verification | Revoke/expire test PAT; confirm zero plaintext token in receipts & bundle |
| **Slack Sandbox** | Bot token scoped strictly to 1 dedicated private test channel (`chat:write`, `channels:history`) | Isolated test workspace / private channel | `POST /api/chat.postMessage` + `GET /api/conversations.history` read-back + DLP/secret-leak scan | Revoke test bot token; archive test channel if needed |
| **Stripe Test Mode** | Restricted Test API key (`sk_test_*`) with refund-only permission | Stripe Test Mode only (never live keys `sk_live_*`) | `POST /v1/refunds` against a pre-created test charge + `GET /v1/refunds/:id` read-back + budget cap enforcement | Rotate/revoke restricted test key; archive signed evidence bundle |

---

## 3. Category B Human-Approval Matrix (Mapped to 19-Domain Gap Audit)

Every item below corresponds to a Category B deferral in [DOMAIN-19-GAP-AUDIT-20261226.md](DOMAIN-19-GAP-AUDIT-20261226.md) and **must not** be executed without explicit human authorization.

| Gap Audit Domain | Category B Scope | Minimum Requirements | Explicit Approval Gate |
|---|---|---|---|
| **Domain 6** (Transaction Control & External Read-Back) | Real external SaaS write success paths (GitHub, Slack, AWS S3, etc.) beyond local loopback / Stripe Test Mode | Scoped non-production credentials + dedicated sandbox targets | Approve exact target repo/channel/bucket, operation scope, and credential lifetime |
| **Domain 7** (Strict Process Isolation) | Non-Linux strict sandboxing (macOS native strict mode, Windows native) | Dedicated macOS / Windows build & test hosts | Approve host provisioning and OS-specific sandbox design |
| **Domain 8** (Multi-Process Durability) | Multi-host distributed consensus, network filesystems, physical power-loss durability, live PostgreSQL HA cluster | Multi-node test cluster + managed/self-hosted PostgreSQL | Approve infrastructure budget and cluster provisioning |
| **Domain 12** (Witness Anchoring) | Dedicated OS-user external witness, cloud WORM object lock, public transparency log (e.g., Rekor) | Privileged OS setup or cloud storage account / transparency log endpoint | Approve external witness deployment and any public log submissions |
| **Domain 15** (Generic Action Adapters) | Real public-internet egress targets and external DNS-rebinding tests | Controlled external test endpoints | Approve external network egress targets |
| **Domain 16** (Enterprise Identity / KMS / SIEM) | Live external KMS/HSM (Vault / AWS KMS), enterprise OIDC IdP, remote SIEM ingestion | Paid/hosted KMS, OIDC, and SIEM test tenants | Approve service accounts, credentials, and recurring costs |
| **Domain 17 & 19** (Release Publication & Production Ops) | Version bump (`package.json`), git tag/push, GitHub Release, `npm publish`, production website update, release attestation signing, real-counterpart pilots | Final release version decision + production signing keys + release approval | Explicit founder/maintainer sign-off on version tag, public artifacts, and cutover |

See [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) for the full boundary contract and [V09-OPERATIONS.md](V09-OPERATIONS.md) for individual module verification commands.
