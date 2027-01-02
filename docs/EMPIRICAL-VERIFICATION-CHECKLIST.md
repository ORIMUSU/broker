# ORIMUSU Broker — Empirical Verification Checklist & Offline Dry-Run Playbook

This playbook consolidates:

1. **Local / Offline Empirical Verification** (zero external credentials, zero network egress, zero cost): real OS multi-process soak testing, `SIGKILL` recovery, and a loopback dry run of the GitHub and Slack operations.
2. **External Live Verification Prerequisites**: the minimum credentials, isolated sandbox environments, and explicit human approvals required before running against real external SaaS APIs, multi-host infrastructure, or publishing a release.

All local verification steps below execute strictly on loopback / local filesystem and leave zero residual locks, sockets, or temporary files.

---

## 1. Offline Local Empirical Verification (Category A / Zero Credentials)

The published npm tarball does **not** include the `test/` directory. Use the mode that matches the artifact you have.

### 1.0 Two verification modes

#### Source Checkout Verification

Run these only from a git source checkout (or an extracted source archive that still contains `test/`). `test/` and `tools/guard-live-e2e.mjs` are repository-only.

```bash
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-empirical-soak.test.mjs
GUARD_NO_NATIVE_NOTIFY=1 node tools/guard-live-e2e.mjs --mode fake
sha256sum -c SHA256SUMS
node tools/check-governance-invariants.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/conformance-kit.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/run-matrix.mjs --json
```

Expected results for a source checkout:

- Soak markers `W6-SOAK-1-METRICS` and `W6-SOAK-2-METRICS`.
- `guard-live-e2e.mjs --mode fake`: exit `0` with a JSON summary of the checks.
- `sha256sum -c SHA256SUMS`: 100% `OK`.
- Governance invariants: `ok: true`, `checked_files` equal to the number of `core_files` in `config/governance-manifest.json`, `violations: []`.
- Conformance Kit: `13/13` suites passed (or `12` passed and `opt_in_agent_sandbox` skipped without `bwrap`), zero `.tmp-run` residue.
- Attack Matrix: exit `0` and `gate_pass: true` (currently `127/127` blocked and `30/30` legitimate), zero `.tmp-run` residue.

The soak and regression-test counts reported for Wave 6 are **source-checkout measurements**. They are not commands that an extracted npm tarball can run, because the tarball ships no `test/` directory.

#### Standalone npm Tarball Verification

Run these from an extracted `orimusu-broker-*.tgz` (the `package/` directory). Do not expect `node --test test/...` to be present.

```bash
sha256sum -c SHA256SUMS.dist
node tools/check-governance-invariants.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/run-matrix.mjs --json
GUARD_NO_NATIVE_NOTIFY=1 node tools/conformance-kit.mjs --json
node tools/guard-webhook-owner.mjs --help
node tools/guard-anchor.mjs --help
node tools/guard-anchor-witness.mjs --help
node tools/guard-charter.mjs --help
node tools/guard-broker.mjs --help
node tools/guard-broker.mjs --version
```

Expected results for a standalone tarball:

- `sha256sum -c SHA256SUMS.dist`: 100% `OK`. This list holds every file the package ships except the two checksum lists, so a missing shipped file fails the check.
- Governance invariants: `ok: true`, `checked_files` equal to the number of `core_files` in `config/governance-manifest.json`, `violations: []`.
- Attack Matrix: exit `0` and `gate_pass: true`.
- Each of the five `bin` helper commands prints a short usage line for `--help` and exits `0`.
- `guard-broker --version` prints the `package.json` version (`0.8.0-rc1`) and exits `0`.

### 1.1 Real OS Multi-Process Soak & Fault Injection (source checkout only)

Exercises 6 concurrent OS worker processes charging the shared workspace budget and a real `SIGKILL` mid-lock hold with automatic stale-lock reclaim. Workspace backup and restore are covered by `test/http/workspace-backup.test.mjs`.

```bash
GUARD_NO_NATIVE_NOTIFY=1 node --test test/v09-wave6-empirical-soak.test.mjs
```

Expected output markers:

- `W6-SOAK-1-METRICS` — 6 workers, 60 charges (40 accepted / 20 budget-denied), 0 budget overrun, 0 lock/tmp residue.
- `W6-SOAK-2-METRICS` — real `SIGKILL` lock recovery latency (ms), the next contender succeeds, 0 stale lock residue.

The circuit breaker is in-process and is described in [V09-OPERATIONS.md](V09-OPERATIONS.md).

### 1.2 External API Offline Loopback Dry Run (GitHub / Slack) (source checkout only)

The repository-only `tools/guard-live-e2e.mjs --mode fake` starts a local HTTPS server that plays Git smart-HTTP, the GitHub REST API and the Slack Web API, and runs the operations through an in-process execution engine with a throwaway owner key. It checks the approval, the write and its read-back, refuses disallowed pushes, and scans the output for token shapes.

```bash
GUARD_NO_NATIVE_NOTIFY=1 node tools/guard-live-e2e.mjs --mode fake
```

### 1.3 Baseline Integrity, Conformance & Governance Verification

See section 1.0. Source checkouts verify `SHA256SUMS` with `sha256sum -c SHA256SUMS` and run the conformance kit. Standalone npm tarballs verify the shipped files with `sha256sum -c SHA256SUMS.dist`, verify the governance manifest, and run `node tools/run-matrix.mjs` or `node tools/conformance-kit.mjs`.

---

## 2. External Live Verification Prerequisites (Minimum Scope)

Before executing any live external run, verify that all offline dry runs in Section 1 pass on the exact target commit, then obtain explicit human authorization for the specific target environment below. Send live operations through a normal entry, such as the Broker socket of `guard up`, so that the run covers the path users take. The built-in `payment.refund` is a practice operation limited to loopback; a Stripe Test Mode refund needs the external operation in [examples/ops/stripe-test-refund/](../examples/ops/stripe-test-refund/README.md).

| Target Provider | Minimum Credential (Scoped) | Isolated Test Environment | Success & Read-Back Path to Check | Mandatory Post-Run Cleanup |
|---|---|---|---|---|
| **GitHub Testbed** | Fine-grained PAT scoped strictly to 1 dedicated non-production test repo (`issues:write` or `contents:write` on a non-main branch) | Private test repository (never a public or production repo) | `POST` issue comment or test-branch commit + independent `GET` read-back + offline evidence bundle verification | Revoke/expire test PAT; confirm zero plaintext token in receipts & bundle |
| **Slack Sandbox** | Bot token scoped strictly to 1 dedicated private test channel (`chat:write`, `channels:history`) | Isolated test workspace / private channel | `POST /api/chat.postMessage` + `GET /api/conversations.history` read-back + DLP/secret-leak scan | Revoke test bot token; archive test channel if needed |
| **Stripe Test Mode** | Restricted Test API key (`sk_test_*`) with refund-only permission | Stripe Test Mode only (never live keys `sk_live_*`) | `POST /v1/refunds` against a pre-created test charge + `GET /v1/refunds/:id` read-back + budget cap enforcement | Rotate/revoke restricted test key; archive signed evidence bundle |

---

## 3. Human-Approval Matrix (Mapped to the 19-Domain Review)

Every item below corresponds to verification that is still outstanding in [DOMAIN-19-GAP-AUDIT-20261226.md](DOMAIN-19-GAP-AUDIT-20261226.md) and **must not** be executed without explicit human authorization.

| Domain | Outstanding Scope | Minimum Requirements | Explicit Approval Gate |
|---|---|---|---|
| **Domain 6** (Execution Lifecycle & External Read-Back) | Real external SaaS write success paths (GitHub, Slack, Stripe Test Mode, AWS S3, etc.) on the current tree | Scoped non-production credentials + dedicated sandbox targets | Approve exact target repo/channel/bucket, operation scope, and credential lifetime |
| **Domain 7** (Strict Process Isolation) | The strict layout with two real OS users, and the Docker and systemd kits on real hosts | A dedicated Linux host with separate OS users | Approve host provisioning and the privileged setup steps |
| **Domain 8** (Multi-Process Durability) | Network filesystems and physical power-loss durability (the package has no distributed store) | Dedicated test hosts | Approve infrastructure budget and cluster provisioning |
| **Domain 12** (Witness Anchoring) | Dedicated OS-user external witness, cloud WORM object lock, public transparency log (e.g., Rekor) | Privileged OS setup or cloud storage account / transparency log endpoint | Approve external witness deployment and any public log submissions |
| **Domain 15** (Custom Operations) | Real public-internet egress targets and external DNS-rebinding tests | Controlled external test endpoints | Approve external network egress targets |
| **Domain 16** (Metrics and Notifications) | A live metrics collector for `guard-metrics --prometheus` or `--otlp` and the `notify` hook (the package has no KMS, OIDC or SIEM adapters) | A test collector | Approve the collector endpoint |
| **Domain 17 & 19** (Release Publication & Production Ops) | Version bump (`package.json`), git tag/push, GitHub Release, `npm publish`, production website update, release attestation signing, real-counterpart pilots | Final release version decision + production signing keys + release approval | Explicit founder/maintainer sign-off on version tag, public artifacts, and cutover |

See [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) for the full boundary contract and [V09-OPERATIONS.md](V09-OPERATIONS.md) for the operational commands.
