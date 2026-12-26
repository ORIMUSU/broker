# ORIMUSU Broker Offline Conformance Kit

The Conformance Kit (`tools/conformance-kit.mjs`) lets any third-party evaluator, auditor, or CI pipeline independently verify ORIMUSU Broker's core runtime guarantees with **zero external API keys, zero billing, and zero network access**.

## 1. Quick Start (Single Command)

> **Note:** Full suite execution requires a source checkout containing `test/`. For npm tarball-only verification commands, see [EMPIRICAL-VERIFICATION-CHECKLIST.md](EMPIRICAL-VERIFICATION-CHECKLIST.md).

```bash
# Run all 6 offline conformance pillars and print summary + SHA-256 digest
node tools/conformance-kit.mjs

# Emit machine-readable JSON to stdout
node tools/conformance-kit.mjs --json

# Write deterministic JSON report + SHA-256 evidence digest to a file
node tools/conformance-kit.mjs --out ./conformance-report.json
```

Exit code `0` means `verdict: "CONFORMANT"`. Exit code `1` means `verdict: "NON_CONFORMANT"`.

## 2. Verified Conformance Pillars

| # | Suite ID | What It Verifies |
|---|---|---|
| 1 | `entry_policy_dlp_ifc_budget` | Argument policy enforcement, outbound DLP screening, IFC taint tracking, cumulative budget caps, and 7-domain catalog/hard-deny checks. |
| 2 | `attack_matrix` | Offline attack-blocking matrix: **12/12** adversarial scenarios blocked and **5/5** legitimate operations permitted. |
| 3 | `l3_l5_defense` | L3–L5 representative adversarial defenses across real entrypoints (HTTP Surface, MCP Generic Gate, Unix Socket Actuate, `file.mjs`). |
| 4 | `stageA1_strict_isolation` | Real Linux `bwrap` mount/PID/IPC/user-namespace isolation (`L5-06` 100% blocked). Auto-detects `bwrap`; on non-Linux or non-`bwrap` hosts, records `SKIPPED_NO_BWRAP` explicitly without falsely failing. |
| 5 | `stageA2_tx_fault_injection` | 10-stage transaction control & composite fault injection (reserve preservation on timeout/unknown, crash-restart replay, duplicate execution rejection, read-back reconciliation, witness/audit chain verification). |
| 6 | `governance_core_invariants` | Cryptographic manifest verification of core governance files, 7 hard-denied operations, 9 mandatory Fail-Closed error codes, and 0 external npm dependencies. |

## 3. Deterministic Evidence Digest

Every run emits an envelope:

```json
{
  "report": {
    "schema_version": "orimusu-broker-conformance-v1",
    "verdict": "CONFORMANT",
    "summary": { "total_suites": 6, "passed_suites": 6, "skipped_suites": 0, "failed_suites": 0 },
    "suites": [ ... ]
  },
  "report_sha256": "<64-hex-char SHA-256 of canonicalJson(report)>"
}
```

Any auditor can recompute `sha256(canonicalJson(envelope.report))` (sorted object keys, compact JSON) and verify that it matches `envelope.report_sha256`.

## 4. Common Spec v2 Per-Operation Mode (Backward-Compatible)

`tools/conformance-kit.mjs` continues to support per-operation verification for custom adapters:

```bash
node tools/conformance-kit.mjs --manifest <abs-path> --op <op_kind> --fixture <abs-path> [--json]
```

See [COMMON-SPEC-V2.md](COMMON-SPEC-V2.md) and [ADD-OPERATION-GUIDE.md](ADD-OPERATION-GUIDE.md) for details.
