# ORIMUSU Broker Offline Conformance Kit

The Conformance Kit (`tools/conformance-kit.mjs`) lets an evaluator or a CI pipeline check ORIMUSU Broker's runtime guarantees with no external API keys, no billing and no network access.

Every runtime case goes through a normal entry of the checkout: a workspace from `guard init`, the Broker socket of `guard up`, the MCP gate command written by `guard mcp wrap-config`, the MCP shell `bin/guard-mcp.mjs`, `guard http-serve`, `guard agent-sandbox` and the `guard` CLI. Only the MCP server and the HTTP executor are stand-ins. The kit runs the [attack matrix](WAVE1-MATRIX-REPORT.md) once and groups its cases into suites. It also runs a separate kill-switch check through the MCP shell and adds those cases to `default_kill_switch`. Cases on the default configuration and cases on opt-in settings are reported apart.

## 1. Quick Start (Single Command)

```bash
# Run every suite and print a summary with the SHA-256 digest
node tools/conformance-kit.mjs

# Emit machine-readable JSON to stdout
node tools/conformance-kit.mjs --json

# Write the JSON report and its SHA-256 digest to a file
node tools/conformance-kit.mjs --out ./conformance-report.json
```

Exit code `0` means `verdict: "CONFORMANT"`. Exit code `1` means `verdict: "NON_CONFORMANT"`. Exit code `3` means `verdict: "CONFORMANT_PARTIAL"`: every executed suite passed, but the agent sandbox was skipped because `bwrap` was unavailable. Any failure gives `NON_CONFORMANT`, even when the sandbox was skipped. A suite fails when one of its cases gets an unexpected code or reaches its target, when a legitimate operation or control check fails, or when it has no cases. A case that the matrix lists as an open finding also fails its suite.

## 2. Suites

### Default configuration

A workspace from `guard init` with its default safety settings. The owner wraps the practice server, decides each tool class, pins, and issues grants for pushes.

| Suite ID | What it checks |
|---|---|
| `default_policy_approval` | Tool policy, approval cards, grants, delegation, HTTP authentication and signed pins. |
| `default_dlp_ifc_taint` | Secret DLP, including normalized forms and git bundles, information flow, untrusted tool output and prototype keys. |
| `default_kill_switch` | The kill switch on the Broker socket, the MCP gate, the MCP shell (`bin/guard-mcp.mjs`), HTTP and the CLI; owner-signed release, and deleted or replaced kill-switch state. |
| `default_tool_integrity` | Upstream tool poisoning and drift, response anomalies, the tool-integrity journal and executor pinning. |
| `default_lifecycle_journal` | One-time execution across restarts, spent and revoked grants, read-back, and cut or edited journals. |
| `default_load_metrics` | The Broker and HTTP in-flight limits and `guard-metrics` output. |

### Opt-in configuration

Protections the owner turns on, operations the owner adds, and the agent sandbox.

| Suite ID | What it checks |
|---|---|
| `opt_in_arg_rules_budget` | Argument rules, the assurance floor and cumulative budget. |
| `opt_in_dlp_ifc` | PII DLP, sanitizing and named information-flow sources. |
| `opt_in_approval_ux` | Approval cooldown, after-hours lock and multi-window velocity. |
| `opt_in_witness_tenant` | Witnesses, the server-side tenant and shadow mode. |
| `opt_in_file_operations` | `file.delete` added with `guard add`. |
| `opt_in_agent_sandbox` | `guard agent-sandbox run` on a strict workspace: the agent reaches the Broker socket and cannot see the owner key, the Broker state, host loopback services or host environment variables. When `bwrap` cannot create an unprivileged namespace, this suite reports `SKIPPED_NO_BWRAP`, and the overall verdict is at most `CONFORMANT_PARTIAL`. |

### Offline source check

| Suite ID | What it checks |
|---|---|
| `governance_core_invariants` | The control-plane core against the governance manifest. This is a check of the source files, not a runtime protection. |

### Not covered

Crash recovery in the middle of an operation, `UNKNOWN` outcomes, the circuit breaker, backup and restore, remote approval, external anchors and supply-chain outputs are covered by the test suite, not by this kit. The attack matrix report lists further limits.

## 3. Evidence Digest

Every run emits an envelope:

```json
{
  "report": {
    "schema_version": "orimusu-broker-conformance-v2",
    "verdict": "CONFORMANT",
    "summary": { "total_suites": 13, "passed_suites": 13, "skipped_suites": 0, "failed_suites": 0 },
    "groups": {
      "default": { "suites": 6, "passed": 6, "blocked": 93, "blocked_total": 93 },
      "opt_in": { "suites": 6, "passed": 6, "blocked": 43, "blocked_total": 43 }
    },
    "suites": [ ... ]
  },
  "report_sha256": "<64-hex-char SHA-256 of canonicalJson(report)>"
}
```

Recompute `sha256(canonicalJson(envelope.report))` (sorted object keys, compact JSON) and compare it with `envelope.report_sha256`.

## 4. Common Spec v2 Per-Operation Mode (Backward-Compatible)

`tools/conformance-kit.mjs` continues to support per-operation verification for custom adapters:

```bash
node tools/conformance-kit.mjs --manifest <abs-path> --op <op_kind> --fixture <abs-path> [--json]
```

See [COMMON-SPEC-V2.md](COMMON-SPEC-V2.md) and [ADD-OPERATION-GUIDE.md](ADD-OPERATION-GUIDE.md) for details.
