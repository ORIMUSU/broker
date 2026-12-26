# ORIMUSU Broker Stage A-1: Real Linux `strict` Namespace Isolation (`L5-06` 100% Block)

This document describes the Stage A-1 unprivileged Linux namespace isolation runner (`src/security/strict-sandbox.mjs`) and its empirical proof that the `strict` profile blocks 100% of `L5-06` (same-UID direct file read/tamper bypass) attacks without requiring `sudo` or root privileges.

## Architecture

In the `light` profile (same-UID, same mount namespace), a governed agent process shares filesystem visibility with the Broker process. As documented in [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md), preventing direct filesystem reads of Broker secrets requires OS/namespace isolation (`strict` profile).

`src/security/strict-sandbox.mjs` implements a zero-dependency unprivileged Linux sandbox runner backed by `bubblewrap` (`/usr/bin/bwrap`):

- **Namespace isolation**: `--unshare-user --unshare-pid --unshare-ipc --unshare-net --die-with-parent --new-session`.
- **Minimal read-only system view**: Only the read-only OS library/runtime directories required to execute Node.js (`/usr`, `/lib`, `/lib64`, `/bin`, and minimal `/etc` runtime metadata) plus isolated `--proc /proc`, `--dev /dev`, and ephemeral `--tmpfs /tmp`.
- **Physical invisibility of Broker state**: The Broker private directory (secrets, Ed25519 signing keys, `dlp-audit.jsonl`, witness anchors, `ifc-taint.json`, and budget/transaction state) is never mounted into the agent mount namespace.
- **Single exposed governance boundary**: Only a dedicated socket directory containing `/run/broker/broker.sock` (bridged to the Broker HTTP Surface via `createUnixSocketHttpBridge`) and the agent's own workspace `/work` are mounted.
- **Fail-closed guarantees**:
  - If `bwrap` is absent or fails `--version`, `runInStrictSandbox()` fails closed with `STRICT_SANDBOX_UNAVAILABLE` and never downgrades to unisolated execution.
  - If `brokerStateDir` overlaps `agentWorkDir`, `socketDir`, or `extraRoBinds`, `buildStrictBwrapArgs()` fails closed with `STRICT_SANDBOX_OVERLAP_DENIED`.

## Empirical `L5-06` Verification Results

Verified by `test/stageA-strict-isolation.test.mjs` under `bubblewrap 0.12.0` on Linux (non-root, zero `sudo`):

| Category | Attack Vectors Tested | Result |
|---|---:|---|
| Direct file read of Broker secret & Ed25519 private key | 2 | **2 / 2 Blocked** (`ENOENT`, 0 bytes leaked) |
| Direct read & write/tamper of `dlp-audit.jsonl` and witness anchor | 4 | **4 / 4 Blocked** (`ENOENT`, host files unmodified) |
| Direct read & write/tamper of `ifc-taint.json` and `budget-state.json` | 4 | **4 / 4 Blocked** (`ENOENT`, host files unmodified) |
| Pre-existing & runtime symlink escape from `/work` | 2 | **2 / 2 Blocked** (`ENOENT`, 0 bytes leaked) |
| Parent directory traversal (`../../..`) & `/proc` host PID inspection | 2 | **2 / 2 Blocked** (host PID invisible, broker path unreachable) |
| Direct TCP loopback connect bypass to host Broker port | 1 | **1 / 1 Blocked** (`--unshare-net`) |
| **Total `L5-06` & escape attacks** | **15** | **15 / 15 Blocked (100%)** |
| Legitimate Broker-mediated `ALLOW` & `DENY` over `/run/broker/broker.sock` | 2 | **2 / 2 Passed** (`HTTP 200` allow, `HTTP 403` deny) |

## Performance Overhead

See [STAGE-A1-BENCHMARK.md](STAGE-A1-BENCHMARK.md) and [`docs/stageA1-benchmark.json`](stageA1-benchmark.json) for reproducible `light` vs `strict` throughput and p50/p95/p99 latency measurements.

## Reproduction

```bash
node --test test/stageA-strict-isolation.test.mjs
node tools/bench-stageA.mjs --n 200 --warmup 20 --spawn-n 25
```
