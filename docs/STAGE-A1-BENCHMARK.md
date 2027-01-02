# ORIMUSU Broker Stage A-1: Performance Benchmark (`light` vs `strict`)

> The `strict` rows here measure the optional `bwrap` agent sandbox, not the separate-OS-user layout of `guard init --profile strict`.

This report records reproducible throughput and latency measurements comparing the `light` profile (same-namespace loopback HTTP) against the `strict` profile (real Linux `bwrap` mount/PID/IPC/user/network namespace isolation communicating exclusively over a mounted Unix domain socket `/run/broker/broker.sock`).

## Environment

| Field | Value |
|---|---|
| Measured at (UTC) | `2026-12-26T00:47:10.351Z` |
| Node.js | `v24.22.1` |
| OS / Kernel | `linux 6.12.113+ (x64)` |
| CPU | `Intel(R) Xeon(R) Processor` (8 cores) |
| Bubblewrap (`bwrap`) | `bubblewrap 0.12.0` |
| Warmup / Measured Iterations | 20 warmup / 200 measured per operation (25 cold-start spawns) |

## Steady-State Governance Throughput & Latency

| Profile | Operation | Samples | Throughput (ops/sec) | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| `light` | Allowed operation (ALLOW) | 200 | **538** | 1.467 | 3.46 | 3.916 | 1.854 |
| `light` | Policy-denied operation (DENY) | 200 | **800** | 1.135 | 1.598 | 3.111 | 1.247 |
| `light` | DLP + IFC inspection (blocked secret) | 200 | **761.9** | 1.201 | 1.668 | 3.86 | 1.311 |
| `light` | Cumulative budget reservation | 200 | **650.8** | 1.435 | 1.899 | 3.982 | 1.535 |
| `strict` | Allowed operation (ALLOW) | 200 | **484** | 1.945 | 2.863 | 4.967 | 2.065 |
| `strict` | Policy-denied operation (DENY) | 200 | **607.1** | 1.476 | 2.245 | 3.809 | 1.646 |
| `strict` | DLP + IFC inspection (blocked secret) | 200 | **563.9** | 1.666 | 2.156 | 4.219 | 1.772 |
| `strict` | Cumulative budget reservation | 200 | **468.9** | 2.017 | 2.61 | 4.763 | 2.132 |

## `strict` Sandbox Cold-Start Spawn Overhead (`bwrap` + Node.js)

| Metric | Samples | Throughput (spawns/sec) | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Cold `bwrap` + Node.js process spawn | 25 | 24.1 | 35.411 | 43.57 | 45.619 | 36.745 |

## Reproduction Command (source checkout)

`tools/bench-stageA.mjs` is repository-only and is not in the release package.

```bash
node tools/bench-stageA.mjs --n 200 --warmup 20 --spawn-n 25
```

Raw JSON artifact: [`docs/stageA1-benchmark.json`](stageA1-benchmark.json).
