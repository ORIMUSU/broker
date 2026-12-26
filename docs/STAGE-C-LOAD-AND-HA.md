# ORIMUSU Broker Stage C-3: High-Concurrency Load, Backpressure & HA Failover Report

Generated offline on `linux/x64` (Node.js `v24.22.1`, zero external dependencies).

Reproduce locally:
```bash
node tools/load-test-stageC.mjs --json
```

## 1. Sustained Multi-Tenant Concurrent Load (Atomic File Store + Fencing)

| Metric | Measured Value |
| --- | --- |
| Operations executed | 200 / 200 COMMITTED |
| Total wall time | 1467.05 ms |
| Throughput | 136.33 ops/sec |
| Latency p50 | 632.7 ms |
| Latency p95 | 1394.692 ms |
| Latency p99 | 1447.179 ms |
| Latency max | 1447.181 ms |

## 2. Backpressure & Fail-Closed Load Shedding (`BROKER_OVERLOADED`)

| Metric | Measured Value |
| --- | --- |
| Flood requests | 80 |
| Admitted & committed | 12 |
| Shed (`BROKER_OVERLOADED`) | 68 (85%) |
| Reserved budget leaks | 0 |

## 3. Real OS `SIGKILL` Primary-to-Secondary HA Failover

| Verification Item | Measured Result |
| --- | --- |
| Primary lease fencing token | `1` |
| Secondary takeover fencing token | `2` |
| Zombie store write rejected (`STALE_FENCING_TOKEN`) | `true` |
| Zombie actuator call rejected (`STALE_FENCING_TOKEN`) | `true` |
| Read-back reconciliation outcome | `COMMITTED` |
| External executions (duplicate count) | 1 (0 duplicates) |
| Final budget state | spent=40, reserved=0, drift=0 |
| Total `SIGKILL` -> lease takeover -> reconciled recovery time | **130.13 ms** |
