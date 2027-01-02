# ORIMUSU Broker Stage A-1: Optional Agent Sandbox for the `strict` Profile

This document describes the Stage A-1 unprivileged Linux namespace isolation runner (`src/security/strict-sandbox.mjs`) and the tested `L5-06` accesses it blocks for an agent started inside it.

The `strict` profile isolates the Broker by running it as a separate OS user. This sandbox is an **opt-in** addition and is off by default.

## Turning it on

- New workspace: `guard init --profile strict --broker-user NAME --agent-sandbox`. The printed strict setup steps then end with the command that starts the agent.
- Existing strict workspace: the owner runs `guard agent-sandbox enable --dir DIR`; `guard agent-sandbox disable --dir DIR` turns it off.
- The choice is stored in `guard.json` (`agent_sandbox`) and `DIR/agent-sandbox.json` (mode 0444, owned by the workspace owner).
- `guard doctor` and `guard doctor --profile strict` report the `agent sandbox` row.

## Starting an agent

`guard agent-sandbox run --dir DIR --work FOLDER [--ro PATH]... [--env NAME]... [--network] -- COMMAND [ARGS...]`

FOLDER is mounted read-write at `/work`. Only the Broker socket is exposed from the workspace (`GUARD_BROKER_SOCKET=/run/broker/broker.sock`). No network is available unless `--network` is given. The command does not expose the `guard-mcp` shell or the workspace's MCP gate, so an agent inside that needs the Broker uses its socket.

`--mcp-server` is refused with `GUARD_SANDBOX_MCP_UNSUPPORTED`. A relayed MCP gate would run as the user who starts the sandbox, and that user may not be the Broker user. After the strict root steps `broker/` belongs to the Broker user with mode 0700, so the gate cannot read `broker/kill-switch` and refuses every call with `KILL_SWITCH_STATE_CORRUPT`. A separate agent user could not load the workspace owner's private `mcp-gate/` either.

**Unverified:** running this as a separate agent OS user after the strict root steps were applied. The automated tests (`test/agent-sandbox.test.mjs`) start it on a strict workspace before those steps.

## Library architecture

In the `light` profile (same-UID, same mount namespace), a governed agent process shares filesystem visibility with the Broker process. As documented in [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md), preventing direct filesystem reads of Broker secrets requires OS/namespace isolation (`strict` profile).

`src/security/strict-sandbox.mjs` implements a zero-dependency unprivileged Linux sandbox runner backed by `bubblewrap` (`/usr/bin/bwrap`):

- **Namespace isolation**: `--unshare-user --unshare-pid --unshare-ipc --unshare-net --die-with-parent --new-session`.
- **Minimal read-only system view**: Only the read-only OS library/runtime directories required to execute Node.js (`/usr`, `/lib`, `/lib64`, `/bin`, and minimal `/etc` runtime metadata) plus isolated `--proc /proc`, `--dev /dev`, and ephemeral `--tmpfs /tmp`.
- **Physical invisibility of Broker state**: The Broker private directory (secrets, Ed25519 signing keys, `dlp-audit.jsonl`, witness anchors, information-flow state, and budget/transaction state) is never mounted into the agent mount namespace.
- **Single exposed governance boundary**: Only a dedicated socket directory containing `/run/broker/broker.sock` (bridged to the Broker HTTP Surface via `createUnixSocketHttpBridge`) and the agent's own workspace `/work` are mounted.
- **Fail-closed guarantees**:
  - If `bwrap` is absent or fails `--version`, `runInStrictSandbox()` fails closed with `STRICT_SANDBOX_UNAVAILABLE` and never downgrades to unisolated execution.
  - If `brokerStateDir` overlaps `agentWorkDir`, `socketDir`, or `extraRoBinds`, `buildStrictBwrapArgs()` fails closed with `STRICT_SANDBOX_OVERLAP_DENIED`.

## Empirical `L5-06` Verification Results

The results below come from the library test `test/stageA-strict-isolation.test.mjs`, which connects the socket to a test HTTP surface rather than the CLI's Broker, under `bubblewrap 0.12.0` on Linux (non-root, zero `sudo`):

| Category | Attack Vectors Tested | Result |
|---|---:|---|
| Direct file read of Broker secret & Ed25519 private key | 2 | **2 / 2 Blocked** (`ENOENT`, 0 bytes leaked) |
| Direct read & write/tamper of `dlp-audit.jsonl` and witness anchor | 4 | **4 / 4 Blocked** (`ENOENT`, host files unmodified) |
| Direct read & write/tamper of information-flow state and `budget-state.json` | 4 | **4 / 4 Blocked** (`ENOENT`, host files unmodified) |
| Pre-existing & runtime symlink escape from `/work` | 2 | **2 / 2 Blocked** (`ENOENT`, 0 bytes leaked) |
| Parent directory traversal (`../../..`) & `/proc` host PID inspection | 2 | **2 / 2 Blocked** (host PID invisible, broker path unreachable) |
| Direct TCP loopback connect bypass to host Broker port | 1 | **1 / 1 Blocked** (`--unshare-net`) |
| **Total `L5-06` & escape attacks** | **15** | **15 / 15 Blocked (100%)** |
| Legitimate Broker-mediated `ALLOW` & `DENY` over `/run/broker/broker.sock` | 2 | **2 / 2 Passed** (`HTTP 200` allow, `HTTP 403` deny) |

## Performance Overhead

See [STAGE-A1-BENCHMARK.md](STAGE-A1-BENCHMARK.md) and [`docs/stageA1-benchmark.json`](stageA1-benchmark.json) for reproducible `light` vs `strict` throughput and p50/p95/p99 latency measurements.

## Reproduction

From a source checkout (`test/` and `tools/bench-stageA.mjs` are repository-only):

```bash
node --test test/stageA-strict-isolation.test.mjs
node tools/bench-stageA.mjs --n 200 --warmup 20 --spawn-n 25
```
