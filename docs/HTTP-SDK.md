# Local HTTP API and Thin SDKs (`http-serve`)

ORIMUSU Broker exposes an optional **loopback-only local HTTP API** (`orimusu-broker http-serve` / `guard http-serve`) together with thin, zero-dependency clients for **JavaScript / TypeScript (ESM)** and **Python 3 (stdlib only)**.

Every request through the HTTP surface passes through the **same Broker trust boundary** as the generic MCP gate ([MCP Argument Policy](MCP-ARG-POLICY.md)):

1. The owner-signed pin from `guard pin http`, which includes the executor module, checked on every proposal and execution
2. Persistent `OWNER_DENIED` / `do_not_retry` store (`DIR/mcp-gate/denied/targets/`); an unreadable denial record stops requests with HTTP 503 `MCP_DENIAL_UNREADABLE`
3. Deterministic tool-level and argument-level policy engine (`src/mcp/arg-policy.mjs`)
4. Owner-signed Grant v2 verification and persistent budget ledger (`src/mcp/gate-grant.mjs`)
5. WYSIWYS approval cards (`DIR/mcp-gate/cards/`), signed or denied via CLI (`guard mcp approve` / `guard mcp deny`) or the local Web UI (`guard approve --web`)
6. Post-execution read-back (`MATCH` / `MISMATCH` / `UNVERIFIED`) with its source
7. Tamper-evident chained HMAC-SHA256 journal (`DIR/mcp-gate/hmac-journal.jsonl`, with older sealed segments in `hmac-journal.jsonl.segments/`). An intent entry is fsynced before each execution, and a request that cannot be journaled stops with `503 MCP_HMAC_JOURNAL_FAILED`. Verify it with `guard journal gate --dir DIR`. When `broker/guard-broker.json` requires an external anchor (`guard harden --apply`), the journal head and the signed pins are anchored too; see [MCP-ARG-POLICY](MCP-ARG-POLICY.md#external-anchor-for-the-gate-journal-and-signed-pins).

---

## Security Boundary (Loopback-Only, `light` vs `strict`)

- **Loopback-only bind (`127.0.0.1`)**: The server binds strictly to IPv4 `127.0.0.1`. Any attempt to bind to `0.0.0.0`, `::`, `::1`, `localhost`, or any external address is rejected fail-closed at startup (`HTTP_NON_LOOPBACK_BIND`).
- **Load limit**: At most 64 authenticated requests are handled at once. Further ones get `503 HTTP_OVERLOADED` with `executed: false` and nothing is recorded or spent. `GET /v1/health` is not limited.
- **Circuit breaker**: After 10 executor failures in a row for one server, further executions there get `503 CIRCUIT_BREAKER_OPEN` with `executed: false` for up to 60 seconds (`Retry-After`). Nothing is charged and the idempotency key stays unused.
- **Per-start 256-bit random Bearer token**: A fresh 256-bit random token is generated on every start and verified on every `/v1/*` endpoint using `crypto.timingSafeEqual`. Missing or invalid credentials return `401`. Tokens are never written to the HMAC journal or error responses. When `--token-file` is passed, the token is written atomically with mode `0600` and omitted from stdout.
- **DNS-rebinding and browser cross-origin defense**:
  - Strict `Host` validation requires exact `127.0.0.1:<port>` (others return `403 HTTP_HOST_FORBIDDEN`).
  - Any request carrying an `Origin` header or non-`none` `Sec-Fetch-Site` header is rejected with `403 HTTP_ORIGIN_FORBIDDEN`. No permissive CORS headers are ever sent; responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Strict payload validation**: `POST` requests require `Content-Type: application/json` (`415` otherwise), enforce a strict request body byte limit (default 64 KiB, `413` on overflow), reject malformed JSON (`400`), and recursively reject prototype-pollution keys (`__proto__`, `constructor`, `prototype`) and non-finite numbers (`400 HTTP_PROTOTYPE_POLLUTION`).
- **No agent self-approval or grant issuance**: The HTTP surface is agent-facing and exposes no endpoints to approve cards, deny cards, or issue grants. Owner approvals and denials happen exclusively through the owner CLI or local Web UI.
- **Honest `light` vs `strict` profile boundary**:
  - In the default **`light`** profile (Linux and macOS, single OS user), an agent running as the same OS user with shell access can read local files (including `--token-file` and local credentials). `light` provides deterministic policy enforcement, WYSIWYS approval, and auditability, not OS-level credential isolation.
  - In the **`strict`** profile on Linux, the Broker runs as a separate OS user to isolate service credentials, owner keys, HMAC journal keys, and denial stores from the agent OS user. See [Security Model](SECURITY-MODEL.md) and [Limitations](LIMITATIONS.md).
  - `http-serve --profile light|strict` (default `light`) only sets the `profile` value reported by `GET /v1/health`. Passing `strict` does not start `http-serve` as another OS user or add isolation; run the process as the separate user yourself. Any other value is refused with `HTTP_BAD_PROFILE`.

---

## Starting the Local HTTP Server

`http-serve` reads its policy from `<DIR>/mcp-gate/gate.json`. `guard pin http` creates that file when it is missing and signs the policy together with the executor. No MCP upstream is needed. The commands below use only files shipped in the package (including the bundled `docs/recipes/lib/practice-executor.mjs`):

```bash
WS="$HOME/orimusu-http-ws"   # use a shorter private path if your $HOME is long (GUARD_DIR_TOO_LONG); never /tmp
mkdir -p "$WS"

# 1. Initialize the workspace
node bin/guard.mjs init --dir "$WS/guard-ws"

# 2. Classify payments/stripe_refund (fallback APPROVE; arg-rules allow USD <= 5000 as LOGGED) and sign the policy and the executor
node bin/guard.mjs pin http --dir "$WS/guard-ws" \
  --executor docs/recipes/lib/practice-executor.mjs \
  --class payments/stripe_refund=APPROVE \
  --arg-rules docs/recipes/lib/refund-cap-logged.json

# 3. Start the loopback-only HTTP server with the bundled practice executor
node bin/guard.mjs http-serve \
  --dir "$WS/guard-ws" \
  --host 127.0.0.1 \
  --port 0 \
  --token-file "$WS/http-token.json" \
  --executor docs/recipes/lib/practice-executor.mjs \
  --json
```

Replace `docs/recipes/lib/practice-executor.mjs` with your own executor module when integrating a real backend. An executor module exports an async `execute({ server, tool, args, card_id, grant_id })` function (and optionally an async `readback({ server, tool, args, execResult, card_id, grant_id })` function returning `{ status: 'MATCH' | 'MISMATCH' | 'UNVERIFIED', ... }`).

### Shared channel and executor credentials

- `--channel-dir DIR` shares the surface with the group of DIR. DIR must belong to the user running `http-serve` and be readable and passable by its group only (`0750` or `2750`); anything else is `HTTP_CHANNEL_BAD`. The server creates `DIR/http.sock` (0660), which forwards to its `127.0.0.1` port, and `DIR/http-token.json` (0640) with the token. From another network namespace, `guard http-relay --channel-dir DIR` listens on the same `127.0.0.1` port and forwards to that socket.
- `--credentials-dir DIR` reads each file in DIR and passes the values to `execute` and `readback` as `credentials`, keyed by file name. DIR and its files must be private to this user, and each file must be a regular file of at least 8 characters. The values are replaced with `[REDACTED]` in results.
- Pass the same two options to `guard pin http`. The pin records the channel directory and group, and the credentials directory and names. A server started with settings that differ from the pin, including a start without them while the pin has them, stops with `HTTP_LAUNCH_MISMATCH`. If the pin changes after the start, calls are refused with that code. Without either option, `http-serve` and its pin are unchanged.

### Signed policy, cards and read-back source

- Proposals and executions are refused unless the server has a current owner-signed pin (`MCP_TOOL_NOT_PINNED`, `MCP_PIN_SIGNATURE_INVALID`, `MCP_PIN_STALE`, `MCP_PIN_OUTDATED`). The pin covers `classes`, `memory` and `arg_rules` (including `grant.amount_path` and `grant.unit`) together with every other safety setting in `gate.json`: `mode`, `dlp`, `ifc`, `approval_ux`, `cumulative_budget`, `output_fence`, `runtime_monitor`, the kill switch keys, `card_ttl_s`, `call_timeout_ms`, `tenant` and `agent`, and any key added later. Without `agent`, the workspace's `guard.json` agent counts. After editing any of these, run `guard pin http` again with the same executor; it lists the safety settings it signs. The stricter of the class rule and the pinned decision applies; an `UNDECIDED` tool is refused with `HTTP_TOOL_UNDECIDED` until the owner decides it with `guard pin http --decide`. Approval cards are bound to that policy and executor.
- Once `gate.json` or the workspace's `guard-broker.json` has an `ifc` setting, the combined setting counts for the pin. A tenant that `guard-broker.json` gives this agent counts too. To pass a release, send `declass_grant_id` in the request body; see [information-flow tracking](MCP-ARG-POLICY.md#information-flow-tracking).
- The HTTP pin is `mcp-gate/http-pin.json` with its signature. `guard pin mcp` alone does not authorize HTTP. A workspace set up before this pin existed answers `MCP_TOOL_NOT_PINNED` until `guard pin http --executor MODULE` is run once.
- The HTTP pin records `follows_gate_pin`, whether HTTP also obeys the MCP gate pin (`mcp-gate/pin.json`). `guard pin http` signs `true` when `gate.json` has an MCP upstream, a gate pin is present, the earlier HTTP pin already followed it, or `--follow-gate` is given. With `true`, HTTP needs a current, valid `guard pin mcp` for the same server and tool whether or not the upstreams or the gate pin are still there, and the stricter of the two decisions applies. A `DENY` or `UNDECIDED` in the gate pin refuses the call on HTTP. HTTP cards are bound to both pins, so a changed gate pin entry makes outstanding HTTP cards stale. `guard pin http` lists the tools the gate pin limits.
- With `follows_gate_pin: false` (HTTP only), adding an MCP upstream or a gate pin later refuses HTTP calls with `HTTP_GATE_MODE_CHANGED` until `guard pin http` is run again in following mode; restart `http-serve` afterwards. To stop following the gate pin, remove the upstreams and the gate pin and run `guard pin http ... --http-only`.
- A running `http-serve` that has already seen a following HTTP pin refuses a later HTTP-only pin with `HTTP_GATE_MODE_DOWNGRADE` until it is restarted. Restart `http-serve` after `guard pin http ... --http-only`.
- This mode does not protect against a rollback of owner-signed pins. Someone who can write `mcp-gate/` can put back an earlier signed HTTP-only `http-pin.json` and its signature, and after a restart that pin is honored. The same holds for any earlier signed pin. If the HTTP pin, the upstreams and the gate pin are all removed before the owner runs `guard pin http` again, the command treats the workspace as a new HTTP-only one. `guard pin http` prints the mode it signs; check it, and use `--follow-gate` when HTTP must follow the gate pin.
- An earlier HTTP pin without `follows_gate_pin` is refused with `MCP_PIN_STALE`. Re-sign it with `guard pin http`. Its decisions are kept. When no upstream or gate pin is present, choose `--follow-gate` or `--http-only`.
- `guard pin http` records the SHA-256 of the executor module file without running it. `http-serve` evaluates the executor module only after a current, signed HTTP pin names its digest, and loads exactly those bytes. A server started without such a pin waits to load it until one is signed. A different executor answers `HTTP_EXECUTOR_MISMATCH`, and a module file that changes while the server runs answers `HTTP_EXECUTOR_CHANGED`. To pin a server without an executor, pass `--no-executor`. Pinning a different executor leaves tools `UNDECIDED` until they are decided with `--decide` or `--accept-changed`.
- `--class SERVER/TOOL=LEVEL` (repeatable) and `--arg-rules FILE` update `gate.json` before signing. Without `--tools`, every explicitly named tool in `classes` and `arg_rules` is pinned; use `--tools FILE` to name tools matched only by a wildcard class (the executor must then export `tools`).
- An approval card can be executed only on the entry that issued it. HTTP cards carry `issued_by: "http"`; a card issued by the MCP gate answers `404 CARD_NOT_FOUND` here. A card is refused with `MCP_PIN_STALE` when the pinned tool or policy changed after it was issued.
- Every `readback` carries `source`: `readback_hook` (the separate read-back function), `executor` (a claim returned by `execute` itself) or `none`. A configured read-back function is always the one used. The same executor module may supply both, so `readback_hook` is only as independent as that module.

### Differences from the MCP gate

- **Memory writes:** the gate's `memory` settings in `gate.json` apply on HTTP too, and may name an HTTP-only server listed in `classes`. Writes are refused on the same scan (`MCP_MEMORY_*`) and recorded in the same ledger before the executor runs. Memory reads return `result: { memory_notice, data }`. The scan only knows the secrets given to the HTTP surface, not credentials held by an executor.
- **Tool definitions:** HTTP does not start an MCP upstream and does not watch one for drift. Changes to the executor file are caught by its digest. To pin definitions, pass `--tools FILE` with `{"server/tool": {description, inputSchema, ...}}` and export the same `tools` object (or a function returning it) from the executor. An executor without that export is refused with `HTTP_TOOLS_NOT_DECLARED`, and any difference with `HTTP_TOOL_DEF_DRIFT`.
- **Executor dependencies:** the digest covers the named module file only. Modules it imports, environment variables and the backend it calls are not pinned. Bundle the executor into one file if you need the imported code covered.
- An embedding process passes `executorModule` (a path) to `createHttpSurfaceServer`; function executors are refused with `HTTP_EXECUTOR_MODULE_REQUIRED`.

### Idempotency keys

Pass `idempotency_key` with a proposal (`proposeAction({ ..., idempotencyKey })` in JavaScript, `propose_action(..., idempotency_key=...)` in Python; both `runGuardedAction` / `run_guarded_action` take it too). The key is used at most once per workspace, including when an approval card is executed later. A reuse answers `409 IDEMPOTENCY_KEY_USED` or `409 IDEMPOTENCY_KEY_CONFLICT`; an unusable store answers `503`. **Without `idempotency_key`, a repeated proposal can be executed again.** Details are in [MCP Argument Policy](MCP-ARG-POLICY.md#idempotency-keys).

---

## HTTP API Reference (`/v1/*`)

All endpoints require `Authorization: Bearer <256-bit-token>` and exact `Host: 127.0.0.1:<port>`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/v1/health` | Authenticated health and surface metadata (never returns the token). |
| `POST` | `/v1/actions/propose` | Evaluate `{ server, tool, args, idempotency_key? }` against persistent denies, policy rules, and Grant v2. Returns `200` (`executed` + `readback`), `202` (`pending_approval` + `card_id` + `card_sha256` + WYSIWYS `preview`), or `403` (`denied` + `reason_code` + `do_not_retry: true`). An `arg_rules` refusal carries the same code as the MCP gate in `code` and `reason_code`, such as `MCP_ARG_RULE_DENIED`, and the rule's reason text in `reason`. |
| `GET` | `/v1/approvals/:cardId` | Check approval card state (`pending`, `approved`, `denied`, `used`, `expired`). Supports bounded long-poll `?wait_ms=0..30000`. |
| `POST` | `/v1/approvals/:cardId/execute` | Execute an owner-signed approval card once, with fail-closed SSH signature, single-use spend, and optional `expected_args_sha256` WYSIWYS assertion. Returns `200` (`executed` + `readback`), `403` (`OWNER_DENIED`), or `409` on state/digest/signature mismatch. |
| `GET` | `/v1/grants` | Read-only inspection of verified Grant v2 statements and remaining budget/uses. |
| `GET` | `/v1/denies` | Read-only inspection of persisted `OWNER_DENIED` targets. |

---

## Thin Zero-Dependency SDK Clients

> **Connecting to `--port 0` / `--token-file`:** Starting `http-serve` with `--port 0` prints the bound ephemeral loopback port (`port` / `url`) in its startup JSON, and `--token-file` writes the generated 256-bit Bearer token (`token`). Pass that actual port and token (for example via `BROKER_HTTP_TOKEN`) into the examples below; `43123` is an illustrative port.

### TypeScript / JavaScript (ESM) — `sdk/js/index.mjs` (`sdk/js/index.d.ts`)

Uses Node built-in `node:http` only (zero external dependencies).

```js
import { OrimusuBrokerClient, BrokerDeniedError } from './sdk/js/index.mjs';

const client = new OrimusuBrokerClient({
  baseUrl: 'http://127.0.0.1:43123',
  token: process.env.BROKER_HTTP_TOKEN,
});

const outcome = await client.runGuardedAction({
  server: 'payments',
  tool: 'stripe_refund',
  args: { customer_id: 'cust_ok_1', amount: 300, currency: 'USD' },
  waitForApproval: true,
  timeoutMs: 30000,
});
console.log(outcome.decision, outcome.readback.status);
```

### Python 3 (stdlib only) — `sdk/python/orimusu_broker.py`

Uses Python standard library (`urllib.request`, `json`, `time`) only (zero third-party packages).

```python
from sdk.python.orimusu_broker import OrimusuBrokerClient, BrokerDeniedError

client = OrimusuBrokerClient("http://127.0.0.1:43123", token)
outcome = client.run_guarded_action(
    "payments",
    "stripe_refund",
    {"customer_id": "cust_ok_1", "amount": 300, "currency": "USD"},
    wait_for_approval=True,
    timeout_s=30.0,
)
print(outcome["decision"], outcome["readback"]["status"])
```

Both SDKs expose typed exceptions (`BrokerAuthError`, `BrokerDeniedError` with `doNotRetry` / `do_not_retry`, `BrokerApprovalPendingError`, `BrokerConflictError`) and refuse non-loopback `baseUrl` values client-side.
