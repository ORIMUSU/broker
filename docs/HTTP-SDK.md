# Local HTTP API and Thin SDKs (`http-serve`)

ORIMUSU Broker exposes an optional **loopback-only local HTTP API** (`orimusu-broker http-serve` / `guard http-serve`) together with thin, zero-dependency clients for **JavaScript / TypeScript (ESM)** and **Python 3 (stdlib only)**.

Every request through the HTTP surface passes through the **same Broker trust boundary** as the generic MCP gate ([MCP Argument Policy](MCP-ARG-POLICY.md)):

1. Persistent `OWNER_DENIED` / `do_not_retry` store (`DIR/mcp-gate/denied/targets/`)
2. Deterministic tool-level and argument-level policy engine (`src/mcp/arg-policy.mjs`)
3. Owner-signed Grant v2 verification and persistent budget ledger (`src/mcp/gate-grant.mjs`)
4. WYSIWYS approval cards (`DIR/mcp-gate/cards/`), signed or denied via CLI (`guard mcp approve` / `guard mcp deny`) or the local Web UI (`guard approve --web`)
5. Post-execution read-back verification (`MATCH` / `MISMATCH` / `UNVERIFIED`)
6. Tamper-evident chained HMAC-SHA256 journal (`DIR/mcp-gate/hmac-journal.jsonl`)

---

## Security Boundary (Loopback-Only, `light` vs `strict`)

- **Loopback-only bind (`127.0.0.1`)**: The server binds strictly to IPv4 `127.0.0.1`. Any attempt to bind to `0.0.0.0`, `::`, `::1`, `localhost`, or any external address is rejected fail-closed at startup (`HTTP_NON_LOOPBACK_BIND`).
- **Per-start 256-bit random Bearer token**: A fresh 256-bit random token is generated on every start and verified on every `/v1/*` endpoint using `crypto.timingSafeEqual`. Missing or invalid credentials return `401`. Tokens are never written to the HMAC journal or error responses. When `--token-file` is passed, the token is written atomically with mode `0600` and omitted from stdout.
- **DNS-rebinding and browser cross-origin defense**:
  - Strict `Host` validation requires exact `127.0.0.1:<port>` (others return `403 HTTP_HOST_FORBIDDEN`).
  - Any request carrying an `Origin` header or non-`none` `Sec-Fetch-Site` header is rejected with `403 HTTP_ORIGIN_FORBIDDEN`. No permissive CORS headers are ever sent; responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Strict payload validation**: `POST` requests require `Content-Type: application/json` (`415` otherwise), enforce a strict request body byte limit (default 64 KiB, `413` on overflow), reject malformed JSON (`400`), and recursively reject prototype-pollution keys (`__proto__`, `constructor`, `prototype`) and non-finite numbers (`400 HTTP_PROTOTYPE_POLLUTION`).
- **No agent self-approval or grant issuance**: The HTTP surface is agent-facing and exposes no endpoints to approve cards, deny cards, or issue grants. Owner approvals and denials happen exclusively through the owner CLI or local Web UI.
- **Honest `light` vs `strict` profile boundary**:
  - In the default **`light`** profile (Linux and macOS, single OS user), an agent running as the same OS user with shell access can read local files (including `--token-file` and local credentials). `light` provides deterministic policy enforcement, WYSIWYS approval, and auditability, not OS-level credential isolation.
  - In the **`strict`** profile on Linux, the Broker runs as a separate OS user to isolate service credentials, owner keys, HMAC journal keys, and denial stores from the agent OS user. See [Security Model](SECURITY-MODEL.md) and [Limitations](LIMITATIONS.md).

---

## Starting the Local HTTP Server

`http-serve` reads the MCP gate policy at `<DIR>/mcp-gate/gate.json`, so initialize a workspace and run `mcp wrap-config` first. The commands below use only files shipped in the package (including the bundled `docs/recipes/lib/practice-executor.mjs`):

```bash
WS="$HOME/orimusu-http-ws"   # use a shorter private path if your $HOME is long (GUARD_DIR_TOO_LONG); never /tmp
mkdir -p "$WS"

# 1. Initialize the workspace
node bin/guard.mjs init --dir "$WS/guard-ws"

# 2. Generate mcp-gate/gate.json from the bundled practice upstream config and refund-cap rules
cp docs/recipes/lib/practice-upstream-client.json "$WS/upstream.json"
node -e "const fs=require('fs');const p=process.argv[1];fs.writeFileSync(p,fs.readFileSync(p,'utf8').split('<PATH_TO_ORIMUSU_BROKER>').join(process.cwd()))" "$WS/upstream.json"
node bin/guard.mjs mcp wrap-config --config "$WS/upstream.json" --dir "$WS/guard-ws" --arg-rules docs/recipes/lib/refund-cap-logged.json

# 3. Classify payments/stripe_refund in gate.json (fallback APPROVE; arg-rules allow USD <= 5000 as LOGGED)
node -e "const fs=require('fs');const p=process.argv[1];const g=JSON.parse(fs.readFileSync(p,'utf8'));g.classes={...(g.classes||{}),'payments/stripe_refund':'APPROVE'};fs.writeFileSync(p,JSON.stringify(g,null,2)+'\n')" "$WS/guard-ws/mcp-gate/gate.json"

# 4. Start the loopback-only HTTP server with the bundled practice executor
node bin/guard.mjs http-serve \
  --dir "$WS/guard-ws" \
  --host 127.0.0.1 \
  --port 0 \
  --token-file "$WS/http-token.json" \
  --executor docs/recipes/lib/practice-executor.mjs \
  --json
```

Replace `docs/recipes/lib/practice-executor.mjs` with your own executor module when integrating a real backend. An executor module exports an async `execute({ server, tool, args, card_id, grant_id })` function (and optionally an async `readback({ server, tool, args, execResult, card_id, grant_id })` function returning `{ status: 'MATCH' | 'MISMATCH' | 'UNVERIFIED', ... }`).

---

## HTTP API Reference (`/v1/*`)

All endpoints require `Authorization: Bearer <256-bit-token>` and exact `Host: 127.0.0.1:<port>`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/v1/health` | Authenticated health and surface metadata (never returns the token). |
| `POST` | `/v1/actions/propose` | Evaluate `{ server, tool, args }` against persistent denies, policy rules, and Grant v2. Returns `200` (`executed` + `readback`), `202` (`pending_approval` + `card_id` + `card_sha256` + WYSIWYS `preview`), or `403` (`denied` + `reason_code` + `do_not_retry: true`). |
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
