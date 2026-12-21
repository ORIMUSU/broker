# Stripe Test Mode Refund External Adapter (`stripetest.refund`)

- Operation: `stripetest.refund` (MCP tool name: `stripe_test_refund`)
- Location: `examples/ops/stripe-test-refund/` (**0 bytes** edited in Guard Core `src/`)
- Guide: [`docs/ADD-OPERATION-GUIDE.md`](../../../docs/ADD-OPERATION-GUIDE.md)
- Live Test Mode runsheet: [`LIVE-TEST-MODE-RUNSHEET.md`](LIVE-TEST-MODE-RUNSHEET.md)
- Offline integration test (1 command, no external network, no real keys):
  ```bash
  node --test examples/ops/stripe-test-refund/test-stripe-refund-adapter.mjs
  ```

---

## 1. Purpose & Scope

This adapter demonstrates ORIMUSU Broker's external operation contract against a real-world service API — **Stripe Test Mode Refunds (`/v1/refunds`)** — with **0 bytes modified under `src/`**.

It combines:
1. Strict conformance to the Stripe REST API (`application/x-www-form-urlencoded`, `Idempotency-Key`, `metadata[immune_attempt_id]`, `GET /v1/refunds/{id}` / `GET /v1/refunds?payment_intent=...`).
2. Fail-closed Test Mode guardrails that structurally block live keys, non-loopback custom endpoints, redirects, and key leakage.
3. Fail-closed reconciliation boundaries that return `UNKNOWN` (`UNREACHABLE`) rather than guessing `NOT_FOUND` on timeouts, 429/5xx errors, pending settlement, or incomplete pagination.
4. Full support across both direct Broker and MCP (`bin/guard-mcp.mjs`) paths: delegation, owner approval, read-back verification, restart recovery, and HMAC-chained journal auditing.

---

## 2. Avoiding Built-In `payment.refund` Collision & Operation Metadata

### 2.1 Why `stripetest.refund` Uses Distinct Identifiers

Guard Core's `src/actuate-approval.mjs` contains a special-case bind check for the built-in `payment.refund` operation:
```js
export const isRefundBind = (bind) =>
  !!bind && typeof bind === 'object' && !Array.isArray(bind) &&
  Object.hasOwn(bind, 'payment_intent') &&
  Object.hasOwn(bind, 'amount') &&
  Object.hasOwn(bind, 'currency');
```
If an external adapter's `bind` object contains all three keys `payment_intent`, `amount`, and `currency`, it triggers the built-in `stripe:` prefix check and conflicts with the external adapter's `target_ns`. Additionally, `src/mcp/prod-host.mjs` enforces `OP_RE = /^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*)+$/`, which forbids underscores before the dot.

### 2.2 Identifiers, Arguments, and `bind` Shape

| Field | Value / Shape | Rationale |
|---|---|---|
| `op_kind` | `stripetest.refund` | Distinct from `payment.refund` and valid under both `manifest.mjs` and `prod-host.mjs` |
| `meta.tool` | `stripe_test_refund` | Distinct from built-in `payment_refund` |
| `target_kind` | `stripe_test_pi` | Distinct from built-in `payment_intent` |
| `target_ns` | `["stripe-test:"]` | Distinct from built-in `stripe:` |
| `target_from` | `{ arg: "pi_id", prefix: "stripe-test:" }` | `target_id = "stripe-test:" + pi_id`; scoped via delegation `id_pattern: "stripe-test:pi_*"` |
| `args` | `["pi_id", "refund_minor", "currency_code", "reason"]` | `pi_id`: `^pi_[A-Za-z0-9_]{1,64}$`, `refund_minor`: positive safe integer, `currency_code`: 3-letter ISO currency (lowercased), `reason`: `""` / `"duplicate"` / `"fraudulent"` / `"requested_by_customer"` |
| `facts` | `{ refund_minor, currency_code }` | Enforces amount caps (e.g. `refund_minor <= 5000`) and currency allowlists in delegation `conditions` |
| `bind` | `{ pi_id, refund_minor, currency_code, reason_sha256, api_origin }` | Omits `payment_intent` / `amount` / `currency` so `isRefundBind(bind) === false` |
| `expected_claims` | `{ pi_id, refund_minor, currency_code, refund_status: "succeeded", attempt_id }` | All 5 fields are HMAC-checked on read-back; any tampering or attempt swap yields `MISMATCH` |
| `reconcile` | `{ lookup: "attempt_key" }` | `lookup_key = req.request_id` (`attempt_id`) allows reconciliation even when `record_ref` was lost |

---

## 3. Fail-Closed Test Mode Guardrails

Every guardrail check runs at the entry of **`resolveTarget`, `execute`, and `verify` before any HTTP call** (defense in depth + TOCTOU protection).

### 3.1 API Key Allowlist
- Allowed pattern: `/^(sk|rk)_test_[A-Za-z0-9_]{8,}$/` only.
- Refused immediately (0 HTTP calls):
  - `sk_live_*` / `rk_live_*` → `STRIPE_LIVE_KEY_FORBIDDEN`
  - Empty / unset → `STRIPE_KEY_MISSING`
  - Whitespace, short keys, `pk_test_*`, etc. → `STRIPE_KEY_INVALID`

### 3.2 Endpoint Pinning & Loopback-Only Override
- Default: pinned to `https://api.stripe.com` when `api_base` is omitted.
- Local test override (`ctx.config.api_base` or `STRIPE_TEST_REFUND_API_BASE`):
  - Must parse as a valid `URL` with empty `username`, `password`, `search`, `hash`, and `pathname === "/"`.
  - Any origin other than `https://api.stripe.com` is permitted only if `protocol` is `http:` or `https:` and `hostname` is strictly `127.0.0.1`, `::1`, `[::1]`, or `localhost`.
  - Any non-loopback origin (e.g. `https://evil.example.com`, `http://8.8.8.8`, `http://127.0.0.1.evil.com`, `https://api.stripe.com@evil.com`, `http://api.stripe.com`) is refused with `STRIPE_API_BASE_FORBIDDEN` (0 HTTP calls).
  - `fetch` sets `redirect: "error"` so credentials are never forwarded across redirects.

### 3.3 Broker-Only Key Holding & Zero Leakage
- Keys are loaded strictly from **Broker-side configuration**:
  1. `ctx.config.key_file` (recommended): absolute path, non-symlink regular file owned by current UID, mode `0600` or `0400`, opened with `O_NOFOLLOW` + `fstat` verification.
  2. `ctx.config.key_env` (default `STRIPE_TEST_REFUND_API_KEY`): Broker process environment only.
- Keys are never placed in MCP arguments, `plan`, `target_id`, `delegations.json`, or `guard-mcp.json` (`guard-mcp` only loads `meta` and never accesses credentials).

---

## 4. Stripe REST API Execution & Read-Back Reconciliation

### 4.1 Execution (`execute`)
- Request: `POST /v1/refunds`
  - Headers: `Authorization: Bearer <test_key>`, `Content-Type: application/x-www-form-urlencoded`, `Idempotency-Key: <attempt_id>`, `Accept: application/json`
  - Body: `payment_intent=<pi_id>`, `amount=<refund_minor>`, `metadata[immune_attempt_id]=<attempt_id>`, optional `reason=<reason>`
- Response handling:
  - HTTP 200 with `id` matching `^re_[A-Za-z0-9_]{1,64}$` and `status === "succeeded"` → `outcome: "DELIVERED"`, `record_ref: obj.id`, claims returned.
  - HTTP 200 with `status === "pending"` → `outcome: "UNKNOWN"`, `record_ref: obj.id`, `code: "STRIPE_REFUND_PENDING"` (never marked `DELIVERED` prematurely).
  - HTTP 429 / 5xx / timeout / network error / invalid JSON / other non-`succeeded` status → `outcome: "UNKNOWN"` (never guessed as `NOT_SENT`).
  - HTTP 4xx (excluding 429: 400/401/402/403/404, etc.) → `outcome: "NOT_SENT"`.

### 4.2 Read-Back Reconciliation (`verify` / `reconcile`)
1. **When `record_ref` is known:** `GET /v1/refunds/{record_ref}`
   - HTTP 200 and `id === record_ref` → `observeRefund(obj)`.
   - HTTP 404 → falls back to list lookup (step 2) if `pi_id` can be derived from `target_id`; otherwise `UNREACHABLE`.
   - HTTP 429 / 5xx / other 4xx / timeout / network error → `UNREACHABLE`.
2. **When `record_ref` is missing (lost response, timeout, or post-Broker-restart):** `GET /v1/refunds?payment_intent=<pi_id>&limit=100`
   - Searches `data` for `item.metadata.immune_attempt_id === attempt_id`.
   - If found → `observeRefund(hit)`.
   - If not found and `has_more === false` → full list checked, returns `{ reachable: true, found: false, lookup_complete: true, observed: {} }` (`NOT_FOUND` → safe to resolve as `not_executed`).
   - If not found and `has_more === true` → paginates via `starting_after` up to `max_list_pages` (default 5). If still not found at page limit or without a valid cursor, returns **`{ reachable: false, found: false, observed: {} }` (`UNREACHABLE`)** — never `NOT_FOUND`.

---

## 5. State Transition & Fail-Closed Boundary Table

| Event / Stripe Response | `execute` Outcome | `verify` Result | Guard Core Verdict | Resolution (`resolved`) |
|---|---|---|---|---|
| Normal refund (200, `succeeded`, all 5 claims match) | `DELIVERED` | `reachable:true, found:true` | `MATCH` | Completed (`delivered` if recovering from `UNKNOWN`) |
| Amount / currency / `payment_intent` / `immune_attempt_id` mismatch, or `status` is `failed`/`canceled`/`requires_action` | `DELIVERED` or `UNKNOWN` | `reachable:true, found:true` (mismatched values) | `MISMATCH` | `null` (held for human review — safe stop) |
| Delayed settlement (`status: "pending"`) | `UNKNOWN` (`STRIPE_REFUND_PENDING`) | `reachable:false, found:false` | `UNREACHABLE` | `null` (safe stop; transitions to `MATCH` once settled) |
| HTTP 429 / 5xx / timeout / network error / invalid JSON | `UNKNOWN` | `reachable:false, found:false` | `UNREACHABLE` | `null` (never returns `NOT_FOUND`) |
| Incomplete pagination (`has_more: true` without match) | — | `reachable:false, found:false` | `UNREACHABLE` | `null` (never returns `NOT_FOUND`) |
| Lost response after commit (`lost_after_commit`) → Broker restart → reconcile | `UNKNOWN` | Found via list lookup (`succeeded`) | `MATCH` | `delivered` (`by: "verify"`, 0 duplicate refunds) |
| Lost response before commit (`lost_before_commit`) → reconcile | `UNKNOWN` | `reachable:true, found:false, lookup_complete:true` | `NOT_FOUND` | `not_executed` (`by: "verify"`) |
| Guardrail violation (`sk_live_`/`rk_live_`, non-loopback URL, `0644` key file) | `NOT_SENT` (refused in `resolveTarget`) | `reachable:false, found:false` | Refused pre-execution | 0 HTTP calls |
