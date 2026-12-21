> **Note:** This document summarizes the earlier Generic Actuator v1 milestone. For the current external operation contract (Manifest v2, Grant v2, Preconditions, Evidence Tiers E0–E3, Hybrid Preview Binding, 4 representative archetypes, and the independent Conformance Kit), see **[Common Spec v2](COMMON-SPEC-V2.md)** and **[Add-Operation Guide](ADD-OPERATION-GUIDE.md)**.

# ORIMUSU Broker Generic v1 — Technical Summary (Historical Milestone)

- Scope: ORIMUSU Broker Generic Actuator v1 (add new external operations with **0 bytes** modified under `src/`)
- Detailed guide: [`docs/ADD-OPERATION-GUIDE.md`](ADD-OPERATION-GUIDE.md)
- Reference examples:
  - Offline generic demo: [`examples/ops/generic-demo/`](../examples/ops/generic-demo/)
  - Stripe Test Mode refund adapter: [`examples/ops/stripe-test-refund/`](../examples/ops/stripe-test-refund/)

---

## 1. Problem Solved

Previously, adding a new operation required editing multiple files across the Broker and MCP shell. With Generic v1, you can register a new operation on both the direct Broker path and the MCP path (`guard-mcp` + `guard-approve-mcp`) with **0 bytes modified under `src/`**, using only an external ESM adapter module and an owner-owned static manifest (`actuators.json`, mode `0600`).

---

## 2. Minimal Contract (3 Functions + Static Manifest)

An external adapter exports metadata plus three functions (see [`docs/ADD-OPERATION-GUIDE.md`](ADD-OPERATION-GUIDE.md) for details):

| Contract | Export | Role |
|---|---|---|
| **Normalize** | `meta` + `resolveTarget(args)` | Normalizes arguments, target, reconciliation lookup key, and delegation facts (`numeric_caps` / `enum_allow`, etc.) into deterministic data bound by signatures, approval cards, and the journal |
| **Execute** | `execute(ctx)` | Runs the external operation on the Broker side only after approval, delegation, and rate-limit checks pass (idempotency keys and credentials stay isolated on the Broker) |
| **Reconcile** | `verify(ctx)` | Reads back remote state and returns `MATCH` / `MISMATCH` / `NOT_FOUND` / `UNREACHABLE` for safe recovery or fail-closed stop (`UNKNOWN`) after lost responses or Broker restarts |

Registration requires only pointing `guard-broker.json` and `guard-mcp.json` at the static manifest (`{ "v": 1, "operations": { "<op>": "./adapter.mjs" } }`). Startup checks ownership, `0600` permissions, symlinks, operation naming rules, and MCP tool-name collisions fail-closed.

---

## 3. Verified Facts

### 3.1 Core Implementation & Independent Reproduction (Offline)
- Both direct Broker and MCP paths (`pre` / `card` approval delegations, `lost_after_commit` / `lost_before_commit`, `REREQUEST_BLOCKED` with signed owner clear, `UNREACHABLE` safe stop, and HMAC-chained journal verification) pass across existing regressions (`core` / `mcp` / `m8-approval-receiver`) and dedicated tests.
- References to external sample operation names (`mock.refund` / `demo.ticket` / `stripetest.refund`) inside `src/`: **0**.

### 3.2 Real Service Verification: Stripe Test Mode REST API (2026-12-18 20:09 JST)
The external adapter `stripetest.refund` ([`examples/ops/stripe-test-refund/`](../examples/ops/stripe-test-refund/)) was connected to the real Stripe Test Mode REST API (`https://api.stripe.com/v1/refunds`) with **0 bytes edited under `src/`**, confirming:

| Item | Verified Result (2026-12-18 20:09 JST) |
|---|---|
| Target PaymentIntent | `pi_3UnyyjPkDahDXKIi1d27SdZG` |
| Created Refund ID | `re_3UnyyjPkDahDXKIi1YK3y1lX` |
| Refund Amount | `100 JPY` |
| Execution Flow | `CARD_PENDING` → owner SSH-signed approval → `DELIVERED` (HTTP 200) |
| Read-Back Reconciliation | Initial verify, re-verify, and post-Broker-restart re-verify: all **`MATCH`** |
| HMAC-Chained Journal | `chain_ok: true` / `anchor_ok: true` |
| Core Isolation & Key Hygiene | **0 bytes** edited in `src/`, **0 bytes** of key leakage in agent responses, journal, or logs. Primary evidence confirmed the temporary local key file `stripe-test.key` was removed with `shred -u` immediately after the run; the Stripe test key was revoked separately by the operator. No real keys exist in the repository or evidence. |

---

## 4. One-Command Offline Reproduction

No external network or API keys required — both run locally immediately after cloning:

```bash
# 1. Generic operation demo (demo.ticket: registration, delegation, approval, verify, tamper detection, lost response + restart, HMAC journal — 47/47 PASS)
node examples/ops/generic-demo/run-demo.mjs

# 2. Stripe Test Mode refund adapter integration tests (Broker direct + MCP + test-mode safety guardrails + key redaction against local mock Stripe — 4/4 suites PASS)
node --test examples/ops/stripe-test-refund/test-stripe-refund-adapter.mjs
```

---

## 5. Known Constraints & Intentional Non-Goals

- **`git.push` / `git.push_commits` remain built-in:** they enforce git bundle transfer, signature verification, and ref-pattern constraints with dedicated security boundaries rather than forcing them through the generic adapter path.
- **Operation naming rule (`OP_RE`):** operation names follow `<domain>.<action>` without underscores (`_`) in the domain prefix before the dot (e.g. `stripetest.refund`).
- **Avoiding built-in `payment.refund` special bind shape:** external refund adapters use a distinct domain name (such as `stripetest.refund`) and distinct argument keys so they do not trigger the built-in `payment.refund` special-case bind check.
- **Stripe reconciliation fail-closed boundary:** HTTP `429` / `5xx`, timeouts, network disconnects, incomplete pagination (`has_more: true` without a match), and delayed settlement (`status: "pending"`) stop safely as `UNKNOWN` (`UNREACHABLE`) and never guess `NOT_FOUND`.
