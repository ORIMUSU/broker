# MCP Gate Argument-Level Policy Control

ORIMUSU Broker's generic MCP gate (`guard mcp wrap-config` / `guard mcp serve`) supports deterministic argument-level rules (`arg_rules`) in `mcp-gate/gate.json`.

Existing tool-level configurations (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`) remain 100% backward compatible: omitting `arg_rules` preserves the exact `0.4.0-rc1` behavior and pin digest (`policy_sha256`).

## 1. Configuration (`gate.json` and `--arg-rules`)

Add an optional top-level `arg_rules` object to `DIR/mcp-gate/gate.json`, or pass `--arg-rules FILE` to `guard mcp wrap-config`:

```bash
guard mcp wrap-config --config ./claude_desktop_config.json --dir ./ws --arg-rules ./arg-rules.json
guard pin mcp --dir ./ws
```

Whenever `arg_rules` defines rules for a server, those normalized rules are included in `policy_sha256`, so any rule change invalidates the existing pin and requires owner re-pinning. Malformed rules (unknown operators, non-finite numbers, prototype-pollution keys, invalid paths, duplicate rule IDs, unknown actions) fail closed at config load time with `MCP_ARG_POLICY_BAD`.

Example `arg_rules` entry for a single tool (`billing/refund`):

```json
{
  "billing/refund": {
    "required_keys": ["amount", "currency", "recipient"],
    "forbidden_keys": ["override_policy"],
    "allow_unknown_keys": false,
    "allowed_keys": ["amount", "currency", "recipient", "billing"],
    "default_action": "DENY",
    "grant": {
      "op_kind": "mcp.billing_refund",
      "target_kind": "mcp_arg",
      "target_path": "recipient",
      "amount_path": "amount",
      "unit": "cents",
      "metric": "amount_cents"
    },
    "rules": [
      {
        "id": "deny-sanctioned",
        "action": "DENY",
        "risk": "HIGH",
        "reason": "Blocked recipient",
        "when": {
          "recipient": { "in": ["blocked@evil.test"] }
        }
      },
      {
        "id": "auto-small",
        "action": "LOGGED",
        "risk": "normal",
        "reason": "Small USD refund within auto-approval limit",
        "when": {
          "amount": { "gt": 0, "lte": 1000 },
          "currency": { "eq": "USD" },
          "recipient": { "glob": "*@trusted.example" }
        }
      },
      {
        "id": "approve-medium",
        "action": "APPROVE",
        "risk": "HIGH",
        "reason": "Refund above auto limit requires owner approval",
        "when": {
          "amount": { "gt": 1000, "lte": 20000 },
          "currency": { "in": ["USD", "EUR"] }
        }
      }
    ]
  }
}
```

## 2. Supported Operators (Fail-Closed)

Dot-paths (e.g. `amount`, `billing.region`, max depth 8) are resolved using own-property lookups only.

- **Numeric** (`lt`, `lte`, `gt`, `gte`, `num_eq`, and `eq` with a finite numeric RHS): accept finite JavaScript numbers only (`-0` normalized to `0`). Numeric strings (`"100"`), booleans, `null`, `undefined`, objects/arrays, `NaN`, and `±Infinity` never coerce and fail closed.
- **String / Scalar / Array**: `eq`, `in`, `not_in`, `prefix`, `glob` (linear-time two-pointer wildcard matcher supporting `*` and `?`; max length 128, max 8 `*`, zero backtracking regexes), and `contains`.
- **Schema guards**: `required_keys`, `forbidden_keys`, and `allow_unknown_keys: false` (with `allowed_keys`).
- **Prototype pollution defense**: `__proto__`, `constructor`, and `prototype` keys anywhere in arguments or rule paths are rejected fail-closed with `MCP_ARG_PROTOTYPE_POLLUTION`.

## 3. Deterministic Evaluation Precedence

Tool-level `DENY` (from `classes` or pinned `decisions`) and persisted `OWNER_DENIED` records always short-circuit first. Then, for a tool configured in `arg_rules`:

1. **Structural & pollution checks**: plain object, bounded depth/nodes, no poisoned keys, no non-finite numbers — else `DENY`.
2. **Schema guards**: `forbidden_keys` -> `required_keys` -> `allow_unknown_keys: false` — any violation returns `DENY`.
3. **Explicit `DENY` rules first**: all `rules` with `action: "DENY"` evaluated in declared order; first match returns `DENY`.
4. **Ordered non-`DENY` rules**: all `rules` with `action` in `ALLOW | LOGGED | APPROVE` evaluated top-to-bottom; first match wins.
5. **No-match fallback**: `default_action` defaults to `"DENY"` (`MCP_ARG_NO_MATCH_DENIED`). Explicit `"APPROVE"` routes to owner approval; explicit `"TOOL_DEFAULT"` falls back to the pinned tool-level decision.

## 4. Shared Trust Boundary Integration

- **WYSIWYS approval cards (CLI & Web UI)**: `APPROVE` decisions embed the matched `policy` (`rule_id`, `reason`, `action`, `risk`, and optional `grant_fallback`) together with the canonical argument text inside the signed card payload. Both `guard mcp show` / `guard mcp approve` and `guard approve --web` display these fields and fail closed (HTTP 409 / digest mismatch) if arguments are tampered with.
- **Grant v2**: When `grant` binding is configured on a tool, a valid owner-signed Grant v2 (`IMMUNE-GUARD-GRANT-v2`) in `DIR/mcp-gate/grants/` within scope, uses, budget, and expiry authorizes automatic execution (`LOGGED`). Exceeded or expired grants safely fall back to `APPROVE`. A Grant v2 never overrides an explicit `DENY` or `OWNER_DENIED`.
- **Persistent `OWNER_DENIED` (`do_not_retry`)**: Denying a card via CLI (`guard mcp deny`) or Web UI (`guard approve --web`) persists a canonical target/argument denial record under `DIR/mcp-gate/denied/targets/`. Re-invoking the same tool with those arguments remains refused even after a full gate restart.
- **Tamper-evident HMAC journal**: Every decision and execution outcome is appended to `DIR/mcp-gate/hmac-journal.jsonl` using a chained HMAC-SHA256 key (`DIR/mcp-gate/journal.hmac.key`, mode `0600`). Upstream secrets and credential-like argument keys are redacted in the journal summary.

## 5. Profile Boundary (`light` vs `strict`)

- **`light` profile (default, Linux and macOS)**: The gate and upstream run as the same OS user. This provides deterministic policy enforcement, WYSIWYS approval, and tamper-evident logging, but does **not** isolate local credential files or local keys from an agent with shell access as the same OS user.
- **`strict` profile (Linux only)**: The Broker/gate runs as a separate OS user to isolate service credentials, owner keys, denial stores, and HMAC journal keys from the agent OS user. See [Security Model](SECURITY-MODEL.md) and [Limitations](LIMITATIONS.md).
