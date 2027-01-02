# Built-in Argument-Policy Presets (`0.8.0-rc1`)

ORIMUSU Broker ships three ready-to-use argument-policy presets under `presets/` so you can enforce deterministic boundaries on real agent workflows in under 5 minutes.

Every preset is validated fail-closed by `checkArgRules` (`src/mcp/arg-policy.mjs`) and runs on the shared Broker trust boundary: deterministic argument rules, scoped Grant v2 delegation, owner SSH-key approval cards (CLI or local Web UI), persistent `OWNER_DENIED` (`do_not_retry`), independent read-back verification, and tamper-evident HMAC journaling.

## Quick overview

| Preset | File | Auto-runs (`LOGGED` / Grant v2) | Requires SSH-signed approval (`APPROVE`) | Deterministically blocked (`DENY`) |
|---|---|---|---|---|
| **GitHub PR Guard** | [`presets/github-pr-guard.json`](../presets/github-pr-guard.json) | Feature-branch PR creation (`github/create_pr`) and `refs/heads/feature/*` push | Push to `main`/`master` (`HIGH`), non-default branch deletion (`HIGH`) | Force push (`force` key), PR from `main`/`master`, deleting `main`/`master`, unknown keys |
| **Outbound Allowlist** | [`presets/outbound-allowlist.json`](../presets/outbound-allowlist.json) | Emails to `*@example.com`, messages to `#eng-alerts`, `#ci-status`, `#release-notes` | Partner emails (`*@partner.example.org`, `HIGH`), `#general` / `#announcements` (`HIGH`) | Any unallowlisted external domain or channel, hidden `cc`/`bcc` keys, unknown keys |
| **Refund Cap** | [`presets/refund-cap.json`](../presets/refund-cap.json) | USD refunds `<= 5000` cents ($50.00) covered by a valid owner-signed Grant v2 | USD refunds `<= 5000` cents without a grant (normal) or `> 5000` cents (`HIGH`) | Zero/negative/non-finite amounts, non-USD currencies, unknown keys |

## 5-minute quickstart

### 1. List and copy a preset

```bash
node bin/guard.mjs presets list
node bin/guard.mjs presets init refund-cap --out ./refund-cap.json
```

The copied file is written with mode `0600` and validated against the strict argument-policy schema before writing. Edit the allowlisted domains, channel names, or refund cap to match your own environment.

### 2. Attach it to your MCP gate or local HTTP API

**Option A — Wrap an existing stdio MCP client config:**

```bash
node bin/guard.mjs init --dir ~/guard-ws
node bin/guard.mjs mcp wrap-config --config <client-mcp.json> --dir ~/guard-ws --arg-rules ./refund-cap.json
node bin/guard.mjs pin mcp --dir ~/guard-ws
node bin/guard.mjs approve --web --dir ~/guard-ws
```

**Option B — Use the local HTTP API and zero-dependency JS/TS or Python SDK:**

Copy the preset JSON into the `"arg_rules"` field of `~/guard-ws/mcp-gate/gate.json` (and ensure the corresponding server/tool entries appear in `"classes"`), sign the policy, then start the loopback HTTP server:

```bash
node bin/guard.mjs pin mcp --dir ~/guard-ws   # only when gate.json has an MCP upstream
node bin/guard.mjs pin http --dir ~/guard-ws --executor ./my-executor.mjs
node bin/guard.mjs http-serve --dir ~/guard-ws --executor ./my-executor.mjs
```

See [docs/MCP-ARG-POLICY.md](MCP-ARG-POLICY.md) for the full rule schema and [docs/HTTP-SDK.md](HTTP-SDK.md) for JS/TS and Python SDK usage.

## Preset details

### 1. `github-pr-guard`

- **`github/create_pr`**: Auto-logged (`LOGGED`) when `head` is a non-protected branch. Refuses PRs whose `head` is `main`/`master`.
- **`github/push`**: Auto-logged for `refs/heads/feature/*`. Pushing to `main`/`master` requires high-risk SSH-signed owner approval (`APPROVE`, `risk: "HIGH"`). The `force` key is forbidden (`DENY`).
- **`github/delete_branch`**: Deleting `main`/`master` is always `DENY`. Deleting any other branch requires high-risk SSH-signed owner approval (`APPROVE`, `risk: "HIGH"`).

### 2. `outbound-allowlist`

- **`outbound/send_email`**: Auto-logged for `*@example.com`. Partner recipients (`*@partner.example.org`) require high-risk SSH-signed approval. `cc` and `bcc` are forbidden keys to prevent hidden exfiltration recipients. Every other recipient hits fail-closed `default_action: "DENY"`.
- **`outbound/post_message`**: Auto-logged for `#eng-alerts`, `#ci-status`, and `#release-notes`. `#general` and `#announcements` require high-risk SSH-signed approval. Every other channel hits fail-closed `default_action: "DENY"`.

### 3. `refund-cap`

- **`payments/stripe_refund`**:
  - Non-positive amounts (`amount <= 0`), non-finite numbers, and currencies outside `["USD"]` are deterministically `DENY`.
  - Amounts `1..5000` cents ($0.01–$50.00) in `USD` are bound to a Grant v2 (`op_kind: "payment.refund"`, `target_kind: "customer"`, `metric: "usd_cents"`). When an owner-signed Grant v2 covers the customer, per-op cap, total budget, use count, and TTL, the Broker executes automatically (`GRANT`). When no grant matches or the grant budget is exhausted, it falls back safely to owner approval (`APPROVE`).
  - Amounts `> 5000` cents always require high-risk SSH-signed owner approval (`APPROVE`, `risk: "HIGH"`).

## Verification and profile boundary

- All three presets are verified end to end by `node tools/run-tests.mjs --suite presets` (repository-only) against the real argument policy engine, real Grant v2 verification, real `ssh-keygen -Y sign` owner approval, persistent `OWNER_DENIED` across server restart, read-back `MATCH`, and HMAC journal chain verification.
- **`light` vs `strict` boundary**: In the default `light` profile (one OS user on Linux or macOS), policy evaluation, SSH-signed approval cards, and HMAC journaling are enforced, but credentials are **not** isolated from an agent that has shell access as the same OS user. In the `strict` profile on Linux, the Broker runs as a separate OS user to isolate service credentials from the agent. See [docs/LIMITATIONS.md](LIMITATIONS.md).
