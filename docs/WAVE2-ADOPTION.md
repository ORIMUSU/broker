# ORIMUSU Broker Wave 2 — Adoption, DLP, Approval UX & Framework Integration

Wave 2 builds on the Wave 1 safety core ([Wave 1 Safety Guide](./WAVE1-SAFETY.md)) so a first-time developer can go from Shadow observation to Enforce mode, outbound DLP protection, and low-fatigue human approvals in under 5 minutes — with zero external npm dependencies.

## 1. W2-1: Shadow / Dry-run -> Policy Draft -> CI Replay -> Safe Enforce

### Workflow

1. **Observe in Shadow Mode**: Set `"mode": "shadow"` in `gate.json`. The MCP gate records `shadow_observed` entries (what Enforce *would* decide) in `audit.jsonl` without sending unapproved side effects upstream. Kill Switch, Tool Integrity, Outbound DLP, and Out-of-Scope Hard-Deny remain Fail-Closed even in shadow mode.
2. **Generate a Policy Draft** (works out of the box with the bundled `examples/sample-shadow.jsonl`):
   ```bash
   node bin/guard.mjs policy draft --from examples/sample-shadow.jsonl --out ./gate-draft.json
   ```
   Draft generation strictly enforces Wave 1's 3-axis assurance manifest (`src/actuators/manifest.mjs`): irreversible, compensatable, non-atomic, or authority-widening operations are **never** drafted as `ALLOW`, and out-of-scope operations are always drafted as `DENY`.
3. **CI Replay** (happy path exits 0; breaking transitions exit 1 under `--fail-on-breaking`):
   ```bash
   node bin/guard.mjs policy replay --from examples/sample-shadow.jsonl --policy ./gate-draft.json --fail-on-breaking
   ```
   Replays every historical event through the real policy evaluator (`classify`, `checkArgRules`, `evaluateArgPolicy`, `enforceAssuranceFloor`, and `inspectOutboundDlp`). Outputs a structured transition matrix (`ALLOW->DENY`, `OBSERVED->APPROVE`, etc.), breaking-impact count, assurance violations, and exits non-zero in CI when unsafe regressions or assurance violations occur.
4. **Safe Enforce Promotion** (use `--out <file>` for standalone output, or `--dir <workspace>` to merge into `<workspace>/mcp-gate/gate.json`):
   ```bash
   node bin/guard.mjs policy enforce --draft ./gate-draft.json --replay examples/sample-shadow.jsonl --out ./gate-enforce.json
   ```
   If a candidate policy intentionally tightens a previously allowed or out-of-scope operation to `DENY`, `policy replay --fail-on-breaking` exits `1` and `policy enforce --replay ...` refuses promotion until you review the transition diff and pass `--allow-breaking`.
   Validates the draft against all Wave 1 assurance floors and the CI replay gate before writing `mode: "enforce"` with `0600` permissions.

## 2. W2-2: Basic Outbound DLP (Secrets & Basic PII)

Deterministic, zero-dependency outbound payload inspection (`src/security/dlp.mjs`) is wired into **all three runtime entrypoints**:
- MCP Gate (`src/mcp/generic-gate.mjs`)
- Local HTTP API (`src/http/http-surface.mjs`)
- Actuator Core (`src/actuate.mjs`)

### Coverage
- **Secrets**: GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xapp-`), AWS Access Key IDs (`AKIA`/`ASIA`) & labeled secret keys, Stripe keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`), provider API keys (`sk-proj-`, `sk-ant-`, `xai-`), JWTs, Bearer tokens, and PEM private key headers.
- **Basic PII**: Credit card numbers validated with **Luhn checksum + major network IIN prefixes** (preventing false positives on random 16-digit IDs), US SSNs, labeled National IDs / MyNumber, email addresses (excluding RFC 2606 `.invalid`/`.localhost`), and bounded international/US/JP phone numbers.
- **Traversal**: Iterative, cycle-safe recursive inspection over nested objects, arrays, MCP `content` wrappers, and embedded strings.
- **Modes**:
  - `"mode": "block"` (default, Fail-Closed): Denies with `DLP_SECRET_BLOCKED` or `DLP_PII_BLOCKED`. Raw matched secrets/PII are **never** written to error messages or audit logs — only category, JSON path, SHA-256 prefix, and `[REDACTED:<category>]` are recorded in the hash-chained `dlp-audit.jsonl`.
  - `"mode": "sanitize"`: Deterministically replaces matches with `[REDACTED:<category>]` before forwarding and records the sanitization in `dlp-audit.jsonl`.
  - `"mode": "off"`: Explicit opt-out (trust-boundary note).

### Default policy (honest boundary)

- **Secrets are blocked by default** on all three entrypoints (MCP gate, HTTP surface, actuate), including credential-shaped values inside `git.push` file content.
- **Basic PII is opt-in**: by default `check_pii` is `false`, because legitimate operations routinely carry recipient email addresses and phone numbers. Set `"dlp": { "check_pii": true }` in `gate.json` (or `dlp.check_pii: true` on the actuate engine) to also block or sanitize PII. `DLP_PII_BLOCKED` is returned only when PII checking is enabled.
- **Memory servers**: a memory write is checked first by the memory secret scan, so its own refusals (`MCP_MEMORY_SECRET_REFUSED`, `MCP_MEMORY_SCAN_INCOMPLETE`) are kept. A memory server whose owner set `secret_scan: "off"` keeps that explicit opt-out and is not re-checked by generic DLP. Memory writes with the default scan are still DLP-checked for secrets after the memory scan passes.
- **`light` vs `strict`**: DLP is a policy control inside the Broker process. In `light` (one OS user) an agent with a shell as the same OS user can edit `gate.json` and turn it off; `strict` (separate Broker OS user, Linux only) is required before that configuration is isolated from the agent.

## 3. W2-3: Approval Fatigue Prevention UX

Implemented in `src/security/approval-ux.mjs` and wired into MCP Gate, HTTP Surface, Actuator Core, and CLI cards (`guard mcp show`):

- **3-Second Summary (`summary_3s`)**: Replaces raw JSON walls with a 4-line scannable block (`WHAT`, `TARGET`, `IMPACT`, `REVERSIBILITY`) directly linked to the Wave 1 3-axis assurance manifest, with automatic DLP sanitization of displayed targets.
- **Repeated-Operation Cooldown**: Configurable sliding-window burst limit (`approval_ux.cooldown`: `window_s`, `max_requests`, `cooldown_s`) per `(agent, scope, target)`. Exceeding the threshold fails closed with `APPROVAL_COOLDOWN_ACTIVE` and `retry_after_s`.
- **After-Hours / Quiet-Hours Lock**: Configurable schedule (`approval_ux.after_hours`: `timezone_offset_minutes`, `allowed_start_hour`, `allowed_end_hour`, `allowed_days`, `min_risk`, `action: "deny" | "escalate_multi_party"`). Fails closed with `APPROVAL_AFTER_HOURS_LOCKED` outside allowed hours across MCP Gate, HTTP Surface, and Actuator Core (including when `action: "escalate_multi_party"` is configured, because interactive multi-party co-signing is not yet enforced on these paths — zero silent passthrough).
- **Risk-Linked Approval Minimization**: Optional `approval_ux.minimization` can reduce friction from `APPROVE` to `LOGGED` **only** for reversible, atomic, independently verifiable operations (`floor === "logged"`) within risk and session limits. Any attempt to minimize an irreversible, compensatable, non-atomic, authority-widening, or unregistered operation is strictly refused with `ASSURANCE_DOWNGRADE_REJECTED`.

## 4. W2-4: Framework Recipes & 7-Domain Adapter Coverage

- **Integration Recipes**: See [`docs/recipes/README.md`](./recipes/README.md) for Claude Desktop, Cursor MCP, LangGraph, and OpenAI Agents SDK.
- **7-Domain Built-in Adapter Coverage** (`src/actuators/domain-catalog.mjs`):
  1. **Code & Version Control**: `git.push`, `git.push_commits`, `github.pr_create`, `github.release`
  2. **Workspace Filesystem**: `file.write`, `file.move`, `file.delete` (Hard-denied: `file.delete_outside_workspace`)
  3. **Messaging & Collaboration**: `slack.post`, `discord.post`, `mail.send` (Hard-denied: `mail.send_personal`)
  4. **Payments & Financial (Refund-Scoped)**: `payment.refund` (Hard-denied: `payment.transfer`, `payment.payout`, `payment.charge`)
  5. **Cloud & Infrastructure Resources**: `resource.delete`
  6. **Identity & Authority Management**: `authority.grant` (Hard-denied: `iam.privilege_escalate`, `iam.role_grant_admin`)
  7. **External HTTP, Webhooks & MCP**: `http.request`, `mcp.call`

Out-of-scope dangerous operations are explicitly hard-denied with `OUT_OF_SCOPE_OP_HARD_DENY` across MCP Gate, HTTP Surface, Actuator Core, and Policy Replay.

## Security Boundary: `light` vs `strict`

- **`light` profile (Linux & macOS, single OS user)**: Full policy, DLP, approval UX, Kill Switch, and audit-chain enforcement, but **no OS-level credential isolation** from a shell-capable agent running as the same OS user.
- **`strict` profile (Linux only, separate Broker OS user)**: OS-level credential and state isolation. Required before connecting real production credentials. See [`docs/STRICT-DEPLOY.md`](./STRICT-DEPLOY.md).
