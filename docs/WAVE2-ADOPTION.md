# ORIMUSU Broker Wave 2 — Adoption, DLP, Approval UX & Framework Integration

Wave 2 builds on the Wave 1 safety core ([Wave 1 Safety Guide](./WAVE1-SAFETY.md)) so a first-time developer can go from Shadow observation to Enforce mode, outbound DLP protection, and low-fatigue human approvals in under 5 minutes — with zero external npm dependencies.

## 1. W2-1: Shadow / Dry-run -> Policy Draft -> CI Replay -> Safe Enforce

### Workflow

1. **Observe in Shadow Mode**: Set `"mode": "shadow"` in `gate.json`, pin again with `guard pin mcp` and, for HTTP, `guard pin http` and start the gate and `guard http-serve` again, as they read it at start. Both then execute nothing. Each call that policy would let through or send for approval is only recorded with the decision Enforce would make (`would_decide`): in `audit.jsonl` as `shadow_observed` for the MCP gate, and in `hmac-journal.jsonl` for both. No Grant or cumulative budget is consumed and no approval card is issued or executed. Any other `mode` value than `enforce` or `shadow` is refused. Kill Switch, Tool Integrity, Outbound DLP, and Out-of-Scope Hard-Deny remain Fail-Closed even in shadow mode.
2. **Generate a Policy Draft** (works out of the box with the bundled `examples/sample-shadow.jsonl`):
   ```bash
   node bin/guard.mjs policy draft --from examples/sample-shadow.jsonl --out ./gate-draft.json
   ```
   Draft generation strictly enforces Wave 1's 3-axis assurance manifest (`src/actuators/manifest.mjs`): irreversible, compensatable, non-atomic, or authority-widening operations are **never** drafted as `ALLOW`, and out-of-scope operations are always drafted as `DENY`. The draft keeps the documented defaults for the opt-in protections: `dlp.check_pii` and `approval_ux.cooldown.enabled` are `false`. Turn them on in the draft before enforcing it if you want them.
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
   Validates the draft against all Wave 1 assurance floors and the CI replay gate before writing `mode: "enforce"` with `0600` permissions. Run `guard pin mcp` (and `guard pin http` for HTTP) afterwards, because `mode` and the other safety settings are pinned.

With `--dir DIR` the result is written into the workspace's `mcp-gate/gate.json`, and the replaced policy is kept as a snapshot. Every `guard policy` command and pin verifies the policy: errors stop it and warnings are listed. `guard policy verify|diff|snapshot|history|drift|rollback|explain` cover checking, comparing and restoring ([policy verification](V09-OPERATIONS.md#10-policy-verification-policy-verifiermjs)).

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
  - `"mode": "sanitize"` (MCP gate and HTTP): Deterministically replaces matches with `[REDACTED:<category>]` before forwarding and records the sanitization in `dlp-audit.jsonl`.
  - `"mode": "off"`: Explicit opt-out, accepted only in `gate.json` (trust-boundary note).

### Default policy (honest boundary)

- **Secrets are blocked by default** on all three entrypoints (MCP gate, HTTP surface, actuate), including credential-shaped values inside `git.push` file content.
- **`git.push_commits` bundles**: after the bundle is opened, DLP reads what the push introduces: each new commit's message and extra headers, each new path, every new file, and the lines added to a changed text file in each new commit. A secret that the remote already holds in a changed text file does not block a later push. A merge commit counts only what differs from all of its parents. The author and committer lines are checked for secrets only, because they always name a person. A finding refuses the push with the usual DLP code, also on `actuate_prepare`.
- **Binary files in a bundle**: a changed file is treated as binary when git calls it binary (a NUL byte in its first 8000 bytes) or when a changed line holds a NUL byte. Binary content is decoded as UTF-8, the same way DLP reads other byte buffers, and the whole file is scanned even when it was only changed, because line differences mean little for binary content. A secret already present in a binary file therefore blocks a later change to that file. UTF-16 text and compressed or encoded content inside a file, such as an archive, are not decoded or unpacked.
- **Bundle scan size**: content is read in 1 MiB pieces that overlap by 64 KiB. A push whose introduced content exceeds 256 MiB, 64 times the largest bundle, is refused with `GIT_SCAN_TOO_LARGE`, as is a single commit object or listing of changes over 15 MiB. If the scan cannot finish within the request's time, the push is refused.
- **Basic PII is opt-in**: by default `check_pii` is `false`, because legitimate operations routinely carry recipient email addresses and phone numbers. Set `"dlp": { "check_pii": true }` in `gate.json` or under `gate_safety` in `broker/guard-broker.json` for the MCP gate and HTTP, and as `dlp` in `broker/guard-broker.json` for actuate, to also block PII (or sanitize it on the MCP gate and HTTP). `DLP_PII_BLOCKED` is returned only when PII checking is enabled.
- **Memory servers**: a memory write is checked first by the memory secret scan, so its own refusals (`MCP_MEMORY_SECRET_REFUSED`, `MCP_MEMORY_SCAN_INCOMPLETE`) are kept. A memory server whose owner set `secret_scan: "off"` keeps that explicit opt-out and is not re-checked by generic DLP. Memory writes with the default scan are still DLP-checked for secrets after the memory scan passes.
- **`light` vs `strict`**: DLP is a policy control inside the Broker process. In `light` (one OS user) an agent with a shell as the same OS user can edit `gate.json` and turn it off; `strict` (separate Broker OS user, Linux only) is required before that configuration is isolated from the agent.

## 3. W2-3: Approval Fatigue Prevention UX

Implemented in `src/security/approval-ux.mjs` and wired into MCP Gate, HTTP Surface, Actuator Core, and CLI cards (`guard mcp show`):

- **3-Second Summary (`summary_3s`)**: Replaces raw JSON walls with a 4-line scannable block (`WHAT`, `TARGET`, `IMPACT`, `REVERSIBILITY`) directly linked to the Wave 1 3-axis assurance manifest, with automatic DLP sanitization of displayed targets. An amount appears in `IMPACT` only from a structured source: the Broker's signed amount, or the `grant.amount_path` and `grant.unit` that `gate.json` declares for the tool. The risk shown is the owner's policy risk, raised to `HIGH` by the operation manifest or a changed tool definition; with neither a policy nor an operation kind it is `UNDECLARED`. `guard mcp show` recomputes the summary from `gate.json` and the bound arguments. Approval refuses a card whose `declared_op` does not match `gate.json` (`MCP_CARD_OPERATION_MISMATCH`). On MCP gate and HTTP cards the summary, `TARGET` (`mcp://server/tool`) and the Web approval summary are built only from the server, the tool and what the owner declares; the call arguments appear apart under "Call arguments (caller-supplied)" (and in `summary_3s.arguments`, sanitized and shortened). `one_liner` starts with `IMPACT` and reversibility.
- **Repeated-Operation Cooldown**: Configurable sliding-window burst limit (`approval_ux.cooldown`: `window_s`, `max_requests`, `cooldown_s`) per `(agent, scope, target)`. Exceeding the threshold fails closed with `APPROVAL_COOLDOWN_ACTIVE` and `retry_after_s`. On the MCP gate and the HTTP surface the count is shared and kept across restarts.
- **After-Hours / Quiet-Hours Lock**: Configurable schedule (`approval_ux.after_hours`: `timezone_offset_minutes`, `allowed_start_hour`, `allowed_end_hour`, `allowed_days`, `min_risk`, `action: "deny" | "escalate_multi_party"`). Fails closed with `APPROVAL_AFTER_HOURS_LOCKED` outside allowed hours across MCP Gate, HTTP Surface, and Actuator Core (including when `action: "escalate_multi_party"` is configured, because interactive multi-party co-signing is not yet enforced on these paths — zero silent passthrough).
- **Risk-Linked Approval Minimization**: Optional `approval_ux.minimization` can reduce friction from `APPROVE` to `LOGGED` **only** for reversible, atomic, independently verifiable operations (`floor === "logged"`) within risk and session limits. Any attempt to minimize an irreversible, compensatable, non-atomic, authority-widening, or unregistered operation is strictly refused with `ASSURANCE_DOWNGRADE_REJECTED`. Minimization is available on the MCP gate and HTTP and does not apply while the after-hours lock holds the call. A minimized call spends the cumulative budget once, as an automatic call does, and is refused when it would go over the limit. Only a declared `cumulative_budget.field` or a numeric upper limit (`lt`, `lte`) of the matched rule is metered.

### Broker configuration for actuate

Set these optional top-level keys in `broker/guard-broker.json`. They apply to every entry that executes through the Broker's actuate, including the MCP shell, and to `guard try`. An unknown field or invalid value stops the Broker with `BROKER_SAFETY_CONFIG_BAD`.

```json
{
  "dlp": { "check_pii": true },
  "approval_ux": {
    "cooldown": { "enabled": true, "window_s": 60, "max_requests": 5, "cooldown_s": 120 },
    "after_hours": { "enabled": true, "timezone_offset_minutes": 540, "allowed_start_hour": 9, "allowed_end_hour": 18, "allowed_days": [1, 2, 3, 4, 5], "min_risk": "normal", "action": "deny" }
  },
  "cumulative_budget": { "enabled": true, "max_cumulative": 50000, "window_s": 3600 }
}
```

- `dlp`: secrets are always blocked; only `check_pii` and `witness_path` can be set. Every finding is recorded in `dlp-audit.jsonl` in the Broker directory by default.
- `approval_ux.cooldown` (`window_s`, `max_requests`, `scope_max_requests`, `cooldown_s`, `multi_window`, `witness_path`): counts each authorized request once, per caller uid and operation.
- `approval_ux.after_hours`: judged on the operation's own risk (`min_risk`: `normal` or `high`; `action` only `deny`), both when a request is prepared and again before it runs. Irreversible operations are always locked outside the allowed hours.
- `cumulative_budget` (`max_cumulative`, `window_s`, `witness_path`): sums the bound amount of each execution per configured tenant (per caller uid when there is no tenant), operation and unit, in that operation's minor units. The amount comes from the signed refund fields or the actuator manifest's `budget_source`.
- `witness_path` is an optional absolute path for an external witness; each setting needs its own. Missing parent directories are created with mode 0700. Unreadable or unwritable cooldown or budget state refuses the request.
- `approval_ux.minimization` and the `sanitize` DLP mode are not available for actuate.
- `ifc` sets the [information-flow tracking](MCP-ARG-POLICY.md#information-flow-tracking) shared with the MCP gate and HTTP.

### Broker configuration for the MCP gate and HTTP (gate_safety)

`gate_safety` in `broker/guard-broker.json` sets the protections of the MCP gate and the HTTP surface of the same workspace. They are read by one resolver, which both entries, evidence export, `guard policy explain`, the Broker at start and `guard try` use.

```json
{
  "gate_safety": {
    "dlp": { "mode": "sanitize", "check_pii": true, "witness_path": "/srv/witness/gate-dlp.json" },
    "approval_ux": {
      "cooldown": { "enabled": true, "window_s": 60, "max_requests": 5, "cooldown_s": 120 },
      "after_hours": { "enabled": true, "timezone_offset_minutes": 540, "min_risk": "normal" },
      "minimization": { "enabled": true, "max_risk": "normal", "max_auto_per_session": 20 }
    },
    "cumulative_budget": { "enabled": true, "max_cumulative": 100000, "window_s": 3600 }
  }
}
```

- Accepted fields are `dlp` (`mode` `block` or `sanitize`, `check_pii`, `witness_path`), `approval_ux.cooldown` and `approval_ux.after_hours` (the same fields as for actuate), `approval_ux.minimization` (`enabled`, `max_risk` `low` or `normal`, `max_auto_per_session`) and `cumulative_budget` (the same fields as for actuate). Anything else fails with `BROKER_SAFETY_CONFIG_BAD`.
- Settings that `gate_safety` does not name still come from `gate.json`. If both set the same `dlp` field, the same `approval_ux` part or `cumulative_budget` differently, or if `gate.json` turns DLP off while `gate_safety.dlp` is set, the entries, pins, the Broker and `guard try` refuse with `SAFETY_CONFIG_CONFLICT`.
- `guard policy draft --dir DIR` and `guard policy enforce --dir DIR` leave out the drafted values that `gate_safety` supplies and list them (`from_broker`). The replay inside `enforce --dir` uses the DLP settings in force. A value you edited by hand to differ from `gate_safety` is refused with `SAFETY_CONFIG_CONFLICT`. `guard policy draft` and `guard policy replay` without `--dir` do not see `gate_safety`; a draft made that way still has its drafted values removed by `enforce --dir`.
- `gate_safety` is part of both signed pins. A change to it, or removing it, makes those pins stale (`MCP_PIN_STALE`) until you pin again and restart the gate and `guard http-serve`. Workspaces without `gate_safety` keep their earlier pins.
- The top-level `dlp`, `approval_ux` and `cumulative_budget` stay limited to actuate. Actuate and the gate keep separate state and count different units, so one witness file cannot serve both.
- If the gate cannot read its own `guard-broker.json`, it does not start. Where the Broker runs as another OS user and the gate's user cannot read that file, `gate_safety` does not apply there, and a pin signed with `gate_safety` is stale for such an entry. In that layout the gate and HTTP cannot read the Broker's kill switch either, so they refuse calls; see [STRICT-DEPLOY.md](STRICT-DEPLOY.md).

### Defaults and entries

| Protection | Default | Actuate | MCP gate and HTTP |
|---|---|---|---|
| Secrets DLP | blocked | always blocked | `dlp.mode` `block`; `off` only in `gate.json` |
| PII DLP | `check_pii: false` | `guard-broker.json` `dlp.check_pii` | `gate_safety.dlp.check_pii` or `gate.json` `dlp.check_pii` |
| Sanitize | off (`mode: block`) | not available | `gate_safety.dlp.mode: "sanitize"` or `gate.json` |
| Cooldown | off; `window_s` 60, `max_requests` 5, `scope_max_requests` equal to `max_requests`, `cooldown_s` 120, `multi_window` on | `approval_ux.cooldown`; each authorized request | `approval_ux.cooldown`; each new approval card |
| After-hours | off; offset 0, hours 9 to 18, all days, `min_risk` `normal`, `action` `deny` | `approval_ux.after_hours`; every request | `approval_ux.after_hours`; calls that would get an approval card |
| Minimization | off; `max_risk` `normal`, `max_auto_per_session` 20 per process | not available | `approval_ux.minimization` |
| Cumulative budget | MCP gate and HTTP: on, 2 × the matched rule's upper limit per 3600 s; actuate: off | `cumulative_budget`, needs `max_cumulative` | `cumulative_budget`; in `gate_safety` it needs `max_cumulative` |
| Witness | none | `witness_path` in each setting | `witness_path` in each setting |

Why actuate has no sanitize: an actuator's arguments are typed fields that often name the target of the operation, such as a recipient, a path or a ref. Replacing part of them would run a different operation from the one requested, and approvals bind the caller's original arguments. Actuate therefore blocks.

Why actuate has no minimization: the owner decides in the delegation whether an operation needs a card. Running such an operation without one would override that signed choice without the owner's signature. Actuate already offers delegations, owner-signed grants and logged operations for low-friction execution.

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

**Practice and local-only operations.** `http.request`, `mail.send`, `payment.refund`, `resource.delete` and `authority.grant` are practice operations. They talk only to a mock backend on the loopback address `127.0.0.1` and do not reach Stripe, a mail provider or any other real service. `deploy.staging_release` is a practice example written for the bundled mock staging server; it is not an integration with a real deployment service, although its adapter does not itself restrict the configured URL to loopback. `guard add` marks these operations as practice.

Out-of-scope dangerous operations are hard-denied with `OUT_OF_SCOPE_OP_HARD_DENY`. The check matches the operation name exactly. The Broker applies it to the `op_kind` of each actuate request. The MCP gate and the HTTP surface apply it only when the tool's `arg_rules` entry declares that name in `op_kind` or `grant.op_kind`; a tool without such a declaration is judged by its class and rules alone, whatever it does. Policy replay uses the `op_kind` recorded in each event.

## Security Boundary: `light` vs `strict`

- **`light` profile (Linux & macOS, single OS user)**: Full policy, DLP, approval UX, Kill Switch, and audit-chain enforcement, but **no OS-level credential isolation** from a shell-capable agent running as the same OS user.
- **`strict` profile (Linux only, separate Broker OS user)**: OS-level credential and state isolation. Required before connecting real production credentials. See [`docs/STRICT-DEPLOY.md`](./STRICT-DEPLOY.md).
