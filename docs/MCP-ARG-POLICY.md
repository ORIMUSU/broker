# MCP Gate Argument-Level Policy Control

ORIMUSU Broker's generic MCP gate (`guard mcp wrap-config` / `guard mcp serve`) supports deterministic argument-level rules (`arg_rules`) in `mcp-gate/gate.json`.

Existing tool-level configurations (`ALLOW`, `LOGGED`, `APPROVE`, `DENY`) keep working without `arg_rules`, and omitting `arg_rules` leaves the pin digest (`policy_sha256`) unchanged.

**Prototype-pollution keys are refused for every tool.** Whether or not a tool has `arg_rules`, the MCP gate refuses a call whose arguments contain the key `__proto__`, `constructor` or `prototype` at any depth with `MCP_ARG_PROTOTYPE_POLLUTION`. Nothing is sent upstream. This check runs before DLP, so it also holds in `sanitize` mode. The HTTP surface refuses the same three keys (`HTTP_PROTOTYPE_POLLUTION`). `guard policy explain` and policy replay report the same refusal.

## 1. Configuration (`gate.json` and `--arg-rules`)

Add an optional top-level `arg_rules` object to `DIR/mcp-gate/gate.json`, or pass `--arg-rules FILE` to `guard mcp wrap-config`:

```bash
guard mcp wrap-config --config ./claude_desktop_config.json --dir ./ws --arg-rules ./arg-rules.json
guard pin mcp --dir ./ws
```

Whenever `arg_rules` defines rules for a server, those normalized rules are included in `policy_sha256`, so any rule change invalidates the existing pin and requires owner re-pinning. Malformed rules (unknown operators, non-finite numbers, prototype-pollution keys, invalid paths, duplicate rule IDs, unknown actions) fail closed at config load time with `MCP_ARG_POLICY_BAD`.

`policy_sha256` also covers every safety setting in `gate.json` outside `classes`, `memory` and `arg_rules`, such as `mode`, `dlp`, `ifc`, `approval_ux`, `cumulative_budget`, `output_fence`, `runtime_monitor`, the kill switch settings, `card_ttl_s`, `call_timeout_ms`, `tenant` and `agent`. Keys added in the future are covered too. Only the owner's key files and the draft notes are left out. An MCP gate approval card is also bound to this digest.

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
- **Prototype pollution defense**: `__proto__`, `constructor`, and `prototype` keys anywhere in arguments or rule paths are rejected fail-closed with `MCP_ARG_PROTOTYPE_POLLUTION`. For call arguments this applies to every tool, as described above.

## 3. Deterministic Evaluation Precedence

Tool-level `DENY` (from `classes` or pinned `decisions`), the prototype-pollution check and persisted `OWNER_DENIED` records always short-circuit first. Then, for a tool configured in `arg_rules`:

1. **Structural & pollution checks**: plain object, bounded depth/nodes, no poisoned keys, no non-finite numbers — else `DENY`.
2. **Schema guards**: `forbidden_keys` -> `required_keys` -> `allow_unknown_keys: false` — any violation returns `DENY`.
3. **Explicit `DENY` rules first**: all `rules` with `action: "DENY"` evaluated in declared order; first match returns `DENY`.
4. **Ordered non-`DENY` rules**: all `rules` with `action` in `ALLOW | LOGGED | APPROVE` evaluated top-to-bottom; first match wins.
5. **No-match fallback**: `default_action` defaults to `"DENY"` (`MCP_ARG_NO_MATCH_DENIED`). Explicit `"APPROVE"` routes to owner approval; explicit `"TOOL_DEFAULT"` falls back to the pinned tool-level decision.

**Declared operation kind.** A tool's `arg_rules` entry may name an operation in `op_kind` or `grant.op_kind`. The hard-deny list and the assurance floor of built-in operations apply to a gate or HTTP tool only through that declaration. A tool that declares neither is not checked against them.

## 4. Shared Trust Boundary Integration

- **WYSIWYS approval cards (CLI & Web UI)**: `APPROVE` decisions embed the matched `policy` (`rule_id`, `reason`, `action`, `risk`, and optional `grant_fallback`) together with the canonical argument text inside the signed card payload. Both `guard mcp show` / `guard mcp approve` and `guard approve --web` display these fields and fail closed (HTTP 409 / digest mismatch) if arguments are tampered with.
- **Grant v2**: A chained grant (`parent_grant_id`) also needs its parent files and spends from them ([chains](V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants)). When `grant` binding is configured on a tool, a valid owner-signed Grant v2 (`IMMUNE-GUARD-GRANT-v2`) in `DIR/mcp-gate/grants/` within scope, uses, budget, and expiry authorizes automatic execution (`LOGGED`). Exceeded or expired grants safely fall back to `APPROVE`. A Grant v2 never overrides an explicit `DENY` or `OWNER_DENIED`.
- **Persistent `OWNER_DENIED` (`do_not_retry`)**: Denying a card via CLI (`guard mcp deny`) or Web UI (`guard approve --web`) persists a canonical target/argument denial record under `DIR/mcp-gate/denied/targets/`. Re-invoking the same tool with those arguments remains refused even after a full gate restart. Only a missing record means "not denied": a denial record that cannot be read, is malformed, is a symlink or has unsafe permissions stops calls with `MCP_DENIAL_UNREADABLE` on the MCP gate and on HTTP.
- **Tamper-evident HMAC journal**: Every decision and execution outcome is appended to `DIR/mcp-gate/hmac-journal.jsonl` using a chained HMAC-SHA256 key (`DIR/mcp-gate/journal.hmac.key`, mode `0600`). Upstream secrets and credential-like argument keys are redacted in the journal summary.
- **Durable journal writes**: Before an execution, the gate and the HTTP surface write and fsync an intent entry (`phase: "intent"`). The outcome entry names it in `intent_seq`. Writes take a lock, so several gate and HTTP processes can share one journal. If an entry cannot be written, the call stops with `MCP_HMAC_JOURNAL_FAILED` (HTTP 503) and nothing runs. If the outcome cannot be written after the call ran, the answer is `MCP_HMAC_JOURNAL_OUTCOME_UNRECORDED`; do not retry that call. Grant usage, cumulative budget and cooldown state, and the marks of used approval cards are also fsynced. If a card's use cannot be recorded durably, the call stops with `MCP_CARD_SPEND_FAILED` (HTTP 503). Verify the chain with `guard journal gate --dir DIR`; `guard doctor` also checks it. Once the journal file reaches 256 KiB it is sealed as a segment in `DIR/mcp-gate/hmac-journal.jsonl.segments/` and a new `hmac-journal.jsonl` is started. Entry numbers and the HMAC chain continue across segments, and the first entry of each later segment records the size and SHA-256 of the segment before it (`segment_link`), so a changed, missing or reordered segment breaks the chain. Keep these files together. The MCP gate, the HTTP surface and the remote approval server verify every segment when they start and refuse to start on a broken chain; `guard journal gate` and `guard doctor` verify every segment too. Before each intent and every other write a running process checks the whole active segment again: the part it already verified must be unchanged, and new entries must continue the HMAC chain. Segments another process sealed in between are verified then. It also compares the identity of every sealed segment (device, inode, size, modification and change time) with what it verified, and verifies again any segment whose identity changed. A segment whose change time was less than 2 seconds before that look keeps no identity and is verified again on each check until the time has aged, so a same-size rewrite within one timestamp tick is still seen. This relies on the file system updating those times in place with a resolution of at most 2 seconds. An older version cannot continue a journal that has been split. A running process also refuses a journal that was cut short (`MCP_HMAC_JOURNAL_TRUNCATED`) or removed. The external anchor below covers truncation while stopped and rollback of signed pins.

#### External anchor for the gate journal and signed pins

The MCP gate, the HTTP surface and the remote approval server use the `anchor` key of the workspace's Broker config, `DIR/broker/guard-broker.json`, whenever its `require` is `high_risk` or `all`. `guard harden --apply` sets it up. They share the same witness or anchor repository and write under names of their own (`mcp-gate-<id>.journal`, `.pin-mcp`, `.pin-http`). `<id>` is taken from the location of `DIR/broker`, so moving the workspace needs new pins. The gate keeps its own cache of an anchor repository in `DIR/mcp-gate/anchor-git`.

- **Pins.** Every pin signed by `guard pin mcp`, `guard pin http` and `guard mcp approve --decide` carries a `generation` that grows with each signature. With an anchor it also records the anchor's identity (`anchor`: the id, a digest of the sinks and a digest of the anchor policy: `require`, `timeout_ms`, `logged_max_unanchored` and `logged_max_age_ms`). The pin and the configured anchor must agree: a pin that names an anchor is refused where none is configured (`MCP_PIN_ANCHOR_REQUIRED`), a pin without one is refused where one is (`MCP_PIN_ANCHOR_MISSING`), and a different anchor is refused too (`MCP_PIN_ANCHOR_MISMATCH`). Pin again after turning the anchor on or off or changing its policy. A pin older than the anchored generation, or a different pin with the same generation, is refused with `MCP_PIN_ROLLED_BACK`, as is a deleted pin. Signing over a rolled-back pin reuses none of its decisions and takes a generation above the anchored one.
- **Checks.** On start, the anchored journal head must be in the journal and both pins must agree with the anchor; otherwise the process does not start. Before each MCP `tools/list` and `tools/call`, each HTTP proposal or execution, and each remote approval challenge or signature, the journal head and the pins in use are checked again. A newer pin is anchored the first time it is seen. What was read from the anchor is reused until the witness log or the anchor repository changes; witness logs are compared by their content.
- **Execution order.** When a call is anchored, its intent is written, that journal head is confirmed by the anchor, and only then are the idempotency key, budget, grant and approval card used. If the anchor does not confirm, the intent is closed unsent and nothing is used.
- **How often.** The Broker's policy applies unchanged. With `high_risk`, calls run on an approval card or a grant are anchored one by one, and other calls in batches of `logged_max_unanchored` (20 by default) or `logged_max_age_ms` (300 s). With `all`, every call is anchored. The head is also anchored on start and on a clean stop. The witness log holds at most 100000 records and is shared with the Broker, so prefer `high_risk` where calls are frequent.
- **What stays unanchored.** With `high_risk`, up to `logged_max_unanchored` ordinary calls per process stay unanchored until the next anchored call or a clean stop. The count is kept in memory. With either setting, the outcome written after an anchored intent, refusals and other entries that run nothing are covered only by the next anchor. Entries in that window can be removed while no process that saw them is running.
- **Without an anchor.** Nothing outside `DIR/mcp-gate` remembers the journal head or the latest pin. Entries removed while the gate and HTTP processes are stopped, or before a running process has seen them, are not detected. An older signed pin can be put back and is accepted, as long as it still matches `gate.json`; `generation` alone does not prevent that. A pin that was never anchored cannot be told from a current one by these processes.
- **Launch flag.** `--anchor-config FILE` names the required anchor in a file outside the workspace. The file holds the same object as the Broker's `anchor` key, must belong to this user or root, and must not be writable by others. Pass the same flag to `guard pin mcp`, `guard pin http`, `guard mcp approve --decide`, `guard mcp serve`, `guard mcp wrap-config` (which copies it into the wrapped entries), `guard http-serve` and `guard remote-approve`. Removing the anchor from `guard-broker.json` then no longer turns it off; a different anchor there is refused with `ANCHOR_CONFIG_MISMATCH`. Put the flag and the file where the agent's user cannot change them.
- **Unreadable Broker config.** If `guard-broker.json` exists but this user cannot read it, as in the strict separate-user layout, the gate and HTTP commands stop with `ANCHOR_CONFIG_UNREADABLE`. Pass `--anchor-config FILE`, or `--no-anchor` to run without one. `--no-anchor` is refused when a readable Broker config requires an anchor or when a pin in the workspace records one.
- **Other limits.** Without `--anchor-config`, someone who can also replace `DIR/broker/guard-broker.json` can return to an older pin that was signed without an anchor. The anchor records are authenticated with the journal's HMAC key, so replacing that key is detected as a rollback. A witness under the same OS user does not protect against that user.

### Idempotency keys

The MCP gate and the HTTP surface accept a caller-chosen idempotency key of 1 to 128 printable ASCII characters.

- MCP gate: set `_meta["io.immune-guard/idempotency_key"]` in the `tools/call` params. This is the key the `mcp.call` actuator sends. The earlier name `io.immune-guard/idempotency-key` is still read; sending both with different values is refused with `IDEMPOTENCY_KEY_MISMATCH`. The key is not forwarded to the upstream.
- HTTP: set `idempotency_key` in the `POST /v1/actions/propose` body (JavaScript SDK `idempotencyKey`, Python SDK `idempotency_key`). The body fields `idempotency-key`, `idempotencyKey`, `io.immune-guard/idempotency_key` and `io.immune-guard/idempotency-key` are read the same way. Different values among these fields and an `Idempotency-Key` header are refused with `400 IDEMPOTENCY_KEY_MISMATCH`. An `Idempotency-Key` header is otherwise refused with `IDEMPOTENCY_KEY_BAD`.
- Both entries share one set of keys per workspace in `DIR/mcp-gate/idempotency/`, which keeps only a digest of each key. A key is taken just before execution, on every execution path (ALLOW, LOGGED, Grant v2, minimized approval and approval cards). Using it again is refused with `IDEMPOTENCY_KEY_USED` for the same call and `IDEMPOTENCY_KEY_CONFLICT` for a different one. The earlier result is not returned. Records do not expire.
- An approval card issued for a keyed call carries the key's digest and takes the key when the card is executed. On the MCP gate, send the same key again after the owner approves; the card is used only with that key. Proposing the same key again while a card is pending can issue another card, but only one of them can execute.
- Admission runs one call at a time per workspace. A call first decides without spending, then takes the key, then records the intent, and then spends cumulative budget or a Grant v2 before it executes, in the same order as approval cards. If spending fails, that intent is closed as not sent and nothing runs. A concurrent call with the same key is refused before it spends any budget or grant. Other calls wait for admission for up to a minute and are refused with `MCP_ADMISSION_BUSY` after that. Admission is not held while the upstream or executor runs.
- Refusals, pending cards and shadow-mode observations do not take the key. Once taken, a key stays used even if the call is then stopped before it is sent or its outcome is unknown.
- **Without a key, repeated calls are not deduplicated.** Sending the same `tools/call` or proposal twice can execute it twice.

### Information-flow tracking

actuate (and so the MCP shell), the MCP gate and the HTTP surface share one information-flow store per workspace when the same OS user runs them. Tracking is on by default.

**What is recorded.** Labels belong to the tenant and agent configured on the server side. A session id, or a label sent by the caller or by a tool's output, has no effect. On actuate, agents that reach the Broker as the same OS user see each other's labels. Where the MCP shell connects for several agents under one OS user, those agents share them.

| Label | Recorded when |
|---|---|
| `SECRET` | DLP finds a secret in a call's arguments (including findings in `sanitize` mode) or in a tool's output, or a call runs a tool named in `sensitive_tools` |
| `PII` | DLP finds personal data there while its `check_pii` is on. In tool output, email addresses and phone numbers are not counted |
| `UNTRUSTED` | A call runs a tool named in `untrusted_tools` |

A label lasts one hour after its last observation and survives restarts.

**What is stopped.** While a label is held, outward calls are refused with `IFC_TAINT_EGRESS_BLOCKED` or `IFC_UNTRUSTED_TAINT_BLOCKED`. Outward calls are the built-in operations other than the file operations, tools whose name suggests sending (for example `send`, `post`, `upload`, `pay`), tools whose definition sets `annotations.openWorldHint` to `true`, and anything in `egress_tools`. Names are split at separators, at camelCase and PascalCase boundaries (`sendMessage`, `PostMessage`), after acronyms (`HTTPRequest`) and between letters and digits. Plurals (`payments`, `dispatches`) and known compounds written apart (`webHook`, `up_load`, `webSocket`) are recognized too. A declared operation kind or a definition's hint can only make a tool outward; `file.write` or `openWorldHint: false` does not take a sending name out of the set. HTTP reads the hint from the executor's own tool definitions and from the gate pin it follows. `internal_tools` takes tools out of that set, unless `egress_tools` also names them. `UNTRUSTED` also stops operations that widen authority, and no release covers it there. The check runs again right before execution, including for approved cards.

If a call in `sanitize` mode creates a new label, that call may still execute once, also after waiting for its approval. On the MCP gate and HTTP this pass belongs to the sanitized content, so an identical call can take it; on actuate it also needs the same `request_id`. Once used, or after another observation of the same label, the label applies to every outward call.

**Settings.** Set `ifc` in `gate.json` or `guard-broker.json`. When both have it, the stricter value of each setting applies: `enabled: false` on only one side leaves tracking on, and an `internal_tools` entry must be on both sides. When only one has it, both use that one. The result in force is covered by the MCP and HTTP pins and recorded when the Broker starts, so sign the pins again after changing either.

```json
"ifc": { "ttl_s": 1800, "sensitive_tools": ["vault/*"], "untrusted_tools": ["web/fetch"], "egress_tools": ["crm/sync"] }
```

- `ttl_s`: 60 seconds to 30 days, or `"unbounded"` to keep labels until the owner clears them.
- `sensitive_tools`, `untrusted_tools`, `egress_tools`, `internal_tools`: `server/tool`, a bare tool name, an operation kind, or a prefix ending in `*`.
- **Guessing by name is an estimate.** A tool that sends data out under an unrelated name, such as `crm/sync`, is not recognized, and a harmless tool whose name contains a sending word, such as `docs/list_posts`, is treated as outward. Add the first kind to `egress_tools` so it is held while a label is active. Add the second kind to `internal_tools` so it is not. If both name a tool, `egress_tools` wins. For example: `"ifc": { "egress_tools": ["crm/sync"], "internal_tools": ["docs/list_posts"] }`. Prefer full `server/tool` names in `internal_tools`, because a bare tool name applies on every server.
- `track_output: false` stops scanning tool output; `auto_classify: false` stops guessing outward tools by name or `openWorldHint`; `block_confidential_egress` and `block_untrusted_promotion` can turn off one kind of stop; `enabled: false` turns tracking off.

**Releasing.**

- `guard ifc status` shows the labels held.
- `guard ifc release --scope payments/stripe_refund` signs a release with the owner key. It names one agent, one scope (an exact name or a prefix ending in `*`), labels (default `SECRET,PII`), uses (`--uses`, default 1) and a lifetime (`--for`, default 15 minutes). The release is used up when a held call is about to run.
  - MCP gate: `_meta["io.immune-guard/declass_grant_id"]`.
  - HTTP: `declass_grant_id` in the body of the proposal or of `/v1/approvals/<id>/execute`. The SDK helpers do not send this field.
  - actuate: the request field `declass_grant_id`.
- `guard ifc release --auto --scope payment.refund` signs a release that the Broker applies by itself to the next held actuate call of exactly that operation and agent. Use this for the MCP shell.
- `guard ifc clear` removes labels held by one agent, by default `SECRET` and `PII`; name `UNTRUSTED` in `--labels` to remove it too.
- With `--agent ID` or `--identity KEY` (as shown by `guard ifc status`) you choose the agent; the default is the one the MCP gate and HTTP use.
- The signing key is the owner SSH key pinned in the workspace kill switch, or the owner the workspace was created with if none is pinned. No release covers a hard-denied operation. Recovering a workspace from a backup voids earlier releases.

**Where it is kept.** `DIR/ifc/state.json` with releases beside it, or under `DIR/broker/ifc` in the strict layout. When the Broker belongs to another OS user, an entry run by the workspace owner keeps a separate store in `DIR/ifc` and ignores the Broker's `ifc` setting; such an entry also cannot read the Broker's kill switch, so its calls are refused (see [STRICT-DEPLOY.md](STRICT-DEPLOY.md)). The MCP and HTTP pins cover a store under `DIR/broker/ifc` and a release key other than the gate's single owner key. While a pin exists, `guard ifc release` and `guard ifc clear` refuse when that pin is stale. `guard try` uses a separate practice store. State that cannot be read stops calls with `IFC_TAINT_STATE_CORRUPTED`. Shadow mode neither records nor applies labels.

**Migration.** An existing `ifc` with `enabled: true` and no `ttl_s` keeps the earlier stricter behavior: labels never expire, and sources whose names look secret or untrusted are still treated that way unless `auto_classify` is `false`. Set `ttl_s` to move to the behavior above. Earlier state files of each entry are renamed with `.migrated`. Where `ifc` is configured, labels from them apply to every identity; `guard ifc clear --identity '*' --labels SECRET,UNTRUSTED` removes those. Where no `ifc` was configured, the files are only set aside. `sensitive_paths` is still accepted but has no effect, and other unknown keys are refused. `session_id` and the gate's `_declass_grant_id` argument are no longer read. A workspace that has an `ifc` setting needs its MCP and HTTP pins signed again.

**Not tracked.**

- Data the agent reads or sends without passing through these entries.
- Secrets that DLP does not recognize, and confidential sources the owner did not name. Scanner limits and scan errors record nothing, and only the first 4 MiB of a large output are scanned. On the MCP gate the runtime monitor refuses larger results by default; the HTTP surface has no such monitor.
- Outward tools whose names give no hint and that are not in `egress_tools`. This includes words run together without a separator or a change of case, such as `sendmail` or `postmessage`; list those in `egress_tools`.
- Anything after a label expires.
- Writes into the workspace itself, such as file operations.
- What actuate operations return is not scanned. For actuate, only findings in the arguments and `sensitive_tools` and `untrusted_tools` record labels.
- Between separate OS users: when the Broker runs as another user, an MCP gate or HTTP surface run by the workspace owner keeps its own store, and neither side sees the other's labels or `ifc` settings. To manage the Broker's side, run `guard ifc` as the Broker user with `--dir DIR/broker`.
- Anyone who can write the store as its OS user can remove labels in the light profile.

**The Guard's own labels.** The Guard inside the MCP shell keeps its own per-session labels. The MCP shell gives it no data sources to read, so it observes no confidential data of its own. The shared tracking above is what follows observed data, and it reuses the Guard's comparison of which labels may flow where and its list of outward exits.

### Signing an approval card

`guard mcp approve`, `guard approve --watch`, `guard approve --web` and `guard remote-approve` check the workspace kill switch, owner denials of the card and of the same call, and the MCP or HTTP pin that issued the card right before they record an approval. When one of these refuses, nothing is signed and the refusal code is shown. The local signers read the pin on disk; an external anchor is confirmed by the MCP gate or HTTP when the card is executed.

## 5. Profile Boundary (`light` vs `strict`)

- **`light` profile (default, Linux and macOS)**: The gate and upstream run as the same OS user. This provides deterministic policy enforcement, WYSIWYS approval, and tamper-evident logging, but does **not** isolate local credential files or local keys from an agent with shell access as the same OS user.
- **`strict` profile (Linux only)**: The Broker/gate runs as a separate OS user to isolate service credentials, owner keys, denial stores, and HMAC journal keys from the agent OS user. See [Security Model](SECURITY-MODEL.md) and [Limitations](LIMITATIONS.md).
