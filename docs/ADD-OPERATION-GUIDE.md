# Adding a New Operation to ORIMUSU Broker (Common Spec v2 Guide)

This guide is completely self-contained. Follow it to implement, wire, and verify a new external operation for **both** the Broker direct path and the MCP shell (`guard-mcp` + `guard-approve-mcp`) with **0 bytes of edits to `src/`**.

For the underlying security model, see [Common Spec v2](COMMON-SPEC-V2.md). For working reference implementations, see the four archetypes under `examples/ops/`:
- Money: [`examples/ops/stripe-test-refund/`](../examples/ops/stripe-test-refund/)
- State Change: [`examples/ops/ghstate-issue-update/`](../examples/ops/ghstate-issue-update/)
- Delete: [`examples/ops/objstore-delete/`](../examples/ops/objstore-delete/)
- Send: [`examples/ops/webhook-send/`](../examples/ops/webhook-send/)

---

## Step 1 — Choose Your Operation Identity & Risk Profile

Pick:
1. **Operation name (`op_kind`):** `<namespace>.<action>` matching `/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/` (cannot collide with built-in operations).
2. **MCP tool name (`tool`):** `<namespace>_<action>` (must not collide with built-in MCP tools or `guard_status`).
3. **Target namespace (`target_ns`):** e.g. `['myservice:']`, matching `/^[a-z][a-z0-9-]{0,31}:$/` (must be unique across all registered operations).
4. **Target kind (`target_kind`):** e.g. `'myservice_item'`, matching `/^[a-z][a-z0-9_.-]{0,31}$/`.
5. **Target ID format (`target_id`):** `<prefix><argValue>`, e.g. `myservice:org/item-1`.
   - **Important:** `target_id` and delegation/grant `target_pattern` must match `/^[A-Za-z0-9._:@/+*-]{2,256}$/` (ASCII only; do **not** use `#` or whitespace).
   - **Important for MCP:** Set `meta.target_from = { arg: '<argName>', prefix: '<prefix>' }` so that `prefix + args[argName] === plan.target_id`. Both the Broker's early scope check and the MCP approval card (`guard-mcp` + `guard-approve-mcp`) rely on `target_from` matching `plan.target_id` verbatim (a mismatch triggers `TARGET_CHANGED`).

---

## Step 2 — Create the Owner-Managed Manifest (`actuators.json`)

Create `actuators.json` (mode `0600`, owned by the Broker user, no symlinks) in your operation directory:

```json
{
  "v": 2,
  "operations": {
    "myservice.update": {
      "module": "myservice-update.mjs",
      "risk_class": "state_change",
      "reversible": true,
      "precondition_mode": "remote_cas",
      "max_evidence_tier": "E3",
      "settle_delay_s": 0,
      "pending_max_s": 3600,
      "reconcile": {
        "lookup": "attempt_key"
      }
    }
  }
}
```

### Manifest Field Reference

| Field | Required | Values / Constraints |
|---|---|---|
| `v` | Yes | Must be `2` |
| `base_dir` | No | Absolute path owned by Broker UID (defaults to manifest's parent directory) |
| `module` | Yes | Relative `.mjs` path under `base_dir` (no `..`, no symlinks, `<= 256 KB`) |
| `risk_class` | Yes | `"money"`, `"delete"`, `"send"`, `"state_change"`, or `"other"` |
| `reversible` | Yes | `true` or `false`. If `false` or `risk_class` is `money`/`delete`, Grant v1 and unbounded grants are forbidden (`GRANT_FORBIDDEN_OP`); only an owner-signed Grant v2 with `allow_high_risk: true` + `max_per_op` + `max_total` + `per_window` + finite TTL + `budget_source` is permitted. |
| `precondition_mode` | Yes | `"remote_cas"`, `"broker_recheck"`, or `"none"`. `"none"` is forbidden for `money`/`delete` and requires `"precondition_required": false`. |
| `precondition_required` | No | Boolean (defaults to `precondition_mode !== "none"`). Must be explicitly `false` when `precondition_mode === "none"`. |
| `max_evidence_tier` | Yes | `"E0"`, `"E1"`, `"E2"`, or `"E3"`. Default floor is `E3` for `money`/`delete` and `E2` for other classes. The floor applies to operations from this manifest, not to built-in operations. |
| `settle_delay_s` | No | Integer `0..86400` (default `0`). Minimum seconds after `begin` before `not_executed` auto-resolution is allowed. |
| `pending_max_s` | No | Integer `1..86400` (default `3600`). Maximum seconds an attempt may stay `PENDING`. |
| `reservation_review_after_s` | No | Integer `60..604800` (default `3600`). |
| `reconcile` | No | `{ "lookup": "attempt_key" | "none" }`. Use `"attempt_key"` for `E3` reconciliation. |
| `budget_source` | If `money` | `{ "amount_field": "<field>", "unit_field": "<field>" OR "unit_const": "<UNIT>", "exponent"?: 0..6, "unit_exponents"?: { "JPY": 0, "USD": 2 } }` |
| `target_charset` | No | `"ascii"` (default) or `"utf8"` |
| `preview_fields` | No | Up to 8 names of `plan.bind` fields to show as structured fields on the approval card. Each value must be an integer or an identifier/digest (`[A-Za-z0-9._:-]`, at most 128 characters) and must equal the same-named argument when that argument is present; otherwise the request is refused with `PREVIEW_FIELD_BAD`. An empty list declares none. |

---

## Step 3 — Implement the External Adapter ESM Module

Export `meta`, `resolveTarget`, `execute`, `verify`, and a `sanitizeSecret` helper.

> **Destinations are the author's responsibility.** An external adapter runs with the Broker's authority and the Broker does not restrict where that adapter connects. The manifest author must restrict destinations in the adapter itself: take them from owner-managed configuration, never accept a URL, host or command from the agent, refuse redirects, and allow only the hosts and paths the operation needs.

### 3.1 `export const meta`

```js
export const meta = Object.freeze({
  op_kind: 'myservice.update',
  tool: 'myservice_update',
  exit: 'EXIT-SEND-PARTNER',          // required string (exit label for Guard IFC)
  control: Object.freeze(['item_id']),// required string[] (control arg names)
  // destructive: true,               // optional: set true for delete / destructive ops
  target_kind: 'myservice_item',
  target_ns: Object.freeze(['myservice:']),
  risk_class: 'state_change',         // MUST match actuators.json
  reversible: true,                   // MUST match actuators.json
  widens_authority: false,            // MUST be boolean; true permanently bans grants
  precondition_mode: 'remote_cas',    // MUST match actuators.json
  args: Object.freeze(['item_id', 'new_value', 'expected_etag']), // 1..32 names, never 'grant_id'
  target_from: Object.freeze({ arg: 'item_id', prefix: 'myservice:' }),
  reconcile: Object.freeze({ lookup: 'attempt_key' }),            // MUST match actuators.json
  exec_timeout_ms: 15000,
});
```

- **`meta.exit`** (required string): the Guard exit label under which calls to this operation's MCP tool are judged by the Guard's information-flow exit table. It must be one of: `EXIT-LLM`, `EXIT-ANSWER`, `EXIT-SEND-INTERNAL`, `EXIT-SEND-PARTNER`, `EXIT-SEND-UNREGISTERED`, `EXIT-WORK-WRITE`, `EXIT-ORIGINAL-MODIFY`, `EXIT-DECLASSIFY`, `EXIT-BOARD`, `EXIT-LOG`, `EXIT-STDIO`, `EXIT-NET`, `EXIT-HANDOFF`, `EXIT-APPROVAL-VIEW`. External operations that act on or send to an outside counterparty use `EXIT-SEND-PARTNER` (this also marks the tool as an external send). Note: `config/labels.default.json` is a different thing — it maps path prefixes to data labels (`c`/`i`) for the Guard host and is not a list of exit labels.
- **`meta.control`** (required `string[]`): the argument names that decide **where or on what** the operation acts (destination, target, ref, path), as opposed to payload/data arguments whose content labels are judged by the exit table. List every such argument, e.g. the `target_from.arg` (`['item_id']` above); use `[]` if there is none. Control arguments are checked by the Guard against the signed task's pinned values, so an agent cannot redirect the operation to an unpinned destination.

### 3.2 `export function resolveTarget(req, ctx)` — Pure & Deterministic

- Must return the **exact same canonical `plan`** for identical inputs (no timestamps, no random IDs, no mutable counters).
- Validate every argument strictly and return `{ ok: false, code: 'SHORT_UPPER_CODE' }` on invalid input.
- Never include raw secrets/tokens in `plan`, `bind`, `body`, `facts`, or `preview_note`.
- If `budget_source` is configured in `actuators.json`:
  - `plan.bind[amount_field]` (and `args[amount_field]`) must be a positive safe integer (`>= 1`).
  - If `plan.facts` includes `amount_field` or `amount_minor`, it **must equal** the exact derived amount (any mismatch fails closed with `GRANT_BUDGET_METRIC_BAD`).
- If `precondition_mode !== "none"`:
  - Return `plan.precondition = { enforced_by: '<same as manifest>', kind: '<e.g. etag>', expected: '<string|number>' }`.
- `plan.preview_note` (optional, `<= 256` chars):
  - Must contain no control characters, ANSI escapes, zero-width characters, or BiDi override/isolate characters.
  - Must **not** contain reserved core field labels at the start of any line (`op_kind:`, `target_id:`, `target_kind:`, `risk_class:`, `reversible:`, `amount:`, `unit:`, `exponent:`, `precondition:`, `body_sha256:`, `body_length:`).

```js
export function resolveTarget(req) {
  const a = req && req.args && typeof req.args === 'object' ? req.args : null;
  if (!a || typeof a.item_id !== 'string' || !/^[A-Za-z0-9._/-]{1,120}$/.test(a.item_id)) {
    return { ok: false, code: 'ITEM_ID_BAD' };
  }
  const target_id = 'myservice:' + a.item_id;
  const content = JSON.stringify({ item_id: a.item_id, new_value: a.new_value });
  const body_digest = sha(content);
  return {
    ok: true,
    plan: {
      target_kind: meta.target_kind,
      target_id,
      body: { content, content_type: 'application/json' },
      body_digest,
      bind: { item_id: a.item_id, new_value: a.new_value, expected_etag: a.expected_etag, body_digest },
      expected_claims: { item_id: a.item_id, new_value: a.new_value, expected_etag: a.expected_etag },
      precondition: { enforced_by: 'remote_cas', kind: 'etag', expected: a.expected_etag },
      preview_note: 'Update ' + a.item_id,
      facts: { item_id: a.item_id },
      args: { item_id: a.item_id, new_value: a.new_value, expected_etag: a.expected_etag },
    },
  };
}
```

`plan.expected_claims` (optional, flat `string | number` values) declares what the counterparty record must show. Its keys are recorded as `claim_keys` at `begin`, and `verify()` reconciliation compares `observed` against these expected values, so include every field you want checked on read-back (e.g. identifiers, amounts, expected status). Like `claims`, use only values derivable deterministically from the request.

### 3.3 `export async function execute(plan, key, ctx)`

- Signature: `(plan, idempotencyKey, ctx)` where `key` is the Broker's hex `attempt_id` (`16..64` hex chars) and `ctx.config` is the Broker's per-operation config JSON (`actuator-config/<op_kind>.json`).
- Load credentials strictly inside `execute`/`verify` from an owner-only `0600`/`0400` file path in `ctx.config`. Reject symlinks and group/world-readable files.
- Send `key` as the counterparty idempotency key (e.g. `X-Idempotency-Key` or `Idempotency-Key`). Use `precondition_mode: "remote_cas"` ONLY when the real counterparty enforces atomic server-side CAS (e.g. AWS S3 `VersionId` or an endpoint that honors `If-Match` on writes); when the real API rejects `If-Match` on unsafe requests (such as real GitHub REST `PATCH /issues/{n}`, which returns HTTP 400), declare `precondition_mode: "broker_recheck"`, perform a live `GET` immediately before the write, and document the non-atomic `GET`→`PATCH` race window.
- Return one of:
  - `{ outcome: 'DELIVERED', record_ref: key, claims: { ... }, code: 'OK' }` — confirmed committed.
  - `{ outcome: 'PENDING', record_ref: key, claims: { ... }, code: 'PENDING' }` — accepted asynchronously, not yet final.
  - `{ outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'PRECONDITION_FAILED' }` — **only** when you know with certainty the request did NOT execute (e.g. HTTP `412`, `409`, `400`, `401`, `404`, `428`).
  - `{ outcome: 'UNKNOWN', record_ref: key, claims: { ... }, code: 'TRANSPORT_ERROR' }` — **always** on timeout, dropped connection, `429`, `5xx`, or malformed response. Never return `NOT_SENT` when execution may have occurred.
- Keep `claims` flat (`string | number` values) matching the keys `verify()` returns in `observed`.
- **`claims` must be deterministic across outcomes:** on `outcome: 'UNKNOWN'` (e.g. `lost_after_commit`) `execute()` has no counterparty response, so `claims` must contain **only fields derived deterministically from `plan`** (and the idempotency key / `attempt_id`). Never put server-generated values such as `new_version`, `server_tx_id`, or a timestamp in `claims`; otherwise the `DELIVERED` and `UNKNOWN` paths emit different `claims`, and reconciliation after a lost response fails with `MISMATCH`.

### 3.4 `export async function verify(receipt, ctx)`

- `receipt` contains `attempt_id`, `lookup_k`, `record_ref`, and `claim_keys`.
- Query the counterparty using `attempt_id` (or `record_ref`).
- Return:
  - Found: `{ reachable: true, found: true, evidence_tier: 'E3', attempt_id_matched: true, observed: { ...same keys as claims... } }` (for `delete` with versioned tombstones, also set `tombstone_verified: true`).
  - Authoritatively not found (complete lookup, e.g. 404 or `has_more: false`): `{ reachable: true, found: false, lookup_complete: true, evidence_tier: 'E3', attempt_id_matched: true, observed: {} }`.
  - Pending: `{ reachable: true, found: true, pending: true, evidence_tier: 'E2', observed: {} }`.
  - Any error, timeout, `429`, `5xx`, malformed JSON, or unexhausted pagination (`has_more: true`): **fail closed** with `{ reachable: false, found: false, observed: {} }` — **never** `found: false` with `reachable: true`.

### 3.5 Secret Redaction (`sanitizeSecret`)

Never include tokens, API keys, `Authorization` headers, or raw counterparty error bodies in returned `code`, `record_ref`, `claims`, `observed`, or `preview_note`. Pass any diagnostic string through a `sanitizeSecret(text, secret)` helper.

---

## Step 4 — Write `conformance-fixture.mjs`

The independent Conformance Kit (`tools/conformance-kit.mjs`) starts a real unmodified `guard-broker` and real unmodified `guard-mcp` + `guard-approve-mcp` and judges pass/fail solely from the HMAC ledger, Broker/MCP responses, and your mock server's independent commit counter.

Export `export async function createFixture({ tmpDir })` returning:

| Property | Type | Purpose |
|---|---|---|
| `actuatorConfig` | `object` | Written by the kit to `actuator-config/<op_kind>.json` (e.g. `{ api_base, token_file, http_timeout_ms }`) |
| `targetKind` | `string` | Must match `meta.target_kind` |
| `targetPattern` | `string` | Glob pattern matching all valid args (e.g. `'myservice:org/*'`) and excluding `outOfScopeArgs` |
| `delegationConditions` | `Condition[]` | Optional array of delegation conditions (may be `[]`) |
| `validArgs` | `object` | Used for determinism, preview tamper, and normal execute+verify |
| `secondValidArgs` | `object` | Used for `lost_after_commit` + Broker restart |
| `thirdValidArgs` | `object` | Used for `lost_before_commit` + Broker restart |
| `fourthValidArgs` | `object` | Used for `verify_unreachable` safe-stop |
| `mcpValidArgs` | `object` | Used for real `guard-mcp` + `guard-approve-mcp` E2E |
| `outOfScopeArgs` | `object` | Otherwise valid args whose target lies outside `targetPattern`. The kit calls `actuate_prepare` with them and requires `DENIED` with reason `DELEGATION_TARGET_OUT_OF_SCOPE` (and 0 commits). |
| `canarySecret` | `string` | Fake token written to `token_file`; kit verifies **0 bytes** appear in all responses, logs, and ledger |
| `countCommitted` | `() => number` | Returns independent count of committed operations on the mock server |
| `tamperLatest` | `() => void` | Mutates the latest committed record on the mock server so `verify()` returns `MISMATCH` |
| `restoreLatest` | `() => void` | Restores the mutated record so `verify()` returns `MATCH` |
| `injectFault` | `(name) => void` | Handles `'lost_after_commit'`, `'lost_before_commit'`, and `'verify_unreachable'` |
| `clearFaults` | `() => void` | Clears any active faults (important: keep `verify_unreachable` active until `clearFaults()` is called, because the Broker calls `verify()` both immediately after `UNKNOWN` and on `actuate_verify`) |
| `cleanup` | `async () => void` | Stops the mock server cleanly |

**Sequential use of one mock server:** all fixture argument sets are sent to the **same** mock server instance, in this order: `validArgs` (normal execute, commits) → `secondValidArgs` (`lost_after_commit`, commits) → `thirdValidArgs` (`lost_before_commit`, normally does not commit) → `fourthValidArgs` (`verify_unreachable` with `lost_before_commit`, normally does not commit) → `mcpValidArgs` (MCP E2E, commits). For `remote_cas` operations, each set must still satisfy its precondition given the commits made by the earlier sets: either target a **distinct resource** per set, or carry the `expected` version/ETag that the resource will actually have when that set is sent. Otherwise a later call is rejected by the counterparty (`412`/`409` → `NOT_SENT`) and the corresponding check fails.

---

## Step 5 — Run the Independent Conformance Kit

```bash
node tools/conformance-kit.mjs \
  --manifest path/to/actuators.json \
  --op myservice.update \
  --fixture path/to/conformance-fixture.mjs
```

Add `--json` for machine-readable output. Every check (`C1`–`C9`) must report `PASS` and exit code `0`, including `C9.zero_core_edit` proving `src/` is unchanged.

If you want to control where temporary files go (the kit falls back to the OS temp directory when `TMPDIR` is unset), point `TMPDIR` at an existing writable **short absolute** directory (at most **78 bytes**, because the kit puts Unix domain sockets under `TMPDIR` and Unix sockets have a 107-byte path limit; avoid `TMPDIR="$PWD/.tmp-run"` in deep directories and never pass a relative path):

```bash
mkdir -p /tmp/ig-kit && chmod 700 /tmp/ig-kit
TMPDIR=/tmp/ig-kit node tools/conformance-kit.mjs \
  --manifest path/to/actuators.json \
  --op myservice.update \
  --fixture path/to/conformance-fixture.mjs
```

To avoid `/tmp` altogether, substitute any other short absolute writable directory you own (mode `0700`). The kit removes its own `ckit-*` / `cks-*` subdirectories on exit.

## Step 6 — Register in a Workspace & Issue a Grant from the `guard` CLI (optional)

A fresh workspace made by `node bin/guard.mjs init --dir DIR` only knows the built-in operations until you register your external manifest in `DIR/broker/guard-broker.json` and restart the Broker. Its `owner/grant_signers` already includes `namespaces="immune-guard-grant-v1,immune-guard-grant-v2"`, so Grant v1 and Grant v2 both verify with no manual signer edit.

**1. Register your manifest in `DIR/broker/guard-broker.json` and restart the Broker:**

Add `"actuator_manifest"` (absolute path to your mode-`0600` `actuators.json`) and your operation's config entry under `"actuators"` (keeping the existing fields generated by `init`):

```json
{
  "actuator_manifest": "/abs/path/to/actuators.json",
  "actuators": {
    "stripetest.refund": {
      "api_base": "http://127.0.0.1:PORT",
      "api_key_file": "/abs/path/to/stripe_key"
    }
  }
}
```

Then restart the Broker so it loads the manifest:

```bash
node bin/guard.mjs down --dir DIR
node bin/guard.mjs up --dir DIR
```

**2. Issue a Grant:**

```bash
# Grant v1 (count limits) for a reversible, non-money, non-delete external operation
node bin/guard.mjs grant issue --dir DIR --op myservice.update --target 'myservice:*' --uses 5 --ttl 2h

# Grant v2 with amount/unit budget
node bin/guard.mjs grant issue --dir DIR --op myservice.update --target 'myservice:*' --uses 5 --ttl 2h \
  --budget-metric amount --budget-unit JPY --max-total 5000 --max-per-op 1000

# High-risk external operation (money, delete, reversible: false): D2=B bounded Grant v2
node bin/guard.mjs grant issue --dir DIR --op stripetest.refund --target 'stripe-test:pi_*' --uses 5 --ttl 2h \
  --budget-metric amount --budget-unit JPY --max-total 5000 --max-per-op 1000 --budget-window 3600:2000 --allow-high-risk
```

Any `--budget-*`, `--max-total`, `--max-per-op` or `--allow-high-risk` flag makes a Grant v2. `--max-per-op` must not exceed `--max-total`, and `--budget-window SECONDS:MAX_AMOUNT` needs `60 <= SECONDS <= 86400`. `--json` prints one JSON line with `grant_id`; `node bin/guard.mjs grant list --dir DIR` shows each grant's state and, for Grant v2, its budget. `--parent GRANT_ID` issues a narrower grant that spends from that grant and ends with it ([chains](V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants)).

**3. Expose the external operation as an MCP tool in a `guard init` workspace (optional):**

To make your external operation callable from an MCP client through `DIR/mcp/guard-mcp.json`:

1. **Add a delegation** for the new operation to `DIR/broker/delegations.json` (mode `0600`) and compute its canonical SHA-256 (for example with `delegationSha` from `src/delegation.mjs`). A `parent` field places it under another delegation ([chains](V09-OPERATIONS.md#9-narrowing-chains-of-delegations-and-grants)).
2. **Register the manifest, tool name, and delegation** in `DIR/mcp/guard-mcp.json` (mode `0600`) — add `"actuator_manifest"`, append the tool name (from `meta.tool`, e.g. `"stripe_test_refund"`) to `"expose"`, and add the operation's delegation SHA-256 under `guard_wiring.host_options.delegations`:

```json
{
  "actuator_manifest": "/abs/path/to/actuators.json",
  "expose": ["git_push_commits", "stripe_test_refund"],
  "tool_table_pin": "<paste output of guard pin tool-list below>",
  "guard_wiring": {
    "host_options": {
      "delegations": {
        "git.push_commits": "<existing-sha256>",
        "stripetest.refund": "<new-delegation-sha256>"
      }
    }
  }
}
```

3. **Recompute `tool_table_pin`** with `--manifest` (passing the exact `expose` list in order) and paste the resulting 64-hex hash into `DIR/mcp/guard-mcp.json`:

```bash
guard pin tool-list --manifest /abs/path/to/actuators.json git_push_commits stripe_test_refund
```

4. **Allow the tool in the workspace charter and re-sign it:** add the new tool name (e.g. `"stripe_test_refund"`) to the `"tools"` array in `DIR/charters/local/task.json`, then re-sign the charter with the owner key (include `--local` for a `light` profile workspace):

```bash
node tools/guard-charter.mjs sign --dir DIR/charters/local --key DIR/owner/owner_ed25519
node tools/guard-charter.mjs sign --dir DIR/charters/local --key DIR/owner/owner_ed25519 --local
```

5. **Restart the Broker and reconnect your MCP client:**

```bash
node bin/guard.mjs down --dir DIR
node bin/guard.mjs up --dir DIR
```

Once reconnected, `tools/list` exposes `stripe_test_refund` alongside `git_push_commits` and `guard_status`.

---

## Common Failure Codes & Fixes

| Code | Cause | Fix |
|---|---|---|
| `ACTUATOR_META_BAD` | Missing `meta.exit`, `meta.control`, `meta.target_kind`, `meta.target_ns`, `meta.reversible`, or `meta.widens_authority` | Export all required `meta` fields (see Step 3.1) |
| `RISK_CLASS_MISMATCH` | `meta.reversible` or `meta.risk_class` differs from `actuators.json` | Align `meta` with `actuators.json` |
| `PRECONDITION_MODE_MISMATCH` | `meta.precondition_mode` or `plan.precondition.enforced_by` differs from `actuators.json` | Match `enforced_by` to `actuators.json` `precondition_mode` |
| `PRECONDITION_MISSING` | `precondition_mode !== "none"` but `plan.precondition` is missing or malformed | Return `{ enforced_by, kind, expected }` from `resolveTarget()` |
| `PRECONDITION_MODE_FORBIDDEN` | `precondition_mode: "none"` on `money`/`delete`, or missing `precondition_required: false` | Use `remote_cas`/`broker_recheck` for `money`/`delete`, or set `precondition_required: false` |
| `GRANT_FORBIDDEN_OP` | Attempting to register a grant for `widens_authority: true`, or a high-risk op (`reversible: false`, `money`, `delete`) without owner-signed Grant v2 + `allow_high_risk: true` + `max_per_op` + `max_total` + `per_window` + TTL + `budget_source` | Expected fail-closed behavior; use per-call approval cards or a complete bounded Grant v2 (never allowed for `widens_authority: true`) |
| `GRANT_TARGET_BAD` | `target_pattern` contains disallowed characters (e.g. `#`, space) | Use only `[A-Za-z0-9._:@/+*-]` in `target_id` and `target_pattern` |
| `TARGET_CHANGED` | `meta.target_from` (`prefix + args[arg]`) does not equal `plan.target_id` | Make `target_from` construct the exact `plan.target_id` |
| `GRANT_BUDGET_METRIC_BAD` | Missing/non-integer amount, or `plan.facts` contradicts `bind`/`args` | Use positive safe integers and keep `facts` consistent with `bind`/`args` |
| `PREVIEW_FORBIDDEN_CHARS` / `PREVIEW_NOTE_FORGED_LABEL` | Control/zero-width/BiDi char or reserved core label in `preview_note` | Keep `preview_note` plain text `<= 256` chars without `amount:`, `op_kind:`, etc. |
| `EVIDENCE_TIER_BELOW_MIN` / `E1_OWNER_SIG_REQUIRED` | `max_evidence_tier` is below default floor (`E3` for `money`/`delete`, `E2` for others) without signed Delegation v2 `E1` opt-in | Raise `max_evidence_tier` to `E2`/`E3` or use owner-signed Delegation v2 `allow_e1_sig` |

---

## Async / Long-Running Operations (Optional)

Use this when the counterparty accepts a job and finishes it later, such as a deployment to a staging environment. See [`examples/ops/staging-deploy/`](../examples/ops/staging-deploy/).

1. In `actuators.json`, add `"execution_mode": "async"` to the operation. Optionally declare `"execution_mode": "async"` in `meta` as well; if both are present they must agree.
2. Keep `resolveTarget(req, ctx)` synchronous and derive the plan from the signed arguments. Put live precondition checks in `execute()`.
3. In `execute(plan, key, ctx)`, send `key` (the attempt id) as the counterparty idempotency key, start the job, and return `{ outcome: 'PENDING', record_ref: <job_id>, claims: { ... } }` as soon as the counterparty accepts it. Return `NOT_SENT` only when the job certainly did not start, and `UNKNOWN` when it may have started.
4. In `verify(receipt, ctx)`, look up the job by `record_ref` (or by the attempt key):
   - still running: `{ reachable: true, found: true, pending: true, job_status: 'started' | 'running' }`;
   - failed or timed out: `{ reachable: true, found: true, failed: true, job_status: 'failed' | 'timed_out', error_code, side_effect_free, not_executed }`. On `timed_out` or any mid-execution failure, set `side_effect_free: false, not_executed: false` so the Broker retains any Grant v2 reservation. Only set `side_effect_free: true, not_executed: true, lookup_complete: true` after an independent read-back proves the target was never modified (pre-start rejection).
   - succeeded: query the target environment's **current** state independently and return `observed: { env, artifact_sha }`, `expected: { env, artifact_sha }` and `readback_at`. The core decides `MATCH` or `MISMATCH`; do not decide it yourself, and never report the submission response as the observed state.
5. The agent follows progress with `guard_status` and the `pending_id`: `started` / `running`, then `succeeded` (`verification: "MATCH"`), `mismatch` (`ARTIFACT_SHA_MISMATCH` or `ENVIRONMENT_MISMATCH`), or `failed` (`JOB_FAILED` / `JOB_TIMED_OUT`). `mismatch` and `failed` are returned with `isError: true`.

Enable the built-in `deploy.staging_release` operation in one command (works on Linux and macOS `light` + Cursor MCP; multi-file writes roll back atomically if any step fails):

```bash
node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"
node bin/guard.mjs doctor --dir ~/guard-ws
```

This is a practice example for the bundled mock staging server (`examples/ops/staging-deploy/mock-staging-server.mjs`), not an integration with a real deployment service. Point it at that server by editing `broker/actuator-config/deploy.staging_release.json` (`api_base` + `token_file`), or by exporting `GUARD_STAGING_DEPLOY_URL` and `GUARD_STAGING_DEPLOY_TOKEN` when running `node bin/guard.mjs up --dir ~/guard-ws`.

Run the examples end to end:

```bash
node --test test/staging-deploy-async.test.mjs test/guard-add-op.test.mjs
```
