# v0.9 Operational Contracts: Local Verification Guide

This guide covers the operational contracts shipped in the `orimusu-broker` package. Section 1 points to the supported ways of adding an operation; sections 2 to 12 can be run directly from an extracted npm tarball (`package/`) or repository checkout, using only modules shipped in the package (zero external dependencies, no network, no `.git`, no `test/`).

All commands below run from the extracted package root (`cd package` for an `npm pack` tarball, or `cd broker-0.8.0-rc1` for a GitHub source archive).

---

## 1. Custom Operations: External Manifests and `mcp.call`

The generic HTTP and local-tool adapters described here in earlier revisions are no longer shipped. Use one of these instead:

- **External manifest**: write an adapter module and register it in an owner-managed `actuators.json`. See [Adding a New Operation](ADD-OPERATION-GUIDE.md) and the examples under `examples/ops/`.
- **`mcp.call`**: reach an existing tool through an owner-configured upstream MCP server. The agent names only a configured upstream id and a pinned tool. See `examples/actuator-config/mcp.call.json.example`; for the shared configuration shape see [MCP quickstart](MCP-QUICKSTART.md).

An external adapter runs with the Broker's authority and the Broker does not restrict where that adapter connects. The manifest author must restrict destinations in the adapter itself: take them from owner-managed configuration, never accept a URL, host or command from the agent, refuse redirects, and allow only the hosts and paths the operation needs.

---

## 2. Comparing Policies (`guard policy diff`)

- `guard policy diff --to FILE` compares a candidate `gate.json` (or policy draft) with the workspace policy. `--from FILE` compares with another file instead.
- Both policies are verified first (section 10). The list names each changed class, argument rule and setting. `!` (or `loosened: true` in `--json`) marks changes that can be read as loosening; an unmarked change may still need review.
- To see how recorded calls would change, use `guard policy replay` with `--baseline` ([Wave 2 Adoption Guide](WAVE2-ADOPTION.md)).

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { diffPolicy } from './src/security/policy-migration.mjs';
const before = { classes: { '*': 'DENY', 'app/send': 'APPROVE' } };
const after = { classes: { '*': 'DENY', 'app/send': 'ALLOW' } };
assert.deepEqual(diffPolicy(before, after), [{ at: 'classes.app/send', kind: 'loosened APPROVE -> ALLOW', loosened: true }]);
console.log('V09-POLICY-DIFF-OK');
"
```

Expected output: `V09-POLICY-DIFF-OK`.

---

## 3. Key-Rotation-Spanning Witness Audit Chain (`witness-anchor.mjs`)

- **Module**: `./src/security/witness-anchor.mjs`
- **Functions & argument order**:
  - `initWitnessKeyring(keyringPath)` — creates epoch 1 (`key_v1`) and `<keyringPath>.rotations.jsonl`.
  - `rotateWitnessKey(keyringPath, { reason })` — generates epoch `N+1` authenticated by epoch `N`'s key HMAC.
  - `verifyWitnessKeyringChain(keyringPath)` — verifies all rotation links and enforces `active_epoch === epochs` and `active_key_id === 'key_v' + epochs` (rejects retired-key downgrades with `KEYRING_CORRUPT`).
  - `appendRotatedWitnessEntry(logPath, keyringPath, payload)` — appends a hash-chained entry authenticated with the current active epoch key.
  - `verifyRotatedWitnessChain(logPath, keyringPath)` — note the argument order: **1st argument is the audit `logPath`, 2nd argument is `keyringPath`** (the rotation log defaults to `<keyringPath>.rotations.jsonl`).

### Copy-pasteable local verification (`key_v1 -> key_v2 -> key_v3`)

```sh
node --input-type=module -e "
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { initWitnessKeyring, rotateWitnessKey, verifyWitnessKeyringChain, appendRotatedWitnessEntry, verifyRotatedWitnessChain } from './src/security/witness-anchor.mjs';

const dir = mkdtempSync(join(process.env.HOME, '.orimusu-v09-kr-'));
try {
  const keyringPath = join(dir, 'witness.keyring.json');
  const logPath = join(dir, 'audit-rotated.jsonl');
  initWitnessKeyring(keyringPath);
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'BOOT', epoch: 1 });
  rotateWitnessKey(keyringPath, { reason: 'scheduled_rotation_1' });
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', epoch: 2 });
  rotateWitnessKey(keyringPath, { reason: 'scheduled_rotation_2' });
  appendRotatedWitnessEntry(logPath, keyringPath, { event: 'CHECKPOINT', epoch: 3 });
  const krCheck = verifyWitnessKeyringChain(keyringPath);
  const chainCheck = verifyRotatedWitnessChain(logPath, keyringPath);
  console.log(JSON.stringify({ keyring_ok: krCheck.ok, active_epoch: krCheck.active_epoch, chain: chainCheck }, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
"
```

Expected output: `keyring_ok: true`, `active_epoch: 3`, `chain.ok: true`, `chain.count: 3`, `chain.epochs_verified: [1, 2, 3]`.

---

## 4. Server-Side Tenant for Stops and Budgets (`tenant-isolation.mjs`)

- **Module**: `./src/security/tenant-isolation.mjs`
- **Configuration**: `identity` in `broker/guard-broker.json` (`tenant`, and `agent_tenants` mapping an agent to its own tenant), and `tenant` and `agent` in `mcp-gate/gate.json`. Without `agent`, the workspace's `guard.json` agent is used. A tenant or agent sent by a caller has no effect.
- **One tenant**: actuate, the MCP gate, the HTTP surface and information-flow tracking resolve the tenant here. When `gate.json` has no `tenant`, the gate and HTTP use the tenant that `guard-broker.json` gives their agent. When both name a tenant for that agent and they differ, the gate, HTTP, `guard pin`, the Broker and `guard try` refuse with `IDENTITY_TENANT_CONFLICT`.
- **Pin**: the tenant in force, including one taken from `guard-broker.json`, is covered by the owner-signed pin. Changing it gives `MCP_PIN_STALE` until you pin again.
- **Stops**: tenant-scoped kill-switch stops apply to that tenant on every entry. An entry without a tenant obeys every tenant stop.
- **Budgets**: actuate keeps one cumulative budget per tenant, across its agents and uids, and checks it in both `actuate` and `actuate_prepare`. Without a tenant it keeps one per caller uid. The MCP gate and HTTP share one budget and one approval cooldown, keyed by the workspace, tenant and agent.
- **Upgrading**: spending recorded under the earlier keys still counts. Actuate adds earlier per-uid spending of that tenant's uids within the window, and the gate and HTTP move usage recorded before this tenant applied over to it.

This is not full multi-tenant isolation. Tenants in one workspace share its journals, policies, credentials and process. Actuate's budget and the gate and HTTP budget are separate stores, and actuate's approval cooldown stays per caller uid. A gate or HTTP process that cannot read `guard-broker.json`, as with a separately owned Broker in the `strict` profile, takes no tenant from it. Such a process also cannot read the Broker's kill switch and refuses calls (see [STRICT-DEPLOY.md](STRICT-DEPLOY.md)). To keep tenants apart, give each its own workspace under its own OS user.

```sh
node --input-type=module -e "
import assert from 'node:assert/strict';
import { parseBrokerIdentity, tenantResolver, gateIdentity } from './src/security/tenant-isolation.mjs';
const identity = { tenant: 'acme', agent_tenants: { 'agent:b': 'beta' } };
assert.equal(tenantResolver(parseBrokerIdentity(identity))('agent:b'), 'beta');
assert.equal(gateIdentity('.', { agent: 'agent:a' }, { identity }).tenant, 'acme');
assert.throws(() => gateIdentity('.', { agent: 'agent:a', tenant: 'other' }, { identity }), { code: 'IDENTITY_TENANT_CONFLICT' });
console.log('V09-TENANT-SCOPE-OK');
"
```

Expected output: `V09-TENANT-SCOPE-OK`.

---

## 5. Policy Snapshots, Drift, Rollback and Explain (`policy-migration.mjs`)

- **Snapshots**: `guard pin mcp` and `guard pin http` keep a copy of the policy they pin and list what changed since the policy pinned before. `guard policy snapshot [--label NAME]` keeps one on request, and `guard policy enforce --dir DIR` keeps the policy it replaces. `guard policy history` lists them. The latest 50 are kept in `mcp-gate/policy-history/` (0600).
- **What is kept**: every `gate.json` setting except `format`, `principal`, the owner key settings and `upstreams`.
- **Integrity**: each snapshot's SHA-256 is written to `mcp-gate/policy-journal.jsonl`. A snapshot that no longer matches is refused with `POLICY_SNAPSHOT_TAMPERED`. Snapshots are not signed by the owner, which is why a restored policy needs a new pin.
- **Drift**: `guard policy drift [--snapshot ID]` shows what `gate.json` changed since a snapshot, the latest by default.
- **Rollback**: `guard policy rollback --snapshot ID` verifies the policy, keeps the current one and writes the old one back to `gate.json`. `--dry-run` only shows the changes. Run `guard pin mcp` or `guard pin http` to put it in force.
- **Explain**: `guard policy explain --tool SERVER/TOOL --args JSON` shows the class, DLP, hard-deny and argument-rule steps for one call. It does not include pin decisions, budgets already spent, grants, information-flow holds or kill switches.
- An existing workspace needs no migration: its next pin keeps the first snapshot.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { explainCall } from './src/security/policy-migration.mjs';
const policy = {
  classes: { '*': 'DENY', 'pay/refund': 'LOGGED', 'pay/send': 'LOGGED' },
  arg_rules: {
    'pay/refund': { rules: [{ id: 'cap', action: 'DENY', when: { amount: { gt: 100 } } }, { id: 'small', action: 'LOGGED', when: { amount: { gte: 1 } } }] },
    'pay/send': { op_kind: 'payment.transfer', rules: [{ id: 'any', action: 'ALLOW', when: { amount: { gte: 0 } } }] },
  },
};
assert.equal(explainCall(policy, 'pay/refund', { amount: 50 }).decision, 'LOGGED');
assert.equal(explainCall(policy, 'pay/refund', { amount: 500 }).steps.at(-1).rule_id, 'cap');
assert.equal(explainCall(policy, 'pay/send', { amount: 1 }).steps.at(-1).reason, 'OUT_OF_SCOPE_OP_HARD_DENY');
console.log('V09-POLICY-EXPLAIN-OK');
"
```

Expected output: `V09-POLICY-EXPLAIN-OK`.

---

## 6. Offline Audit Evidence Bundle (`guard evidence`)

- **Modules / CLI**: `./src/security/evidence-bundle.mjs`, `guard evidence export|verify`. Nothing is exported unless this command is run.
- `guard evidence export --dir DIR --out BUNDLE [--only JOURNAL,...] [--key FILE] [--json]` checks the journals of a stopped workspace and writes one redacted JSON Lines file per journal, with `evidence-manifest.json` and the owner's signature (`EVIDENCE_BUSY` while the Broker or the MCP shell runs, `EVIDENCE_JOURNAL_BAD` when a journal does not check out). The bundle must lie outside the workspace. The kill switch and the MCP shell's journals are read where `guard-broker.json` and `mcp/guard-mcp.json` put them. If `mcp/guard-mcp.json` does not load as `guard-mcp` would load it, export stops with `EVIDENCE_CONFIG_BAD` unless `--only` names no `shell_*` journal.
- `guard evidence verify --from BUNDLE --pubkey owner.pub [--json]` checks offline that the holder of that key signed the manifest and that every file matches it.
- Journals: `broker`, `webhook`, `broker_dlp`, `broker_kill_switch`, `kill_switch`, `kill_switch_default` (the workspace's `kill-switch` directory when another `kill_switch.dir` is configured), `gate` (MCP gate and HTTP, sealed segments included), `gate_policy`, `gate_memory`, `gate_dlp`, `gate_monitor`, `shell_blocks`, `shell_clear_nonces`, `shell_approvals` and `shell_guard`. The unchained gate log `audit.jsonl`, `tool-integrity.jsonl` and grant usage files are not included.
- Redaction: fields named for secrets, signatures, statements or nonces become `[REDACTED]`, and so do secrets and personal data that DLP recognizes and known nonces repeated in other fields. Journal keys are never exported, and the journals' per-row chain values are left out.
- What remains: times, operation kinds, outcomes, target ids, agent names and summaries of MCP gate and HTTP arguments and the arguments kept in the memory ledger, after the redaction above. Review a bundle before sharing it.
- Limit: because the rows are redacted, a reader cannot recompute the journals' own chains. The manifest names the head of each journal at export, which ties the bundle to that journal for the workspace owner.

## 7. Load Limit (Broker Socket and HTTP)

- The Broker handles at most 64 outstanding `actuate`, `actuate_prepare` and `webhook_send` requests at once, and the HTTP surface at most 64 authenticated requests. Beyond that a request is refused before anything is recorded or spent (`BROKER_OVERLOADED`, HTTP 503 `HTTP_OVERLOADED`). Only requests in progress count: an open connection holds no slot, and HMAC, health, status and owner operations are not limited. Each MCP gate process handles its requests one at a time, and the MCP shell refuses requests beyond 16 in progress.
- Rate and spending are limited by `approval_ux.cooldown`, `prepare_rate` and the cumulative budget.

---

See [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) for what is verified locally versus what remains unverified externally.

---

## 8. Information-Flow Tracking (`ifc-taint.mjs`)

- **Module**: `src/security/ifc-taint.mjs`, on by default for actuate, the MCP gate and the HTTP surface.
- **Behavior**: findings of DLP, and outputs of sources the owner names, label the server-side agent. Outward calls by that agent are refused until the label expires or an owner-signed release covers the call. See [information-flow tracking](MCP-ARG-POLICY.md#information-flow-tracking).

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { IfcStore, ifcIdentity } from './src/security/ifc-taint.mjs';

const store = new IfcStore(null, { sensitive_tools: ['vault/get_secret'] });
const who = { id: ifcIdentity('alpha', 'agent:a') };
assert.equal(store.observeOutput(who, { server: 'vault', tool: 'get_secret' }, {}), null);
assert.equal(store.check(who, { op_kind: 'file.write' }), null);
const held = store.check(who, { op_kind: 'http.request' });
assert.equal(held.code, 'IFC_TAINT_EGRESS_BLOCKED');
console.log('V09-IFC-OK', held.labels.join(','));
"
```

Expected output: `V09-IFC-OK SECRET`.

---

## 9. Narrowing Chains of Delegations and Grants

- **Delegations** (`src/delegation.mjs`): add `"parent": "<delegation id>"` to a record in `delegations.json` and set its `delegator` to the parent's `agent`. Each link must keep the same operation and tenant, cover only targets its parent covers, keep or tighten every condition, expire no later, and keep a parent's card approval, `require_remote_cas` and evidence tier. Otherwise the Broker answers `DELEGATION_CHAIN_WIDENS` (or `DELEGATION_CHAIN_BAD` for the wrong `delegator`). The Broker checks the whole chain from the root on `actuate` and `actuate_prepare`, and again just before execution. Removing or changing a parent record ends everything below it (`DELEGATION_PARENT_MISSING`). `guard delegation sha` reports broken chains, and `tools/verify-actuate-record.mjs` takes the parent records as `parents_path`.
- **Grants** (`src/grant.mjs`): `guard grant issue ... --parent GRANT_ID` signs a grant with `parent_grant_id`. It is still signed by the owner. It must use the same version, operation and target kind, a pattern inside the parent's, and no larger uses, budget, `max_bytes`, windows or lifetime (`GRANT_CHAIN_WIDENS`). Every use also counts against each grant above, and a revoked, expired or used-up parent stops the grants below. The same applies to Grant v2 files read by the MCP gate and HTTP, where each parent file must be stored under its own id.
- A chain holds at most 4 links. Records without `parent` or `parent_grant_id` work as before. An agent cannot create a delegation or grant by itself: each link is written or signed by the owner.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { checkDelegation, delegationSha } from './src/delegation.mjs';
const root = { v: 1, delegator: 'owner', agent: 'agent:lead', op_kind: 'git.push', target: { kind: 'git_ref', id_pattern: 'git:refs/heads/feature/*' }, conditions: [], expires_at: '2030-01-02T00:00:00Z', approval: 'pre' };
const child = { ...root, delegator: 'agent:lead', agent: 'agent:helper', parent: delegationSha(root), target: { kind: 'git_ref', id: 'git:refs/heads/feature/x' }, expires_at: '2030-01-01T00:00:00Z' };
const store = new Map([[delegationSha(root), root]]);
const ctx = { agent: 'agent:helper', op_kind: 'git.push', now: Date.parse('2029-12-31T00:00:00Z'), lookup: (id) => store.get(id) };
assert.equal(checkDelegation(child, ctx).ok, true);
assert.equal(checkDelegation({ ...child, expires_at: '2030-01-03T00:00:00Z' }, ctx).reason, 'DELEGATION_CHAIN_WIDENS');
store.clear();
assert.equal(checkDelegation(child, ctx).reason, 'DELEGATION_PARENT_MISSING');
console.log('V09-DELEGATION-OK');
"
```

Expected output: `V09-DELEGATION-OK`.

---

## 10. Policy Verification (`policy-verifier.mjs`)

Verification always runs. `guard policy` commands, `guard pin mcp`, `guard pin http`, `guard mcp wrap-config`, presets and every load of `gate.json` (MCP gate and HTTP surface) use it. `guard policy verify [--policy FILE]` runs it on its own for a `gate.json`, a policy draft or a bare `arg_rules` file.

- **Errors** stop the command, and loading fails with `MCP_GATE_CONFIG_BAD`:
  - the existing checks of `classes`, `arg_rules` and `memory`, including assurance floors;
  - a key written twice in one JSON object (`DUPLICATE_JSON_KEY`); `guard http-serve` reports this refusal as `DUPLICATE_JSON_KEY` itself;
  - a required key that is forbidden or missing from `allowed_keys` (`SCHEMA_CONTRADICTION`);
  - a DENY rule that can never match (`UNREACHABLE_RULE`);
  - a `cumulative_budget` value that the budget would ignore or misread (`INVALID_BUDGET`).
- **Warnings** are shown by `guard policy` and the pin commands and do not stop anything: shadowed or contradictory rules, unreachable non-DENY rules, classes overridden by a stricter wildcard, unused argument rules, HIGH risk rules that run without approval, tools bound to a hard-denied operation (calls to them are still refused), protections that are off, and shadow mode.
- Pins made before this check existed stay valid unless the policy has one of these errors.

### Copy-pasteable local verification

```bash
node --input-type=module -e "
import assert from 'node:assert/strict';
import { verifyPolicy } from './src/security/policy-verifier.mjs';
const classes = { '*': 'DENY', 'app/send': 'LOGGED' };
const rule = (id, action, when) => ({ id, action, when });
const bad = verifyPolicy({ classes, arg_rules: { 'app/send': { rules: [rule('never', 'DENY', { n: { gt: 10, lt: 5 } })] } } });
assert.equal(bad.errors[0].code, 'UNREACHABLE_RULE');
const raw = '{\"classes\":{\"*\":\"DENY\",\"*\":\"DENY\"}}';
assert.equal(verifyPolicy(JSON.parse(raw), { raw }).errors[0].code, 'DUPLICATE_JSON_KEY');
const style = verifyPolicy({ classes, arg_rules: { 'app/send': { rules: [rule('a', 'APPROVE', { n: { gte: 0 } }), rule('b', 'LOGGED', { n: { gte: 5 } })] } } });
assert.equal(style.ok, true);
assert.equal(style.warnings[0].code, 'SHADOWED_RULE');
console.log('V09-POLICY-VERIFIER-OK');
"
```

Expected output: `V09-POLICY-VERIFIER-OK`.

---

## 11. Signed Workspace Backup and Restore (`guard backup`)

`guard backup` (`src/security/workspace-backup.mjs`) covers a whole workspace: the Broker journal, the gate and HTTP journal with its sealed segments, grants, idempotency keys, spent cards, denials, budgets, pins, the MCP shell's stores and Guard evidence, and the kill switch. Stop the Broker and the MCP shell first.

- `guard backup create --dir DIR --out BACKUP [--key FILE]` checks both journals and the MCP shell's Guard evidence and writes an owner-signed backup outside the workspace. It holds journal keys and secrets, but not the owner key.
- `guard backup verify --from BACKUP --pubkey FILE` checks the signature, every file and the journals.
- `guard backup restore --dir DIR --from BACKUP` needs the journals in the workspace to continue the backup. It only adds missing files and never replaces existing ones. Missing journal keys are checked against the local journal. Missing spent cards, idempotency keys, nonces and denials are put back. Missing grants, cards, pins and other configuration are not put back. A missing budget, shell store, shell Guard evidence file or live grant ledger is refused.
- `guard backup restore --dir DIR --from BACKUP --recover --pubkey FILE` rebuilds an absent workspace only under an external anchor with `require: "all"` that was in force at backup time and has not moved past the backup. It ends earlier cards and grants, refuses statements, grants and IFC releases issued before a cutoff 5 minutes (300 seconds) after the recovery, holds budgets and cooldowns for one window, sets the MCP shell config aside and engages the kill switch. Denials recorded after the backup are not recovered. Wait more than 5 minutes after the recovery before issuing new grants, statements or IFC releases; a grant issued sooner is refused with `GRANT_TIME_BAD`. The command prints that time, and `--json` gives it as `issued_after`.
- `guard backup compact --dir DIR --out BACKUP [--keep-days 7]` (or `--dry-run`) takes a backup, then removes cards and grants that expired longer ago than that. Journals, idempotency keys and target denials are kept.

---

## 12. Circuit Breaker for Execution

- **Module**: `src/security/circuit-breaker.mjs`, always on in `src/actuate.mjs` and `src/http/http-surface.mjs`.
- **Behavior**: After 10 failures in a row on one operation kind (`actuate`) or one server (HTTP), new executions there are refused with `CIRCUIT_BREAKER_OPEN` for 60 seconds. Then one trial call is let through: success closes the breaker and another failure opens it again.
- **What counts as a failure**: In `actuate`, an `UNKNOWN` outcome, or a `NOT_SENT` or failed target resolution whose code or HTTP status names a transport problem (timeout, connection lost, no answer, unavailable, rate limited, 5xx). Refusals of the request itself, such as a 4xx, count neither way. In HTTP, an executor that throws.
- **Refused before charging**: The check happens before a signed statement, card, grant, budget or HTTP idempotency key is used. `actuate_prepare` is refused too. An `actuate` call that was admitted before the breaker opened and has already consumed its signed statement goes on.
- **Unchanged**: A repeated `request_id` or a used idempotency key gets its usual answer, and read-back and `actuate_status` keep working. When the target is resolved locally, a body held as `UNKNOWN` is still answered with `UNKNOWN_PRIOR_SAME_BODY`.
- **State**: Kept in memory for the life of the process. A restart starts closed.
