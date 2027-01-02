# ORIMUSU Broker Generic v1 — One-Command Offline Demo (`examples/ops/generic-demo/`)

- Operation: `demo.ticket` (registered solely via an external adapter + static manifest; **0 bytes** edited in `src/`)
- No external network, no PAT or API keys, zero external dependencies.

## How to Run (1 Command)

```bash
node examples/ops/generic-demo/run-demo.mjs
```

Requirements: Node.js 22.15+, `/usr/bin/ssh-keygen`, and a C compiler (`cc`) to build the Broker helper binaries (`src/set-nondumpable.c` and `src/broker-peercred.c`) inside a temporary working directory.

## Files

| File | Description |
|---|---|
| `run-demo.mjs` | Demo runner. Starts a real `tools/guard-broker.mjs` process and exercises the direct Broker path end to end |
| `demo-op.mjs` | External adapter `demo.ticket` (a mock ticket operation backed by a local append-only file). Lives outside `src/` and is loaded only via the static manifest |

## What the Demo Verifies (47/47 Checks)

1. **Zero-edit core registration:** registers `demo.ticket` using only `demo-op.mjs` and a mode `0600` static manifest, confirming the SHA-256 digest of `src/` is unchanged and `src/` contains 0 references to `demo.ticket`.
2. **Delegation & out-of-scope refusal:** computes `delegation_sha` with `guard delegation sha --manifest` (confirming `DELEGATION_MALFORMED OP_KIND` without `--manifest`), and verifies refusal for `DELEGATION_CONDITION_VIOLATED`, `DELEGATION_TARGET_OUT_OF_SCOPE`, and missing proof (`IFC_PROOF_REQUIRED`).
3. **Owner approval card → execute → read-back:** `CARD_PENDING` → owner signs the card statement and calls `actuate_approve` → retry returns `DELIVERED` → `actuate_verify` returns `MATCH`.
4. **Tamper detection:** mutating the target store returns `MISMATCH` (held as `UNVERIFIED`); restoring it returns `MATCH`.
5. **Lost response & Broker restart:**
   - `lost_after_commit` → `SIGKILL` restart → retry causes 0 duplicate executions → `verify` returns `MATCH` (`delivered`)
   - `lost_before_commit` → restart → 0 automatic retries → `verify` returns `NOT_FOUND` (`not_executed`)
   - Unreadable store → `SIGKILL` restart → safe stop as `UNREACHABLE` (`resolved: null`) → owner calls `actuate_resolve`
6. **HMAC-chained journal:** verifies `chain: "ok"`, `anchor: "ok"`, full `begin → end → verify → resolve` lifecycle per `attempt_id`, and `JOURNAL_CHAIN_BAD` detection when a single line is altered in memory.
7. **Cleanup:** stops only the child PID recorded by the demo in `finally` (never `pkill`) and removes the temporary directory.

## Expected Output

- Ends with `[SUMMARY] 47/47 checks PASS` and `DEMO RESULT: PASS` with exit code 0 (about 1–2 seconds).

## Scope & Notes

- This demo exercises the **direct Broker path**. For the MCP path, see `test/generic-v1-h11-mcp.test.mjs`, `examples/ops/stripe-test-refund/`, and [`docs/ADD-OPERATION-GUIDE.md`](../../../docs/ADD-OPERATION-GUIDE.md) section 3.5.
- Approval mode uses a local throwaway key (`test`) for practice, not a production deployment.
- Fault injection (`lost_after_commit`, etc.) is a test feature of the demo adapter, not of Guard Core.
