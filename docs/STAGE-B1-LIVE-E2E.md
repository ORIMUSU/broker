# Stage B-1: Unified External Adapter E2E Harness & Live Hard-Gate Inventory

`tools/live-e2e-harness.mjs` provides a single E2E harness for ORIMUSU Broker's four external API adapters (**GitHub**, **Slack**, **Stripe**, **S3**) with:
- **Local Deterministic Mock/Replay Mode (default, 100% offline, 0 network calls)**
- **Live Testbed Mode (`--live`, strictly OFF by default, Fail-Closed preflight)**

## 1. Local Mock Mode (Default)

```bash
# Run all 4 adapters offline through the 10-stage Transaction Coordinator
node tools/live-e2e-harness.mjs

# JSON output
node tools/live-e2e-harness.mjs --json
```

For each adapter (`github`, `slack`, `stripe`, `s3`), local mode verifies:
1. **Legitimate execution**: Propose → Arg Policy / IFC / DLP → Delegation → Ed25519 Signed Approval → Reserve → Mock Execute → Commit → Audit chain valid.
2. **Policy / argument-cap deny**: Over-limit arguments rejected before execution.
3. **Outbound DLP block**: Secret/token payload blocked (`DLP_BLOCKED`) before execution.
4. **Composite fault recovery**: Timeout after external execute preserves reservation (`UNKNOWN`) → simulated crash/restart → independent read-back reconciles to `COMMITTED` with **0 double executions** and intact hash-chained audit log.

## 2. Live Testbed Environment Variable Inventory (Names Only)

Live mode NEVER runs unless `--live` **and** `--confirm-live-testbed` **and** the required approved testbed environment variables are supplied, **and** explicit founder approval has been granted for the run.

| Adapter | Operation | Approved Testbed Env Var Name(s) | Target Scope | Production Key Guard |
|---|---|---|---|---|
| **GitHub** | `github.pr_create` | `REALSVC1_GH_PR_TOKEN` or `ORIMUSU_LIVE_TEST_GITHUB_TOKEN` | Dedicated testbed repo (`ORIMUSU/*test*`) | Scoped testbed PAT only |
| **Slack** | `slack.post` | `REALSVC1_SLACK_BOT_TOKEN` or `GUARD_C2_SLACK_BOT_TOKEN` | Isolated test channel (`#guard-test` / test channel ID) | Scoped test bot token only |
| **Stripe** | `payment.refund` | `STRIPE_TEST_REFUND_API_KEY` | Stripe Test Mode charge (`ch_test_*`) | Hard-rejects `sk_live_*`, `rk_live_*`, `pk_live_*` (`LIVE_PRODUCTION_KEY_REJECTED`) |
| **S3** | `resource.delete` | `GUARD_S3_TEST_ACCESS_KEY_ID` + `GUARD_S3_TEST_SECRET_ACCESS_KEY` | Dedicated test bucket (`s3://*test*/*`) | Test-bucket IAM credentials only |

## 3. Hard-Gate Approval Checklist (For Approval Package)

Before executing any live external API test run, confirm all of the following with explicit founder sign-off:
- [ ] Run purpose, target testbed repository/channel/charge/bucket, and exact operation count are approved.
- [ ] Only test-mode / sandbox credentials are bound (zero production keys, zero real funds).
- [ ] Post-run cleanup plan (closing test PRs, deleting synthetic test objects, revoking temporary PATs if minted) is defined.
- [ ] Raw secret values are never logged, echoed, or written to evidence files.
