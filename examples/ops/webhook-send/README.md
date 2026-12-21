# `webhook.send` — Send Archetype (E2 Delivery-History API, E1 Opt-In & Count Grant v2)

Representative Archetype 4 for ORIMUSU Broker Common Spec v2: a webhook delivery operation demonstrating the evidence-tier floor (`E2` default vs `E1` owner-signed opt-in), target/body preview binding, and count-based Grant v2 budget accounting.

## Properties Demonstrated

- **Evidence-tier floor:**
  - Default mode uses a delivery-history API (`max_evidence_tier: "E2"`), satisfying the default `E2` floor for `send` operations. Because `E2` cannot prove non-execution on `lost_before_commit`, `NOT_FOUND` is never auto-resolved to `not_executed`.
  - One-way webhook mode (`historyEnabled: false`, `max_evidence_tier: "E1"`) is rejected under default delegations (`EVIDENCE_TIER_BELOW_MIN`) and requires an explicit owner-signed v2 delegation with `min_evidence_tier: "E1"` and `allow_e1_sig`.
- **Target & body preview binding:** Core renders `target_id` (`webhook:<channel>`), `amount` (`<message_count> MESSAGES`), and `body_sha256` directly and binds `preview_sha256` into the approval card.
- **Count-based Grant v2 budget:** `budget_source` derives `message_count` (`MESSAGES`) directly from signed `bind`/`args`, enabling cumulative and per-call count budgets via Grant v2. Note: for irreversible third-party webhooks, set `reversible: false` in `actuators.json` to disallow grants.

## Run the Conformance Kit

```bash
node tools/conformance-kit.mjs \
  --manifest examples/ops/webhook-send/actuators.json \
  --op webhook.send \
  --fixture examples/ops/webhook-send/conformance-fixture.mjs
```
