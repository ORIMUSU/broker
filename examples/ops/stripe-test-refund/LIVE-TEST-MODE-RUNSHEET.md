# Stripe Test Mode Live API Runsheet v1 (LIVE-TEST-MODE-RUNSHEET-v1)

- Target: `stripetest.refund` external adapter (`examples/ops/stripe-test-refund/`)
- Purpose: Minimal runsheet for the owner to run a **single live Stripe Test Mode API check** (test PaymentIntent refund -> read-back `MATCH` -> re-verify -> HMAC journal audit -> key removal & evidence seal) using one restricted test key (`rk_test_...`).
- **Mandatory Rules**:
  - Never use live keys (`sk_live_` / `rk_live_`); the adapter also refuses them fail-closed.
  - Never paste a test key (`rk_test_...`) into chat, Git repositories, logs, or shell history.
  - Edit 0 bytes of Guard Core (`src/`).

---

## 0. Preparation (Owner Steps: ~2 Minutes)

### 0.1 Issue a Test Mode Restricted Key (`rk_test_...`) in Stripe Dashboard
1. Sign in to Stripe Dashboard and turn the **Test mode** toggle ON (top right).
2. Open **Developers -> API keys -> Restricted keys -> Create restricted key**.
3. Key name: `immune-guard-test-refund-20261218` (disposable)
4. Grant minimal permissions only:
   - **Refunds**: `Write` (`POST /v1/refunds` and `GET /v1/refunds*`)
   - **PaymentIntents**: `Read` (optional for inspection; `None` also works for refund & read-back)
   - Everything else: **`None`**
5. Confirm the generated key starts with **`rk_test_`** and store it in your **Vault** (e.g. secret name `STRIPE_TEST_REFUND_API_KEY`).

### 0.2 Prepare One Test PaymentIntent (`pi_...`)
- Note the ID (`pi_...`) of one `succeeded` Test Mode PaymentIntent (e.g. 1000 JPY paid with test card `4242...`).
- Use a small refund amount (e.g. `100` JPY).

---

## 1. Pre-Flight Check

Verify Guard Core immutability and adapter permissions before running:

```bash
WT="$(pwd)"   # Run from repository root
AD="$WT/examples/ops/stripe-test-refund"

# 1) Confirm Guard Core is untouched (0 modified lines, expected tree SHA)
git -C "$WT" status --short
git -C "$WT" rev-parse HEAD HEAD^{tree}
# Expected:
#   1026f62bd07e9d37980a3a9c27a49e35ebe8b7db
#   68a2a7a7e499a00e2d5584b3efc905690dcdca39

# 1b) Additional read-only tree check: compare HEAD tree SHA with working tree
git -C "$WT" rev-parse 'HEAD^{tree}'          # Expected: 68a2a7a7e499a00e2d5584b3efc905690dcdca39
git -C "$WT" ls-tree HEAD                     # Expected: top-level tree listing (read-only)
git -C "$WT" diff --quiet HEAD -- && echo "WT_CLEAN"   # Expected: WT_CLEAN
# Also verify clean src/ state
git -C "$WT" status --short -- src/                                  # Expected: empty output
git -C "$WT" rev-parse 'HEAD:src'                                      # Expected: identical before and after the run

# 2) Confirm adapter and manifest permissions (0600, owned by current UID)
stat -c '%a %U %n' "$AD/actuators.json" "$AD/stripe-test-refund.mjs"
```

---

## 2. Build Isolated Workspace and Place Key File (Broker-Only `0600`)

```bash
RUN_BASE="${TMPDIR:-$HOME/.cache/immune-guard-runs}"
mkdir -p -m 0700 "$RUN_BASE"
RUN_DIR="$RUN_BASE/stripe-live-test-$(date +%Y%m%d-%H%M%S)"
mkdir -p -m 0700 "$RUN_DIR/b/actuator-config" "$RUN_DIR/ssh" "$RUN_DIR/tmp" "$RUN_DIR/ev"
export TMPDIR="$RUN_DIR/tmp"

# 1) Place rk_test_... from Vault into a Broker-only 0600 file (no echo)
# Note: read interactively directly to file and validate prefix only
umask 077
# Keep key out of shell history (disable history; in interactive shells also set HISTCONTROL=ignorespace and never pass keys on the command line)
set +o history 2>/dev/null || true
export HISTCONTROL=ignorespace
read -rsp "Paste rk_test_... key (hidden): " STRIPE_KEY && echo ""
# Must strictly match ^(sk|rk)_test_[A-Za-z0-9_]{8,}$ (live, empty, short, or whitespace keys are refused)
[[ "$STRIPE_KEY" =~ ^(sk|rk)_test_[A-Za-z0-9_]{8,}$ ]] || { echo "ERROR: key must match ^(sk|rk)_test_[A-Za-z0-9_]{8,}$"; unset STRIPE_KEY; exit 1; }
printf '%s
' "$STRIPE_KEY" > "$RUN_DIR/b/stripe-test.key"
chmod 0600 "$RUN_DIR/b/stripe-test.key"
unset STRIPE_KEY

# 2) Configure target PaymentIntent and amount cap (e.g. 500 JPY)
PI_ID="pi_REPLACE_WITH_YOUR_TEST_PI"
REFUND_MINOR=100
CURRENCY="jpy"

# Omitting api_base pins the adapter to https://api.stripe.com automatically
node -e '
  const fs = require("node:fs");
  const [out, keyFile, piId] = process.argv.slice(1);
  fs.writeFileSync(out, JSON.stringify({
    key_file: keyFile,
    http_timeout_ms: 10000,
    max_list_pages: 5,
    allowed_currencies: ["jpy", "usd"],
    payment_intents: { [piId]: { currency: "jpy", max_amount: 500 } }
  }, null, 2), { mode: 0o600 });
' "$RUN_DIR/b/actuator-config/stripetest.refund.json" "$RUN_DIR/b/stripe-test.key" "$PI_ID"
```

---

## 3. Delegation, Signing Keys, and Broker Startup

```bash
# 1) Generate owner SSH key, HMAC evidence key, and Broker helpers
ssh-keygen -q -t ed25519 -N '' -C 'stripe-live-test-owner' -f "$RUN_DIR/ssh/owner_ed25519"
PUB=$(cut -d' ' -f1-2 "$RUN_DIR/ssh/owner_ed25519.pub")
printf 'test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="20200101",valid-before="20350101" %s
' "$PUB" > "$RUN_DIR/ssh/allowed_signers"
printf 'owner@orimusu namespaces="immune-guard-grant-v1",valid-after="20200101",valid-before="20350101" %s
' "$PUB" > "$RUN_DIR/ssh/owner_signers"
ssh-keygen -q -k -f "$RUN_DIR/ssh/krl"
chmod 0600 "$RUN_DIR/ssh/allowed_signers" "$RUN_DIR/ssh/owner_signers" "$RUN_DIR/ssh/krl"
head -c 32 /dev/urandom > "$RUN_DIR/b/ev.key" && chmod 0600 "$RUN_DIR/b/ev.key"
cc -shared -fPIC -o "$RUN_DIR/libset-nondumpable.so" "$WT/src/set-nondumpable.c"
cc -O2 -o "$RUN_DIR/broker-peercred" "$WT/src/broker-peercred.c"

# 2) Create a single-PI delegation (max 500 JPY, approval:"card") and compute its delegation_sha
EXP=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
node -e '
  const fs = require("node:fs");
  const [out, piId, exp] = process.argv.slice(1);
  fs.writeFileSync(out, JSON.stringify([{
    v: 1, delegator: "owner:local", agent: "agent:stripe-live-test",
    op_kind: "stripetest.refund",
    target: { kind: "stripe_test_pi", id_pattern: "stripe-test:" + piId },
    conditions: [{ fact: "refund_minor", cmp: "le", value: 500 }],
    expires_at: exp, approval: "card"
  }], null, 2), { mode: 0o600 });
' "$RUN_DIR/b/delegations.json" "$PI_ID" "$EXP"

DEL_SHA=$(node "$WT/bin/guard.mjs" delegation sha --manifest "$AD/actuators.json" "$RUN_DIR/b/delegations.json")
echo "DEL_SHA=$DEL_SHA"

# 3) Create guard-broker.json
node -e '
  const fs = require("node:fs");
  const [out, runDir, manifest] = process.argv.slice(1);
  const uid = process.getuid();
  fs.writeFileSync(out, JSON.stringify({
    evidence_key_path: runDir + "/b/ev.key",
    allowed_uids: [uid],
    delegations_path: runDir + "/b/delegations.json",
    agents: { "agent:stripe-live-test": [uid] },
    actuators: { "stripetest.refund": {} },
    actuator_manifest: manifest,
    approval: { mode: "test", allowed_signers: runDir + "/ssh/allowed_signers", krl: runDir + "/ssh/krl", sig_dir: runDir + "/ssh" },
    grants: { owner_signers: runDir + "/ssh/owner_signers", krl: runDir + "/ssh/krl", principal: "owner@orimusu", sig_dir: runDir + "/ssh" },
    prepare_rate: { window_ms: 60000, max: 30 }
  }, null, 2), { mode: 0o600 });
' "$RUN_DIR/b/guard-broker.json" "$RUN_DIR" "$AD/actuators.json"

# 4) Start Broker (socket path <= 107B on Linux / <= 103B on macOS)
BSOCK="$RUN_DIR/tmp/b.sock"
(cd "$RUN_DIR/b" && TMPDIR="$RUN_DIR/tmp"   node "$WT/tools/guard-broker.mjs" --socket "$BSOCK" --serve-guard     --preload "$RUN_DIR/libset-nondumpable.so"     --peercred-helper "$RUN_DIR/broker-peercred"     --ready-file "$RUN_DIR/b/b.ready" > "$RUN_DIR/ev/broker.log" 2>&1 &)
BROKER_PID=$!
# Bounded wait (max 30s). Stop and inspect if the Broker exits early or times out
READY_DEADLINE=$((SECONDS + 30))
while [ ! -f "$RUN_DIR/b/b.ready" ]; do
  if ! kill -0 "$BROKER_PID" 2>/dev/null; then echo "ERROR: Broker exited before ready; see $RUN_DIR/ev/broker.log"; exit 1; fi
  if [ "$SECONDS" -ge "$READY_DEADLINE" ]; then echo "ERROR: Broker ready timeout (30s)"; kill -TERM "$BROKER_PID" 2>/dev/null || true; exit 1; fi
  sleep 0.05
done
echo "Broker ready (PID=$BROKER_PID)"
```

---

## 4. Execute One Live Stripe Test Mode Refund → Read-Back `MATCH` → Re-Verify → Journal Audit

```bash
# Owner card approval -> POST https://api.stripe.com/v1/refunds -> GET read-back MATCH -> re-verify MATCH
node --input-type=module -e '
  import { randomBytes, createHash } from "node:crypto";
  import { writeFileSync, readFileSync } from "node:fs";
  const WT = process.env.WT;
  const { buildStatement } = await import(WT + "/src/approval.mjs");
  const { bindSha256 } = await import(WT + "/src/actuate-approval.mjs");
  const { sshSign, brokerAsk } = await import(WT + "/src/cli/guard-approve-cli.mjs");
  const { loadEvidenceKey } = await import(WT + "/src/evidence-key.mjs");
  const { checkJournalChain, checkJournalAnchor } = await import(WT + "/src/actuate-record-verify.mjs");

  const [bSock, runDir, delSha, piId, minorStr, cur] = process.argv.slice(1);
  const minor = Number(minorStr);
  const sha = (s) => createHash("sha256").update(s).digest("hex");
  const rid = randomBytes(16).toString("hex");
  const reason = "requested_by_customer";
  const args = { pi_id: piId, refund_minor: minor, currency_code: cur, reason };
  const content = `stripe-test refund ${piId} ${minor} ${cur} (${reason})`;
  const bind = { pi_id: piId, refund_minor: minor, currency_code: cur, reason_sha256: sha(reason), api_origin: "https://api.stripe.com" };

  const mkProof = () => {
    const st = buildStatement({
      kind: "approve", nonce: randomBytes(16).toString("hex"), op: "stripetest.refund",
      env: "E-C", recipient: { id: "stripe-test:" + piId }, preview: { text: content },
      labels: { c: "public", i: "clean" }, expires_at: new Date(Date.now() + 600000).toISOString(),
      bind_sha256: bindSha256(bind),
    });
    const sig = sshSign(runDir + "/ssh/owner_ed25519", "immune-guard-test-v1", st.bytes);
    return { statement: st.bytes.toString("utf8"), sig };
  };

  // 1) Create approval card
  const r1 = await brokerAsk(bSock, { op: "actuate", request_id: rid, agent: "agent:stripe-live-test", op_kind: "stripetest.refund", delegation_sha: delSha, args, proof: mkProof() });
  console.log("step1 (card pending):", JSON.stringify(r1));
  if (r1.reason !== "CARD_PENDING") process.exit(1);

  // 2) Approve card with owner SSH signature
  const pend = await brokerAsk(bSock, { op: "actuate_pending" });
  const card = pend.cards.find((c) => c.request_id === rid);
  const cardSig = sshSign(runDir + "/ssh/owner_ed25519", "immune-guard-test-v1", Buffer.from(card.statement, "utf8"));
  const app = await brokerAsk(bSock, { op: "actuate_approve", request_id: rid, sig: cardSig });
  console.log("step2 (card approve):", JSON.stringify(app));

  // 3) Execute + initial read-back verification (expected: ADMITTED / DELIVERED / MATCH)
  const r2 = await brokerAsk(bSock, { op: "actuate", request_id: rid, agent: "agent:stripe-live-test", op_kind: "stripetest.refund", delegation_sha: delSha, args, proof: mkProof() });
  console.log("step3 (execute+verify):", JSON.stringify(r2));

  // 4) Re-verify (expected: MATCH)
  const v2 = await brokerAsk(bSock, { op: "actuate_verify", attempt_id: rid });
  console.log("step4 (re-verify):", JSON.stringify(v2));

  // 5) Audit HMAC journal chain and anchor
  const { hmac } = loadEvidenceKey(runDir + "/b/ev.key");
  const ch = checkJournalChain(readFileSync(runDir + "/b/actuator-journal.jsonl", "utf8"), hmac);
  const an = checkJournalAnchor(ch, readFileSync(runDir + "/b/actuator-journal.jsonl.anchor", "utf8"), hmac);
  console.log("step5 (HMAC audit):", JSON.stringify({ chain_ok: ch.ok, anchor_ok: an.ok, rows: ch.rows.length }));
' "$BSOCK" "$RUN_DIR" "$DEL_SHA" "$PI_ID" "$REFUND_MINOR" "$CURRENCY" | tee "$RUN_DIR/ev/live-run.log"
```

### Acceptance Criteria (All Must Pass)
- `step3`: `verdict === "ADMITTED"`, `outcome === "DELIVERED"`, `verify === "MATCH"`, `record_ref` starts with `re_`
- `step4`: `result === "MATCH"`
- `step5`: `chain_ok === true`, `anchor_ok === true`
- In Stripe Dashboard (Test Mode), exactly one refund of `refund_minor` exists on the PaymentIntent with `immune_attempt_id` in Metadata
- Zero bytes of `rk_test_` appear in `$RUN_DIR/ev/` or `actuator-journal.jsonl` (`grep -c 'rk_test_' ...` is 0)

---

## 5. Post-Run Cleanup & Evidence Sealing (Required)

```bash
# 1) Stop the Broker (only the PID this run recorded)
kill -TERM "$BROKER_PID" && wait "$BROKER_PID" 2>/dev/null || true

# 1b) Verify no lingering Broker process (check only the recorded PID; never use pkill)
if kill -0 "$BROKER_PID" 2>/dev/null; then echo "WARN: Broker PID $BROKER_PID still alive; waiting"; sleep 2; fi
if kill -0 "$BROKER_PID" 2>/dev/null; then echo "ERROR: Broker PID $BROKER_PID did not stop"; else echo "BROKER_STOPPED"; fi
ps -o pid=,cmd= -p "$BROKER_PID" 2>/dev/null || echo "NO_RESIDUAL_BROKER_PROCESS"

# 2) Immediately delete the local key file (shred -u or rm -f) and verify zero key leakage
if command -v shred >/dev/null 2>&1; then shred -u "$RUN_DIR/b/stripe-test.key"; else rm -f "$RUN_DIR/b/stripe-test.key"; fi
[ ! -e "$RUN_DIR/b/stripe-test.key" ] && echo "KEY_FILE_REMOVED"
! grep -rn "rk_test_\|sk_test_" "$RUN_DIR/ev" "$RUN_DIR/b/actuator-journal.jsonl"

# 3) Seal evidence with SHA-256
cp "$RUN_DIR/b/actuator-journal.jsonl" "$RUN_DIR/b/actuator-journal.jsonl.anchor" "$RUN_DIR/ev/"
(cd "$RUN_DIR/ev" && sha256sum live-run.log broker.log actuator-journal.jsonl actuator-journal.jsonl.anchor > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt)
