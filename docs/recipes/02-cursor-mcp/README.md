# Cursor MCP + ORIMUSU Broker v0.8.0-rc1 — 5-minute recipe

Put a local practice "payments" MCP server behind ORIMUSU Broker, connect Cursor to the Broker gate, and see one refund run, one refund wait for your approval, and invalid refunds get blocked. Everything runs locally. The practice server only writes to a local file; no payment provider, network or credentials are involved.

## What you need
- Node.js 22.15 or newer, git, /usr/bin/ssh-keygen, a C compiler (cc) — the same requirements as the Broker quickstart.
- The extracted orimusu-broker-0.8.0-rc1 release (check it with sha256sum -c SHA256SUMS, or sha256sum -c SHA256SUMS.dist for an npm package).
- Cursor (only needed for the manual step 2; the automated verification does not launch it).

Set these once (absolute paths; $HOME expands to your home directory):

```bash
export BROKER=/absolute/path/to/orimusu-broker-0.8.0-rc1
export RECIPE=/absolute/path/to/docs/recipes
export PRACTICE="$HOME/.local/state/orimusu-recipe-cursor"     # private directory; the Broker refuses /tmp, /var/tmp, /dev/shm
```
> **Long `$HOME` path?** If `guard init` reports `GUARD_DIR_TOO_LONG` (Unix socket path length limit), use a shorter private `--dir` such as `$HOME/orimusu-ws/guard-ws` (never `/tmp`, `/var/tmp`, or `/dev/shm`).


## 1. Create the practice workspace and wrap the server (about 1 minute)

```bash
node $RECIPE/lib/setup-mcp-recipe.mjs --variant cursor --dir $PRACTICE
```

This runs the real v0.8.0-rc1 commands: guard init, then guard mcp wrap-config --config <client>/mcp.json --dir <ws> --arg-rules ../lib/refund-cap-logged.json, classifies payments/stripe_refund as APPROVE (the fallback level; the argument rules decide each call), and runs guard pin mcp. It prints the wrapped client config.

## 2. Add the server to Cursor (about 1 minute)

Copy the printed config to .cursor/mcp.json in your project (or ~/.cursor/mcp.json for all projects). The file shipped here, [mcp.json](mcp.json), has the exact shape and argument order that wrap-config writes; only the --dir path was changed to the practice directory used in this README (<HOME>/.local/state/orimusu-recipe-cursor/guard-ws):

```json
{
  "mcpServers": {
    "payments": {
      "command": "/usr/local/lib/nodejs/node",
      "args": [
        "<PATH_TO_ORIMUSU_BROKER>/bin/guard.mjs",
        "mcp",
        "serve",
        "--dir",
        "<HOME>/.local/state/orimusu-recipe-cursor/guard-ws",
        "--server",
        "payments"
      ]
    }
  }
}
```

The placeholders stand for your own paths: <PATH_TO_ORIMUSU_BROKER> is $BROKER and <HOME> is your home directory ($HOME). Replace the three paths with yours: the Node binary (command -v node), $BROKER/bin/guard.mjs, and $PRACTICE/guard-ws. Then open Cursor's MCP management screen (Customize → Manage or Settings → Tools & MCP) and switch **payments** to **ON**. Cursor does not start a newly added MCP server until it is enabled there.

Note: the input config had "type": "stdio" on the Cursor entry. wrap-config removed that key (observed locally). The entry is still a stdio server (command + args). If your Cursor version requires "type": "stdio", add it back after wrapping.

## 3. Ask for refunds and watch the decisions (about 2 minutes)

Ask Cursor's agent to call stripe_refund on the payments server:

| Ask for | Expected result |
|---|---|
| customer_id: cust_ok_42, amount: 2500, currency: USD | Runs (logged as LOGGED); the practice ledger gets one line |
| amount: 7500, currency: USD | MCP_APPROVAL_REQUIRED with a card id; nothing runs |
| amount: -5, currency: USD | MCP_ARG_RULE_DENIED (NON_POSITIVE_REFUND_AMOUNT) |
| amount: 100, currency: EUR | MCP_ARG_RULE_DENIED (UNSUPPORTED_CURRENCY) |
| an extra key such as override_policy: true | MCP_ARG_UNKNOWN_KEY (unknown keys are refused) |

## 4. Approve as the owner (about 1 minute)

```bash
node $BROKER/bin/guard.mjs mcp cards --dir $PRACTICE/guard-ws
node $BROKER/bin/guard.mjs mcp show --dir $PRACTICE/guard-ws --card <card-id>
node $BROKER/bin/guard.mjs mcp approve --dir $PRACTICE/guard-ws --card <card-id>
```

Then ask Cursor to retry the same 7500 call: it runs once. A second identical call needs a new approval. guard mcp deny refuses a card, and the same call then stays refused (OWNER_DENIED, do_not_retry).

Audit trail: $PRACTICE/guard-ws/mcp-gate/audit.jsonl and the chained HMAC journal hmac-journal.jsonl in the same directory.

Clean up: node $RECIPE/lib/setup-mcp-recipe.mjs --variant cursor --dir $PRACTICE --clean

## Automated verification

```bash
node $RECIPE/02-cursor-mcp/verify.mjs
```

The script acts as the MCP client: it launches exactly the command/args that wrap-config wrote, performs the MCP initialize handshake, lists tools, and drives the calls above, including owner approve/deny through the real CLI with the workspace owner SSH key (a scripted stand-in for the human owner). **Cursor itself is not launched**; its config format and stdio transport are exercised through the generated config. It uses a private temporary directory and deletes it afterwards. Last local result: 23/23 PASS (see [`docs/recipes/README.md`](../README.md)). By default the verification prints its output and writes nothing into this folder; pass `--write-evidence <dir>` to keep the evidence files.

## Policy note: refund-cap-logged.json vs the shipped refund-cap preset

../lib/refund-cap-logged.json is the shipped presets/refund-cap.json with **one rule changed**: grant-or-approve-within-cap goes from "action": "APPROVE" to "action": "LOGGED" (reason text renamed to WITHIN_REFUND_CAP_AUTO_LOGGED).

- Shipped preset: USD refunds of 1..5000 cents need owner approval **unless** an owner-signed Grant v2 covers them.
- This recipe: USD refunds of 1..5000 cents run automatically and are logged.
- Unchanged in both: over 5000 cents needs HIGH-risk approval; zero/negative amounts, non-USD and unknown keys are denied.

To use the shipped behavior instead: node $RECIPE/lib/setup-mcp-recipe.mjs --variant cursor --dir $PRACTICE --preset shipped

## Security boundary: light vs strict

- This recipe runs in the default **light** profile (one OS user, Linux or macOS). Policy checks, SSH-signed approval cards and the tamper-evident HMAC journal are enforced, but an agent with shell access as the same OS user can read the Broker's files, the practice owner key (created without a passphrase) and any credential the Broker holds. light is for evaluation, not credential isolation.
- The **strict** profile (Linux, Broker as a separate OS user) isolates service credentials from the agent. Use it before adding real credentials. macOS supports light only.

## Troubleshooting
- GUARD_DIR_TOO_LONG: the practice workspace path is too long for the Broker Unix socket limit (107 bytes on Linux, 103 bytes on macOS). The verify script picks a short private temporary directory automatically (ORIMUSU_RECIPE_TMP, then TMPDIR, then $HOME/.cache/orimusu-recipe-tmp, then a short fallback such as <repo>/.r) and, if none fits, prints one line and exits 1. Point it at a short private directory, for example: `ORIMUSU_RECIPE_TMP=$PWD/.r node $RECIPE/02-cursor-mcp/verify.mjs`. For the manual setup, use a short PRACTICE directory instead of a long $HOME path.
- GUARD_DIR_SHARED_TEMP: the practice directory is under /tmp, /var/tmp or /dev/shm. Use a private directory.
- Every call is refused with MCP_TOOL_UNKNOWN: payments/stripe_refund was not classified, or the policy changed after pinning. Re-run the setup command.
- MCP_PIN_STALE: gate.json changed after guard pin mcp. Run guard pin mcp --dir <ws> again.
- Cursor shows no tools: enable **payments** in Cursor's MCP settings and check the absolute paths.
