# LangGraph-style tool node + ORIMUSU Broker v0.8.0-rc1 — 5-minute recipe

Route a LangGraph agent's tool calls through ORIMUSU Broker's loopback HTTP API, so each call is checked against policy before it runs, and every result comes back as a receipt with the decision and the read-back status.

**Honesty note:** @langchain/langgraph is not installed on the verification machine and no dependency was added. [orimusu-broker-tool-node.mjs](orimusu-broker-tool-node.mjs) is a **local stand-in that follows the LangGraph ToolNode contract**: it reads tool_calls from the last message ({ id, name, args }) and returns ToolMessage objects ({ content, tool_call_id, name, status }). The agent loop in the test is a **deterministic script of tool calls: no LLM and no API key**. It has not been run inside a real LangGraph graph.

## What you need
- Node.js 22.15 or newer and the extracted orimusu-broker-0.8.0-rc1 release.
- Nothing else: the Broker JS SDK (sdk/js/index.mjs) has zero dependencies.

```bash
export BROKER=/absolute/path/to/orimusu-broker-0.8.0-rc1
export RECIPE=/absolute/path/to/docs/recipes
```

## 1. Start the loopback HTTP API (about 2 minutes)

Create a workspace whose gate policy holds the refund rules, classify the tool, then start the HTTP surface with an executor. The helper used by the test, [../lib/http-broker-runtime.mjs](../lib/http-broker-runtime.mjs), does exactly this with the real CLI:

```bash
node $BROKER/bin/guard.mjs init --dir $HOME/.local/state/orimusu-recipe-lg/guard-ws
# wrap-config creates mcp-gate/gate.json with the argument rules (see recipes 01/02 for the wrap step)
# wrap-config rewrites the config file it is given, so work on a copy of the bundled upstream client config
mkdir -p $HOME/.local/state/orimusu-recipe-lg
cp $RECIPE/lib/practice-upstream-client.json $HOME/.local/state/orimusu-recipe-lg/practice-upstream-client.json
# replace <PATH_TO_ORIMUSU_BROKER> in the copy with this repository's absolute path (run from the Broker root; portable, no sed -i)
node -e "const fs=require('fs');const p=process.argv[1];fs.writeFileSync(p,fs.readFileSync(p,'utf8').split('<PATH_TO_ORIMUSU_BROKER>').join(process.cwd()))" $HOME/.local/state/orimusu-recipe-lg/practice-upstream-client.json
node $BROKER/bin/guard.mjs mcp wrap-config --config $HOME/.local/state/orimusu-recipe-lg/practice-upstream-client.json \
  --dir $HOME/.local/state/orimusu-recipe-lg/guard-ws --arg-rules $RECIPE/lib/refund-cap-logged.json
# set "payments/stripe_refund": "APPROVE" in mcp-gate/gate.json classes, then:
node $BROKER/bin/guard.mjs pin mcp --dir $HOME/.local/state/orimusu-recipe-lg/guard-ws
node $BROKER/bin/guard.mjs pin http --dir $HOME/.local/state/orimusu-recipe-lg/guard-ws --executor $RECIPE/lib/practice-executor.mjs
node $BROKER/bin/guard.mjs http-serve --dir $HOME/.local/state/orimusu-recipe-lg/guard-ws --port 0 \
  --token-file $HOME/.local/state/orimusu-recipe-lg/http-token.json \
  --executor $RECIPE/lib/practice-executor.mjs --json
```
> **Long `$HOME` path?** If `guard init` reports `GUARD_DIR_TOO_LONG` (Unix socket path length limit), use a shorter private `--dir` such as `$HOME/orimusu-ws/guard-ws` (never `/tmp`, `/var/tmp`, or `/dev/shm`).


The server binds 127.0.0.1 only and writes a per-start 256-bit bearer token to the token file (mode 0600). The token is not printed to stdout. The executor is a **simulated** payments ledger on local disk; readback() re-reads that ledger and reports MATCH or MISMATCH.

Notes observed locally:
- The HTTP server reads gate.json at startup. After changing the policy, run guard pin mcp and guard pin http again and restart the server.
- Until payments/stripe_refund is classified, calls are denied with MCP_TOOL_UNKNOWN.

## 2. Use the tool node (about 2 minutes)

```js
import { readFileSync } from 'node:fs';
import * as sdk from '/absolute/path/to/orimusu-broker-0.8.0-rc1/sdk/js/index.mjs';
import { OrimusuBrokerToolNode } from './orimusu-broker-tool-node.mjs';

const tok = JSON.parse(readFileSync(process.env.HOME + '/.local/state/orimusu-recipe-lg/http-token.json', 'utf8'));
const client = new sdk.OrimusuBrokerClient({ baseUrl: tok.url, token: tok.token });
const tools = new OrimusuBrokerToolNode({ client, sdk, tools: { issue_refund: { server: 'payments', tool: 'stripe_refund' } } });

// In a LangGraph StateGraph: graph.addNode('tools', (state) => tools.run(state))
const out = await tools.run({ messages: [{ role: 'assistant', tool_calls: [
  { id: 'call_1', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 2500, currency: 'USD' } },
] }] });
console.log(out.messages[0].content);
```

## 3. What the receipts say (about 1 minute)

| Tool call | Receipt |
|---|---|
| USD 2500 (within the 5000-cent cap) | status "executed", decision "LOGGED", readback.status "MATCH" |
| USD 7500 (over the cap) | status "pending_approval", risk "HIGH", card_id; nothing executed |
| amount -5 | status "denied", HTTP 403, MCP_ARG_RULE_DENIED (NON_POSITIVE_REFUND_AMOUNT), do_not_retry true |
| currency EUR | status "denied", HTTP 403, MCP_ARG_RULE_DENIED (UNSUPPORTED_CURRENCY), do_not_retry true |
| tool not registered in the node | TOOL_NOT_REGISTERED (refused locally, never sent) |

The over-cap card is approved by the owner outside the agent (guard mcp approve or guard approve --web). Then tools.executeApproved(card_id, args_sha256) executes it once. Executing before approval fails with 409 CARD_NOT_APPROVED, a second execution fails with 409 CARD_ALREADY_USED, and a wrong args digest fails with 409 WYSIWYS_MISMATCH. If the owner denies the card, the same call stays refused (403 OWNER_DENIED, do_not_retry).

## Automated verification

```bash
node $RECIPE/03-langgraph/verify.mjs
```

It starts the real HTTP server in a private temporary directory, runs the deterministic tool-call script through the tool node, checks allow / over-cap / deny, receipts, approval, single use, WYSIWYS, owner denial, bearer auth (401), and the chained HMAC journal, then stops the server and deletes the directory. Last local result: 24/24 PASS (see [`docs/recipes/README.md`](../README.md)). By default the verification prints its output and writes nothing into this folder; pass `--write-evidence <dir>` to keep the evidence file.

## Policy note
The policy is ../lib/refund-cap-logged.json: the shipped presets/refund-cap.json with **one rule changed**, grant-or-approve-within-cap from "APPROVE" to "LOGGED". With the shipped preset, USD refunds of 1..5000 cents need owner approval unless an owner-signed Grant v2 covers them. Over-cap approval, and the denials for zero/negative, non-USD and unknown keys, are the same in both.

## Security boundary: light vs strict
- The HTTP API is agent-facing. It has no endpoint to approve cards, deny cards or issue grants.
- In **light** (one OS user), an agent with shell access as the same OS user can read the token file, the practice owner key and local credentials. light gives policy enforcement, signed approvals and audit, not credential isolation.
- In **strict** (Linux, separate OS user) the Broker's credentials, owner keys and journal keys are isolated from the agent OS user. Use strict before real credentials. macOS supports light only.
- This recipe was verified only in light on Linux.

## Troubleshooting
- GUARD_DIR_TOO_LONG: the practice workspace path is too long for the Broker Unix socket limit (107 bytes on Linux, 103 bytes on macOS). The verify script picks a short private temporary directory automatically (ORIMUSU_RECIPE_TMP, then TMPDIR, then $HOME/.cache/orimusu-recipe-tmp, then a short fallback such as <repo>/.r) and, if none fits, prints one line and exits 1. Point it at a short private directory, for example: `ORIMUSU_RECIPE_TMP=$PWD/.r node $RECIPE/03-langgraph/verify.mjs`. For the manual setup, use a short PRACTICE directory instead of a long $HOME path.
- 401: wrong or stale bearer token. The token changes on every http-serve start; re-read the token file.
- MCP_TOOL_UNKNOWN: classify the tool in gate.json, pin again and restart http-serve.
- MCP_TOOL_NOT_PINNED or MCP_PIN_STALE: run guard pin mcp --dir <ws> and guard pin http --dir <ws> --executor <executor>.
- GUARD_DIR_SHARED_TEMP: the workspace is under /tmp, /var/tmp or /dev/shm; use a private directory.
- TypeError about baseUrl: the SDK only accepts http://127.0.0.1:<port>.
