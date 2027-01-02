# OpenAI Agents SDK-style function tool + ORIMUSU Broker v0.8.0-rc1 — 5-minute recipe

Wrap a refund function tool so every call goes through ORIMUSU Broker's loopback HTTP API. The Broker checks policy before anything runs, and the tool returns a receipt with the decision and the read-back status.

**Honesty note:** @openai/agents is not installed on the verification machine and no dependency was added. [orimusu-broker-function-tool.mjs](orimusu-broker-function-tool.mjs) is a **local stand-in that follows the Agents SDK function-tool contract**: { type: "function", name, description, parameters, strict, execute }, with arguments passed as a JSON string. The runner in the test is a **deterministic script of function calls: no LLM and no API key**. It has not been run inside a real Agents SDK Runner.

## What you need
- Node.js 22.15 or newer and the extracted orimusu-broker-0.8.0-rc1 release. The Broker JS SDK has zero dependencies.

```bash
export BROKER=/absolute/path/to/orimusu-broker-0.8.0-rc1
export RECIPE=/absolute/path/to/docs/recipes
```

## 1. Start the loopback HTTP API (about 2 minutes)

Same setup as the LangGraph recipe: create the workspace, attach the refund argument rules with wrap-config, classify payments/stripe_refund as APPROVE, then:

```bash
node $BROKER/bin/guard.mjs pin mcp --dir $HOME/.local/state/orimusu-recipe-oa/guard-ws
node $BROKER/bin/guard.mjs pin http --dir $HOME/.local/state/orimusu-recipe-oa/guard-ws --executor $RECIPE/lib/practice-executor.mjs
node $BROKER/bin/guard.mjs http-serve --dir $HOME/.local/state/orimusu-recipe-oa/guard-ws --port 0 \
  --token-file $HOME/.local/state/orimusu-recipe-oa/http-token.json \
  --executor $RECIPE/lib/practice-executor.mjs --json
```
> **Long `$HOME` path?** If `guard init` reports `GUARD_DIR_TOO_LONG` (Unix socket path length limit), use a shorter private `--dir` such as `$HOME/orimusu-ws/guard-ws` (never `/tmp`, `/var/tmp`, or `/dev/shm`).


[../lib/http-broker-runtime.mjs](../lib/http-broker-runtime.mjs) performs these steps with the real CLI during verification. The executor is a **simulated** payments ledger on local disk. The HTTP server reads gate.json only at startup, so restart it after policy changes.

## 2. Define the function tool (about 2 minutes)

```js
import { readFileSync } from 'node:fs';
import * as sdk from '/absolute/path/to/orimusu-broker-0.8.0-rc1/sdk/js/index.mjs';
import { brokerFunctionTool } from './orimusu-broker-function-tool.mjs';

const tok = JSON.parse(readFileSync(process.env.HOME + '/.local/state/orimusu-recipe-oa/http-token.json', 'utf8'));
const client = new sdk.OrimusuBrokerClient({ baseUrl: tok.url, token: tok.token });

const refund = brokerFunctionTool({
  client, sdk,
  name: 'issue_refund',
  description: 'Refund a customer through ORIMUSU Broker policy.',
  parameters: { type: 'object', properties: { customer_id: { type: 'string' }, amount: { type: 'number' }, currency: { type: 'string' } }, required: ['customer_id', 'amount', 'currency'], additionalProperties: false },
  server: 'payments', tool: 'stripe_refund',
});

// In a real project: tool({ name: refund.name, description: refund.description, parameters: refund.parameters, execute: refund.execute })
console.log(await refund.invoke(JSON.stringify({ customer_id: 'cust_ok_42', amount: 2500, currency: 'USD' })));
```

## 3. What the receipts say (about 1 minute)

| Function call arguments | Receipt |
|---|---|
| USD 2500 (within the 5000-cent cap) | status "executed", decision "LOGGED", readback.status "MATCH" |
| USD 7500 (over the cap) | status "pending_approval", risk "HIGH", card_id; nothing executed |
| amount -5 | status "denied", HTTP 403, MCP_ARG_RULE_DENIED (NON_POSITIVE_REFUND_AMOUNT), do_not_retry true |
| currency EUR | status "denied", HTTP 403, MCP_ARG_RULE_DENIED (UNSUPPORTED_CURRENCY), do_not_retry true |
| malformed JSON / non-object arguments | TOOL_ARGS_NOT_JSON / TOOL_ARGS_NOT_OBJECT (refused locally) |

The owner approves the over-cap card outside the agent. Then refund.executeApproved(card_id, args_sha256) executes it once. Before approval: 409 CARD_NOT_APPROVED. Second execution: 409 CARD_ALREADY_USED. Wrong args digest: 409 WYSIWYS_MISMATCH. After an owner denial the same call stays refused: 403 OWNER_DENIED, do_not_retry.

## Automated verification

```bash
node $RECIPE/04-openai-agents-sdk/verify.mjs
```

Starts the real HTTP server in a private temporary directory, runs the deterministic function-call script, checks allow / over-cap / deny, receipts, approval, single use, WYSIWYS, owner denial, bearer auth (401) and the chained HMAC journal, then stops the server and deletes the directory. Last local result: 26/26 PASS (see [`docs/recipes/README.md`](../README.md)). By default the verification prints its output and writes nothing into this folder; pass `--write-evidence <dir>` to keep the evidence file.

## Policy note
The policy is ../lib/refund-cap-logged.json: the shipped presets/refund-cap.json with **one rule changed**, grant-or-approve-within-cap from "APPROVE" to "LOGGED". With the shipped preset, USD refunds of 1..5000 cents need owner approval unless an owner-signed Grant v2 covers them.

## Security boundary: light vs strict
- The HTTP API is agent-facing and exposes no approve, deny or grant endpoints.
- **light** (one OS user): policy, signed approvals and audit are enforced, but an agent with shell access as the same OS user can read the token file, the practice owner key and local credentials.
- **strict** (Linux, separate OS user): isolates Broker credentials and keys from the agent OS user. Use it before real credentials. macOS supports light only.
- Verified only in light on Linux.

## Troubleshooting
- GUARD_DIR_TOO_LONG: the practice workspace path is too long for the Broker Unix socket limit (107 bytes on Linux, 103 bytes on macOS). The verify script picks a short private temporary directory automatically (ORIMUSU_RECIPE_TMP, then TMPDIR, then $HOME/.cache/orimusu-recipe-tmp, then a short fallback such as <repo>/.r) and, if none fits, prints one line and exits 1. Point it at a short private directory, for example: `ORIMUSU_RECIPE_TMP=$PWD/.r node $RECIPE/04-openai-agents-sdk/verify.mjs`. For the manual setup, use a short PRACTICE directory instead of a long $HOME path.
- 401: stale bearer token; it changes on every http-serve start.
- MCP_TOOL_UNKNOWN: classify the tool, pin again and restart http-serve.
- MCP_TOOL_NOT_PINNED or MCP_PIN_STALE: run guard pin mcp --dir <ws> and guard pin http --dir <ws> --executor <executor>.
- GUARD_DIR_SHARED_TEMP: use a private directory, not /tmp, /var/tmp or /dev/shm.
