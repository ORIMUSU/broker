# ORIMUSU Broker — SDK & Framework Integration Recipes

Connect Claude Desktop, Cursor, LangGraph, or the OpenAI Agents SDK to ORIMUSU Broker in under 5 minutes. Every recipe enforces the same runtime trust boundary: scoped delegation, Wave 1 3-axis assurance floors, outbound DLP, 3-second approval summaries, and tamper-evident HMAC audit logs.

## Quickstart (<5 Minutes, Offline)

Run the self-contained Wave 2 adoption demo (Shadow -> Policy Draft -> CI Replay -> Enforce -> DLP & 3-Second Approval Summary) with zero external credentials or network calls:

```bash
node examples/wave2-quickstart.mjs
```

Or run the CLI workflow directly on your own shadow/audit JSONL log:

```bash
# 1. Generate a conservative policy draft from shadow/audit JSONL logs
node bin/guard.mjs policy draft --from examples/sample-shadow.jsonl --out ./gate-draft.json

# 2. Replay historical events in CI to check ALLOW/LOGGED/APPROVE/DENY transitions
node bin/guard.mjs policy replay --from examples/sample-shadow.jsonl --policy ./gate-draft.json --fail-on-breaking

# 3. Promote the verified draft to Enforce mode
node bin/guard.mjs policy enforce --draft ./gate-draft.json --replay examples/sample-shadow.jsonl --out ./gate-enforce.json
```

## Integration Recipes

| # | Integration | Surface | Files |
|---|---|---|---|
| 1 | [Claude Desktop](./01-claude-desktop/README.md) | Stdio MCP Gate (`node bin/guard.mjs mcp serve`) | [`claude_desktop_config.json`](./01-claude-desktop/claude_desktop_config.json), [`verify.mjs`](./01-claude-desktop/verify.mjs) |
| 2 | [Cursor MCP](./02-cursor-mcp/README.md) | Stdio MCP Gate (`node bin/guard.mjs mcp serve`) | [`mcp.json`](./02-cursor-mcp/mcp.json), [`verify.mjs`](./02-cursor-mcp/verify.mjs) |
| 3 | [LangGraph / LangChain](./03-langgraph/README.md) | Local HTTP API (`node bin/guard.mjs http-serve`) | [`orimusu-broker-tool-node.mjs`](./03-langgraph/orimusu-broker-tool-node.mjs), [`verify.mjs`](./03-langgraph/verify.mjs) |
| 4 | [OpenAI Agents SDK](./04-openai-agents-sdk/README.md) | Local HTTP API (`node bin/guard.mjs http-serve`) | [`orimusu-broker-function-tool.mjs`](./04-openai-agents-sdk/orimusu-broker-function-tool.mjs), [`verify.mjs`](./04-openai-agents-sdk/verify.mjs) |

## Security Boundary: `light` vs `strict`

- **`light` profile (Linux and macOS, single OS user)**: Enforces policy checks, SSH-signed approval cards, Wave 1 3-axis assurance floors, outbound DLP, persistent `OWNER_DENIED`, and tamper-evident HMAC journals. However, an agent with shell access running as the **same OS user** can read the Broker's files and credentials. Use `light` for local development and evaluation only.
- **`strict` profile (Linux only, separate OS user for the Broker)**: Isolates service credentials and Broker state from the agent's OS user. Required before attaching production credentials. See [`docs/STRICT-DEPLOY.md`](../STRICT-DEPLOY.md) and [`docs/WAVE2-ADOPTION.md`](../WAVE2-ADOPTION.md).
