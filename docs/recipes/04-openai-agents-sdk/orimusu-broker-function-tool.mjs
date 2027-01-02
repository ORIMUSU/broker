// OpenAI Agents SDK-style function tool that routes every call through ORIMUSU Broker v0.8.0-rc1
// (loopback HTTP API via the zero-dependency JS SDK). Zero external dependencies.
//
// The OpenAI Agents SDK defines a function tool with { name, description, parameters, execute } and
// passes the arguments as a JSON string. This wrapper follows the same contract:
//   await tool.invoke(JSON.stringify(args))  -> string returned to the model
// It is a local stand-in: @openai/agents is NOT imported (not installed, no dependency added).
// In a real project, pass { name, description, parameters, execute: tool.execute } to tool().

export function brokerFunctionTool({ client, sdk, name, description, parameters, server, tool }) {
  const receipts = [];
  const execute = async (args) => {
    let receipt;
    if (args === null || typeof args !== 'object' || Array.isArray(args)) {
      receipt = { status: 'denied', decision: 'DENY', code: 'TOOL_ARGS_NOT_OBJECT', do_not_retry: true };
      receipts.push({ tool: name, args, ...receipt });
      return JSON.stringify(receipt);
    }
    try {
      const res = await client.proposeAction({ server, tool, args });
      if (res.status === 'executed') {
        receipt = { status: 'executed', decision: res.decision, rule_id: res.rule_id ?? null, readback: res.readback ?? null, result: res.result ?? null, args_sha256: res.args_sha256 };
      } else if (res.status === 'pending_approval') {
        receipt = { status: 'pending_approval', decision: res.decision, card_id: res.card_id, risk: res.policy?.risk ?? null, rule_id: res.policy?.rule_id ?? null, args_sha256: res.args_sha256, note: 'Waiting for the owner. Nothing was executed.' };
      } else {
        receipt = { status: res.status, decision: res.decision ?? null };
      }
    } catch (e) {
      if (e instanceof sdk.BrokerDeniedError) {
        receipt = { status: 'denied', decision: 'DENY', http_status: e.status, code: e.code, reason_code: e.reasonCode, reason: e.body?.reason ?? null, do_not_retry: e.doNotRetry };
      } else {
        receipt = { status: 'error', code: e.code || 'BROKER_ERROR', message: String(e.message || e) };
      }
    }
    receipts.push({ tool: name, args, ...receipt });
    return JSON.stringify(receipt);
  };
  return {
    type: 'function',
    name,
    description,
    parameters,
    strict: true,
    receipts,
    execute,
    async invoke(input) {
      let args;
      try { args = typeof input === 'string' ? JSON.parse(input) : input; } catch {
        const receipt = { status: 'denied', decision: 'DENY', code: 'TOOL_ARGS_NOT_JSON', do_not_retry: true };
        receipts.push({ tool: name, args: input, ...receipt });
        return JSON.stringify(receipt);
      }
      return execute(args);
    },
    async executeApproved(cardId, expectedArgsSha256) {
      try {
        const res = await client.executeApproved(cardId, { expectedArgsSha256 });
        const receipt = { status: res.status, decision: res.decision ?? 'APPROVED', readback: res.readback ?? null, result: res.result ?? null, card_id: cardId };
        receipts.push({ tool: name + ':execute_approved', ...receipt });
        return receipt;
      } catch (e) {
        const receipt = { status: 'not_executed', http_status: e.status ?? null, code: e.code || 'BROKER_ERROR', card_id: cardId };
        receipts.push({ tool: name + ':execute_approved', ...receipt });
        return receipt;
      }
    },
  };
}

/**
 * Deterministic stand-in for the Agents SDK runner loop: the "model" is a fixed script of
 * function calls (name + JSON arguments string). No model, no API key, no network.
 */
export async function runDeterministicAgentLoop(toolsByName, script) {
  const items = [];
  for (const call of script) {
    items.push({ type: 'function_call', call_id: call.call_id, name: call.name, arguments: JSON.stringify(call.args) });
    const t = toolsByName[call.name];
    const output = t ? await t.invoke(JSON.stringify(call.args)) : JSON.stringify({ status: 'denied', code: 'TOOL_NOT_REGISTERED' });
    items.push({ type: 'function_call_output', call_id: call.call_id, output });
  }
  return items;
}
