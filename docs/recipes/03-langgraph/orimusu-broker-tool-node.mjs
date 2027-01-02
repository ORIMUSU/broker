// LangGraph-style tool node that routes every tool call through ORIMUSU Broker v0.8.0-rc1
// (loopback HTTP API via the zero-dependency JS SDK). Zero external dependencies.
//
// LangGraph's prebuilt ToolNode calls each tool with the arguments of an AIMessage tool_call and
// appends ToolMessage objects to the graph state. This node follows the same contract:
//   input : { messages: [..., { tool_calls: [{ id, name, args }] }] }
//   output: { messages: [ToolMessage...] }   (append to state with a messages reducer)
// It is a local stand-in: @langchain/langgraph is NOT imported (not installed, no dependency added).
// To use it inside a real LangGraph JS graph, wrap "run" in a node function of your StateGraph.
//
// Every result is a receipt the agent can read: decision, status, read-back result, card id, deny code.

export class ToolMessage {
  constructor({ content, tool_call_id, name, status }) {
    this.type = 'tool';
    this.content = content;
    this.tool_call_id = tool_call_id;
    this.name = name;
    this.status = status; // 'success' | 'error'
  }
}

export class OrimusuBrokerToolNode {
  /**
   * @param {object} o
   * @param {object} o.client  OrimusuBrokerClient (sdk/js/index.mjs)
   * @param {object} o.sdk     the SDK module (for typed errors)
   * @param {Record<string, {server: string, tool: string}>} o.tools  agent tool name -> Broker server/tool
   */
  constructor({ client, sdk, tools }) {
    this.client = client;
    this.sdk = sdk;
    this.tools = tools;
    this.receipts = [];
  }

  async callOne(toolCall) {
    const map = this.tools[toolCall.name];
    let receipt;
    if (!map) {
      receipt = { status: 'denied', decision: 'DENY', code: 'TOOL_NOT_REGISTERED', do_not_retry: true };
    } else {
      try {
        const res = await this.client.proposeAction({ server: map.server, tool: map.tool, args: toolCall.args || {} });
        if (res.status === 'executed') {
          receipt = { status: 'executed', decision: res.decision, rule_id: res.rule_id ?? null, readback: res.readback ?? null, result: res.result ?? null, args_sha256: res.args_sha256 };
        } else if (res.status === 'pending_approval') {
          receipt = { status: 'pending_approval', decision: res.decision, card_id: res.card_id, risk: res.policy?.risk ?? null, rule_id: res.policy?.rule_id ?? null, args_sha256: res.args_sha256, note: 'Waiting for the owner. Nothing was executed.' };
        } else {
          receipt = { status: res.status, decision: res.decision ?? null, raw: res };
        }
      } catch (e) {
        if (e instanceof this.sdk.BrokerDeniedError) {
          receipt = { status: 'denied', decision: 'DENY', http_status: e.status, code: e.code, reason_code: e.reasonCode, reason: e.body?.reason ?? null, do_not_retry: e.doNotRetry };
        } else {
          receipt = { status: 'error', code: e.code || 'BROKER_ERROR', message: String(e.message || e) };
        }
      }
    }
    const full = { tool_call_id: toolCall.id, name: toolCall.name, args: toolCall.args, ...receipt };
    this.receipts.push(full);
    const ok = receipt.status === 'executed';
    return new ToolMessage({ content: JSON.stringify(receipt), tool_call_id: toolCall.id, name: toolCall.name, status: ok ? 'success' : 'error' });
  }

  /** ToolNode-compatible entry point. */
  async run(state) {
    const last = state.messages[state.messages.length - 1] || {};
    const calls = last.tool_calls || [];
    const messages = [];
    for (const c of calls) messages.push(await this.callOne(c));
    return { messages };
  }

  /** After the owner signs a card: execute it once, with the WYSIWYS args digest from the proposal. */
  async executeApproved(cardId, expectedArgsSha256) {
    try {
      const res = await this.client.executeApproved(cardId, { expectedArgsSha256 });
      const receipt = { status: res.status, decision: res.decision ?? 'APPROVED', readback: res.readback ?? null, result: res.result ?? null, card_id: cardId };
      this.receipts.push({ name: 'execute_approved', ...receipt });
      return receipt;
    } catch (e) {
      const receipt = { status: 'not_executed', http_status: e.status ?? null, code: e.code || 'BROKER_ERROR', card_id: cardId };
      this.receipts.push({ name: 'execute_approved', ...receipt });
      return receipt;
    }
  }
}

/**
 * Deterministic stand-in for an LLM agent: a fixed script of tool calls, no model and no API key.
 * Runs plan -> tools -> plan until the script is exhausted, like a LangGraph agent loop.
 */
export async function runDeterministicAgentLoop(toolNode, script) {
  const state = { messages: [{ role: 'user', content: 'Process the refund requests.' }] };
  const trace = [];
  for (const step of script) {
    const ai = { role: 'assistant', content: '', tool_calls: [{ id: step.id, name: step.name, args: step.args }] };
    state.messages.push(ai);
    const out = await toolNode.run(state);
    state.messages.push(...out.messages);
    trace.push({ step: step.id, tool_message: JSON.parse(out.messages[0].content) });
  }
  return { state, trace };
}
