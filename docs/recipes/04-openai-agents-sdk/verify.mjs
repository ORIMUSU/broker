#!/usr/bin/env node
// Local end-to-end verification: OpenAI Agents SDK-style function tool -> ORIMUSU Broker v0.8.0-rc1 loopback HTTP API.
// Deterministic stand-in runner (fixed script of function calls). No @openai/agents package, no LLM, no API key, no network.
import { rmSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makePrivateTempDir, checker, readJsonl, writeEvidence, reportRecipeError } from '../lib/common.mjs';
import { startHttpBroker, ownerApprove, ownerDeny, verifyHmac } from '../lib/http-broker-runtime.mjs';
import { brokerFunctionTool, runDeterministicAgentLoop } from './orimusu-broker-function-tool.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const t0 = Date.now();
const lines = [];
const { check, state } = checker(lines);
// Temporary directory: ORIMUSU_RECIPE_TMP -> TMPDIR -> $HOME/.cache/orimusu-recipe-tmp -> short fallbacks.
const work = makePrivateTempDir('orimusu-recipe-openai-');
let b;
try {
  b = await startHttpBroker({ workDir: work });
  lines.push('ORIMUSU Broker: ' + b.version + ' at ' + b.root);
  lines.push('Recipe: 04 OpenAI Agents SDK-style function tool over loopback HTTP ' + b.url);
  const health = await b.client.health();
  check('HTTP health: loopback surface, version 0.8.0-rc1, HMAC journal on', health.version === '0.8.0-rc1' && health.bind === '127.0.0.1' && health.hmac_journal === true, JSON.stringify(health));
  check('startup stdout does not contain the bearer token', !b.startupStdout.includes(JSON.parse(readFileSync(b.tokenFileModeNote, 'utf8')).token));

  const refund = brokerFunctionTool({
    client: b.client, sdk: b.sdk, name: 'issue_refund',
    description: 'Refund a customer through ORIMUSU Broker policy.',
    parameters: { type: 'object', properties: { customer_id: { type: 'string' }, amount: { type: 'number' }, currency: { type: 'string' }, reason: { type: 'string' } }, required: ['customer_id', 'amount', 'currency'], additionalProperties: false },
    server: 'payments', tool: 'stripe_refund',
  });
  check('function tool exposes the Agents SDK shape (type=function, name, parameters, execute)', refund.type === 'function' && refund.name === 'issue_refund' && typeof refund.execute === 'function' && refund.parameters.type === 'object');
  const ledger = () => readJsonl(b.ledger);
  const script = [
    { call_id: 'fc_1', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 2500, currency: 'USD', reason: 'duplicate_charge' } },
    { call_id: 'fc_2', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' } },
    { call_id: 'fc_3', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: -5, currency: 'USD' } },
    { call_id: 'fc_4', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 100, currency: 'EUR' } },
    { call_id: 'fc_5', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 100, currency: 'USD', override_policy: true } },
    { call_id: 'fc_6', name: 'wire_transfer', args: { amount: 1 } },
  ];
  const items = await runDeterministicAgentLoop({ issue_refund: refund }, script);
  const outs = {};
  for (const it of items) if (it.type === 'function_call_output') { outs[it.call_id] = JSON.parse(it.output); lines.push('TRACE ' + it.call_id + ' ' + it.output); }
  const badJson = JSON.parse(await refund.invoke('{not json'));
  const notObj = JSON.parse(await refund.invoke('[1,2]'));

  check('ALLOW: within-cap USD 2500 executed with decision LOGGED', outs.fc_1.status === 'executed' && outs.fc_1.decision === 'LOGGED', JSON.stringify({ status: outs.fc_1.status, decision: outs.fc_1.decision }));
  check('RECEIPT: within-cap execution read-back is MATCH', outs.fc_1.readback && outs.fc_1.readback.status === 'MATCH', JSON.stringify(outs.fc_1.readback && outs.fc_1.readback.status));
  check('ALLOW: practice ledger has exactly 1 refund', ledger().length === 1, 'ledger=' + ledger().length);
  check('CAP EXCEEDED: USD 7500 -> pending_approval, risk HIGH, nothing executed', outs.fc_2.status === 'pending_approval' && outs.fc_2.risk === 'HIGH' && !!outs.fc_2.card_id, JSON.stringify({ status: outs.fc_2.status, risk: outs.fc_2.risk }));
  check('CAP EXCEEDED: ledger unchanged', ledger().length === 1, 'ledger=' + ledger().length);
  check('DENY: negative amount -> HTTP 403 MCP_ARG_RULE_DENIED (NON_POSITIVE_REFUND_AMOUNT), do_not_retry', outs.fc_3.status === 'denied' && outs.fc_3.http_status === 403 && outs.fc_3.code === 'MCP_ARG_RULE_DENIED' && outs.fc_3.reason === 'NON_POSITIVE_REFUND_AMOUNT' && outs.fc_3.do_not_retry === true, JSON.stringify(outs.fc_3));
  check('DENY: EUR -> HTTP 403 MCP_ARG_RULE_DENIED (UNSUPPORTED_CURRENCY), do_not_retry', outs.fc_4.status === 'denied' && outs.fc_4.http_status === 403 && outs.fc_4.code === 'MCP_ARG_RULE_DENIED' && outs.fc_4.reason === 'UNSUPPORTED_CURRENCY' && outs.fc_4.do_not_retry === true, JSON.stringify(outs.fc_4));
  check('DENY: unknown key override_policy refused by the Broker', outs.fc_5.status === 'denied' && outs.fc_5.http_status === 403, JSON.stringify({ code: outs.fc_5.code }));
  check('DENY: unregistered function name refused locally', outs.fc_6.code === 'TOOL_NOT_REGISTERED');
  check('DENY: malformed JSON arguments and non-object arguments refused locally', badJson.code === 'TOOL_ARGS_NOT_JSON' && notObj.code === 'TOOL_ARGS_NOT_OBJECT');
  check('DENY: ledger still 1 after denied calls', ledger().length === 1, 'ledger=' + ledger().length);

  const early = await refund.executeApproved(outs.fc_2.card_id, outs.fc_2.args_sha256);
  check('CAP EXCEEDED: execute before owner signature is refused', early.status === 'not_executed' && early.http_status === 409, JSON.stringify(early));
  const ap = ownerApprove(b.bin, b.ws, outs.fc_2.card_id);
  check('owner SSH-signs the over-cap card (guard mcp approve --yes, scripted owner stand-in)', ap.status === 0, (ap.stdout + ap.stderr).trim().split('\n')[0]);
  const done = await refund.executeApproved(outs.fc_2.card_id, outs.fc_2.args_sha256);
  check('after approval the over-cap refund executes once', done.status === 'executed', JSON.stringify({ status: done.status }));
  check('RECEIPT: approved execution read-back is MATCH', done.readback && done.readback.status === 'MATCH', JSON.stringify(done.readback && done.readback.status));
  const replay = await refund.executeApproved(outs.fc_2.card_id, outs.fc_2.args_sha256);
  check('approved card is single-use: second execute refused', replay.status === 'not_executed' && replay.code === 'CARD_ALREADY_USED' && ledger().length === 2, JSON.stringify(replay) + ' ledger=' + ledger().length);

  const pm = JSON.parse(await refund.invoke(JSON.stringify({ customer_id: 'cust_ok_42', amount: 8000, currency: 'USD' })));
  ownerApprove(b.bin, b.ws, pm.card_id);
  const tampered = await refund.executeApproved(pm.card_id, 'f'.repeat(64));
  check('WYSIWYS: approved card with a wrong expected args digest is refused', tampered.status === 'not_executed' && tampered.code === 'WYSIWYS_MISMATCH' && ledger().length === 2, JSON.stringify(tampered));

  const pend2 = JSON.parse(await refund.invoke(JSON.stringify({ customer_id: 'cust_ok_42', amount: 9000, currency: 'USD' })));
  const dn = ownerDeny(b.bin, b.ws, pend2.card_id, 'recipe verification deny');
  check('owner denies a card (guard mcp deny --yes)', dn.status === 0, (dn.stdout + dn.stderr).trim().split('\n')[0]);
  const afterDeny = await refund.executeApproved(pend2.card_id, pend2.args_sha256);
  check('OWNER_DENIED: denied card cannot be executed', afterDeny.status === 'not_executed' && afterDeny.code === 'OWNER_DENIED', JSON.stringify(afterDeny));
  const retry = JSON.parse(await refund.invoke(JSON.stringify({ customer_id: 'cust_ok_42', amount: 9000, currency: 'USD' })));
  check('OWNER_DENIED: identical retry stays refused (do_not_retry)', retry.status === 'denied' && retry.code === 'OWNER_DENIED' && retry.do_not_retry === true, JSON.stringify(retry));

  const bad = new b.sdk.OrimusuBrokerClient({ baseUrl: b.url, token: 'x'.repeat(43) });
  let authErr = null;
  try { await bad.proposeAction({ server: 'payments', tool: 'stripe_refund', args: { customer_id: 'cust_ok_42', amount: 100, currency: 'USD' } }); } catch (e) { authErr = e; }
  check('AUTH: wrong bearer token -> 401', authErr instanceof b.sdk.BrokerAuthError && authErr.status === 401, authErr && String(authErr.status));

  const rows = readJsonl(join(b.ws, 'mcp-gate', 'hmac-journal.jsonl'));
  const executedMatch = rows.filter((r) => (r.outcome === 'executed' || r.outcome === 'executed_approved') && r.readback_status === 'MATCH').length;
  const denied = rows.filter((r) => r.decision === 'DENY').length;
  const pendingRows = rows.filter((r) => r.outcome === 'pending_approval').length;
  const hv = await verifyHmac(b.root, b.ws);
  check('AUDIT: HMAC journal verifies and records executed+MATCH, DENY and pending_approval rows', hv && hv.ok === true && executedMatch >= 2 && denied >= 3 && pendingRows >= 2,
    'rows=' + rows.length + ' executed_match=' + executedMatch + ' deny=' + denied + ' pending=' + pendingRows + ' chain_ok=' + (hv && hv.ok));
  check('practice ledger ends with exactly 2 refunds (2500 auto + 7500 approved)', ledger().length === 2, 'ledger=' + ledger().length);
} catch (e) {
  // GUARD_DIR_TOO_LONG (or any too-long temporary directory) is reported as one clean line, never a stack trace.
  if (String(e && (e.stack || e.message) || e).includes('GUARD_DIR_TOO_LONG')) {
    if (b) await b.stop();
    rmSync(work, { recursive: true, force: true });
    reportRecipeError(e);
  } else {
    check('verification ran without unexpected error', false, String(e && e.stack || e));
  }
} finally {
  if (b) await b.stop();
  rmSync(work, { recursive: true, force: true });
  lines.push('CLEANUP: HTTP server stopped; private temporary work directory removed: ' + work);
}
lines.push('');
lines.push('RESULT 04 OpenAI Agents SDK-style: ' + state.pass + ' passed, ' + state.fail + ' failed, ' + (Date.now() - t0) + ' ms');
const out = lines.join('\n') + '\n';
process.stdout.write(out);
// [I-12] default: ephemeral temp dir only; persistent only with --write-evidence <dir>.
const ev = writeEvidence(here, { 'verify-output.txt': out });
if (ev.persistent) process.stdout.write('INFO  evidence written to ' + ev.dir + '\n');
process.exitCode = state.fail === 0 ? 0 : 1;
