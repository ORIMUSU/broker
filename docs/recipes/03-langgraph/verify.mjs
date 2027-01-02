#!/usr/bin/env node
// Local end-to-end verification: LangGraph-style tool node -> ORIMUSU Broker v0.8.0-rc1 loopback HTTP API.
// Deterministic stand-in agent (fixed script). No LangGraph package, no LLM, no API key, no network.
import { rmSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makePrivateTempDir, checker, readJsonl, writeEvidence, reportRecipeError } from '../lib/common.mjs';
import { startHttpBroker, ownerApprove, ownerDeny, verifyHmac } from '../lib/http-broker-runtime.mjs';
import { OrimusuBrokerToolNode, runDeterministicAgentLoop } from './orimusu-broker-tool-node.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const t0 = Date.now();
const lines = [];
const { check, state } = checker(lines);
// Temporary directory: ORIMUSU_RECIPE_TMP -> TMPDIR -> $HOME/.cache/orimusu-recipe-tmp -> short fallbacks.
const work = makePrivateTempDir('orimusu-recipe-langgraph-');
let b;
try {
  b = await startHttpBroker({ workDir: work });
  lines.push('ORIMUSU Broker: ' + b.version + ' at ' + b.root);
  lines.push('Recipe: 03 LangGraph-style tool node over loopback HTTP ' + b.url);
  const health = await b.client.health();
  check('HTTP health: loopback surface, version 0.8.0-rc1, HMAC journal on', health.version === '0.8.0-rc1' && health.bind === '127.0.0.1' && health.hmac_journal === true, JSON.stringify(health));
  check('startup stdout does not contain the bearer token', !b.startupStdout.includes(JSON.parse(readFileSync(b.tokenFileModeNote, 'utf8')).token));

  const node = new OrimusuBrokerToolNode({ client: b.client, sdk: b.sdk, tools: { issue_refund: { server: 'payments', tool: 'stripe_refund' } } });
  const ledger = () => readJsonl(b.ledger);
  const script = [
    { id: 'call_1', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 2500, currency: 'USD', reason: 'duplicate_charge' } },
    { id: 'call_2', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' } },
    { id: 'call_3', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: -5, currency: 'USD' } },
    { id: 'call_4', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 100, currency: 'EUR' } },
    { id: 'call_5', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 100, currency: 'USD', override_policy: true } },
    { id: 'call_6', name: 'wire_transfer', args: { amount: 1 } },
  ];
  const { trace } = await runDeterministicAgentLoop(node, script);
  for (const t of trace) lines.push('TRACE ' + t.step + ' ' + JSON.stringify(t.tool_message));
  const m = Object.fromEntries(trace.map((t) => [t.step, t.tool_message]));

  check('ALLOW: within-cap USD 2500 executed with decision LOGGED', m.call_1.status === 'executed' && m.call_1.decision === 'LOGGED', JSON.stringify({ status: m.call_1.status, decision: m.call_1.decision }));
  check('RECEIPT: within-cap execution read-back is MATCH', m.call_1.readback && m.call_1.readback.status === 'MATCH', JSON.stringify(m.call_1.readback && m.call_1.readback.status));
  check('ALLOW: practice ledger has exactly 1 refund', ledger().length === 1, 'ledger=' + ledger().length);
  check('CAP EXCEEDED: USD 7500 -> pending_approval, risk HIGH, nothing executed', m.call_2.status === 'pending_approval' && m.call_2.risk === 'HIGH' && !!m.call_2.card_id, JSON.stringify({ status: m.call_2.status, risk: m.call_2.risk }));
  check('CAP EXCEEDED: ledger unchanged', ledger().length === 1, 'ledger=' + ledger().length);
  check('DENY: negative amount -> HTTP 403 MCP_ARG_RULE_DENIED (NON_POSITIVE_REFUND_AMOUNT), do_not_retry', m.call_3.status === 'denied' && m.call_3.http_status === 403 && m.call_3.code === 'MCP_ARG_RULE_DENIED' && m.call_3.reason === 'NON_POSITIVE_REFUND_AMOUNT' && m.call_3.do_not_retry === true, JSON.stringify(m.call_3));
  check('DENY: EUR -> HTTP 403 MCP_ARG_RULE_DENIED (UNSUPPORTED_CURRENCY), do_not_retry', m.call_4.status === 'denied' && m.call_4.http_status === 403 && m.call_4.code === 'MCP_ARG_RULE_DENIED' && m.call_4.reason === 'UNSUPPORTED_CURRENCY' && m.call_4.do_not_retry === true, JSON.stringify(m.call_4));
  check('DENY: unknown key override_policy refused by the Broker', m.call_5.status === 'denied' && m.call_5.http_status === 403, JSON.stringify({ code: m.call_5.code }));
  check('DENY: tool not registered in the node is refused locally', m.call_6.code === 'TOOL_NOT_REGISTERED');
  check('DENY: ledger still 1 after denied calls', ledger().length === 1, 'ledger=' + ledger().length);

  const early = await node.executeApproved(m.call_2.card_id, m.call_2.args_sha256);
  check('CAP EXCEEDED: execute before owner signature is refused', early.status === 'not_executed' && early.http_status === 409, JSON.stringify(early));
  const ap = ownerApprove(b.bin, b.ws, m.call_2.card_id);
  check('owner SSH-signs the over-cap card (guard mcp approve --yes, scripted owner stand-in)', ap.status === 0, (ap.stdout + ap.stderr).trim().split('\n')[0]);
  const done = await node.executeApproved(m.call_2.card_id, m.call_2.args_sha256);
  check('after approval the over-cap refund executes once', done.status === 'executed', JSON.stringify({ status: done.status }));
  check('RECEIPT: approved execution read-back is MATCH', done.readback && done.readback.status === 'MATCH', JSON.stringify(done.readback && done.readback.status));
  const replay = await node.executeApproved(m.call_2.card_id, m.call_2.args_sha256);
  check('approved card is single-use: second execute refused', replay.status === 'not_executed' && ledger().length === 2, JSON.stringify(replay) + ' ledger=' + ledger().length);

  const pend = await node.callOne({ id: 'call_7', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 8000, currency: 'USD' } });
  const pm = JSON.parse(pend.content);
  ownerApprove(b.bin, b.ws, pm.card_id);
  const tampered = await node.executeApproved(pm.card_id, 'f'.repeat(64));
  check('WYSIWYS: approved card with a wrong expected args digest is refused', tampered.status === 'not_executed' && tampered.http_status === 409 && ledger().length === 2, JSON.stringify(tampered));

  const pend2 = JSON.parse((await node.callOne({ id: 'call_8', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 9000, currency: 'USD' } })).content);
  const dn = ownerDeny(b.bin, b.ws, pend2.card_id, 'recipe verification deny');
  check('owner denies a card (guard mcp deny --yes)', dn.status === 0, (dn.stdout + dn.stderr).trim().split('\n')[0]);
  const afterDeny = await node.executeApproved(pend2.card_id, pend2.args_sha256);
  check('OWNER_DENIED: denied card cannot be executed', afterDeny.status === 'not_executed', JSON.stringify(afterDeny));
  const retry = JSON.parse((await node.callOne({ id: 'call_9', name: 'issue_refund', args: { customer_id: 'cust_ok_42', amount: 9000, currency: 'USD' } })).content);
  check('OWNER_DENIED: identical retry stays refused (do_not_retry)', retry.status === 'denied' && retry.do_not_retry === true, JSON.stringify(retry));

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
lines.push('RESULT 03 LangGraph-style: ' + state.pass + ' passed, ' + state.fail + ' failed, ' + (Date.now() - t0) + ' ms');
const out = lines.join('\n') + '\n';
process.stdout.write(out);
// [I-12] default: ephemeral temp dir only; persistent only with --write-evidence <dir>.
const ev = writeEvidence(here, { 'verify-output.txt': out });
if (ev.persistent) process.stdout.write('INFO  evidence written to ' + ev.dir + '\n');
process.exitCode = state.fail === 0 ? 0 : 1;
