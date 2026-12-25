// End-to-end local verification for the MCP-client recipes (Claude Desktop / Cursor).
// Acts as the MCP client: it launches EXACTLY the command/args written in the wrapped client config,
// performs the MCP handshake, discovers tools, and drives policy-gated calls against the real
// ORIMUSU Broker v0.6.0-rc1 gate. Claude Desktop / Cursor themselves are NOT launched.
import { readFileSync, writeFileSync, mkdirSync, existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import {
  RECIPES_DIR, brokerRoot, writeEvidence, guard, setupMcpWorkspace, McpStdioClient, verifyHmacJournal, checker, makePrivateTempDir, gateMeta, readJson, readJsonl,
} from './common.mjs';

export async function verifyMcpRecipe({ recipeDir, variant, clientLabel }) {
  const t0 = Date.now();
  const lines = [];
  const { check, state } = checker(lines);
  const { root, bin, version } = brokerRoot();
  lines.push('ORIMUSU Broker: ' + version + ' at ' + root);
  lines.push('Recipe: ' + clientLabel + ' (client config variant: ' + variant + ')');
  const work = makePrivateTempDir('orimusu-recipe-' + variant + '-');
  const policy = join(RECIPES_DIR, 'lib', 'refund-cap-logged.json');
  try {
    return await verifyMcpRecipeInner({ recipeDir, variant, clientLabel, t0, lines, check, state, root, bin, version, work, policy });
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

async function verifyMcpRecipeInner({ recipeDir, variant, clientLabel, t0, lines, check, state, root, bin, version, work, policy }) {
  const s = setupMcpWorkspace({ bin, workDir: work, variant, policyFile: policy });
  const wrapped = JSON.parse(s.wrapped);
  const entry = wrapped.mcpServers.payments;
  lines.push('Wrapped client config (' + s.clientCfg + '):\n' + s.wrapped.trimEnd());

  // 1. The wrapped entry must be exactly the v0.6.0-rc1 gate command.
  check('wrapped entry command is the Node binary', entry.command === process.execPath, entry.command);
  check('wrapped entry runs bin/guard.mjs mcp serve --dir <ws> --server payments',
    JSON.stringify(entry.args) === JSON.stringify([join(root, 'bin', 'guard.mjs'), 'mcp', 'serve', '--dir', s.ws, '--server', 'payments']),
    JSON.stringify(entry.args));
  if (variant === 'cursor') {
    lines.push('NOTE  wrap-config drops the optional "type": "stdio" key from the Cursor entry (observed). The entry stays a stdio server (command + args).');
  }

  // 2. Handshake + discovery through the gate, launched from the client config.
  let c = new McpStdioClient(entry.command, entry.args, { clientName: variant === 'cursor' ? 'cursor-probe' : 'claude-desktop-probe' });
  const init = await c.initialize();
  check('MCP initialize handshake answered by the gate', init.result && init.result.serverInfo && init.result.serverInfo.name === 'immune-guard-mcp-gate',
    JSON.stringify(init.result && { protocolVersion: init.result.protocolVersion, serverInfo: init.result.serverInfo }));
  const list = await c.request('tools/list', {});
  const names = ((list.result && list.result.tools) || []).map((t) => t.name);
  check('tools/list exposes the pinned upstream tool stripe_refund', names.includes('stripe_refund'), JSON.stringify(names));

  const call = (args) => c.request('tools/call', { name: 'stripe_refund', arguments: args });
  const ledger = () => readJsonl(join(s.ledgerDir, 'refunds.jsonl'));

  // 3. ALLOW path: USD 2500 cents (<= 5000 cap) auto-runs as LOGGED and reaches the upstream.
  const a1 = await call({ customer_id: 'cust_ok_42', amount: 2500, currency: 'USD', reason: 'duplicate_charge' });
  const okRes = a1.result && a1.result.structuredContent;
  check('ALLOW: USD 2500 (<= 5000 cap) executes and returns the upstream result', !!(okRes && okRes.simulated === true && okRes.amount === 2500), JSON.stringify(okRes || a1));
  check('ALLOW: upstream ledger has exactly 1 refund', ledger().length === 1, 'ledger=' + ledger().length);

  // 4. Cap exceeded: USD 7500 -> HIGH-risk approval card, nothing sent.
  const a2 = await call({ customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' });
  const m2 = gateMeta(a2);
  check('CAP EXCEEDED: USD 7500 (> 5000) returns MCP_APPROVAL_REQUIRED with a card', !!(a2.result && a2.result.isError && m2 && m2.code === 'MCP_APPROVAL_REQUIRED' && m2.card_id), JSON.stringify(m2));
  check('CAP EXCEEDED: upstream ledger unchanged (nothing sent)', ledger().length === 1, 'ledger=' + ledger().length);
  const cardId = m2 && m2.card_id;

  // 5. DENY: negative amount and non-USD currency.
  const a3 = await call({ customer_id: 'cust_ok_42', amount: -5, currency: 'USD' });
  const m3 = gateMeta(a3);
  check('DENY: negative amount -> MCP_ARG_RULE_DENIED / deny-non-positive-amount', !!(m3 && m3.code === 'MCP_ARG_RULE_DENIED' && m3.rule_id === 'deny-non-positive-amount'), JSON.stringify(m3));
  const a4 = await call({ customer_id: 'cust_ok_42', amount: 100, currency: 'EUR' });
  const m4 = gateMeta(a4);
  check('DENY: EUR -> MCP_ARG_RULE_DENIED / deny-unsupported-currency', !!(m4 && m4.code === 'MCP_ARG_RULE_DENIED' && m4.rule_id === 'deny-unsupported-currency'), JSON.stringify(m4));
  const a5 = await call({ customer_id: 'cust_ok_42', amount: 100, currency: 'USD', override_policy: true });
  const m5 = gateMeta(a5);
  check('DENY: unknown key override_policy refused (allow_unknown_keys=false)', !!(a5.result && a5.result.isError && m5 && m5.code === 'MCP_ARG_UNKNOWN_KEY'), JSON.stringify(m5));
  check('DENY: upstream ledger still 1 after denied calls', ledger().length === 1, 'ledger=' + ledger().length);

  // 6. Executing the over-cap card before the owner signs must fail.
  const a6 = await call({ customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' });
  check('CAP EXCEEDED: retry before owner signature still requires approval', !!(gateMeta(a6) && gateMeta(a6).code === 'MCP_APPROVAL_REQUIRED'), JSON.stringify(gateMeta(a6)));
  check('CAP EXCEEDED: upstream ledger still 1 before approval', ledger().length === 1);
  await c.close();

  // 7. Owner approves with the real owner SSH key via CLI (scripted stand-in for the human owner).
  const key = join(s.ws, 'owner', 'owner_ed25519');
  const show = guard(bin, ['mcp', 'show', '--dir', s.ws, '--card', cardId]);
  check('owner can review the card (guard mcp show)', show.status === 0 && /7500/.test(show.stdout), show.stdout.split('\n')[0]);
  const ap = guard(bin, ['mcp', 'approve', '--dir', s.ws, '--key', key, '--card', cardId, '--yes']);
  check('owner SSH-signs the over-cap card (guard mcp approve --yes)', ap.status === 0, (ap.stdout + ap.stderr).trim().split('\n')[0]);

  c = new McpStdioClient(entry.command, entry.args, { clientName: 'recipe-verifier-retry' });
  await c.initialize();
  const a7 = await c.request('tools/call', { name: 'stripe_refund', arguments: { customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' } });
  const r7 = a7.result && a7.result.structuredContent;
  check('after owner approval the same over-cap call runs once', !!(r7 && r7.amount === 7500), JSON.stringify(r7 || a7.result));
  const a8 = await c.request('tools/call', { name: 'stripe_refund', arguments: { customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' } });
  check('approved card is single-use: a second identical call needs a new approval', !(a8.result && a8.result.structuredContent && !a8.result.isError) && ledger().length === 2, JSON.stringify(gateMeta(a8) || (a8.result && a8.result.structuredContent)) + ' ledger=' + ledger().length);

  // 8. Owner denies another over-cap card -> persistent refusal.
  const denyCard = gateMeta(a8) && gateMeta(a8).card_id;
  if (denyCard) {
    const dn = guard(bin, ['mcp', 'deny', '--dir', s.ws, '--card', denyCard, '--reason', 'recipe verification deny', '--yes']);
    check('owner denies a card (guard mcp deny --yes)', dn.status === 0, (dn.stdout + dn.stderr).trim().split('\n')[0]);
    const a9 = await c.request('tools/call', { name: 'stripe_refund', arguments: { customer_id: 'cust_ok_42', amount: 7500, currency: 'USD', reason: 'annual_plan_cancel' } });
    const m9 = gateMeta(a9);
    check('OWNER_DENIED: the denied call stays refused', !!(a9.result && a9.result.isError && m9 && /DENIED/.test(m9.code || '')), JSON.stringify(m9));
  } else {
    check('owner deny path: second over-cap call produced a card', false, 'no card id');
  }
  check('upstream ledger has exactly 2 refunds at the end (2500 auto + 7500 approved)', ledger().length === 2, 'ledger=' + ledger().length);
  await c.close();

  // 9. Audit log + tamper-evident HMAC journal.
  const audit = readJsonl(join(s.ws, 'mcp-gate', 'audit.jsonl'));
  const hasLogged = audit.some((e) => e.tier === 'LOGGED' && (e.event === 'result' || e.event === 'intent'));
  const hasDenied = audit.some((e) => e.event === 'refused' && e.tier === 'DENY');
  const hasCard = audit.some((e) => e.event === 'card');
  check('audit log audit.jsonl records LOGGED execution, DENY refusals and approval cards', hasLogged && hasDenied && hasCard,
    'events=' + audit.length + ' logged=' + hasLogged + ' denied=' + hasDenied + ' card=' + hasCard);
  const hv = await verifyHmacJournal(root, s.ws);
  check('chained HMAC-SHA256 journal verifies (verifyGateHmacJournal)', hv && hv.ok === true, 'rows=' + (hv && hv.count));

  rmSync(work, { recursive: true, force: true });
  lines.push('CLEANUP: private temporary work directory removed: ' + work);

  const dt = Date.now() - t0;
  lines.push('');
  lines.push('RESULT ' + clientLabel + ': ' + state.pass + ' passed, ' + state.fail + ' failed, ' + dt + ' ms');
  const out = lines.join('\n') + '\n';
  process.stdout.write(out);
  // [I-12] default: ephemeral temp dir only; persistent only with --write-evidence <dir>.
  const ev = writeEvidence(recipeDir, { 'verify-output.txt': out, 'setup-commands.txt': s.log.join('\n') });
  if (ev.persistent) process.stdout.write('INFO  evidence written to ' + ev.dir + '\n');
  const shipped = join(recipeDir, variant === 'cursor' ? 'mcp.json' : 'claude_desktop_config.json');
  if (existsSync(shipped)) {
    const same = readFileSync(shipped, 'utf8') === s.wrapped;
    process.stdout.write((same ? 'INFO  shipped config matches the freshly wrapped config byte-for-byte\n' : 'INFO  shipped config differs from freshly wrapped config (paths differ on another machine; regenerate with setup)\n'));
  }
  return state.fail === 0 ? 0 : 1;
}
