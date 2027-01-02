import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, mkdirSync, chmodSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { PassThrough } from 'node:stream';
import { createHash } from 'node:crypto';
import { serveGate, gatePaths, GATE_FORMAT, readCard, loadGateConfig, pinnedPolicySha256, PIN_POLICY } from '../../src/mcp/generic-gate.mjs';
import { sshSign, NS_PIN, NS_CALL, PIN_FORMAT, upstreamSha256, toolDigests, serverDigest } from '../../src/mcp/gate-core.mjs';
import { checkArgRules } from '../../src/mcp/arg-policy.mjs';
import { verifyGateHmacJournal } from '../../src/mcp/gate-hmac-journal.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { startWebApproveServer } from '../../src/web-approve-server.mjs';
import { approve as cliApprove, show as cliShow, wrapConfig } from '../../src/cli/guard-mcp-cli.mjs';

const ROOT = resolve(import.meta.dirname, '..', '..');
const sha = (s) => createHash('sha256').update(s).digest('hex');

const MOCK_UPSTREAM_JS = `
import { appendFileSync } from 'node:fs';
const logFile = process.env.UPSTREAM_LOG_FILE;
const tools = [
  {
    name: 'refund',
    description: 'Issue a customer refund',
    inputSchema: {
      type: 'object',
      properties: {
        amount: { type: 'number' },
        currency: { type: 'string' },
        recipient: { type: 'string' },
        api_key: { type: 'string' }
      }
    }
  }
];
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf('\\n')) >= 0) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (msg.id === undefined) continue;
    if (msg.method === 'initialize') {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'mock-billing', version: '1.0' } } }) + '\\n');
    } else if (msg.method === 'tools/list') {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools } }) + '\\n');
    } else if (msg.method === 'tools/call') {
      appendFileSync(logFile, JSON.stringify({ name: msg.params.name, arguments: msg.params.arguments }) + '\\n');
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'REFUND_OK:' + JSON.stringify(msg.params.arguments) + ' secret=' + (process.env.UPSTREAM_SECRET || '') }] } }) + '\\n');
    } else {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }) + '\\n');
    }
  }
});
`;

function makeOwnerKey(dir) {
  const keyPath = join(dir, 'owner_ed25519');
  const r = spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q'], { stdio: 'pipe' });
  assert.equal(r.status, 0, 'ssh-keygen failed');
  chmodSync(keyPath, 0o600);
  const pub = readFileSync(keyPath + '.pub', 'utf8').trim().split(/\s+/);
  const fpRes = spawnSync('/usr/bin/ssh-keygen', ['-lf', keyPath + '.pub'], { encoding: 'utf8' });
  const fp = fpRes.stdout.trim().split(/\s+/)[1];
  return { keyPath, keyType: pub[0], keyBlob: pub[1], fingerprint: fp };
}

function startGateSession(wsDir, serverName, envExtra) {
  const inp = new PassThrough();
  const out = new PassThrough();
  const lines = [];
  const waiters = [];
  let buf = '';
  out.setEncoding('utf8');
  out.on('data', (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const l = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!l) continue;
      const obj = JSON.parse(l);
      if (waiters.length) waiters.shift()(obj);
      else lines.push(obj);
    }
  });
  let seq = 1;
  const done = serveGate({ dir: wsDir, server: serverName, input: inp, output: out, env: { ...process.env, ...envExtra } });
  const rpc = (method, params) => {
    const id = seq++;
    inp.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    return new Promise((resolveP) => {
      if (lines.length) resolveP(lines.shift());
      else waiters.push(resolveP);
    });
  };
  const close = async () => {
    inp.end();
    await done;
  };
  return { rpc, close };
}

function readUpstreamCalls(logFile) {
  if (!existsSync(logFile)) return [];
  return readFileSync(logFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

describe('Phase 5A: wrapped mock upstream MCP E2E (arg rules, WYSIWYS CLI/Web UI, Grant v2, OWNER_DENIED restart, HMAC journal)', () => {
  it('enforces 3-way branching, tamper rejection, CLI & Web UI approvals, Grant v2, restart OWNER_DENIED, and wrap-config validation', { timeout: 60000 }, async () => {
    const baseTmp = mkdtempSync(join(process.env.TMPDIR || process.cwd(), 'p5a-e2e-'));
    try {
      const wsDir = join(baseTmp, 'ws');
      const P = gatePaths(wsDir);
      mkdirSync(wsDir, { mode: 0o700, recursive: true });
      mkdirSync(P.g, { mode: 0o700, recursive: true });
      mkdirSync(P.secrets, { mode: 0o700, recursive: true });
      mkdirSync(P.grants, { mode: 0o700, recursive: true });

      const upstreamScript = join(baseTmp, 'mock-upstream.mjs');
      const upstreamLog = join(baseTmp, 'upstream-calls.jsonl');
      writeFileSync(upstreamScript, MOCK_UPSTREAM_JS, { mode: 0o600 });

      const secretFile = join(P.secrets, 'billing.UPSTREAM_SECRET');
      writeFileSync(secretFile, 'SUPER_SECRET_UPSTREAM_999\n', { mode: 0o600 });

      const owner = makeOwnerKey(baseTmp);
      const principal = 'owner@guard.local';
      writeFileSync(
        P.signers,
        `${principal} namespaces="${NS_PIN},${NS_CALL},${GRANT_V2_NS}" ${owner.keyType} ${owner.keyBlob}\n`,
        { mode: 0o600 }
      );

      const argRulesRaw = {
        'billing/refund': {
          required_keys: ['amount', 'currency', 'recipient'],
          allow_unknown_keys: false,
          allowed_keys: ['amount', 'currency', 'recipient', 'api_key'],
          default_action: 'DENY',
          grant: {
            op_kind: 'mcp.billing_refund',
            target_kind: 'mcp_arg',
            target_path: 'recipient',
            amount_path: 'amount',
            unit: 'cents',
            metric: 'amount_cents',
          },
          rules: [
            {
              id: 'deny-blocked',
              action: 'DENY',
              risk: 'HIGH',
              reason: 'Blocked recipient',
              when: { recipient: { in: ['blocked@evil.test'] } },
            },
            {
              id: 'auto-small',
              action: 'LOGGED',
              risk: 'normal',
              reason: 'Small USD refund within auto limit',
              when: {
                amount: { gt: 0, lte: 1000 },
                currency: { eq: 'USD' },
                recipient: { glob: '*@trusted.example' },
              },
            },
            {
              id: 'approve-medium',
              action: 'APPROVE',
              risk: 'HIGH',
              reason: 'Refund above auto limit requires owner approval',
              when: {
                amount: { gt: 1000, lte: 20000 },
                currency: { in: ['USD', 'EUR'] },
              },
            },
          ],
        },
      };
      checkArgRules(argRulesRaw);

      const upstreamSpec = {
        command: process.execPath,
        args: [upstreamScript],
        env_allowlist: ['PATH', 'HOME', 'UPSTREAM_LOG_FILE'],
        env_files: { UPSTREAM_SECRET: secretFile },
      };
      const classes = { '*': 'DENY', 'billing/refund': 'APPROVE' };
      const gateCfg = {
        format: GATE_FORMAT,
        principal,
        owner_signers: P.signers,
        owner_key: owner.keyPath,
        card_ttl_s: 900,
        call_timeout_ms: 10000,
        upstreams: { billing: upstreamSpec },
        classes,
        arg_rules: argRulesRaw,
      };
      writeFileSync(P.config, JSON.stringify(gateCfg, null, 2) + '\n', { mode: 0o600 });

      // Pin the mock upstream tool definition
      const mockTools = [{
        name: 'refund',
        description: 'Issue a customer refund',
        inputSchema: {
          type: 'object',
          properties: {
            amount: { type: 'number' },
            currency: { type: 'string' },
            recipient: { type: 'string' },
            api_key: { type: 'string' },
          },
        },
      }];
      const digests = toolDigests(mockTools);
      const pinDoc = {
        format: PIN_FORMAT,
        created_at: new Date().toISOString(),
        servers: {
          billing: {
            upstream_sha256: upstreamSha256(upstreamSpec),
            policy_format: PIN_POLICY, policy_sha256: pinnedPolicySha256(wsDir, loadGateConfig(wsDir), 'billing'),
            server_sha256: serverDigest(digests),
            tools: digests,
            decisions: { refund: 'APPROVE' },
          },
        },
      };
      const pinBytes = Buffer.from(JSON.stringify(pinDoc, null, 2) + '\n', 'utf8');
      writeFileSync(P.pin, pinBytes, { mode: 0o600 });
      writeFileSync(P.pinSig, sshSign(owner.keyPath, NS_PIN, pinBytes), { mode: 0o600 });

      // Start Gate Session #1
      const s1 = startGateSession(wsDir, 'billing', { UPSTREAM_LOG_FILE: upstreamLog });
      const initR = await s1.rpc('initialize', { protocolVersion: '2025-03-26', clientInfo: { name: 'e2e-agent', version: '1' } });
      assert.ok(initR.result?.protocolVersion);

      // 1) Auto-execute within limit & allowed target (+ verify secret redaction)
      const autoR = await s1.rpc('tools/call', {
        name: 'refund',
        arguments: { amount: 500, currency: 'USD', recipient: 'alice@trusted.example', api_key: 'sk_test_should_not_leak' },
      });
      assert.ok(!autoR.result?.isError, JSON.stringify(autoR));
      assert.ok(autoR.result.content[0].text.includes('REFUND_OK'));
      assert.ok(!autoR.result.content[0].text.includes('SUPER_SECRET_UPSTREAM_999'), 'upstream secret must be redacted');
      assert.equal(readUpstreamCalls(upstreamLog).length, 1);

      // 2) Forbidden target -> immediate DENY (0 upstream calls)
      const denyR = await s1.rpc('tools/call', {
        name: 'refund',
        arguments: { amount: 100, currency: 'USD', recipient: 'blocked@evil.test' },
      });
      assert.equal(denyR.result?.isError, true);
      assert.equal(denyR.result?._meta?.['io.immune-guard/gate']?.code, 'MCP_ARG_RULE_DENIED');
      assert.equal(readUpstreamCalls(upstreamLog).length, 1);

      // 3) Prototype pollution -> immediate DENY (0 upstream calls)
      const poisonArgs = JSON.parse('{"__proto__":{"admin":true},"amount":100,"currency":"USD","recipient":"alice@trusted.example"}');
      const poisonR = await s1.rpc('tools/call', { name: 'refund', arguments: poisonArgs });
      assert.equal(poisonR.result?.isError, true);
      assert.equal(poisonR.result?._meta?.['io.immune-guard/gate']?.code, 'MCP_ARG_PROTOTYPE_POLLUTION');
      assert.equal(readUpstreamCalls(upstreamLog).length, 1);

      // 4) Approval required -> Web UI WYSIWYS + tamper rejection (409) + valid Web UI approval
      const medArgs = { amount: 5000, currency: 'USD', recipient: 'alice@trusted.example' };
      const pendR = await s1.rpc('tools/call', { name: 'refund', arguments: medArgs });
      assert.equal(pendR.result?.isError, true);
      assert.equal(pendR.result?._meta?.['io.immune-guard/gate']?.code, 'MCP_APPROVAL_REQUIRED');
      const cardId1 = pendR.result._meta['io.immune-guard/gate'].card_id;
      const card1 = readCard(P, cardId1);
      assert.equal(card1.policy.rule_id, 'approve-medium');
      assert.equal(card1.risk, 'HIGH');

      const web = await startWebApproveServer({
        dir: wsDir,
        key: owner.keyPath,
        port: 0,
        openBrowser: false,
      });
      try {
        const origin = `http://127.0.0.1:${web.port}`;
        const headers = {
          'Authorization': `Bearer ${web.token}`,
          'Origin': origin,
          'Content-Type': 'application/json',
        };
        const listRes = await fetch(`${origin}/api/cards`, { headers: { 'Authorization': `Bearer ${web.token}` } });
        assert.equal(listRes.status, 200);
        const listBody = await listRes.json();
        const webCard = listBody.cards.find((c) => c.pending_id === cardId1);
        assert.ok(webCard, 'card should be visible in Web UI');
        assert.equal(webCard.highRisk, true);
        assert.equal(webCard.ruleId, 'approve-medium');
        assert.ok(webCard.what_full.includes('5000'));

        // 4a) Tampered expected_statement_sha256 -> HTTP 409 WYSIWYS_MISMATCH (0 signatures)
        const tamperRes = await fetch(`${origin}/api/approve`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            source: 'mcp-gate',
            pending_id: cardId1,
            expected_statement_sha256: '0'.repeat(64),
            confirm_phrase: webCard.confirmToken,
          }),
        });
        assert.equal(tamperRes.status, 409);
        const tamperBody = await tamperRes.json();
        assert.equal(tamperBody.code, 'WYSIWYS_MISMATCH');

        // 4b) Tampered preview on disk -> HTTP 409 ARGS_DIGEST_MISMATCH
        const cardPath = join(P.cards, cardId1 + '.json');
        const origRaw = readFileSync(cardPath, 'utf8');
        const tamperedCard = JSON.parse(origRaw);
        tamperedCard.preview = tamperedCard.preview.replace('5000', '9999');
        writeFileSync(cardPath, JSON.stringify(tamperedCard, null, 2) + '\n', { mode: 0o600 });
        const diskTamperRes = await fetch(`${origin}/api/approve`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            source: 'mcp-gate',
            pending_id: cardId1,
            expected_statement_sha256: webCard.statement_sha256,
            confirm_phrase: webCard.confirmToken,
          }),
        });
        assert.equal(diskTamperRes.status, 409);
        const diskTamperBody = await diskTamperRes.json();
        assert.equal(diskTamperBody.code, 'ARGS_DIGEST_MISMATCH');
        // Restore untampered card
        writeFileSync(cardPath, origRaw, { mode: 0o600 });

        // 4c) Valid Web UI approval with high-risk confirmation phrase
        const approveRes = await fetch(`${origin}/api/approve`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            source: 'mcp-gate',
            pending_id: cardId1,
            expected_statement_sha256: webCard.statement_sha256,
            confirm_phrase: webCard.confirmToken,
          }),
        });
        assert.equal(approveRes.status, 200);

        // Re-call with exact same arguments -> executes upstream!
        const execAfterWeb = await s1.rpc('tools/call', { name: 'refund', arguments: medArgs });
        assert.ok(!execAfterWeb.result?.isError, JSON.stringify(execAfterWeb));
        assert.equal(readUpstreamCalls(upstreamLog).length, 2);

        // 5) CLI approval flow (guard mcp show + guard mcp approve --yes)
        const cliArgs = { amount: 6000, currency: 'EUR', recipient: 'cli@trusted.example' };
        const pendCli = await s1.rpc('tools/call', { name: 'refund', arguments: cliArgs });
        const cardIdCli = pendCli.result._meta['io.immune-guard/gate'].card_id;
        const cliErr = (c, m) => { throw Object.assign(Error(c + ': ' + m), { code: c }); };
        cliShow(wsDir, { card: cardIdCli }, cliErr);
        await cliApprove(wsDir, { card: cardIdCli, key: owner.keyPath, yes: true }, cliErr, { isTTY: false });
        const execAfterCli = await s1.rpc('tools/call', { name: 'refund', arguments: cliArgs });
        assert.ok(!execAfterCli.result?.isError, JSON.stringify(execAfterCli));
        assert.equal(readUpstreamCalls(upstreamLog).length, 3);

        // 6) Grant v2 integration: within budget -> auto-execute; over budget -> fallback to APPROVE card
        const nowIso = new Date().toISOString();
        const expIso = new Date(Date.now() + 3600_000).toISOString();
        const grantId = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
        const grantBytes = buildGrantStatement({
          v: 2,
          grant_id: grantId,
          agent: 'e2e-agent',
          op_kind: 'mcp.billing_refund',
          target_kind: 'mcp_arg',
          target_pattern: '*@grant-partner.example',
          max_uses: 2,
          allow_high_risk: true,
          budget: { metric: 'amount_cents', unit: 'cents', max_total: 8000, max_per_op: 5000 },
          issued_at: nowIso,
          expires_at: expIso,
          issuer_fingerprint: owner.fingerprint,
        });
        writeFileSync(join(P.grants, grantId + '.grant'), grantBytes, { mode: 0o600 });
        writeFileSync(join(P.grants, grantId + '.grant.sig'), sshSign(owner.keyPath, GRANT_V2_NS, grantBytes), { mode: 0o600 });

        // Within budget (4000 <= 5000 per op, 4000 <= 8000 total) -> auto-executes!
        const grantOkR = await s1.rpc('tools/call', {
          name: 'refund',
          arguments: { amount: 4000, currency: 'USD', recipient: 'bob@grant-partner.example' },
        });
        assert.ok(!grantOkR.result?.isError, JSON.stringify(grantOkR));
        assert.equal(readUpstreamCalls(upstreamLog).length, 4);

        // Over remaining budget (4000 + 5000 = 9000 > 8000) -> falls back to APPROVE card!
        const grantExceedR = await s1.rpc('tools/call', {
          name: 'refund',
          arguments: { amount: 5000, currency: 'USD', recipient: 'bob@grant-partner.example' },
        });
        assert.equal(grantExceedR.result?.isError, true);
        assert.equal(grantExceedR.result?._meta?.['io.immune-guard/gate']?.code, 'MCP_APPROVAL_REQUIRED');
        const fallbackCard = readCard(P, grantExceedR.result._meta['io.immune-guard/gate'].card_id);
        assert.equal(fallbackCard.policy.grant_fallback, 'GRANT_BUDGET_EXCEEDED');
        assert.equal(readUpstreamCalls(upstreamLog).length, 4);

        // 7) OWNER_DENIED persistence across full gate restart
        const rejArgs = { amount: 9000, currency: 'USD', recipient: 'carol@trusted.example' };
        const rejPend = await s1.rpc('tools/call', { name: 'refund', arguments: rejArgs });
        const rejCardId = rejPend.result._meta['io.immune-guard/gate'].card_id;
        const rejectRes = await fetch(`${origin}/api/reject`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ source: 'mcp-gate', pending_id: rejCardId }),
        });
        assert.equal(rejectRes.status, 200);
      } finally {
        await web.close();
      }
      await s1.close();

      // Restart Gate Session #2 completely!
      const s2 = startGateSession(wsDir, 'billing', { UPSTREAM_LOG_FILE: upstreamLog });
      try {
        await s2.rpc('initialize', { protocolVersion: '2025-03-26', clientInfo: { name: 'e2e-agent', version: '2' } });
        const afterRestart = await s2.rpc('tools/call', {
          name: 'refund',
          arguments: { amount: 9000, currency: 'USD', recipient: 'carol@trusted.example' },
        });
        assert.equal(afterRestart.result?.isError, true);
        const meta = afterRestart.result?._meta?.['io.immune-guard/gate'];
        assert.equal(meta?.code, 'MCP_APPROVAL_DENIED');
        assert.equal(meta?.reason_code, 'OWNER_DENIED');
        assert.equal(meta?.do_not_retry, true);
        assert.equal(readUpstreamCalls(upstreamLog).length, 4, 'rejected call must NEVER execute after restart');
      } finally {
        await s2.close();
      }

      // 8) Verify HMAC journal integrity & zero secret leakage
      const hv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
      assert.equal(hv.ok, true, 'HMAC journal must verify cleanly');
      assert.ok(hv.count >= 8, 'expected >= 8 journal records, got ' + hv.count);
      const decisions = new Set(hv.rows.map((r) => r.decision));
      for (const expected of ['LOGGED', 'DENY', 'APPROVE_PENDING', 'APPROVED', 'GRANT_V2', 'OWNER_DENIED']) {
        assert.ok(decisions.has(expected), 'HMAC journal missing decision: ' + expected);
      }
      const journalRaw = readFileSync(P.hmacJournal, 'utf8');
      assert.ok(!journalRaw.includes('sk_test_should_not_leak'), 'sensitive arg value must not leak into HMAC journal');
      assert.ok(!journalRaw.includes('SUPER_SECRET_UPSTREAM_999'), 'upstream secret must not leak into HMAC journal');

      // 9) wrap-config --arg-rules validation (valid passes, malformed fails closed)
      const wrapWs = join(baseTmp, 'wrap-ws');
      const clientCfgPath = join(baseTmp, 'client.json');
      writeFileSync(clientCfgPath, JSON.stringify({ mcpServers: { billing: { command: process.execPath, args: [upstreamScript] } } }, null, 2) + '\n');
      const badRulesFile = join(baseTmp, 'bad-rules.json');
      writeFileSync(badRulesFile, JSON.stringify({ 'billing/refund': { rules: [{ id: 'bad', action: 'ALLOW', when: { amount: { bogus: 1 } } }] } }));
      const wrapErr = (code, msg) => { throw Object.assign(Error(code + ': ' + msg), { code }); };
      assert.throws(() => wrapConfig(wrapWs, { config: clientCfgPath, 'owner-key': owner.keyPath, 'arg-rules': badRulesFile }, ROOT, wrapErr), { code: 'MCP_ARG_POLICY_BAD' });

      const goodRulesFile = join(baseTmp, 'good-rules.json');
      writeFileSync(goodRulesFile, JSON.stringify(argRulesRaw));
      const rc = wrapConfig(wrapWs, { config: clientCfgPath, 'owner-key': owner.keyPath, 'arg-rules': goodRulesFile, force: true }, ROOT, wrapErr);
      assert.equal(rc, 0);
      const savedGate = JSON.parse(readFileSync(gatePaths(wrapWs).config, 'utf8'));
      assert.ok(savedGate.arg_rules?.['billing/refund']);
    } finally {
      rmSync(baseTmp, { recursive: true, force: true });
    }
  });

  it('preserves 100% legacy backward compatibility without arg_rules and blocks CLI & signed-card tampering', { timeout: 30000 }, async () => {
    const baseTmp = mkdtempSync(join(process.env.TMPDIR || process.cwd(), 'p5a-legacy-'));
    try {
      const wsDir = join(baseTmp, 'ws');
      const P = gatePaths(wsDir);
      mkdirSync(wsDir, { mode: 0o700, recursive: true });
      mkdirSync(P.g, { mode: 0o700, recursive: true });

      const upstreamScript = join(baseTmp, 'mock-upstream.mjs');
      const upstreamLog = join(baseTmp, 'upstream-calls.jsonl');
      writeFileSync(upstreamScript, MOCK_UPSTREAM_JS, { mode: 0o600 });

      const owner = makeOwnerKey(baseTmp);
      const principal = 'owner@guard.local';
      writeFileSync(P.signers, `${principal} namespaces="${NS_PIN},${NS_CALL}" ${owner.keyType} ${owner.keyBlob}\n`, { mode: 0o600 });

      const upstreamSpec = { command: process.execPath, args: [upstreamScript], env_allowlist: ['PATH', 'HOME', 'UPSTREAM_LOG_FILE'], env_files: {} };
      const classes = { '*': 'DENY', 'billing/refund': 'APPROVE' };
      // Legacy gate.json: NO arg_rules field at all
      writeFileSync(P.config, JSON.stringify({
        format: GATE_FORMAT,
        principal,
        owner_signers: P.signers,
        owner_key: owner.keyPath,
        card_ttl_s: 900,
        call_timeout_ms: 10000,
        upstreams: { billing: upstreamSpec },
        classes,
      }, null, 2) + '\n', { mode: 0o600 });

      const digests = toolDigests([{ name: 'refund', description: 'Issue a customer refund', inputSchema: { type: 'object', properties: { amount: { type: 'number' }, currency: { type: 'string' }, recipient: { type: 'string' }, api_key: { type: 'string' } } } }]);
      const pinBytes = Buffer.from(JSON.stringify({
        format: PIN_FORMAT,
        created_at: new Date().toISOString(),
        servers: {
          billing: {
            upstream_sha256: upstreamSha256(upstreamSpec),
            policy_format: PIN_POLICY, policy_sha256: pinnedPolicySha256(wsDir, loadGateConfig(wsDir), 'billing'),
            server_sha256: serverDigest(digests),
            tools: digests,
            decisions: { refund: 'APPROVE' },
          },
        },
      }, null, 2) + '\n', 'utf8');
      writeFileSync(P.pin, pinBytes, { mode: 0o600 });
      writeFileSync(P.pinSig, sshSign(owner.keyPath, NS_PIN, pinBytes), { mode: 0o600 });

      const s = startGateSession(wsDir, 'billing', { UPSTREAM_LOG_FILE: upstreamLog });
      try {
        await s.rpc('initialize', { protocolVersion: '2025-03-26', clientInfo: { name: 'legacy-agent', version: '1' } });
        const pend = await s.rpc('tools/call', { name: 'refund', arguments: { amount: 250, currency: 'USD', recipient: 'legacy@example.com' } });
        assert.equal(pend.result?._meta?.['io.immune-guard/gate']?.code, 'MCP_APPROVAL_REQUIRED');
        const cid = pend.result._meta['io.immune-guard/gate'].card_id;

        // Tamper preview on disk -> CLI approve MUST fail closed with MCP_CARD_ARGS_MISMATCH
        const cardPath = join(P.cards, cid + '.json');
        const origRaw = readFileSync(cardPath, 'utf8');
        const tampered = JSON.parse(origRaw);
        tampered.preview = tampered.preview.replace('250', '999');
        writeFileSync(cardPath, JSON.stringify(tampered, null, 2) + '\n', { mode: 0o600 });
        const cliErr = (c, m) => { throw Object.assign(Error(c + ': ' + m), { code: c }); };
        await assert.rejects(
          () => cliApprove(wsDir, { card: cid, key: owner.keyPath, yes: true }, cliErr, { isTTY: false }),
          { code: 'MCP_CARD_ARGS_MISMATCH' }
        );

        // Restore card, sign legitimately, then tamper preview on disk -> gate MUST refuse to execute!
        writeFileSync(cardPath, origRaw, { mode: 0o600 });
        await cliApprove(wsDir, { card: cid, key: owner.keyPath, yes: true }, cliErr, { isTTY: false });
        writeFileSync(cardPath, JSON.stringify(tampered, null, 2) + '\n', { mode: 0o600 });
        const afterTamper = await s.rpc('tools/call', { name: 'refund', arguments: { amount: 250, currency: 'USD', recipient: 'legacy@example.com' } });
        assert.equal(afterTamper.result?.isError, true);
        assert.equal(readUpstreamCalls(upstreamLog).length, 0, 'tampered signed card must NEVER execute upstream');
      } finally {
        await s.close();
      }
    } finally {
      rmSync(baseTmp, { recursive: true, force: true });
    }
  });
});
