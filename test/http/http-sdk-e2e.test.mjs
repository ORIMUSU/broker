import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { request as httpRequest } from 'node:http';
import { createHttpSurfaceServer } from '../../src/http/http-surface.mjs';
import { fixtureExecutor, pinHttp } from '../helpers/http-pin.mjs';
import {
  OrimusuBrokerClient,
  BrokerDeniedError,
  BrokerConflictError,
  BrokerApprovalPendingError,
} from '../../sdk/js/index.mjs';
import { GATE_FORMAT, gatePaths } from '../../src/mcp/generic-gate.mjs';
import { sshSign } from '../../src/mcp/gate-core.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { verifyGateHmacJournal } from '../../src/mcp/gate-hmac-journal.mjs';
import { startWebApproveServer } from '../../src/web-approve-server.mjs';

const ROOT = join(fileURLToPath(import.meta.url), '..', '..', '..');
const TMP_BASE = process.env.TMPDIR || join(ROOT, '.tmp-run');
mkdirSync(TMP_BASE, { recursive: true });

function keyFingerprint(pubFile) {
  const r = spawnSync('/usr/bin/ssh-keygen', ['-lf', pubFile], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  return r.stdout.trim().split(/\s+/)[1];
}

function setupE2eWorkspace() {
  const ws = mkdtempSync(join(TMP_BASE, 'http-e2e-'));
  const P = gatePaths(ws);
  mkdirSync(P.g, { recursive: true, mode: 0o700 });
  mkdirSync(P.grants, { recursive: true, mode: 0o700 });

  const keyPath = join(ws, 'owner_ed25519');
  const kg = spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q'], { stdio: 'pipe' });
  assert.equal(kg.status, 0);
  const pub = readFileSync(keyPath + '.pub', 'utf8').trim();
  const fp = keyFingerprint(keyPath + '.pub');
  writeFileSync(P.signers, 'owner ' + pub + '\n', { mode: 0o600 });

  const cfg = {
    format: GATE_FORMAT,
    principal: 'owner',
    owner_signers: P.signers,
    owner_key: keyPath,
    card_ttl_s: 300,
    upstreams: {},
    classes: {
      'pay/ping': 'ALLOW',
      'pay/refund': 'APPROVE',
      'pay/wipe': 'DENY',
      '*': 'DENY',
    },
    arg_rules: {
      'pay/refund': {
        required_keys: ['target', 'amount', 'currency'],
        allow_unknown_keys: false,
        allowed_keys: ['target', 'amount', 'currency', 'note'],
        grant: {
          op_kind: 'payment.refund',
          target_kind: 'customer',
          target_path: 'target',
          amount_path: 'amount',
        },
        rules: [
          {
            id: 'deny-blocked-customer',
            action: 'DENY',
            reason: 'BLOCKED_CUSTOMER',
            when: { target: { prefix: 'cust_blocked_' } },
          },
          {
            id: 'approve-refund',
            action: 'APPROVE',
            reason: 'REFUND_POLICY',
            risk: 'normal',
            when: {
              currency: { eq: 'USD' },
              amount: { gte: 1, lte: 10000 },
            },
          },
        ],
        default_action: 'DENY',
      },
    },
  };
  writeFileSync(P.config, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });

  // Issue owner-signed Grant v2 for pay/refund on cust_ok_* (max_per_op=500, max_total=900, max_uses=3)
  const now = Date.now();
  const grantId = '1122334455667788aabbccddeeff0011';
  const grantSt = buildGrantStatement({
    v: 2,
    grant_id: grantId,
    agent: 'agent:http-sdk',
    op_kind: 'payment.refund',
    target_kind: 'customer',
    target_pattern: 'cust_ok_*',
    max_uses: 3,
    budget: { metric: 'usd_cents', unit: 'cents', max_total: 900, max_per_op: 500 },
    issued_at: new Date(now - 5000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    expires_at: new Date(now + 3600_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    issuer_fingerprint: fp,
  });
  const grantBytes = Buffer.from(grantSt, 'utf8');
  const grantSig = sshSign(keyPath, GRANT_V2_NS, grantBytes);
  writeFileSync(join(P.grants, grantId + '.grant'), grantBytes, { mode: 0o600 });
  writeFileSync(join(P.grants, grantId + '.grant.sig'), grantSig, { mode: 0o600 });

  return { ws, P, keyPath, grantId };
}

function createMockLedger(ws) {
  const store = join(ws, 'mock-refunds.json');
  writeFileSync(store, '[]');
  const executorModule = fixtureExecutor(ws, `
import { readFileSync, writeFileSync } from 'node:fs';
const store = new URL('./mock-refunds.json', import.meta.url);
const load = () => JSON.parse(readFileSync(store, 'utf8'));
export async function execute({ server, tool, args }) {
  if (server === 'pay' && tool === 'refund') {
    const refunds = load();
    const rec = { id: 'rf_' + (refunds.length + 1), target: args.target, amount: args.amount, currency: args.currency };
    refunds.push(rec);
    writeFileSync(store, JSON.stringify(refunds));
    return { result: rec };
  }
  return { result: { pong: true } };
}
export async function readback({ server, tool, args, execResult }) {
  if (server === 'pay' && tool === 'refund') {
    const found = load().find((r) => r.id === execResult.id && r.target === args.target && r.amount === args.amount && r.currency === args.currency);
    return found ? { status: 'MATCH', observed: found, at: new Date().toISOString() } : { status: 'MISMATCH', detail: 'record_not_found' };
  }
  return { status: 'MATCH', observed: { pong: true } };
}
`);
  pinHttp(ws, executorModule);
  return { executorModule, get refunds() { return JSON.parse(readFileSync(store, 'utf8')); } };
}

function webPost({ port, path, token, body }) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = httpRequest(
      {
        hostname: '127.0.0.1',
        port,
        method: 'POST',
        path,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          'X-Guard-Token': token,
          Origin: 'http://127.0.0.1:' + port,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
      },
    );
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

test('JS/ESM SDK E2E: Grant v2 + readback MATCH, CLI & Web UI approval + tamper/replay guard, restart-persistent OWNER_DENIED, HMAC journal', async () => {
  const { ws, P, keyPath, grantId } = setupE2eWorkspace();
  const ledger = createMockLedger(ws);
  const dummySecret = 'SUPER_SECRET_STRIPE_KEY_XYZ_987654321';

  let srv = createHttpSurfaceServer({
    dir: ws,
    host: '127.0.0.1',
    port: 0,
    executorModule: ledger.executorModule,
    secrets: [dummySecret],
  });
  let info = await srv.start();
  const token1 = srv.getToken();
  let client = new OrimusuBrokerClient({ baseUrl: info.url, token: token1 });

  try {
    // Health & read-only grants inspection
    const h = await client.health();
    assert.equal(h.ok, true);
    assert.equal(h.bind, '127.0.0.1');
    assert.equal(h.hmac_journal, true);
    const grants = await client.listGrants();
    assert.equal(grants.length, 1);
    assert.equal(grants[0].grant_id, grantId);
    assert.equal(grants[0].active, true);

    // Flow 1: Grant v2 auto-execute + independent readback MATCH
    const res1 = await client.proposeAction({
      server: 'pay',
      tool: 'refund',
      args: { target: 'cust_ok_1', amount: 300, currency: 'USD', note: dummySecret },
    });
    assert.equal(res1.status, 'executed');
    assert.equal(res1.decision, 'GRANT');
    assert.equal(res1.grant_id, grantId);
    assert.equal(res1.remaining_uses, 2);
    assert.equal(res1.remaining_total, 600);
    assert.equal(res1.readback.status, 'MATCH');
    assert.equal(ledger.refunds.length, 1);

    // Flow 2A: Over-limit -> pending_approval -> CLI approve -> execute + readback MATCH + replay/tamper rejected
    const prop2 = await client.proposeAction({
      server: 'pay',
      tool: 'refund',
      args: { target: 'cust_ok_2', amount: 1200, currency: 'USD' },
    });
    assert.equal(prop2.status, 'pending_approval');
    assert.equal(prop2.policy.grant_fallback, 'GRANT_MAX_PER_OP_EXCEEDED');

    // Executing before approval fails closed (409)
    await assert.rejects(
      () => client.executeApproved(prop2.card_id),
      (e) => e instanceof BrokerConflictError && e.code === 'CARD_NOT_APPROVED',
    );

    // Owner approves via CLI
    const cliApprove = spawnSync(
      process.execPath,
      [join(ROOT, 'bin', 'guard.mjs'), 'mcp', 'approve', '--dir', ws, '--card', prop2.card_id, '--key', keyPath, '--yes'],
      { encoding: 'utf8' },
    );
    assert.equal(cliApprove.status, 0, 'CLI approve failed: ' + cliApprove.stderr);

    const st2 = await client.getApproval(prop2.card_id);
    assert.equal(st2.state, 'approved');

    // Wrong expectedArgsSha256 -> WYSIWYS_MISMATCH (409)
    await assert.rejects(
      () => client.executeApproved(prop2.card_id, { expectedArgsSha256: '0'.repeat(64) }),
      (e) => e instanceof BrokerConflictError && e.code === 'WYSIWYS_MISMATCH',
    );

    // Valid execution succeeds with readback MATCH
    const exec2 = await client.executeApproved(prop2.card_id, { expectedArgsSha256: prop2.args_sha256 });
    assert.equal(exec2.status, 'executed');
    assert.equal(exec2.decision, 'APPROVE');
    assert.equal(exec2.readback.status, 'MATCH');
    assert.equal(ledger.refunds.length, 2);

    // Replay of spent card fails closed (409 CARD_ALREADY_USED)
    await assert.rejects(
      () => client.executeApproved(prop2.card_id),
      (e) => e instanceof BrokerConflictError && e.code === 'CARD_ALREADY_USED',
    );

    // Flow 2B: Approval via local Web UI (guard approve --web) + runGuardedAction
    const webSrv = await startWebApproveServer({
      wsDir: ws,
      gateDir: ws,
      key: keyPath,
      port: 0,
      noNativeNotify: true,
    });
    try {
      const propWeb = await client.proposeAction({
        server: 'pay',
        tool: 'refund',
        args: { target: 'cust_ok_web', amount: 1500, currency: 'USD' },
      });
      assert.equal(propWeb.status, 'pending_approval');

      const wRes = await webPost({
        port: webSrv.port,
        path: '/api/approve',
        token: webSrv.token,
        body: {
          source: 'mcp-gate',
          pending_id: propWeb.card_id,
          expected_statement_sha256: propWeb.card_sha256,
          confirm_phrase: 'approve ' + propWeb.card_id.slice(0, 10),
        },
      });
      assert.equal(wRes.status, 200, 'Web UI approve failed: ' + JSON.stringify(wRes));

      const execWeb = await client.executeApproved(propWeb.card_id, { expectedArgsSha256: propWeb.args_sha256 });
      assert.equal(execWeb.status, 'executed');
      assert.equal(execWeb.readback.status, 'MATCH');
      assert.equal(ledger.refunds.length, 3);
    } finally {
      await webSrv.close();
    }

    // Flow 3: Forbidden target immediate DENY + Owner-rejected card persistent OWNER_DENIED across FULL server restart
    await assert.rejects(
      () => client.proposeAction({ server: 'pay', tool: 'refund', args: { target: 'cust_blocked_99', amount: 100, currency: 'USD' } }),
      (e) => e instanceof BrokerDeniedError && e.code === 'MCP_ARG_RULE_DENIED' && e.reasonCode === 'MCP_ARG_RULE_DENIED' && e.body?.reason === 'BLOCKED_CUSTOMER' && e.doNotRetry === true,
    );

    const propDeny = await client.proposeAction({
      server: 'pay',
      tool: 'refund',
      args: { target: 'cust_ok_reject', amount: 2500, currency: 'USD' },
    });
    assert.equal(propDeny.status, 'pending_approval');

    const cliDeny = spawnSync(
      process.execPath,
      [join(ROOT, 'bin', 'guard.mjs'), 'mcp', 'deny', '--dir', ws, '--card', propDeny.card_id, '--reason', 'not authorized', '--yes'],
      { encoding: 'utf8' },
    );
    assert.equal(cliDeny.status, 0, 'CLI deny failed: ' + cliDeny.stderr);

    const stDeny = await client.getApproval(propDeny.card_id);
    assert.equal(stDeny.state, 'denied');
    assert.equal(stDeny.reason_code, 'OWNER_DENIED');
    assert.equal(stDeny.do_not_retry, true);

    // FULL HTTP server stop & restart (new instance, new 256-bit Bearer token)
    await srv.stop();
    srv = createHttpSurfaceServer({
      dir: ws,
      host: '127.0.0.1',
      port: 0,
      executorModule: ledger.executorModule,
      secrets: [dummySecret],
    });
    info = await srv.start();
    const token2 = srv.getToken();
    assert.notEqual(token2, token1, 'each start must rotate 256-bit Bearer token');
    client = new OrimusuBrokerClient({ baseUrl: info.url, token: token2 });

    // Re-submitting exact same rejected action after restart is persistently denied!
    await assert.rejects(
      () => client.proposeAction({ server: 'pay', tool: 'refund', args: { target: 'cust_ok_reject', amount: 2500, currency: 'USD' } }),
      (e) => e instanceof BrokerDeniedError && e.reasonCode === 'OWNER_DENIED' && e.doNotRetry === true,
    );
    assert.equal(ledger.refunds.length, 3, 'rejected action must never execute');

    const denies = await client.listDenies();
    assert.equal(denies.length, 1);
    assert.equal(denies[0].do_not_retry, true);

    // Flow 4: HMAC Journal verification + zero secret/token leakage + tamper detection
    const jv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
    assert.equal(jv.ok, true, 'HMAC journal chain must verify');
    assert.ok(jv.count >= 6, 'expected at least 6 journal entries, got ' + jv.count);
    assert.ok(jv.rows.every((r) => r.surface === 'http'));
    const rawJournal = readFileSync(P.hmacJournal, 'utf8');
    assert.ok(!rawJournal.includes(token1), 'journal must never leak token1');
    assert.ok(!rawJournal.includes(token2), 'journal must never leak token2');
    assert.ok(!rawJournal.includes(dummySecret), 'journal must never leak configured secrets');

    // Tamper detection check on a copy
    const tamperedPath = join(ws, 'tampered-journal.jsonl');
    writeFileSync(tamperedPath, rawJournal.replace('executed_grant', 'executed_tampered'), { mode: 0o600 });
    const badJv = verifyGateHmacJournal(tamperedPath, P.hmacKey);
    assert.equal(badJv.ok, false, 'tampered HMAC journal must fail verification');
  } finally {
    await srv.stop();
    rmSync(ws, { recursive: true, force: true });
  }
});

test('Python 3 Stdlib SDK E2E: Grant v2 + readback MATCH, CLI approval + execute, restart-persistent OWNER_DENIED, auth error', async () => {
  const { ws, P, keyPath, grantId } = setupE2eWorkspace();
  const ledger = createMockLedger(ws);

  let srv = createHttpSurfaceServer({
    dir: ws,
    host: '127.0.0.1',
    port: 0,
    executorModule: ledger.executorModule,
  });
  let info = await srv.start();

  const pyScript = [
    'import json, os, subprocess, sys',
    'sys.path.insert(0, os.environ["REPO_ROOT"])',
    'from sdk.python.orimusu_broker import OrimusuBrokerClient, BrokerAuthError, BrokerDeniedError',
    'mode = os.environ["PY_MODE"]',
    'c = OrimusuBrokerClient(os.environ["BASE_URL"], os.environ["TOKEN"])',
    'if mode == "part1":',
    '    bad = OrimusuBrokerClient(os.environ["BASE_URL"], "0" * 64)',
    '    try:',
    '        bad.health()',
    '        raise AssertionError("expected BrokerAuthError")',
    '    except BrokerAuthError as e:',
    '        assert e.status == 401',
    '    h = c.health()',
    '    assert h["ok"] is True and h["bind"] == "127.0.0.1"',
    '    # Flow 1: Grant v2 auto-execute + readback MATCH',
    '    r1 = c.propose_action("pay", "refund", {"target": "cust_ok_py1", "amount": 250, "currency": "USD"})',
    '    assert r1["status"] == "executed" and r1["decision"] == "GRANT"',
    '    assert r1["readback"]["status"] == "MATCH"',
    '    # Flow 2: Over-limit -> pending_approval -> CLI approve -> execute + readback MATCH',
    '    p2 = c.propose_action("pay", "refund", {"target": "cust_ok_py2", "amount": 1100, "currency": "USD"})',
    '    assert p2["status"] == "pending_approval"',
    '    subprocess.run([os.environ["NODE_BIN"], os.path.join(os.environ["REPO_ROOT"], "bin", "guard.mjs"), "mcp", "approve", "--dir", os.environ["WS_DIR"], "--card", p2["card_id"], "--key", os.environ["KEY_PATH"], "--yes"], check=True, stdout=subprocess.DEVNULL)',
    '    r2 = c.execute_approved(p2["card_id"], expected_args_sha256=p2["args_sha256"])',
    '    assert r2["status"] == "executed" and r2["readback"]["status"] == "MATCH"',
    '    # Flow 3a: Propose & owner deny via CLI',
    '    p3 = c.propose_action("pay", "refund", {"target": "cust_ok_py_deny", "amount": 2200, "currency": "USD"})',
    '    assert p3["status"] == "pending_approval"',
    '    subprocess.run([os.environ["NODE_BIN"], os.path.join(os.environ["REPO_ROOT"], "bin", "guard.mjs"), "mcp", "deny", "--dir", os.environ["WS_DIR"], "--card", p3["card_id"], "--reason", "py deny", "--yes"], check=True, stdout=subprocess.DEVNULL)',
    '    st3 = c.get_approval(p3["card_id"])',
    '    assert st3["state"] == "denied" and st3["reason_code"] == "OWNER_DENIED" and st3["do_not_retry"] is True',
    '    print(json.dumps({"ok": True, "part": 1, "grant_id": r1["grant_id"]}))',
    'elif mode == "part2":',
    '    # Flow 3b: After full HTTP server restart, exact same denied action stays OWNER_DENIED',
    '    try:',
    '        c.propose_action("pay", "refund", {"target": "cust_ok_py_deny", "amount": 2200, "currency": "USD"})',
    '        raise AssertionError("expected BrokerDeniedError after restart")',
    '    except BrokerDeniedError as e:',
    '        assert e.status == 403 and e.reason_code == "OWNER_DENIED" and e.do_not_retry is True',
    '    denies = c.list_denies()',
    '    assert len(denies) == 1 and denies[0]["do_not_retry"] is True',
    '    print(json.dumps({"ok": True, "part": 2, "denies": len(denies)}))',
  ].join('\n');

  try {
    const runPy = (mode, url, token) =>
      new Promise((resolve, reject) => {
        const child = spawn('python3', ['-B', '-c', pyScript], {
          env: {
            ...process.env,
            PYTHONDONTWRITEBYTECODE: '1',
            REPO_ROOT: ROOT,
            PY_MODE: mode,
            BASE_URL: url,
            TOKEN: token,
            NODE_BIN: process.execPath,
            WS_DIR: ws,
            KEY_PATH: keyPath,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let out = '', err = '';
        child.stdout.on('data', (d) => (out += d));
        child.stderr.on('data', (d) => (err += d));
        child.on('error', reject);
        child.on('close', (code) => resolve({ code, out, err }));
      });

    const r1 = await runPy('part1', info.url, srv.getToken());
    assert.equal(r1.code, 0, 'Python E2E part1 failed: ' + r1.err);
    const j1 = JSON.parse(r1.out.trim());
    assert.equal(j1.ok, true);
    assert.equal(j1.grant_id, grantId);
    assert.equal(ledger.refunds.length, 2);

    // Full HTTP server restart
    await srv.stop();
    srv = createHttpSurfaceServer({
      dir: ws,
      host: '127.0.0.1',
      port: 0,
      executorModule: ledger.executorModule,
    });
    info = await srv.start();

    const r2 = await runPy('part2', info.url, srv.getToken());
    assert.equal(r2.code, 0, 'Python E2E part2 failed: ' + r2.err);
    const j2 = JSON.parse(r2.out.trim());
    assert.equal(j2.ok, true);
    assert.equal(j2.denies, 1);
    assert.equal(ledger.refunds.length, 2, 'denied action must not execute after restart');

    const jv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
    assert.equal(jv.ok, true);
  } finally {
    await srv.stop();
    rmSync(ws, { recursive: true, force: true });
  }
});

test('CLI guard http-serve subprocess: 0600 token-file, stdout omits token, health OK, clean SIGTERM exit', async () => {
  const { ws } = setupE2eWorkspace();
  const tokenFile = join(ws, 'http-token.json');
  const child = spawn(
    process.execPath,
    [join(ROOT, 'bin', 'guard.mjs'), 'http-serve', '--dir', ws, '--port', '0', '--token-file', tokenFile, '--json'],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let stdout = '';
  let stderr = '';
  try {
    const ready = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('http-serve startup timeout: ' + stderr)), 10000);
      child.stdout.on('data', (d) => {
        stdout += d.toString('utf8');
        const nl = stdout.indexOf('\n');
        if (nl >= 0) {
          clearTimeout(timer);
          resolve(JSON.parse(stdout.slice(0, nl)));
        }
      });
      child.stderr.on('data', (d) => (stderr += d.toString('utf8')));
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error('http-serve exited early with ' + code + ': ' + stderr));
      });
    });

    assert.equal(ready.ok, true);
    assert.equal(ready.host, '127.0.0.1');
    assert.equal(ready.token, undefined, 'stdout JSON must not echo token when --token-file is set');

    const st = statSync(tokenFile);
    assert.equal(st.mode & 0o777, 0o600, 'token-file must be mode 0600');
    const tf = JSON.parse(readFileSync(tokenFile, 'utf8'));
    assert.ok(!stdout.includes(tf.token), 'stdout must not contain bearer token');

    const client = new OrimusuBrokerClient({ baseUrl: tf.url, token: tf.token });
    const h = await client.health();
    assert.equal(h.ok, true);
    assert.equal(h.port, tf.port);

    child.kill('SIGTERM');
    const exitCode = await new Promise((resolve) => child.on('exit', (code) => resolve(code)));
    assert.equal(exitCode, 0);
  } finally {
    if (child.exitCode === null) child.kill('SIGKILL');
    rmSync(ws, { recursive: true, force: true });
  }
});
