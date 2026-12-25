import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { sha256, canon } from '../../src/canon.mjs';
import { CARD_FORMAT } from '../../src/mcp/gate-core.mjs';
import { gatePaths } from '../../src/mcp/generic-gate.mjs';
import { verifyGateHmacJournal } from '../../src/mcp/gate-hmac-journal.mjs';
import { createRemoteApproveServer } from '../../src/remote/remote-approve-server.mjs';
import { buildSlackApprovalPayload, signSlackRequest } from '../../src/remote/slack-relay.mjs';

const TMP_BASE = process.env.TMPDIR;
if (!TMP_BASE) throw new Error('TMPDIR must be set (never /tmp)');

function makeSignerFile(dir) {
  const keyPath = join(dir, 'owner');
  const r = spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', keyPath], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('ssh-keygen failed: ' + r.stderr);
  const [type, b64] = readFileSync(keyPath + '.pub', 'utf8').trim().split(/\s+/);
  const signersPath = join(dir, 'allowed_signers');
  writeFileSync(signersPath, 'owner@team ' + type + ' ' + b64 + '\n', { mode: 0o600 });
  return signersPath;
}

function writeTestCard(wsDir, { server = 'stripe', tool = 'refund', args = { amount: 1500, currency: 'USD' }, ttlMs = 300_000 } = {}) {
  const P = gatePaths(wsDir);
  mkdirSync(P.cards, { recursive: true, mode: 0o700 });
  const cardId = randomBytes(16).toString('hex');
  const preview = canon(args);
  const card = {
    format: CARD_FORMAT,
    card_id: cardId,
    server,
    tool,
    args_sha256: sha256(preview),
    preview,
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + ttlMs).toISOString(),
  };
  writeFileSync(join(P.cards, cardId + '.json'), JSON.stringify(card, null, 2) + '\n', { mode: 0o600 });
  return card;
}

function httpRaw({ port, method = 'GET', path, headers = {}, rawBody = null }) {
  return new Promise((resolve, reject) => {
    const buf = rawBody !== null ? (Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8')) : null;
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      method,
      path,
      headers: {
        Host: '127.0.0.1:' + port,
        ...(buf !== null ? { 'Content-Length': buf.length } : {}),
        ...headers,
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (buf !== null) req.write(buf);
    req.end();
  });
}

test('Phase 6A Security Hardening & Slack Relay Verification', async (t) => {
  const work = mkdtempSync(join(TMP_BASE, 'ra-sec-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));

  const wsDir = join(work, 'ws');
  mkdirSync(wsDir, { recursive: true, mode: 0o700 });
  const signersPath = makeSignerFile(work);
  const P = gatePaths(wsDir);

  await t.test('1. Plaintext HTTP non-loopback bind fails closed at startup (REMOTE_TLS_REQUIRED)', () => {
    for (const badHost of ['0.0.0.0', '::', '192.0.2.10', 'example.com']) {
      assert.throws(
        () => createRemoteApproveServer({ dir: wsDir, host: badHost, allowedSignersPath: signersPath }),
        (err) => err && err.code === 'REMOTE_TLS_REQUIRED'
      );
    }
  });

  await t.test('2. Trusted-proxy HTTPS mode enforces X-Forwarded-Proto: https and trusted proxy peer', async () => {
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      trustProxyHttps: true,
      trustedProxies: ['127.0.0.1', '::ffff:127.0.0.1'],
    });
    const info = await srv.start();
    try {
      // Missing X-Forwarded-Proto -> 403
      const rNoProto = await httpRaw({ port: info.port, path: '/v1/health' });
      assert.equal(rNoProto.status, 403);
      assert.equal(rNoProto.json.code, 'PROXY_HTTPS_REQUIRED');

      // X-Forwarded-Proto: http -> 403
      const rHttp = await httpRaw({ port: info.port, path: '/v1/health', headers: { 'X-Forwarded-Proto': 'http' } });
      assert.equal(rHttp.status, 403);
      assert.equal(rHttp.json.code, 'PROXY_HTTPS_REQUIRED');

      // X-Forwarded-Proto: https from trusted loopback peer -> 200
      const rOk = await httpRaw({ port: info.port, path: '/v1/health', headers: { 'X-Forwarded-Proto': 'https' } });
      assert.equal(rOk.status, 200);
      assert.equal(rOk.json.trust_proxy_https, true);
    } finally {
      await srv.stop();
    }

    // Untrusted proxy peer -> 403 even with X-Forwarded-Proto: https
    const srvUntrusted = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      trustProxyHttps: true,
      trustedProxies: ['10.99.99.99'],
    });
    const info2 = await srvUntrusted.start();
    try {
      const rBadPeer = await httpRaw({ port: info2.port, path: '/v1/health', headers: { 'X-Forwarded-Proto': 'https' } });
      assert.equal(rBadPeer.status, 403);
      assert.equal(rBadPeer.json.code, 'PROXY_HTTPS_REQUIRED');
    } finally {
      await srvUntrusted.stop();
    }
  });

  await t.test('3. Host allowlist (403), Origin/CORS (403), Auth (401), Content-Type (415), Body cap (413), Prototype pollution (400), Rate limit (429)', async () => {
    const card = writeTestCard(wsDir);
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      maxBodyBytes: 512,
      rateLimitMax: 12,
      rateLimitWindowMs: 60_000,
    });
    const info = await srv.start();
    try {
      // Bad Host -> 403
      const rHost = await httpRaw({ port: info.port, path: '/v1/health', headers: { Host: 'evil.example:9999' } });
      assert.equal(rHost.status, 403);
      assert.equal(rHost.json.code, 'HOST_NOT_ALLOWED');
      assert.equal(rHost.headers['access-control-allow-origin'], undefined);

      // Cross-origin Origin -> 403
      const rOrigin = await httpRaw({ port: info.port, path: '/v1/health', headers: { Origin: 'https://evil.example' } });
      assert.equal(rOrigin.status, 403);
      assert.equal(rOrigin.json.code, 'ORIGIN_NOT_ALLOWED');
      assert.equal(rOrigin.headers['access-control-allow-origin'], undefined);

      // Missing auth -> 401
      const rNoAuth = await httpRaw({ port: info.port, path: '/v1/approvals/' + card.card_id });
      assert.equal(rNoAuth.status, 401);
      assert.equal(rNoAuth.json.code, 'UNAUTHORIZED');
      assert.ok(!rNoAuth.text.includes(info.token));

      // Bad Content-Type -> 415
      const rCt = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/deny',
        headers: { Authorization: 'Bearer ' + info.token, 'Content-Type': 'text/plain' },
        rawBody: '{}',
      });
      assert.equal(rCt.status, 415);
      assert.equal(rCt.json.code, 'UNSUPPORTED_MEDIA_TYPE');

      // Oversized body -> 413
      const rBig = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/deny',
        headers: { Authorization: 'Bearer ' + info.token, 'Content-Type': 'application/json' },
        rawBody: JSON.stringify({ reason: 'x'.repeat(1000) }),
      });
      assert.equal(rBig.status, 413);
      assert.equal(rBig.json.code, 'PAYLOAD_TOO_LARGE');

      // Prototype pollution -> 400
      const rProto = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/deny',
        headers: { Authorization: 'Bearer ' + info.token, 'Content-Type': 'application/json' },
        rawBody: '{"__proto__":{"polluted":true},"reason":"test"}',
      });
      assert.equal(rProto.status, 400);
      assert.equal(rProto.json.code, 'PROTOTYPE_POLLUTION');

      // Trigger rate limit -> 429 with Retry-After
      let got429 = null;
      for (let i = 0; i < 15; i++) {
        const r = await httpRaw({ port: info.port, path: '/v1/health' });
        if (r.status === 429) { got429 = r; break; }
      }
      assert.ok(got429, 'expected 429 RATE_LIMITED');
      assert.equal(got429.json.code, 'RATE_LIMITED');
      assert.ok(Number(got429.headers['retry-after']) >= 1);
    } finally {
      await srv.stop();
    }
  });

  await t.test('4. Slack relay: secret-free payload, signature/timestamp/replay verification, approve stays pending, deny persists OWNER_DENIED across restart', async () => {
    const secretCard = writeTestCard(wsDir, {
      server: 'discord',
      tool: 'post',
      args: {
        message: 'deploy notice',
        api_key: 'sk_test_SUPERSECRETVALUE12345',
        webhook: 'https://hooks.slack.com/services/T000/B000/SECRETTOKEN',
        note: 'token ghp_1234567890abcdefghij',
      },
    });

    // Secret-free payload builder check
    const slackMsg = buildSlackApprovalPayload({
      card: secretCard,
      statementSha256: 'a'.repeat(64),
      remoteUrl: 'https://user:pass@approve.example.com/v1/approvals/' + secretCard.card_id + '?token=LEAKED',
    });
    const serialized = JSON.stringify(slackMsg);
    assert.ok(!serialized.includes('sk_test_SUPERSECRETVALUE12345'));
    assert.ok(!serialized.includes('SECRETTOKEN'));
    assert.ok(!serialized.includes('ghp_1234567890abcdefghij'));
    assert.ok(!serialized.includes('LEAKED'));
    assert.ok(!serialized.includes('user:pass'));
    assert.ok(serialized.includes('ssh-keygen -Y sign'));

    const slackSecret = 'slack_signing_secret_for_offline_test_123456';
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      slackSigningSecret: slackSecret,
    });
    const info = await srv.start();

    const makeSlackBody = (action, cardId, triggerId, actionTs) => {
      const payloadObj = {
        type: 'block_actions',
        trigger_id: triggerId,
        user: { id: 'U01TEAM', username: 'alice' },
        actions: [{
          action_id: action === 'deny' ? 'broker_deny' : 'broker_approve_guide',
          action_ts: actionTs,
          value: JSON.stringify({ action, card_id: cardId }),
        }],
      };
      return 'payload=' + encodeURIComponent(JSON.stringify(payloadObj));
    };

    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const approveBody = makeSlackBody('approve', secretCard.card_id, 'trig-1', '1700000001.0001');

      // Forged signature -> 401
      const rForged = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/slack/interactions',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Slack-Request-Timestamp': String(nowSec),
          'X-Slack-Signature': 'v0=' + 'f'.repeat(64),
        },
        rawBody: approveBody,
      });
      assert.equal(rForged.status, 401);
      assert.equal(rForged.json.code, 'SLACK_SIGNATURE_INVALID');

      // Stale timestamp (>300s old) -> 401
      const staleTs = nowSec - 600;
      const rStale = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/slack/interactions',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Slack-Request-Timestamp': String(staleTs),
          'X-Slack-Signature': signSlackRequest(slackSecret, staleTs, approveBody),
        },
        rawBody: approveBody,
      });
      assert.equal(rStale.status, 401);
      assert.equal(rStale.json.code, 'SLACK_TIMESTAMP_EXPIRED');

      // Valid Slack approve click -> NEVER approves! Card remains pending, returns ssh-keygen guidance
      const validApproveSig = signSlackRequest(slackSecret, nowSec, approveBody);
      const rApprove = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/slack/interactions',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Slack-Request-Timestamp': String(nowSec),
          'X-Slack-Signature': validApproveSig,
        },
        rawBody: approveBody,
      });
      assert.equal(rApprove.status, 200);
      assert.equal(rApprove.json.approved, false);
      assert.equal(rApprove.json.status, 'pending');
      assert.ok(rApprove.json.sign_command.includes('ssh-keygen -Y sign'));
      assert.equal(existsSync(join(P.cards, secretCard.card_id + '.remote-approved.json')), false);

      // Replayed Slack delivery -> 409
      const rReplay = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/slack/interactions',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Slack-Request-Timestamp': String(nowSec),
          'X-Slack-Signature': validApproveSig,
        },
        rawBody: approveBody,
      });
      assert.equal(rReplay.status, 409);
      assert.equal(rReplay.json.code, 'SLACK_REPLAY_DETECTED');

      // Valid Slack deny click -> 200 OWNER_DENIED
      const denyBody = makeSlackBody('deny', secretCard.card_id, 'trig-2', '1700000002.0002');
      const rDeny = await httpRaw({
        port: info.port, method: 'POST', path: '/v1/slack/interactions',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Slack-Request-Timestamp': String(nowSec),
          'X-Slack-Signature': signSlackRequest(slackSecret, nowSec, denyBody),
        },
        rawBody: denyBody,
      });
      assert.equal(rDeny.status, 200);
      assert.equal(rDeny.json.status, 'OWNER_DENIED');
      assert.equal(rDeny.json.do_not_retry, true);
    } finally {
      await srv.stop();
    }

    // Restart server and verify OWNER_DENIED persisted
    const srv2 = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      slackSigningSecret: slackSecret,
    });
    const info2 = await srv2.start();
    try {
      const rAfter = await httpRaw({
        port: info2.port, path: '/v1/approvals/' + secretCard.card_id,
        headers: { Authorization: 'Bearer ' + info2.token },
      });
      assert.equal(rAfter.status, 409);
      assert.equal(rAfter.json.code, 'OWNER_DENIED');
      assert.equal(rAfter.json.do_not_retry, true);

      const jv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
      assert.equal(jv.ok, true);
      assert.ok(jv.rows.some((r) => r.event === 'remote_approval_denied' && r.channel === 'slack' && r.actor === 'U01TEAM:alice'));
    } finally {
      await srv2.stop();
    }
  });
});
