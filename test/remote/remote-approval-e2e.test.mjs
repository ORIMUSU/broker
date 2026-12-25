import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { sha256, canon } from '../../src/canon.mjs';
import { CARD_FORMAT } from '../../src/mcp/gate-core.mjs';
import { gatePaths } from '../../src/mcp/generic-gate.mjs';
import { verifyGateHmacJournal } from '../../src/mcp/gate-hmac-journal.mjs';
import {
  NS_REMOTE_APPROVE,
  sshKeyFingerprintSha256,
} from '../../src/remote/multi-approver.mjs';
import { createRemoteApproveServer } from '../../src/remote/remote-approve-server.mjs';

const TMP_BASE = process.env.TMPDIR;
if (!TMP_BASE) throw new Error('TMPDIR must be set (never /tmp)');

function runOrThrow(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], encoding: 'utf8', ...opts });
  if (r.status !== 0) {
    throw new Error(cmd + ' ' + args.join(' ') + ' failed (' + r.status + '): ' + (r.stderr || r.stdout));
  }
  return r.stdout;
}

function makeSshKey(dir, name) {
  const keyPath = join(dir, name);
  runOrThrow('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', keyPath]);
  const pubLine = readFileSync(keyPath + '.pub', 'utf8').trim();
  const [, keyBase64] = pubLine.split(/\s+/);
  const fp = sshKeyFingerprintSha256(keyBase64);
  return { keyPath, pubPath: keyPath + '.pub', pubLine, fp };
}

function signStatement(keyPath, statementText, namespace = NS_REMOTE_APPROVE) {
  return runOrThrow(
    '/usr/bin/ssh-keygen',
    ['-Y', 'sign', '-f', keyPath, '-n', namespace],
    { input: statementText }
  );
}

function generateEphemeralPki(dir) {
  const caKey = join(dir, 'ca.key');
  const caCert = join(dir, 'ca.crt');
  const srvKey = join(dir, 'srv.key');
  const srvCsr = join(dir, 'srv.csr');
  const srvCert = join(dir, 'srv.crt');
  const srvExt = join(dir, 'srv.ext');
  const cliKey = join(dir, 'cli.key');
  const cliCsr = join(dir, 'cli.csr');
  const cliCert = join(dir, 'cli.crt');

  runOrThrow('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '1', '-subj', '/CN=BrokerTestCA']);
  runOrThrow('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', srvKey, '-out', srvCsr, '-subj', '/CN=127.0.0.1']);
  writeFileSync(srvExt, 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n');
  runOrThrow('openssl', ['x509', '-req', '-in', srvCsr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', srvCert, '-days', '1', '-extfile', srvExt]);

  runOrThrow('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', cliKey, '-out', cliCsr, '-subj', '/CN=BrokerTestClient']);
  runOrThrow('openssl', ['x509', '-req', '-in', cliCsr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', cliCert, '-days', '1']);

  return {
    caCert: readFileSync(caCert),
    srvKey: readFileSync(srvKey),
    srvCert: readFileSync(srvCert),
    cliKey: readFileSync(cliKey),
    cliCert: readFileSync(cliCert),
  };
}

function writeTestCard(wsDir, { server = 'stripe', tool = 'refund', args = { amount: 2500, currency: 'USD' }, ttlMs = 300_000 } = {}) {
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

function httpsJson({ port, method = 'GET', path, token, body = null, ca, cert, key, headers = {} }) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? JSON.stringify(body) : null;
    const req = https.request({
      hostname: '127.0.0.1',
      port,
      method,
      path,
      ca,
      ...(cert && key ? { cert, key } : {}),
      headers: {
        Host: '127.0.0.1:' + port,
        ...(token ? { Authorization: 'Bearer ' + token } : {}),
        ...(payload !== null ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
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
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('Phase 6A E2E: real HTTPS + mTLS, multi-approver sshsig attribution, KRL/revocation, replay, tamper, expiry, and restart-persistent OWNER_DENIED', async (t) => {
  const work = mkdtempSync(join(TMP_BASE, 'ra-e2e-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));

  const wsDir = join(work, 'ws');
  const keyDir = join(work, 'keys');
  const pkiDir = join(work, 'pki');
  mkdirSync(wsDir, { recursive: true, mode: 0o700 });
  mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  mkdirSync(pkiDir, { recursive: true, mode: 0o700 });

  const alice = makeSshKey(keyDir, 'alice');
  const bob = makeSshKey(keyDir, 'bob');
  const charlie = makeSshKey(keyDir, 'charlie');
  const dave = makeSshKey(keyDir, 'dave');
  const mallory = makeSshKey(keyDir, 'mallory');

  // Create real OpenSSH KRL revoking charlie's key
  const krlPath = join(keyDir, 'revoked.krl');
  runOrThrow('/usr/bin/ssh-keygen', ['-q', '-k', '-f', krlPath, charlie.pubPath]);

  // allowed_signers has alice, bob, charlie (revoked via KRL), dave (revoked via fingerprint list)
  const signersPath = join(work, 'allowed_signers');
  const [aType, aB64] = alice.pubLine.split(/\s+/);
  const [bType, bB64] = bob.pubLine.split(/\s+/);
  const [cType, cB64] = charlie.pubLine.split(/\s+/);
  const [dType, dB64] = dave.pubLine.split(/\s+/);
  writeFileSync(
    signersPath,
    [
      'alice@team ' + aType + ' ' + aB64,
      'bob@team ' + bType + ' ' + bB64,
      'charlie@team ' + cType + ' ' + cB64,
      'dave@team ' + dType + ' ' + dB64,
    ].join('\n') + '\n',
    { mode: 0o600 }
  );

  const revokedFpPath = join(work, 'revoked_fps.txt');
  writeFileSync(revokedFpPath, dave.fp + '\n', { mode: 0o600 });

  const pki = generateEphemeralPki(pkiDir);
  const P = gatePaths(wsDir);

  await t.test('1. Real HTTPS E2E: alice@team approves with ssh-keygen -Y sign, attributed in record and HMAC journal; replay rejected across restart', async () => {
    const card = writeTestCard(wsDir, { server: 'stripe', tool: 'refund', args: { amount: 5000, currency: 'USD' } });
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      krlPath,
      revokedFingerprintsPath: revokedFpPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
    });
    const info = await srv.start();
    try {
      const h = await httpsJson({ port: info.port, path: '/v1/health', ca: pki.caCert });
      assert.equal(h.status, 200);
      assert.equal(h.json.tls, true);
      assert.equal(h.json.mtls, false);
      assert.equal(h.headers['strict-transport-security'], 'max-age=31536000; includeSubDomains');

      const getRes = await httpsJson({ port: info.port, path: '/v1/approvals/' + card.card_id, token: info.token, ca: pki.caCert });
      assert.equal(getRes.status, 200);
      assert.equal(getRes.json.status, 'pending');
      assert.equal(getRes.json.namespace, NS_REMOTE_APPROVE);

      const sig = signStatement(alice.keyPath, getRes.json.exact_statement);
      const subRes = await httpsJson({
        port: info.port,
        method: 'POST',
        path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token,
        ca: pki.caCert,
        body: {
          signature: sig,
          statement_sha256: getRes.json.statement_sha256,
          challenge_nonce: getRes.json.challenge_nonce,
        },
      });
      assert.equal(subRes.status, 200);
      assert.equal(subRes.json.status, 'APPROVED');
      assert.equal(subRes.json.approver_principal, 'alice@team');
      assert.equal(subRes.json.approver_key_fingerprint, alice.fp);

      // Immediate replay rejected with 409
      const replay1 = await httpsJson({
        port: info.port,
        method: 'POST',
        path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token,
        ca: pki.caCert,
        body: {
          signature: sig,
          statement_sha256: getRes.json.statement_sha256,
          challenge_nonce: getRes.json.challenge_nonce,
        },
      });
      assert.equal(replay1.status, 409);
      assert.equal(replay1.json.code, 'CHALLENGE_REPLAY');

      // Verify persisted approval record and HMAC journal
      const rec = JSON.parse(readFileSync(join(P.cards, card.card_id + '.remote-approved.json'), 'utf8'));
      assert.equal(rec.approver_principal, 'alice@team');
      assert.equal(rec.approver_key_fingerprint, alice.fp);

      const jv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
      assert.equal(jv.ok, true);
      assert.ok(jv.rows.some((r) => r.event === 'remote_approval_verified' && r.card_id === card.card_id && r.approver_principal === 'alice@team' && r.approver_key_fingerprint === alice.fp));
    } finally {
      await srv.stop();
    }

    // Restart server and confirm replay is STILL rejected across restart
    const srv2 = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
    });
    const info2 = await srv2.start();
    try {
      const getAfter = await httpsJson({ port: info2.port, path: '/v1/approvals/' + card.card_id, token: info2.token, ca: pki.caCert });
      assert.equal(getAfter.status, 409);
      assert.equal(getAfter.json.code, 'CARD_ALREADY_APPROVED');
    } finally {
      await srv2.stop();
    }
  });

  await t.test('2. Real mTLS E2E: rejects client without cert, accepts CA-signed client cert, bob@team approves', async () => {
    const card = writeTestCard(wsDir, { server: 's3', tool: 'delete_version', args: { bucket: 'demo', key: 'a.txt', version: 'v1' } });
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
      tlsCa: pki.caCert,
    });
    const info = await srv.start();
    try {
      // Without client cert -> TLS handshake fails
      await assert.rejects(
        () => httpsJson({ port: info.port, path: '/v1/health', ca: pki.caCert }),
        /ERR_SSL|ECONNRESET|socket hang up|certificate|alert/i
      );

      // With CA-signed client cert -> succeeds
      const h = await httpsJson({ port: info.port, path: '/v1/health', ca: pki.caCert, cert: pki.cliCert, key: pki.cliKey });
      assert.equal(h.status, 200);
      assert.equal(h.json.mtls, true);

      const getRes = await httpsJson({ port: info.port, path: '/v1/approvals/' + card.card_id, token: info.token, ca: pki.caCert, cert: pki.cliCert, key: pki.cliKey });
      assert.equal(getRes.status, 200);

      const sig = signStatement(bob.keyPath, getRes.json.exact_statement);
      const subRes = await httpsJson({
        port: info.port,
        method: 'POST',
        path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token,
        ca: pki.caCert,
        cert: pki.cliCert,
        key: pki.cliKey,
        body: {
          signature: sig,
          statement_sha256: getRes.json.statement_sha256,
          challenge_nonce: getRes.json.challenge_nonce,
        },
      });
      assert.equal(subRes.status, 200);
      assert.equal(subRes.json.approver_principal, 'bob@team');
      assert.equal(subRes.json.approver_key_fingerprint, bob.fp);
    } finally {
      await srv.stop();
    }
  });

  await t.test('3. Unregistered key (403), KRL-revoked key (403), fingerprint-revoked key (403), and statement tampering (409)', async () => {
    const card = writeTestCard(wsDir, { server: 'github', tool: 'update_issue', args: { issue: 42, state: 'closed' } });
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      krlPath,
      revokedFingerprintsPath: revokedFpPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
    });
    const info = await srv.start();
    try {
      const getRes = await httpsJson({ port: info.port, path: '/v1/approvals/' + card.card_id, token: info.token, ca: pki.caCert });
      assert.equal(getRes.status, 200);
      const { exact_statement, statement_sha256, challenge_nonce } = getRes.json;

      // Unregistered key (mallory) -> 403
      const mallorySig = signStatement(mallory.keyPath, exact_statement);
      const rUnreg = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: mallorySig, statement_sha256, challenge_nonce },
      });
      assert.equal(rUnreg.status, 403);
      assert.equal(rUnreg.json.code, 'UNREGISTERED_KEY');

      // KRL-revoked key (charlie) -> 403
      const charlieSig = signStatement(charlie.keyPath, exact_statement);
      const rKrl = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: charlieSig, statement_sha256, challenge_nonce },
      });
      assert.equal(rKrl.status, 403);
      assert.equal(rKrl.json.code, 'REVOKED_KEY');

      // Fingerprint-revoked key (dave) -> 403
      const daveSig = signStatement(dave.keyPath, exact_statement);
      const rFp = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: daveSig, statement_sha256, challenge_nonce },
      });
      assert.equal(rFp.status, 403);
      assert.equal(rFp.json.code, 'REVOKED_KEY');

      // Tampered statement_sha256 -> 409
      const aliceSig = signStatement(alice.keyPath, exact_statement);
      const rTamperSha = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: aliceSig, statement_sha256: '0'.repeat(64), challenge_nonce },
      });
      assert.equal(rTamperSha.status, 409);
      assert.equal(rTamperSha.json.code, 'STATEMENT_TAMPERED');

      // Signature over tampered statement bytes -> 409
      const tamperedSig = signStatement(alice.keyPath, exact_statement + ' ');
      const rTamperSig = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + card.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: tamperedSig, statement_sha256, challenge_nonce },
      });
      assert.equal(rTamperSig.status, 409);
      assert.equal(rTamperSig.json.code, 'SIGNATURE_INVALID');

      // Card is STILL pending after all rejected attempts
      assert.equal(existsSync(join(P.cards, card.card_id + '.remote-approved.json')), false);
    } finally {
      await srv.stop();
    }
  });

  await t.test('4. TTL expiry (410) and Remote Web deny -> persistent OWNER_DENIED across restart', async () => {
    const expiredCard = writeTestCard(wsDir, { server: 'discord', tool: 'post', args: { msg: 'old' }, ttlMs: -5000 });
    const denyCard = writeTestCard(wsDir, { server: 'discord', tool: 'post', args: { msg: 'deny-me' }, ttlMs: 300_000 });

    let fakeNow = Date.now();
    const srv = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
      challengeTtlMs: 2000,
      nowFn: () => fakeNow,
    });
    const info = await srv.start();
    try {
      // Expired card -> 410
      const rExp = await httpsJson({ port: info.port, path: '/v1/approvals/' + expiredCard.card_id, token: info.token, ca: pki.caCert });
      assert.equal(rExp.status, 410);
      assert.equal(rExp.json.code, 'CARD_EXPIRED');

      // Challenge TTL expiry -> 410
      const getDeny = await httpsJson({ port: info.port, path: '/v1/approvals/' + denyCard.card_id, token: info.token, ca: pki.caCert });
      assert.equal(getDeny.status, 200);
      const sigBefore = signStatement(alice.keyPath, getDeny.json.exact_statement);
      fakeNow += 5000;
      const rChExp = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + denyCard.card_id + '/submit-signature',
        token: info.token, ca: pki.caCert,
        body: { signature: sigBefore, statement_sha256: getDeny.json.statement_sha256, challenge_nonce: getDeny.json.challenge_nonce },
      });
      assert.equal(rChExp.status, 410);
      assert.equal(rChExp.json.code, 'CHALLENGE_EXPIRED');

      // Remote Web deny -> 200 OWNER_DENIED
      const rDeny = await httpsJson({
        port: info.port, method: 'POST', path: '/v1/approvals/' + denyCard.card_id + '/deny',
        token: info.token, ca: pki.caCert,
        body: { reason: 'operator rejected remotely', actor: 'alice@team' },
      });
      assert.equal(rDeny.status, 200);
      assert.equal(rDeny.json.status, 'OWNER_DENIED');
      assert.equal(rDeny.json.do_not_retry, true);
    } finally {
      await srv.stop();
    }

    // Full server restart: denied card stays OWNER_DENIED
    const srv2 = createRemoteApproveServer({
      dir: wsDir,
      host: '127.0.0.1',
      port: 0,
      allowedSignersPath: signersPath,
      tlsCert: pki.srvCert,
      tlsKey: pki.srvKey,
    });
    const info2 = await srv2.start();
    try {
      const rAfter = await httpsJson({ port: info2.port, path: '/v1/approvals/' + denyCard.card_id, token: info2.token, ca: pki.caCert });
      assert.equal(rAfter.status, 409);
      assert.equal(rAfter.json.code, 'OWNER_DENIED');
      assert.equal(rAfter.json.do_not_retry, true);

      const jv = verifyGateHmacJournal(P.hmacJournal, P.hmacKey);
      assert.equal(jv.ok, true);
      assert.ok(jv.rows.some((r) => r.event === 'remote_approval_denied' && r.card_id === denyCard.card_id && r.code === 'OWNER_DENIED'));
    } finally {
      await srv2.stop();
    }
  });
});
