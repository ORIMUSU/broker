import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  AwsKmsContract,
  b64urlEncode,
  exportSiemBatch,
  formatCefEvent,
  HashiCorpVaultKmsContract,
  LocalEd25519KmsProvider,
  verifyOidcJwt,
  verifySiemBatch,
} from '../src/integrations/enterprise-adapters.mjs';
import {
  MetricsRegistry,
  OtlpTracer,
  parseTraceparent,
} from '../src/observability/telemetry.mjs';

function makeSignedJwt(header, payload, alg, privateKey) {
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const input = Buffer.from(`${h}.${p}`, 'utf8');
  let sig;
  if (alg === 'RS256') {
    sig = cryptoSign('RSA-SHA256', input, privateKey);
  } else if (alg === 'ES256') {
    sig = cryptoSign('SHA256', input, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  } else if (alg === 'EdDSA') {
    sig = cryptoSign(null, input, privateKey);
  } else {
    sig = Buffer.from('');
  }
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

test('C-4.1 Prometheus 0.0.4 metrics, W3C traceparent, OTLP JSON & strict secret/PII redaction', () => {
  const reg = new MetricsRegistry();
  reg.incCounter('broker_requests_total', 'Total broker requests', {
    tenant: 'tenant-1',
    note: 'token sk_live_SuperSecret999999 and ops@example.com',
    authorization: 'Bearer abcdef1234567890',
  }, 3);
  reg.setGauge('broker_active_leases', 'Active leases', { tenant: 'tenant-1' }, 2);
  reg.observeHistogram('broker_op_latency_ms', 'Op latency ms', { op: 'execute' }, 12, [5, 20, 100]);

  const prom = reg.toPrometheusText();
  assert.match(prom, /# HELP broker_requests_total Total broker requests/);
  assert.match(prom, /# TYPE broker_requests_total counter/);
  assert.match(prom, /# TYPE broker_op_latency_ms histogram/);
  assert.match(prom, /broker_op_latency_ms_bucket{le="20",op="execute"} 1/);
  assert.ok(prom.includes('broker_op_latency_ms_bucket{le="+Inf",op="execute"} 1'));
  assert.doesNotMatch(prom, /sk_live_SuperSecret/);
  assert.doesNotMatch(prom, /ops@example.com/);
  assert.doesNotMatch(prom, /abcdef1234567890/);

  const parentHdr = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
  const parsed = parseTraceparent(parentHdr);
  assert.equal(parsed.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
  assert.equal(parsed.spanId, '00f067aa0ba902b7');

  const tracer = new OtlpTracer({ serviceName: 'orimusu-broker', serviceVersion: '0.6.0-rc2' });
  const span = tracer.startSpan('tx.execute', {
    parentTraceparent: parentHdr,
    attributes: {
      tenant_id: 'tenant-1',
      api_key: 'ghp_SecretGitHubToken123456789',
      detail: 'contact user@corp.invalid with xoxb-1234567890-abcdef',
    },
  });
  span.end('OK');

  const otlp = tracer.exportOtlpJson();
  const rawOtlp = JSON.stringify(otlp);
  assert.equal(otlp.resourceSpans[0].scopeSpans[0].spans[0].traceId, parsed.traceId);
  assert.equal(otlp.resourceSpans[0].scopeSpans[0].spans[0].parentSpanId, parsed.spanId);
  assert.doesNotMatch(rawOtlp, /ghp_SecretGitHubToken/);
  assert.doesNotMatch(rawOtlp, /user@corp.invalid/);
  assert.doesNotMatch(rawOtlp, /xoxb-1234567890/);
});

test('C-4.2 OIDC JWT/JWKS verifier supports RS256, ES256, EdDSA and hard-rejects alg:none, HS256 confusion & invalid claims', () => {
  const now = Math.floor(Date.now() / 1000);
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ed = generateKeyPairSync('ed25519');

  const jwks = {
    keys: [
      { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' },
      { ...ec.publicKey.export({ format: 'jwk' }), kid: 'ec-1', alg: 'ES256', use: 'sig' },
      { ...ed.publicKey.export({ format: 'jwk' }), kid: 'ed-1', alg: 'EdDSA', use: 'sig' },
    ],
  };

  const baseClaims = { iss: 'https://idp.example.invalid', aud: 'orimusu-broker', sub: 'svc-agent-1', exp: now + 300, nbf: now - 10 };

  // Valid RS256, ES256, EdDSA
  for (const [alg, kid, priv] of [
    ['RS256', 'rsa-1', rsa.privateKey],
    ['ES256', 'ec-1', ec.privateKey],
    ['EdDSA', 'ed-1', ed.privateKey],
  ]) {
    const tok = makeSignedJwt({ alg, typ: 'JWT', kid }, baseClaims, alg, priv);
    const res = verifyOidcJwt({ token: tok, jwks, issuer: baseClaims.iss, audience: baseClaims.aud, nowSec: now });
    assert.equal(res.ok, true);
    assert.equal(res.principal, 'svc-agent-1');
  }

  // Reject alg: none
  const noneTok = `${b64urlEncode(JSON.stringify({ alg: 'none', kid: 'rsa-1' }))}.${b64urlEncode(JSON.stringify(baseClaims))}.`;
  assert.throws(
    () => verifyOidcJwt({ token: noneTok, jwks, issuer: baseClaims.iss, audience: baseClaims.aud, nowSec: now }),
    (e) => e?.code === 'OIDC_ALG_FORBIDDEN',
  );

  // Reject HS256 algorithm confusion
  const hsTok = `${b64urlEncode(JSON.stringify({ alg: 'HS256', kid: 'rsa-1' }))}.${b64urlEncode(JSON.stringify(baseClaims))}.AAAA`;
  assert.throws(
    () => verifyOidcJwt({ token: hsTok, jwks, issuer: baseClaims.iss, audience: baseClaims.aud, nowSec: now }),
    (e) => e?.code === 'OIDC_ALG_FORBIDDEN',
  );

  // Reject expired token
  const expTok = makeSignedJwt({ alg: 'EdDSA', kid: 'ed-1' }, { ...baseClaims, exp: now - 120 }, 'EdDSA', ed.privateKey);
  assert.throws(
    () => verifyOidcJwt({ token: expTok, jwks, issuer: baseClaims.iss, audience: baseClaims.aud, nowSec: now }),
    (e) => e?.code === 'OIDC_TOKEN_INVALID',
  );

  // Reject wrong audience
  const badAudTok = makeSignedJwt({ alg: 'EdDSA', kid: 'ed-1' }, { ...baseClaims, aud: 'other-service' }, 'EdDSA', ed.privateKey);
  assert.throws(
    () => verifyOidcJwt({ token: badAudTok, jwks, issuer: baseClaims.iss, audience: baseClaims.aud, nowSec: now }),
    (e) => e?.code === 'OIDC_TOKEN_INVALID',
  );
});

test('C-4.3 Local Ed25519 KMS, Vault/AWS KMS contracts & SIEM CEF / hash-chained JSONL batch verification', () => {
  const kms = new LocalEd25519KmsProvider();
  const keyInfo = kms.createKey('broker-approval-key-1');
  assert.equal(keyInfo.algorithm, 'EdDSA');

  const msg = Buffer.from('approval-payload-v1', 'utf8');
  const sig = kms.sign('broker-approval-key-1', msg);
  assert.equal(kms.verify('broker-approval-key-1', msg, sig), true);
  assert.equal(kms.verify('broker-approval-key-1', Buffer.from('tampered', 'utf8'), sig), false);

  const sealed = kms.sealSecret('top-secret-value');
  assert.equal(kms.unsealSecret(sealed), 'top-secret-value');

  const vault = new HashiCorpVaultKmsContract({ addr: 'https://vault.internal:8200', namespace: 'prod' });
  const vReq = vault.buildSignRequest('broker-key', msg);
  assert.equal(vReq.url, 'https://vault.internal:8200/v1/transit/sign/broker-key');
  assert.equal(vReq.headers['X-Vault-Namespace'], 'prod');

  const aws = new AwsKmsContract({ region: 'ap-northeast-1' });
  const aReq = aws.buildSignRequest('arn:aws:kms:ap-northeast-1:123456789012:key/demo', msg);
  assert.equal(aReq.target, 'TrentService.Sign');

  const cef = formatCefEvent({
    signatureId: 'STALE_FENCING|TOKEN',
    name: 'Zombie|Rejected',
    severity: 8,
    extensions: { tenant: 'tenant-1', secret_token: 'ghp_NeverEmit123456', detail: 'a=b\nc' },
  });
  assert.match(cef, /^CEF:0\|ORIMUSU\|Broker\|/);
  assert.match(cef, /STALE_FENCING\\\|TOKEN/);
  assert.doesNotMatch(cef, /ghp_NeverEmit123456/);

  const batch = exportSiemBatch([
    { signatureId: 'LEASE_ACQUIRED', name: 'LeaseAcquired', severity: 3, extensions: { tenant: 't1' } },
    { signatureId: 'TX_COMMITTED', name: 'TxCommitted', severity: 4, extensions: { tenant: 't1', amount: 10 } },
  ]);
  assert.equal(verifySiemBatch(batch).ok, true);

  // Tamper JSONL -> must fail closed
  const tampered = { ...batch, jsonl: batch.jsonl.replace('TxCommitted', 'TxTampered') };
  assert.equal(verifySiemBatch(tampered).ok, false);
});

test('C-4.4 [M-C4-1] CEF key injection and name secret redaction, Prometheus label-key and HELP newline injection', async () => {
  const { formatCefEvent } = await import('../src/integrations/enterprise-adapters.mjs');
  const cef = formatCefEvent({
    signatureId: 'SIG',
    name: 'refund sk_live_NameSecret999999',
    severity: 5,
    extensions: {
      'ok_key': 'value',
      'bad\nCEF:0|EVIL|Injected|1|X|Y|1|': 'injected',
      'space key': 'nope',
      'eq=key': 'nope',
    },
  });
  assert.equal(cef.includes('\n'), false);
  assert.equal(cef.includes('EVIL'), false);
  assert.equal(cef.includes('space key'), false);
  assert.equal(cef.includes('eq=key'), false);
  assert.equal(cef.includes('ok_key=value'), true);
  assert.equal(cef.includes('sk_live_NameSecret999999'), false);
  assert.equal(cef.includes('[REDACTED]'), true);

  const reg = new MetricsRegistry();
  assert.throws(
    () => {
      reg.incCounter('broker_inject_total', 'help', { 'a="1",injected="2"} 99\n#': 'x' }, 1);
      reg.toPrometheusText();
    },
    (err) => err?.code === 'PROMETHEUS_LABEL_KEY_INVALID',
  );

  const reg2 = new MetricsRegistry();
  reg2.incCounter('broker_help_total', 'safe help\nbroker_injected_total 1', { tenant: 't1' }, 1);
  const text = reg2.toPrometheusText();
  assert.equal(text.includes('\nbroker_injected_total'), false);
  assert.equal(text.includes('\\nbroker_injected_total'), true);
});

test('C-4.5 [L-C4-1] OIDC rejects crit header and non-object payloads', () => {
  const now = Math.floor(Date.now() / 1000);
  const ed = generateKeyPairSync('ed25519');
  const jwks = { keys: [{ ...ed.publicKey.export({ format: 'jwk' }), kid: 'ed-1', alg: 'EdDSA', use: 'sig' }] };
  const claims = { iss: 'https://idp.example.invalid', aud: 'orimusu-broker', sub: 'svc', exp: now + 300 };

  const critTok = makeSignedJwt({ alg: 'EdDSA', kid: 'ed-1', crit: ['exp'] }, claims, 'EdDSA', ed.privateKey);
  assert.throws(
    () => verifyOidcJwt({ token: critTok, jwks, issuer: claims.iss, audience: claims.aud, nowSec: now }),
    (e) => e?.code === 'OIDC_TOKEN_INVALID',
  );

  for (const badPayload of [null, [], 'str', 123, true]) {
    const h = b64urlEncode(JSON.stringify({ alg: 'EdDSA', kid: 'ed-1' }));
    const p = b64urlEncode(JSON.stringify(badPayload));
    const sig = cryptoSign(null, Buffer.from(h + '.' + p, 'utf8'), ed.privateKey);
    const tok = h + '.' + p + '.' + b64urlEncode(sig);
    assert.throws(
      () => verifyOidcJwt({ token: tok, jwks, issuer: claims.iss, audience: claims.aud, nowSec: now }),
      (e) => e?.code === 'OIDC_TOKEN_INVALID',
      'payload ' + JSON.stringify(badPayload),
    );
  }
});
