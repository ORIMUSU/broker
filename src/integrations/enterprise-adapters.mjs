// ORIMUSU Broker Stage C-4: Enterprise Integrations (OIDC JWT/JWKS, Vault/KMS, SIEM)
// Zero external dependencies (Node.js built-in node:crypto only).
// - OIDC JWT/JWKS verifier: RS256, ES256, EdDSA; strict iss/aud/exp/nbf/kid; rejects alg:none & HS* confusion.
// - Vault/KMS provider abstraction: working LocalEd25519KmsProvider + HashiCorp Vault & AWS KMS contracts.
// - SIEM exporter: ArcSight CEF + hash-chained JSONL batch with SHA-256 digest.
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { redactAttributes, redactString } from '../observability/telemetry.mjs';

function makeEnterpriseError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function b64urlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'Invalid base64url segment');
  }
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

export function b64urlEncode(bufOrStr) {
  return Buffer.from(bufOrStr)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

const ALLOWED_OIDC_ALGS = Object.freeze({
  RS256: { kty: 'RSA', digest: 'RSA-SHA256', dsaEncoding: undefined },
  ES256: { kty: 'EC', crv: 'P-256', digest: 'SHA256', dsaEncoding: 'ieee-p1363' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519', digest: null, dsaEncoding: undefined },
});

/**
 * Verify an OIDC JWT against a JWKS keyset using Node.js native crypto.
 * Strictly enforces:
 * - Allowed asymmetric algorithms only (RS256, ES256, EdDSA); hard-rejects alg:none & HS* confusion.
 * - kid lookup and key-type (kty/crv) matching.
 * - iss, aud, exp, nbf claims with bounded clock skew.
 */
export function verifyOidcJwt({
  token,
  jwks,
  issuer,
  audience,
  nowSec = Math.floor(Date.now() / 1000),
  clockSkewSec = 30,
}) {
  if (typeof token !== 'string') {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT must be a string');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT must have exactly 3 segments');
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header;
  let payload;
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString('utf8'));
    payload = JSON.parse(b64urlDecode(payloadB64).toString('utf8'));
  } catch {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'Malformed JWT header or payload JSON');
  }

  if (header === null || typeof header !== 'object' || Array.isArray(header)) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT header must be a JSON object');
  }
  if (Object.hasOwn(header, 'crit')) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT critical header parameter (crit) is not supported');
  }
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT payload must be a JSON object');
  }

  const alg = header && typeof header.alg === 'string' ? header.alg : '';
  if (!alg || alg.toLowerCase() === 'none' || alg.startsWith('HS')) {
    throw makeEnterpriseError('OIDC_ALG_FORBIDDEN', `Forbidden JWT algorithm: ${alg || '(missing)'}`, { alg });
  }
  if (!Object.hasOwn(ALLOWED_OIDC_ALGS, alg)) {
    throw makeEnterpriseError('OIDC_ALG_FORBIDDEN', `Unsupported JWT algorithm: ${alg}`, { alg });
  }
  const algSpec = ALLOWED_OIDC_ALGS[alg];

  const kid = header.kid;
  if (typeof kid !== 'string' || !kid) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT header missing required kid');
  }

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k && k.kid === kid);
  if (!jwk) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', `Unknown kid in JWKS: ${kid}`, { kid });
  }
  if (jwk.kty !== algSpec.kty || (algSpec.crv && jwk.crv !== algSpec.crv)) {
    throw makeEnterpriseError('OIDC_ALG_FORBIDDEN', 'JWK key type does not match JWT alg', {
      alg,
      jwk_kty: jwk.kty,
      jwk_crv: jwk.crv,
    });
  }
  if (jwk.alg && jwk.alg !== alg) {
    throw makeEnterpriseError('OIDC_ALG_FORBIDDEN', 'JWK alg constraint mismatch', { alg, jwk_alg: jwk.alg });
  }

  const pubKey = createPublicKey({ key: jwk, format: 'jwk' });
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signature = b64urlDecode(sigB64);

  const verifyOpts = algSpec.dsaEncoding ? { key: pubKey, dsaEncoding: algSpec.dsaEncoding } : pubKey;
  const sigValid = cryptoVerify(algSpec.digest, signingInput, verifyOpts, signature);
  if (!sigValid) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT cryptographic signature verification failed');
  }

  // Claims validation
  if (issuer && payload.iss !== issuer) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT issuer mismatch', { expected: issuer, got: payload.iss });
  }
  if (audience) {
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(audience)) {
      throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT audience mismatch', { expected: audience, got: payload.aud });
    }
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT missing numeric exp claim');
  }
  if (nowSec > payload.exp + clockSkewSec) {
    throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT has expired', { exp: payload.exp, nowSec });
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT nbf claim must be numeric');
    }
    if (nowSec + clockSkewSec < payload.nbf) {
      throw makeEnterpriseError('OIDC_TOKEN_INVALID', 'JWT is not yet valid (nbf)', { nbf: payload.nbf, nowSec });
    }
  }

  return {
    ok: true,
    header,
    claims: payload,
    principal: payload.sub || null,
  };
}

// ---- Vault / KMS Signer & Secret Provider Abstraction ----

export class KmsProvider {
  getProviderName() {
    throw new Error('Not implemented: getProviderName');
  }
  sign(_keyId, _messageBuf) {
    throw new Error('Not implemented: sign');
  }
  verify(_keyId, _messageBuf, _signatureBuf) {
    throw new Error('Not implemented: verify');
  }
}

/**
 * Working local Ed25519 KMS & AES-256-GCM secret envelope provider (zero external dependencies).
 */
export class LocalEd25519KmsProvider extends KmsProvider {
  constructor() {
    super();
    this._keys = new Map();
    this._wrapKey = randomBytes(32);
  }

  getProviderName() {
    return 'local-ed25519-kms';
  }

  createKey(keyId) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubJwk = publicKey.export({ format: 'jwk' });
    this._keys.set(keyId, { publicKey, privateKey, pubJwk });
    return { key_id: keyId, algorithm: 'EdDSA', public_jwk: { ...pubJwk, kid: keyId, alg: 'EdDSA', use: 'sig' } };
  }

  sign(keyId, messageBuf) {
    const k = this._keys.get(keyId);
    if (!k) throw makeEnterpriseError('KMS_KEY_NOT_FOUND', `Unknown KMS key_id: ${keyId}`);
    return cryptoSign(null, Buffer.from(messageBuf), k.privateKey);
  }

  verify(keyId, messageBuf, signatureBuf) {
    const k = this._keys.get(keyId);
    if (!k) throw makeEnterpriseError('KMS_KEY_NOT_FOUND', `Unknown KMS key_id: ${keyId}`);
    return cryptoVerify(null, Buffer.from(messageBuf), k.publicKey, Buffer.from(signatureBuf));
  }

  sealSecret(plaintext) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this._wrapKey, iv);
    const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      alg: 'AES-256-GCM',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ct.toString('base64'),
    };
  }

  unsealSecret(envelope) {
    const decipher = createDecipheriv('aes-256-gcm', this._wrapKey, Buffer.from(envelope.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const pt = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]);
    return pt.toString('utf8');
  }
}

/**
 * HashiCorp Vault Transit Engine contract builder (no network calls; generates exact HTTP spec).
 */
export class HashiCorpVaultKmsContract {
  constructor({ addr, mount = 'transit', namespace = null }) {
    this.addr = String(addr || '').replace(/\/+$/, '');
    this.mount = mount;
    this.namespace = namespace;
  }

  buildSignRequest(keyName, messageBuf) {
    return {
      method: 'POST',
      url: `${this.addr}/v1/${this.mount}/sign/${encodeURIComponent(keyName)}`,
      headers: {
        'Content-Type': 'application/json',
        ...(this.namespace ? { 'X-Vault-Namespace': this.namespace } : {}),
      },
      body: {
        input: Buffer.from(messageBuf).toString('base64'),
        signature_algorithm: 'ed25519',
      },
    };
  }

  buildVerifyRequest(keyName, messageBuf, vaultSignature) {
    return {
      method: 'POST',
      url: `${this.addr}/v1/${this.mount}/verify/${encodeURIComponent(keyName)}`,
      headers: {
        'Content-Type': 'application/json',
        ...(this.namespace ? { 'X-Vault-Namespace': this.namespace } : {}),
      },
      body: {
        input: Buffer.from(messageBuf).toString('base64'),
        signature: vaultSignature,
      },
    };
  }
}

/**
 * AWS KMS Sign/Verify API contract builder (no network calls; generates exact AWS KMS JSON RPC spec).
 */
export class AwsKmsContract {
  constructor({ region = 'us-east-1' } = {}) {
    this.region = region;
  }

  buildSignRequest(keyId, messageBuf, signingAlgorithm = 'ECDSA_SHA_256') {
    return {
      service: 'kms',
      region: this.region,
      target: 'TrentService.Sign',
      contentType: 'application/x-amz-json-1.1',
      body: {
        KeyId: keyId,
        Message: Buffer.from(messageBuf).toString('base64'),
        MessageType: 'RAW',
        SigningAlgorithm: signingAlgorithm,
      },
    };
  }
}

// ---- SIEM Audit Exporter (CEF + Hash-Chained JSONL Batch) ----

function escapeCefHeader(str) {
  return String(str).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ');
}

function escapeCefExtVal(str) {
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/=/g, '\\=')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n');
}

export function formatCefEvent({
  signatureId = 'BROKER_EVENT',
  name = 'BrokerAuditEvent',
  severity = 5,
  extensions = {},
  version = '0.7.0-rc1',
}) {
  const safeExt = redactAttributes(extensions);
  const extStr = Object.entries(safeExt)
    .filter(([k]) => /^[a-zA-Z0-9_.-]+$/.test(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${escapeCefExtVal(v)}`)
    .join(' ');
  const sev = Math.max(0, Math.min(10, Number(severity) || 0));
  const safeVersion = redactString(version);
  const safeSignatureId = redactString(signatureId);
  const safeName = redactString(name);
  return `CEF:0|ORIMUSU|Broker|${escapeCefHeader(safeVersion)}|${escapeCefHeader(safeSignatureId)}|${escapeCefHeader(safeName)}|${sev}|${extStr}`;
}

function sha256Hex(s) {
  return createHash('sha256').update(s).digest('hex');
}

export function exportSiemBatch(events, { prevHash = '0'.repeat(64) } = {}) {
  let cursor = prevHash;
  const jsonlLines = [];
  const cefLines = [];

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    const cleanPayload = redactAttributes(ev.extensions || ev.payload || {});
    const body = {
      seq: i + 1,
      ts_ms: ev.ts_ms || Date.now(),
      signature_id: String(ev.signatureId || 'BROKER_EVENT'),
      name: String(ev.name || 'BrokerAuditEvent'),
      severity: Math.max(0, Math.min(10, Number(ev.severity) || 0)),
      payload: cleanPayload,
      prev_hash: cursor,
    };
    const entryHash = sha256Hex(JSON.stringify(body));
    const entry = { ...body, entry_hash: entryHash };
    jsonlLines.push(JSON.stringify(entry));
    cefLines.push(
      formatCefEvent({
        signatureId: body.signature_id,
        name: body.name,
        severity: body.severity,
        extensions: { ...cleanPayload, entryHash },
      }),
    );
    cursor = entryHash;
  }

  const jsonl = jsonlLines.join('\n') + (jsonlLines.length ? '\n' : '');
  const cef = cefLines.join('\n') + (cefLines.length ? '\n' : '');
  const batchSha256 = sha256Hex(jsonl);

  return {
    count: events.length,
    head_hash: cursor,
    batch_sha256: batchSha256,
    jsonl,
    cef,
  };
}

export function verifySiemBatch(batch, { expectedPrevHash = '0'.repeat(64) } = {}) {
  if (!batch || typeof batch.jsonl !== 'string' || typeof batch.batch_sha256 !== 'string') {
    return { ok: false, code: 'SIEM_BATCH_MALFORMED' };
  }
  if (sha256Hex(batch.jsonl) !== batch.batch_sha256) {
    return { ok: false, code: 'SIEM_BATCH_DIGEST_MISMATCH' };
  }
  const lines = batch.jsonl.trim() ? batch.jsonl.trim().split('\n') : [];
  let cursor = expectedPrevHash;
  for (let i = 0; i < lines.length; i++) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch {
      return { ok: false, code: 'SIEM_BATCH_JSON_CORRUPTED', line: i + 1 };
    }
    if (parsed.prev_hash !== cursor) {
      return { ok: false, code: 'SIEM_CHAIN_BROKEN', line: i + 1 };
    }
    const { entry_hash: recorded, ...body } = parsed;
    if (sha256Hex(JSON.stringify(body)) !== recorded) {
      return { ok: false, code: 'SIEM_ENTRY_TAMPERED', line: i + 1 };
    }
    cursor = recorded;
  }
  if (cursor !== batch.head_hash) {
    return { ok: false, code: 'SIEM_HEAD_HASH_MISMATCH' };
  }
  return { ok: true, count: lines.length, head_hash: cursor };
}


/**
 * Non-fatal HTTP delivery of an exported SIEM batch (JSONL or CEF) to a local or remote SIEM collector.
 * Enforces hard timeout and bounded retry; never throws an unhandled error into the Broker core path.
 */
export async function deliverSiemBatchHttp(
  batch,
  {
    endpointUrl,
    format = 'jsonl',
    timeoutMs = 3000,
    maxRetries = 1,
    retryDelayMs = 30,
    headers = {},
    metrics = null,
  }
) {
  if (!batch || typeof batch.jsonl !== 'string' || typeof batch.cef !== 'string') {
    return { ok: false, statusCode: 0, attempts: 0, format, batch_sha256: null, errorCode: 'SIEM_BATCH_MALFORMED', errorMessage: 'Invalid SIEM batch' };
  }
  const fmt = format === 'cef' ? 'cef' : 'jsonl';
  const bodyStr = fmt === 'cef' ? batch.cef : batch.jsonl;
  const contentType = fmt === 'cef' ? 'text/plain; charset=utf-8' : 'application/x-ndjson; charset=utf-8';
  const totalAttempts = Math.max(1, 1 + (Number(maxRetries) || 0));

  let lastStatus = 0;
  let lastErrCode = null;
  let lastErrMsg = null;

  for (let attempt = 1; attempt <= totalAttempts; attempt++) {
    try {
      const res = await new Promise((resolvePromise, rejectPromise) => {
        let parsed;
        try {
          parsed = new URL(endpointUrl);
        } catch {
          const e = new Error('Invalid SIEM endpoint URL');
          e.code = 'SIEM_INVALID_URL';
          rejectPromise(e);
          return;
        }
        const mod = parsed.protocol === 'https:' ? https : http;
        let settled = false;
        const done = (fn, val) => {
          if (settled) return;
          settled = true;
          fn(val);
        };
        const req = mod.request(
          {
            protocol: parsed.protocol,
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: 'POST',
            headers: {
              'content-type': contentType,
              'content-length': String(Buffer.byteLength(bodyStr, 'utf8')),
              'x-orimusu-batch-sha256': String(batch.batch_sha256 || ''),
              'x-orimusu-head-hash': String(batch.head_hash || ''),
              ...headers,
            },
          },
          (resStream) => {
            const chunks = [];
            resStream.on('data', (c) => chunks.push(c));
            resStream.on('end', () => done(resolvePromise, { statusCode: resStream.statusCode || 0, body: Buffer.concat(chunks).toString('utf8') }));
            resStream.on('error', (err) => done(rejectPromise, err));
          }
        );
        req.setTimeout(Math.max(10, Number(timeoutMs) || 3000), () => {
          const err = new Error('SIEM HTTP export timed out after ' + timeoutMs + 'ms');
          err.code = 'SIEM_TIMEOUT';
          req.destroy(err);
        });
        req.on('error', (err) => done(rejectPromise, err));
        req.write(bodyStr);
        req.end();
      });

      lastStatus = res.statusCode;
      if (res.statusCode >= 200 && res.statusCode < 300) {
        if (metrics) {
          metrics.incCounter('orimusu_siem_export_total', 'Total SIEM HTTP exports', { format: fmt, outcome: 'ok' }, 1);
        }
        return {
          ok: true,
          statusCode: res.statusCode,
          attempts: attempt,
          format: fmt,
          batch_sha256: batch.batch_sha256,
          errorCode: null,
          errorMessage: null,
        };
      }
      lastErrCode = 'SIEM_HTTP_' + res.statusCode;
      lastErrMsg = 'SIEM collector returned HTTP ' + res.statusCode;
      if (res.statusCode < 500 && res.statusCode !== 429) break;
    } catch (err) {
      lastErrCode = err?.code || 'SIEM_NETWORK_ERROR';
      lastErrMsg = redactString(err?.message || 'SIEM network error');
    }
    if (attempt < totalAttempts) {
      await new Promise((r) => setTimeout(r, Math.max(1, Number(retryDelayMs) || 30)));
    }
  }

  if (metrics) {
    metrics.incCounter('orimusu_siem_export_total', 'Total SIEM HTTP exports', { format: fmt, outcome: 'error' }, 1);
    metrics.incCounter('orimusu_siem_export_errors_total', 'Total SIEM HTTP export errors', { format: fmt, code: lastErrCode || 'UNKNOWN' }, 1);
  }
  return {
    ok: false,
    statusCode: lastStatus,
    attempts: totalAttempts,
    format: fmt,
    batch_sha256: batch.batch_sha256,
    errorCode: lastErrCode,
    errorMessage: lastErrMsg,
  };
}
