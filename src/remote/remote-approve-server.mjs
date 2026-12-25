// Production-hardened Remote Web Approval Server (Phase 6A).
// Security invariants:
//   1. Non-loopback bind REQUIRES native HTTPS (--tls-cert/--tls-key, optional mTLS --tls-ca)
//      OR explicit --trust-proxy-https with trusted proxy peer + X-Forwarded-Proto: https.
//      Plaintext HTTP on non-loopback fails closed at startup before listening.
//   2. Remote Web and Slack are UNTRUSTED RELAYS, never trusted signers.
//      APPROVED ALWAYS requires independent OpenSSH sshsig verification over Exact Statement
//      (bound to card_id, args_sha256, and single-use challenge_nonce) against allowed_signers + KRL.
//   3. Remote DENY (authenticated Web or verified Slack) transitions fail-closed to persistent OWNER_DENIED
//      (survives restarts, do_not_retry: true, recorded in chained HMAC journal).
import http from 'node:http';
import https from 'node:https';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, openSync, writeSync, closeSync, readFileSync, constants as FS } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '../canon.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { CARD_FORMAT, checkGatePath, readGateFile } from '../mcp/gate-core.mjs';
import { gatePaths, readCard, readDenial, deniedTargetHash } from '../mcp/generic-gate.mjs';
import { appendGateHmacJournal, summarizeArgsSafe } from '../mcp/gate-hmac-journal.mjs';
import {
  NS_REMOTE_APPROVE,
  buildRemoteApprovalStatement,
  parseAllowedSigners,
  parseRevokedFingerprints,
  verifyMultiApproverSshSig,
} from './multi-approver.mjs';
import {
  createSlackReplayCache,
  verifySlackWebhook,
  hasPrototypePollution,
} from './slack-relay.mjs';

export const DEFAULT_REMOTE_MAX_BODY_BYTES = 32768;
export const DEFAULT_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const DEFAULT_RATE_LIMIT_MAX = 60;
export const DEFAULT_RATE_LIMIT_WINDOW_MS = 60 * 1000;

const CARD_ID_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

/** Strictly identify loopback bind hosts. 0.0.0.0, ::, and LAN IPs are non-loopback. */
export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  const h = host.trim().toLowerCase();
  return h === '127.0.0.1' || h === '::1' || h === 'localhost';
}

function writePrivateFile(filePath, data, excl = false) {
  const flags = FS.O_WRONLY | FS.O_CREAT | FS.O_NOFOLLOW | (excl ? FS.O_EXCL : FS.O_TRUNC);
  const fd = openSync(filePath, flags, 0o600);
  try {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    let n = 0;
    while (n < buf.length) n += writeSync(fd, buf, n, buf.length - n);
  } finally {
    closeSync(fd);
  }
}

function safeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function securityHeaders(isHttps) {
  const h = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
  };
  if (isHttps) {
    h['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  return h;
}

function sendJson(res, status, obj, isHttps, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    ...securityHeaders(isHttps),
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders,
  });
  res.end(body);
}

function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const fail = (code, status) => {
      if (settled) return;
      settled = true;
      reject(Object.assign(Error(code), { code, status }));
    };
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        req.resume();
        fail('PAYLOAD_TOO_LARGE', 413);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', () => fail('BODY_READ_ERROR', 400));
  });
}

function normalizeRemoteIp(addr) {
  if (typeof addr !== 'string') return 'unknown';
  return addr.trim().toLowerCase();
}

/**
 * Create a production-hardened Remote Approval Server.
 */
export function createRemoteApproveServer({
  dir,
  host = '127.0.0.1',
  port = 0,
  allowedHosts = null,
  allowedOrigins = null,
  allowedSignersPath = null,
  allowedSignersBytes = null,
  krlPath = null,
  revokedFingerprintsPath = null,
  revokedFingerprints = null,
  tlsCert = null,
  tlsKey = null,
  tlsCa = null,
  trustProxyHttps = false,
  trustedProxies = ['127.0.0.1', '::1', '::ffff:127.0.0.1'],
  authToken = null,
  tokenFile = null,
  csrfToken = null,
  slackSigningSecret = null,
  maxBodyBytes = DEFAULT_REMOTE_MAX_BODY_BYTES,
  challengeTtlMs = DEFAULT_CHALLENGE_TTL_MS,
  rateLimitMax = DEFAULT_RATE_LIMIT_MAX,
  rateLimitWindowMs = DEFAULT_RATE_LIMIT_WINDOW_MS,
  nowFn = () => Date.now(),
  publicBaseUrl = null,
} = {}) {
  if (typeof dir !== 'string' || !dir) {
    throw Object.assign(Error('REMOTE_DIR_REQUIRED'), { code: 'REMOTE_DIR_REQUIRED' });
  }

  // Enforce TLS invariant BEFORE anything else (fail-closed on plaintext non-loopback)
  const hasCert = Boolean(tlsCert);
  const hasKey = Boolean(tlsKey);
  if (hasCert !== hasKey) {
    throw Object.assign(Error('REMOTE_TLS_CONFIG_BAD: both tlsCert and tlsKey are required'), { code: 'REMOTE_TLS_CONFIG_BAD' });
  }
  const useTls = hasCert && hasKey;
  const useMtls = useTls && Boolean(tlsCa);
  const loopback = isLoopbackHost(host);

  if (!loopback && !useTls && !trustProxyHttps) {
    throw Object.assign(
      Error('REMOTE_TLS_REQUIRED: non-loopback bind requires native HTTPS (--tls-cert/--tls-key) or explicit --trust-proxy-https'),
      { code: 'REMOTE_TLS_REQUIRED' }
    );
  }

  // Initialize workspace paths (shares DIR/mcp-gate with MCP gate and HTTP surface)
  const P = gatePaths(dir);
  const remoteNoncesDir = join(P.g, 'remote-nonces');
  safeMkdirSync(P.g, { mode: 0o700 });
  safeMkdirSync(P.cards, { mode: 0o700 });
  safeMkdirSync(P.denied, { mode: 0o700 });
  safeMkdirSync(P.deniedTargets, { mode: 0o700 });
  safeMkdirSync(P.scratch, { mode: 0o700 });
  safeMkdirSync(remoteNoncesDir, { mode: 0o700 });

  // Load and validate allowed_signers into memory once at startup
  let signersBuf = null;
  if (Buffer.isBuffer(allowedSignersBytes) && allowedSignersBytes.length > 0) {
    signersBuf = Buffer.from(allowedSignersBytes);
  } else {
    const sPath = allowedSignersPath ?? P.signers;
    if (!existsSync(sPath)) {
      throw Object.assign(Error('REMOTE_SIGNERS_MISSING: ' + sPath), { code: 'REMOTE_SIGNERS_MISSING' });
    }
    signersBuf = readGateFile(sPath, { max: 256 * 1024, priv: false });
  }
  const parsedSigners = parseAllowedSigners(signersBuf);
  if (parsedSigners.length === 0) {
    throw Object.assign(Error('REMOTE_SIGNERS_EMPTY'), { code: 'REMOTE_SIGNERS_EMPTY' });
  }

  // Validate KRL path if provided
  if (krlPath !== null) {
    if (typeof krlPath !== 'string' || !existsSync(krlPath)) {
      throw Object.assign(Error('REMOTE_KRL_MISSING'), { code: 'REMOTE_KRL_MISSING' });
    }
    checkGatePath(krlPath, { kind: 'file', priv: false });
  }

  // Load revoked fingerprints
  const revokedSet = new Set();
  if (revokedFingerprints instanceof Set) {
    for (const fp of revokedFingerprints) revokedSet.add(fp);
  } else if (Array.isArray(revokedFingerprints)) {
    for (const fp of revokedFingerprints) revokedSet.add(String(fp).trim());
  }
  if (typeof revokedFingerprintsPath === 'string' && revokedFingerprintsPath) {
    if (!existsSync(revokedFingerprintsPath)) {
      throw Object.assign(Error('REMOTE_REVOKED_LIST_MISSING'), { code: 'REMOTE_REVOKED_LIST_MISSING' });
    }
    const rawRev = readGateFile(revokedFingerprintsPath, { max: 256 * 1024, priv: false });
    for (const fp of parseRevokedFingerprints(rawRev)) revokedSet.add(fp);
  }

  // Per-start 256-bit Bearer token + CSRF token
  const bearerToken = typeof authToken === 'string' && authToken.length >= 32
    ? authToken
    : randomBytes(32).toString('hex');
  const expectedCsrf = typeof csrfToken === 'string' && csrfToken.length >= 16
    ? csrfToken
    : randomBytes(24).toString('hex');
  if (tokenFile) {
    writePrivateFile(tokenFile, bearerToken + '\n', false);
  }

  const trustedProxySet = new Set((trustedProxies ?? []).map((ip) => normalizeRemoteIp(ip)));
  const slackReplayCache = createSlackReplayCache();

  // Active challenges: card_id -> { card_id, challenge_nonce, exact_statement, statement_sha256, issued_at, expires_at_ms, expires_at }
  const activeChallenges = new Map();
  // Sliding-window per-IP rate limiter
  const rateBuckets = new Map();

  let boundHost = host;
  let boundPort = port;
  let effectiveHosts = null;
  let effectiveOrigins = null;
  let server = null;
  const effectiveHttps = useTls || trustProxyHttps;

  function buildAllowlists(actualHost, actualPort) {
    const hosts = new Set();
    if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
      for (const h of allowedHosts) hosts.add(String(h).trim().toLowerCase());
    } else {
      hosts.add(actualHost.toLowerCase());
      hosts.add((actualHost + ':' + actualPort).toLowerCase());
      if (isLoopbackHost(actualHost)) {
        hosts.add('127.0.0.1:' + actualPort);
        hosts.add('localhost:' + actualPort);
        hosts.add('[::1]:' + actualPort);
      }
    }
    const origins = new Set();
    if (Array.isArray(allowedOrigins) && allowedOrigins.length > 0) {
      for (const o of allowedOrigins) origins.add(String(o).trim().toLowerCase());
    } else {
      const scheme = effectiveHttps ? 'https://' : 'http://';
      for (const h of hosts) origins.add(scheme + h);
    }
    effectiveHosts = hosts;
    effectiveOrigins = origins;
  }

  function checkRateLimit(clientKey, nowMs) {
    let bucket = rateBuckets.get(clientKey);
    if (!bucket) {
      bucket = [];
      rateBuckets.set(clientKey, bucket);
    }
    const cutoff = nowMs - rateLimitWindowMs;
    while (bucket.length > 0 && bucket[0] <= cutoff) bucket.shift();
    if (bucket.length >= rateLimitMax) {
      const retryAfterSec = Math.max(1, Math.ceil((bucket[0] + rateLimitWindowMs - nowMs) / 1000));
      return { ok: false, retryAfterSec };
    }
    bucket.push(nowMs);
    return { ok: true, retryAfterSec: 0 };
  }

  function readRemoteApproval(cardId) {
    const f = join(P.cards, cardId + '.remote-approved.json');
    if (!existsSync(f)) return null;
    try {
      return JSON.parse(readFileSync(f, 'utf8'));
    } catch {
      return null;
    }
  }

  function readPersistentTargetDeny(card) {
    if (!card || !card.server || !card.tool || !card.args_sha256) return null;
    const h = deniedTargetHash(card.server, card.tool, card.args_sha256);
    const f = join(P.deniedTargets, h + '.json');
    if (!existsSync(f)) return null;
    try {
      return JSON.parse(readFileSync(f, 'utf8'));
    } catch {
      return { code: 'OWNER_DENIED', do_not_retry: true };
    }
  }

  function inspectCard(cardId, nowMs) {
    if (!CARD_ID_RE.test(cardId)) return { state: 'not_found', status: 404, code: 'CARD_NOT_FOUND' };
    const card = readCard(P, cardId);
    if (!card || card.format !== CARD_FORMAT || card.card_id !== cardId) {
      return { state: 'not_found', status: 404, code: 'CARD_NOT_FOUND' };
    }
    const denial = readDenial(P, cardId) ?? readPersistentTargetDeny(card);
    if (denial) {
      return { state: 'denied', status: 409, code: 'OWNER_DENIED', card, denial };
    }
    const approved = readRemoteApproval(cardId);
    if (approved) {
      return { state: 'approved', status: 409, code: 'CARD_ALREADY_APPROVED', card, approved };
    }
    if (existsSync(join(P.spent, cardId))) {
      return { state: 'used', status: 409, code: 'CARD_ALREADY_USED', card };
    }
    const expMs = Date.parse(card.expires_at);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      return { state: 'expired', status: 410, code: 'CARD_EXPIRED', card };
    }
    if (typeof card.preview !== 'string' || sha256(card.preview) !== card.args_sha256) {
      return { state: 'tampered', status: 409, code: 'CARD_TAMPERED', card };
    }
    return { state: 'pending', status: 200, card, expMs };
  }

  function getOrCreateChallenge(card, expMs, nowMs) {
    const existing = activeChallenges.get(card.card_id);
    if (existing && existing.expires_at_ms > nowMs) {
      const consumedPath = join(remoteNoncesDir, sha256(existing.challenge_nonce) + '.json');
      if (!existsSync(consumedPath)) return existing;
    }
    const challengeNonce = randomBytes(32).toString('hex');
    const challengeExpMs = Math.min(expMs, nowMs + challengeTtlMs);
    const challengeExpIso = new Date(challengeExpMs).toISOString();
    const { statement, bytes, statement_sha256 } = buildRemoteApprovalStatement({
      card_id: card.card_id,
      server: card.server,
      tool: card.tool,
      args_sha256: card.args_sha256,
      challenge_nonce: challengeNonce,
      expires_at: challengeExpIso,
    });
    const ch = {
      card_id: card.card_id,
      challenge_nonce: challengeNonce,
      exact_statement: statement,
      statement_bytes: bytes,
      statement_sha256,
      issued_at: new Date(nowMs).toISOString(),
      expires_at_ms: challengeExpMs,
      expires_at: challengeExpIso,
    };
    activeChallenges.set(card.card_id, ch);
    return ch;
  }

  function persistOwnerDeny({ card, channel, actor, reason, nowMs }) {
    const at = new Date(nowMs).toISOString();
    const denyRec = {
      card_id: card.card_id,
      server: card.server,
      tool: card.tool,
      args_sha256: card.args_sha256,
      code: 'OWNER_DENIED',
      do_not_retry: true,
      channel,
      actor,
      reason: String(reason ?? 'denied remotely').slice(0, 200),
      at,
    };
    writePrivateFile(join(P.denied, card.card_id), JSON.stringify(denyRec, null, 2) + '\n', false);
    const targetHash = deniedTargetHash(card.server, card.tool, card.args_sha256);
    const targetRec = { ...denyRec, target_hash: targetHash };
    writePrivateFile(join(P.deniedTargets, targetHash + '.json'), JSON.stringify(targetRec, null, 2) + '\n', false);
    activeChallenges.delete(card.card_id);

    appendGateHmacJournal(P, {
      event: 'remote_approval_denied',
      card_id: card.card_id,
      server: card.server,
      tool: card.tool,
      args_sha256: card.args_sha256,
      channel,
      actor,
      reason: denyRec.reason,
      code: 'OWNER_DENIED',
      do_not_retry: true,
      outcome: 'OWNER_DENIED',
    });
    return denyRec;
  }

  function checkBearerAuth(req) {
    const auth = req.headers['authorization'];
    if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) return false;
    const provided = auth.slice(7).trim();
    return safeEqualStr(provided, bearerToken);
  }

  async function handleRequest(req, res) {
    const nowMs = nowFn();

    // 1. Reverse-proxy HTTPS check when running in trustProxyHttps mode without native TLS
    if (!useTls && trustProxyHttps) {
      const peer = normalizeRemoteIp(req.socket?.remoteAddress);
      const proto = String(req.headers['x-forwarded-proto'] ?? '').trim().toLowerCase();
      if (!trustedProxySet.has(peer) || proto !== 'https') {
        return sendJson(res, 403, { ok: false, code: 'PROXY_HTTPS_REQUIRED' }, effectiveHttps);
      }
    }

    // 2. Strict Host allowlist
    const hostHdr = String(req.headers['host'] ?? '').trim().toLowerCase();
    if (!hostHdr || !effectiveHosts.has(hostHdr)) {
      return sendJson(res, 403, { ok: false, code: 'HOST_NOT_ALLOWED' }, effectiveHttps);
    }

    // 3. Per-IP rate limiting
    const clientIp = normalizeRemoteIp(req.socket?.remoteAddress);
    const rl = checkRateLimit(clientIp, nowMs);
    if (!rl.ok) {
      return sendJson(
        res,
        429,
        { ok: false, code: 'RATE_LIMITED', retry_after_sec: rl.retryAfterSec },
        effectiveHttps,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    // 4. Strict Origin / CSRF protection (zero permissive CORS)
    const originHdr = req.headers['origin'];
    if (originHdr !== undefined) {
      const normOrigin = String(originHdr).trim().toLowerCase();
      if (!effectiveOrigins.has(normOrigin)) {
        return sendJson(res, 403, { ok: false, code: 'ORIGIN_NOT_ALLOWED' }, effectiveHttps);
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        const csrfHdr = String(req.headers['x-csrf-token'] ?? '');
        if (!safeEqualStr(csrfHdr, expectedCsrf) && !checkBearerAuth(req)) {
          return sendJson(res, 403, { ok: false, code: 'CSRF_TOKEN_INVALID' }, effectiveHttps);
        }
      }
    }

    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;

    // 5. Health endpoint
    if (req.method === 'GET' && path === '/v1/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'orimusu-broker-remote-approve',
        tls: useTls,
        mtls: useMtls,
        trust_proxy_https: !useTls && trustProxyHttps,
        approver_count: parsedSigners.length,
      }, effectiveHttps);
    }

    // 6. Slack Interactive Webhook endpoint (uses Slack HMAC verification, NOT Bearer token)
    if (req.method === 'POST' && path === '/v1/slack/interactions') {
      if (!slackSigningSecret) {
        return sendJson(res, 503, { ok: false, code: 'SLACK_NOT_CONFIGURED' }, effectiveHttps);
      }
      const ct = String(req.headers['content-type'] ?? '').toLowerCase();
      if (!ct.includes('application/x-www-form-urlencoded') && !ct.includes('application/json')) {
        return sendJson(res, 415, { ok: false, code: 'UNSUPPORTED_MEDIA_TYPE' }, effectiveHttps);
      }
      let rawBody;
      try {
        rawBody = await readRawBody(req, maxBodyBytes);
      } catch (e) {
        return sendJson(res, e.status ?? 400, { ok: false, code: e.code ?? 'BODY_ERROR' }, effectiveHttps);
      }
      const vr = verifySlackWebhook({
        signingSecret: slackSigningSecret,
        headers: req.headers,
        rawBody,
        contentType: ct,
        nowMs,
        replayCache: slackReplayCache,
      });
      if (!vr.ok) {
        return sendJson(res, vr.status, { ok: false, code: vr.code }, effectiveHttps);
      }

      const st = inspectCard(vr.card_id, nowMs);
      if (st.state === 'not_found') {
        return sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND' }, effectiveHttps);
      }
      if (st.state === 'denied') {
        return sendJson(res, 409, { ok: false, code: 'OWNER_DENIED', status: 'OWNER_DENIED', do_not_retry: true }, effectiveHttps);
      }
      if (st.state === 'approved' || st.state === 'used') {
        return sendJson(res, 409, { ok: false, code: st.code, status: 'APPROVED' }, effectiveHttps);
      }
      if (st.state === 'expired') {
        return sendJson(res, 410, { ok: false, code: 'CARD_EXPIRED', status: 'expired' }, effectiveHttps);
      }
      if (st.state === 'tampered') {
        return sendJson(res, 409, { ok: false, code: 'CARD_TAMPERED' }, effectiveHttps);
      }

      if (vr.action_type === 'approve') {
        // INVARIANT: Slack NEVER approves a card directly! Card stays pending.
        const ch = getOrCreateChallenge(st.card, st.expMs, nowMs);
        appendGateHmacJournal(P, {
          event: 'slack_approve_guided',
          card_id: st.card.card_id,
          server: st.card.server,
          tool: st.card.tool,
          args_sha256: st.card.args_sha256,
          statement_sha256: ch.statement_sha256,
          channel: 'slack',
          actor: vr.user.id + ':' + vr.user.username,
          outcome: 'PENDING_SSH_SIGNATURE',
        });
        const submitUrl = (publicBaseUrl ?? ((effectiveHttps ? 'https://' : 'http://') + hostHdr)) + '/v1/approvals/' + st.card.card_id + '/submit-signature';
        return sendJson(res, 200, {
          ok: true,
          response_type: 'ephemeral',
          replace_original: false,
          status: 'pending',
          approved: false,
          card_id: st.card.card_id,
          statement_sha256: ch.statement_sha256,
          challenge_nonce: ch.challenge_nonce,
          namespace: NS_REMOTE_APPROVE,
          submit_url: submitUrl,
          sign_command: 'ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n ' + NS_REMOTE_APPROVE + ' statement-' + st.card.card_id + '.txt',
          text: 'Slack cannot approve actions directly. Sign the Exact Statement with your SSH key and submit the signature to ' + submitUrl + ' (statement_sha256: ' + ch.statement_sha256 + ').',
        }, effectiveHttps);
      }

      // vr.action_type === 'deny': privilege-reducing -> persistent OWNER_DENIED
      persistOwnerDeny({
        card: st.card,
        channel: 'slack',
        actor: vr.user.id + ':' + vr.user.username,
        reason: 'denied via verified Slack interaction by ' + vr.user.username,
        nowMs,
      });
      return sendJson(res, 200, {
        ok: true,
        response_type: 'ephemeral',
        replace_original: false,
        status: 'OWNER_DENIED',
        do_not_retry: true,
        card_id: st.card.card_id,
        text: 'Card ' + st.card.card_id + ' denied (persistent OWNER_DENIED, do_not_retry).',
      }, effectiveHttps);
    }

    // 7. Authenticated Remote Approval routes require Bearer token
    if (!checkBearerAuth(req)) {
      return sendJson(res, 401, { ok: false, code: 'UNAUTHORIZED' }, effectiveHttps);
    }

    // GET /v1/approvals/:id
    const getMatch = path.match(/^\/v1\/approvals\/([0-9a-f]{32})$/);
    if (req.method === 'GET' && getMatch) {
      const cardId = getMatch[1];
      const st = inspectCard(cardId, nowMs);
      if (st.state === 'not_found') return sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND' }, effectiveHttps);
      if (st.state === 'denied') {
        return sendJson(res, 409, {
          ok: false,
          code: 'OWNER_DENIED',
          status: 'OWNER_DENIED',
          do_not_retry: true,
          card_id: cardId,
        }, effectiveHttps);
      }
      if (st.state === 'approved') {
        return sendJson(res, 409, {
          ok: false,
          code: 'CARD_ALREADY_APPROVED',
          status: 'APPROVED',
          card_id: cardId,
          approver_principal: st.approved.approver_principal,
          approver_key_fingerprint: st.approved.approver_key_fingerprint,
        }, effectiveHttps);
      }
      if (st.state === 'used') return sendJson(res, 409, { ok: false, code: 'CARD_ALREADY_USED' }, effectiveHttps);
      if (st.state === 'expired') return sendJson(res, 410, { ok: false, code: 'CARD_EXPIRED', status: 'expired' }, effectiveHttps);
      if (st.state === 'tampered') return sendJson(res, 409, { ok: false, code: 'CARD_TAMPERED' }, effectiveHttps);

      const ch = getOrCreateChallenge(st.card, st.expMs, nowMs);
      let safePreview = {};
      try { safePreview = summarizeArgsSafe(JSON.parse(st.card.preview)); } catch { safePreview = {}; }

      return sendJson(res, 200, {
        ok: true,
        status: 'pending',
        card_id: st.card.card_id,
        card: {
          card_id: st.card.card_id,
          server: st.card.server,
          tool: st.card.tool,
          args_sha256: st.card.args_sha256,
          expires_at: st.card.expires_at,
          sanitized_args: safePreview,
        },
        namespace: NS_REMOTE_APPROVE,
        exact_statement: ch.exact_statement,
        statement_sha256: ch.statement_sha256,
        challenge_nonce: ch.challenge_nonce,
        challenge_expires_at: ch.expires_at,
        sign_command: 'ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n ' + NS_REMOTE_APPROVE + ' statement-' + st.card.card_id + '.txt',
      }, effectiveHttps);
    }

    // POST /v1/approvals/:id/submit-signature
    const sigMatch = path.match(/^\/v1\/approvals\/([0-9a-f]{32})\/submit-signature$/);
    if (req.method === 'POST' && sigMatch) {
      const cardId = sigMatch[1];
      const ct = String(req.headers['content-type'] ?? '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        return sendJson(res, 415, { ok: false, code: 'UNSUPPORTED_MEDIA_TYPE' }, effectiveHttps);
      }
      let rawBody;
      try {
        rawBody = await readRawBody(req, maxBodyBytes);
      } catch (e) {
        return sendJson(res, e.status ?? 400, { ok: false, code: e.code ?? 'BODY_ERROR' }, effectiveHttps);
      }
      const rawText = rawBody.toString('utf8');
      let body;
      try {
        body = JSON.parse(rawText);
      } catch {
        return sendJson(res, 400, { ok: false, code: 'BAD_JSON' }, effectiveHttps);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return sendJson(res, 400, { ok: false, code: 'BAD_JSON' }, effectiveHttps);
      }
      if (hasPrototypePollution(rawText, body)) {
        return sendJson(res, 400, { ok: false, code: 'PROTOTYPE_POLLUTION' }, effectiveHttps);
      }

      const { signature, statement_sha256: providedSha, challenge_nonce: providedNonce } = body;
      if (typeof signature !== 'string' || typeof providedSha !== 'string' || typeof providedNonce !== 'string') {
        return sendJson(res, 400, { ok: false, code: 'MISSING_FIELDS' }, effectiveHttps);
      }
      if (!HEX64_RE.test(providedSha) || !HEX64_RE.test(providedNonce)) {
        return sendJson(res, 400, { ok: false, code: 'INVALID_FIELD_FORMAT' }, effectiveHttps);
      }

      // Check consumed nonce FIRST so replayed nonces always fail closed with 409
      const nonceSha = sha256(providedNonce);
      const consumedPath = join(remoteNoncesDir, nonceSha + '.json');
      if (existsSync(consumedPath)) {
        return sendJson(res, 409, { ok: false, code: 'CHALLENGE_REPLAY' }, effectiveHttps);
      }

      const st = inspectCard(cardId, nowMs);
      if (st.state === 'not_found') return sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND' }, effectiveHttps);
      if (st.state === 'denied') {
        return sendJson(res, 409, { ok: false, code: 'OWNER_DENIED', status: 'OWNER_DENIED', do_not_retry: true }, effectiveHttps);
      }
      if (st.state === 'approved' || st.state === 'used') {
        return sendJson(res, 409, { ok: false, code: st.code }, effectiveHttps);
      }
      if (st.state === 'expired') return sendJson(res, 410, { ok: false, code: 'CARD_EXPIRED' }, effectiveHttps);
      if (st.state === 'tampered') return sendJson(res, 409, { ok: false, code: 'CARD_TAMPERED' }, effectiveHttps);

      const ch = activeChallenges.get(cardId);
      if (!ch || !safeEqualStr(ch.challenge_nonce, providedNonce)) {
        return sendJson(res, 409, { ok: false, code: 'CHALLENGE_MISMATCH' }, effectiveHttps);
      }
      if (ch.expires_at_ms <= nowMs) {
        activeChallenges.delete(cardId);
        return sendJson(res, 410, { ok: false, code: 'CHALLENGE_EXPIRED' }, effectiveHttps);
      }
      if (!safeEqualStr(ch.statement_sha256, providedSha)) {
        return sendJson(res, 409, { ok: false, code: 'STATEMENT_TAMPERED' }, effectiveHttps);
      }

      // Independent cryptographic sshsig verification
      const vr = verifyMultiApproverSshSig({
        signersBytes: signersBuf,
        krlPath,
        revokedFingerprints: revokedSet,
        namespace: NS_REMOTE_APPROVE,
        statementBytes: ch.statement_bytes,
        sigText: signature,
        scratchDir: P.scratch,
      });
      if (!vr.ok) {
        appendGateHmacJournal(P, {
          event: 'remote_approval_rejected',
          card_id: cardId,
          server: st.card.server,
          tool: st.card.tool,
          args_sha256: st.card.args_sha256,
          statement_sha256: ch.statement_sha256,
          challenge_nonce_sha256: nonceSha,
          channel: 'remote-web',
          code: vr.code,
          approver_principal: vr.approver_principal ?? null,
          approver_key_fingerprint: vr.approver_key_fingerprint ?? null,
          outcome: 'REJECTED',
        });
        return sendJson(res, vr.status, { ok: false, code: vr.code }, effectiveHttps);
      }

      const verifiedAt = new Date(nowMs).toISOString();
      // Atomically consume the single-use challenge nonce on disk (O_EXCL prevents concurrent replay)
      try {
        writePrivateFile(
          consumedPath,
          JSON.stringify({
            card_id: cardId,
            challenge_nonce_sha256: nonceSha,
            statement_sha256: ch.statement_sha256,
            approver_principal: vr.approver_principal,
            approver_key_fingerprint: vr.approver_key_fingerprint,
            consumed_at: verifiedAt,
          }) + '\n',
          true
        );
      } catch (e) {
        if (e && e.code === 'EEXIST') {
          return sendJson(res, 409, { ok: false, code: 'CHALLENGE_REPLAY' }, effectiveHttps);
        }
        throw e;
      }
      activeChallenges.delete(cardId);

      const approvalRecord = {
        card_id: cardId,
        status: 'APPROVED',
        server: st.card.server,
        tool: st.card.tool,
        args_sha256: st.card.args_sha256,
        statement_sha256: ch.statement_sha256,
        challenge_nonce_sha256: nonceSha,
        approver_principal: vr.approver_principal,
        approver_key_fingerprint: vr.approver_key_fingerprint,
        key_type: vr.key_type,
        channel: 'remote-web',
        verified_at: verifiedAt,
      };
      try {
        writePrivateFile(join(P.cards, cardId + '.remote-approved.json'), JSON.stringify(approvalRecord, null, 2) + '\n', true);
        writePrivateFile(join(P.cards, cardId + '.remote.sig'), signature.trim() + '\n', true);
      } catch (e) {
        if (e && e.code === 'EEXIST') {
          return sendJson(res, 409, { ok: false, code: 'CARD_ALREADY_APPROVED' }, effectiveHttps);
        }
        throw e;
      }

      appendGateHmacJournal(P, {
        event: 'remote_approval_verified',
        card_id: cardId,
        server: st.card.server,
        tool: st.card.tool,
        args_sha256: st.card.args_sha256,
        statement_sha256: ch.statement_sha256,
        challenge_nonce_sha256: nonceSha,
        approver_principal: vr.approver_principal,
        approver_key_fingerprint: vr.approver_key_fingerprint,
        channel: 'remote-web',
        verified_at: verifiedAt,
        outcome: 'APPROVED',
      });

      return sendJson(res, 200, { ok: true, ...approvalRecord }, effectiveHttps);
    }

    // POST /v1/approvals/:id/deny
    const denyMatch = path.match(/^\/v1\/approvals\/([0-9a-f]{32})\/deny$/);
    if (req.method === 'POST' && denyMatch) {
      const cardId = denyMatch[1];
      const ct = String(req.headers['content-type'] ?? '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        return sendJson(res, 415, { ok: false, code: 'UNSUPPORTED_MEDIA_TYPE' }, effectiveHttps);
      }
      let rawBody;
      try {
        rawBody = await readRawBody(req, maxBodyBytes);
      } catch (e) {
        return sendJson(res, e.status ?? 400, { ok: false, code: e.code ?? 'BODY_ERROR' }, effectiveHttps);
      }
      const rawText = rawBody.toString('utf8');
      let body = {};
      if (rawText.trim().length > 0) {
        try {
          body = JSON.parse(rawText);
        } catch {
          return sendJson(res, 400, { ok: false, code: 'BAD_JSON' }, effectiveHttps);
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return sendJson(res, 400, { ok: false, code: 'BAD_JSON' }, effectiveHttps);
        }
        if (hasPrototypePollution(rawText, body)) {
          return sendJson(res, 400, { ok: false, code: 'PROTOTYPE_POLLUTION' }, effectiveHttps);
        }
      }

      const st = inspectCard(cardId, nowMs);
      if (st.state === 'not_found') return sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND' }, effectiveHttps);
      if (st.state === 'denied') {
        return sendJson(res, 409, { ok: false, code: 'OWNER_DENIED', status: 'OWNER_DENIED', do_not_retry: true }, effectiveHttps);
      }
      if (st.state === 'approved' || st.state === 'used') {
        return sendJson(res, 409, { ok: false, code: st.code }, effectiveHttps);
      }
      if (st.state === 'expired') return sendJson(res, 410, { ok: false, code: 'CARD_EXPIRED' }, effectiveHttps);

      const rec = persistOwnerDeny({
        card: st.card,
        channel: 'remote-web',
        actor: typeof body.actor === 'string' ? body.actor.slice(0, 64) : 'remote-web-operator',
        reason: typeof body.reason === 'string' ? body.reason : 'denied via remote approval server',
        nowMs,
      });

      return sendJson(res, 200, {
        ok: true,
        status: 'OWNER_DENIED',
        do_not_retry: true,
        card_id: cardId,
        at: rec.at,
      }, effectiveHttps);
    }

    return sendJson(res, 404, { ok: false, code: 'NOT_FOUND' }, effectiveHttps);
  }

  return {
    async start() {
      if (useTls) {
        const tlsOpts = {
          cert: Buffer.isBuffer(tlsCert) ? tlsCert : readFileSync(tlsCert),
          key: Buffer.isBuffer(tlsKey) ? tlsKey : readFileSync(tlsKey),
          minVersion: 'TLSv1.2',
          ...(useMtls ? {
            ca: Buffer.isBuffer(tlsCa) ? tlsCa : readFileSync(tlsCa),
            requestCert: true,
            rejectUnauthorized: true,
          } : {}),
        };
        server = https.createServer(tlsOpts, handleRequest);
      } else {
        server = http.createServer(handleRequest);
      }

      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          resolve();
        });
      });

      const addr = server.address();
      boundHost = addr.address;
      boundPort = addr.port;
      buildAllowlists(host, boundPort);

      const scheme = useTls ? 'https' : 'http';
      return {
        url: scheme + '://' + host + ':' + boundPort,
        host,
        address: boundHost,
        port: boundPort,
        tls: useTls,
        mtls: useMtls,
        token: bearerToken,
        csrfToken: expectedCsrf,
      };
    },
    async stop() {
      if (!server) return;
      const s = server;
      server = null;
      await new Promise((resolve) => s.close(() => resolve()));
    },
    get token() { return bearerToken; },
    get csrfToken() { return expectedCsrf; },
  };
}
