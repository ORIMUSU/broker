// Inbound Slack interactive webhook verification for ORIMUSU Broker Remote Approval. Nothing here sends to Slack.
// Security invariant: Slack is an UNTRUSTED RELAY, never a trusted signer.
//   - "approve" clicks NEVER transition a card to APPROVED; they return Exact Statement signing instructions.
//   - "deny" clicks (privilege-reducing) require valid X-Slack-Signature (v0=HMAC-SHA256 + timingSafeEqual),
//     timestamp within +/-300s, and replay deduplication before transitioning to persistent OWNER_DENIED.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { sha256 } from '../canon.mjs';

export const DEFAULT_SLACK_MAX_SKEW_SEC = 300;
const SIG_HEX_RE = /^v0=([0-9a-f]{64})$/i;
const POISON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Deeply scan JSON text/object for prototype pollution keys. */
export function hasPrototypePollution(rawJsonText, parsed) {
  if (typeof rawJsonText === 'string' && /"(?:__proto__|constructor|prototype)"\s*:/.test(rawJsonText)) {
    return true;
  }
  const seen = new Set();
  function walk(val) {
    if (!val || typeof val !== 'object') return false;
    if (seen.has(val)) return false;
    seen.add(val);
    if (Array.isArray(val)) {
      for (const item of val) if (walk(item)) return true;
      return false;
    }
    for (const k of Object.getOwnPropertyNames(val)) {
      if (POISON_KEYS.has(k)) return true;
      if (walk(val[k])) return true;
    }
    return false;
  }
  return walk(parsed);
}

/** Bounded in-memory replay cache for Slack interactive webhook deliveries. */
export function createSlackReplayCache({ maxEntries = 2048, ttlMs = 600_000 } = {}) {
  const seen = new Map();
  return {
    checkAndRecord(key, nowMs = Date.now()) {
      for (const [k, exp] of seen) {
        if (exp <= nowMs) seen.delete(k);
      }
      if (seen.has(key)) return false;
      if (seen.size >= maxEntries) {
        const oldest = seen.keys().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      seen.set(key, nowMs + ttlMs);
      return true;
    },
    size() {
      return seen.size;
    },
  };
}

/** Compute a valid X-Slack-Signature (v0=HMAC-SHA256) for a given signing secret, timestamp, and raw body. */
export function signSlackRequest(signingSecret, timestampSec, rawBody) {
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const base = 'v0:' + String(timestampSec) + ':' + bodyStr;
  return 'v0=' + createHmac('sha256', signingSecret).update(base, 'utf8').digest('hex');
}

function getHeader(headers, name) {
  if (!headers || typeof headers !== 'object') return null;
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return Array.isArray(v) ? v[0] : v;
  }
  return null;
}

/**
 * Verify an incoming Slack Interactive Webhook request.
 * Enforces:
 *   1. X-Slack-Request-Timestamp within +/-maxSkewSec (default 300s) -> 401
 *   2. X-Slack-Signature v0=HMAC-SHA256 verified with timingSafeEqual over raw bytes -> 401
 *   3. Replay cache deduplication over signature + timestamp + trigger_id + action_ts -> 409
 *   4. Prototype-pollution-free payload parsing -> 400
 */
export function verifySlackWebhook({
  signingSecret,
  headers,
  rawBody,
  contentType = '',
  nowMs = Date.now(),
  replayCache = null,
  maxSkewSec = DEFAULT_SLACK_MAX_SKEW_SEC,
}) {
  if (typeof signingSecret !== 'string' || signingSecret.length < 8) {
    return { ok: false, code: 'SLACK_NOT_CONFIGURED', status: 503 };
  }
  const tsHeader = getHeader(headers, 'x-slack-request-timestamp');
  const sigHeader = getHeader(headers, 'x-slack-signature');
  if (typeof tsHeader !== 'string' || !/^\d{1,12}$/.test(tsHeader.trim())) {
    return { ok: false, code: 'SLACK_TIMESTAMP_BAD', status: 401 };
  }
  if (typeof sigHeader !== 'string' || !SIG_HEX_RE.test(sigHeader.trim())) {
    return { ok: false, code: 'SLACK_SIGNATURE_INVALID', status: 401 };
  }

  const tsSec = Number(tsHeader.trim());
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isSafeInteger(tsSec) || Math.abs(nowSec - tsSec) > maxSkewSec) {
    return { ok: false, code: 'SLACK_TIMESTAMP_EXPIRED', status: 401 };
  }

  const rawBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody ?? ''), 'utf8');
  const expectedSig = signSlackRequest(signingSecret, tsHeader.trim(), rawBuf);
  const actualBuf = Buffer.from(sigHeader.trim().toLowerCase(), 'utf8');
  const expectedBuf = Buffer.from(expectedSig.toLowerCase(), 'utf8');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { ok: false, code: 'SLACK_SIGNATURE_INVALID', status: 401 };
  }

  // Parse payload
  const ct = String(contentType || getHeader(headers, 'content-type') || '').toLowerCase();
  let payloadText;
  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(rawBuf.toString('utf8'));
    payloadText = params.get('payload');
    if (typeof payloadText !== 'string' || !payloadText.length) {
      return { ok: false, code: 'SLACK_PAYLOAD_BAD', status: 400 };
    }
  } else if (ct.includes('application/json')) {
    payloadText = rawBuf.toString('utf8');
  } else {
    return { ok: false, code: 'UNSUPPORTED_MEDIA_TYPE', status: 415 };
  }

  let payload;
  try {
    payload = JSON.parse(payloadText);
  } catch {
    return { ok: false, code: 'SLACK_PAYLOAD_BAD', status: 400 };
  }
  if (!payload || typeof payload !== 'object' || hasPrototypePollution(payloadText, payload)) {
    return { ok: false, code: 'SLACK_PAYLOAD_BAD', status: 400 };
  }

  const actions = Array.isArray(payload.actions) ? payload.actions : [];
  if (actions.length === 0 || !actions[0] || typeof actions[0] !== 'object') {
    return { ok: false, code: 'SLACK_ACTION_MISSING', status: 400 };
  }
  const act = actions[0];
  let actionValue = {};
  if (typeof act.value === 'string') {
    try {
      actionValue = JSON.parse(act.value);
    } catch {
      return { ok: false, code: 'SLACK_ACTION_BAD', status: 400 };
    }
    if (!actionValue || typeof actionValue !== 'object' || hasPrototypePollution(act.value, actionValue)) {
      return { ok: false, code: 'SLACK_ACTION_BAD', status: 400 };
    }
  }

  const actionType = actionValue.action === 'deny' || act.action_id === 'broker_deny'
    ? 'deny'
    : (actionValue.action === 'approve' || act.action_id === 'broker_approve_guide' ? 'approve' : null);
  const cardId = typeof actionValue.card_id === 'string' && /^[0-9a-f]{32}$/.test(actionValue.card_id)
    ? actionValue.card_id
    : null;

  if (!actionType || !cardId) {
    return { ok: false, code: 'SLACK_ACTION_BAD', status: 400 };
  }

  const triggerId = typeof payload.trigger_id === 'string' ? payload.trigger_id : '';
  const actionTs = typeof act.action_ts === 'string' ? act.action_ts : '';
  const replayKey = sha256(sigHeader.trim().toLowerCase() + ':' + tsHeader.trim() + ':' + triggerId + ':' + actionTs);
  if (replayCache && !replayCache.checkAndRecord(replayKey, nowMs)) {
    return { ok: false, code: 'SLACK_REPLAY_DETECTED', status: 409 };
  }

  const user = {
    id: typeof payload.user?.id === 'string' ? payload.user.id.slice(0, 64) : 'unknown',
    username: typeof payload.user?.username === 'string' ? payload.user.username.slice(0, 64) : 'unknown',
  };

  return {
    ok: true,
    action_type: actionType,
    card_id: cardId,
    user,
    trigger_id: triggerId,
    action_ts: actionTs,
    payload,
  };
}
