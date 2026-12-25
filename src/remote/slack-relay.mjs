// Offline-verifiable production-grade Slack relay for ORIMUSU Broker Remote Approval (Phase 6A).
// Security invariant: Slack is an UNTRUSTED RELAY, never a trusted signer.
//   - "approve" clicks NEVER transition a card to APPROVED; they return Exact Statement signing instructions.
//   - "deny" clicks (privilege-reducing) require valid X-Slack-Signature (v0=HMAC-SHA256 + timingSafeEqual),
//     timestamp within +/-300s, and replay deduplication before transitioning to persistent OWNER_DENIED.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { sha256 } from '../canon.mjs';
import { summarizeArgsSafe } from '../mcp/gate-hmac-journal.mjs';
import { NS_REMOTE_APPROVE } from './multi-approver.mjs';

export const DEFAULT_SLACK_MAX_SKEW_SEC = 300;
const SIG_HEX_RE = /^v0=([0-9a-f]{64})$/i;
const POISON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EXTRA_SECRET_RE = /(?:https?:\/\/hooks\.slack\.com\/services\/\S+|https?:\/\/discord(?:app)?\.com\/api\/webhooks\/\S+|ghp_[A-Za-z0-9_]+|gho_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|xox[baprs]-[A-Za-z0-9-]+|sk_(?:live|test)_[A-Za-z0-9]+|rk_(?:live|test)_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]+)/gi;

function scrubText(str, secrets = []) {
  let out = String(str ?? '');
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 4 && out.includes(s)) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  out = out.replace(EXTRA_SECRET_RE, '[REDACTED]');
  return out;
}

/** Strip query/hash/userinfo from a remote URL so no token or credential ever enters a Slack message. */
function sanitizeRemoteUrl(urlStr) {
  if (typeof urlStr !== 'string' || !urlStr) return null;
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    u.username = '';
    u.password = '';
    u.search = '';
    u.hash = '';
    return u.toString();
  } catch {
    return null;
  }
}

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

/**
 * Build a secret-free Slack Block Kit notification payload for a pending approval card.
 * Never includes raw credentials, bearer tokens, or webhook URLs.
 */
export function buildSlackApprovalPayload({
  card,
  statementSha256,
  remoteUrl = null,
  riskLevel = 'APPROVE',
  namespace = NS_REMOTE_APPROVE,
  secrets = [],
}) {
  if (!card || typeof card !== 'object' || typeof card.card_id !== 'string') {
    throw Object.assign(Error('SLACK_CARD_BAD'), { code: 'SLACK_CARD_BAD' });
  }
  let safeArgs = {};
  if (typeof card.preview === 'string') {
    try {
      safeArgs = summarizeArgsSafe(JSON.parse(card.preview), secrets);
    } catch {
      safeArgs = { summary: scrubText(card.preview.slice(0, 120), secrets) };
    }
  }
  const summaryJson = scrubText(JSON.stringify(safeArgs), secrets).slice(0, 400);
  const safeUrl = sanitizeRemoteUrl(remoteUrl);
  const opLabel = scrubText((card.server ?? 'broker') + '/' + (card.tool ?? 'action'), secrets);
  const stmtDigest = String(statementSha256 ?? card.args_sha256 ?? '');

  const signHint = 'ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n ' + namespace + ' statement-' + card.card_id + '.txt';
  const guidanceLines = [
    '*Cryptographic approval required:* Slack cannot approve directly.',
    'Sign the Exact Statement with your SSH key and submit the signature via the Remote Approval endpoint or CLI:',
    '`' + signHint + '`',
  ];
  if (safeUrl) {
    guidanceLines.push('Remote Approval URL: ' + safeUrl);
  }

  return {
    text: 'ORIMUSU Broker approval required for ' + opLabel + ' (card ' + card.card_id + ')',
    blocks: [
      {
        type: 'header',
        text: { type: 'plain_text', text: 'ORIMUSU Broker: Approval Required', emoji: false },
      },
      {
        type: 'section',
        fields: [
          { type: 'mrkdwn', text: '*Card ID:*\n`' + card.card_id + '`' },
          { type: 'mrkdwn', text: '*Operation:*\n`' + opLabel + '`' },
          { type: 'mrkdwn', text: '*Risk Level:*\n`' + scrubText(riskLevel, secrets) + '`' },
          { type: 'mrkdwn', text: '*Expires At:*\n`' + scrubText(card.expires_at ?? 'unknown', secrets) + '`' },
        ],
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: '*Statement SHA-256:*\n`' + stmtDigest + '`\n*Sanitized Arguments:*\n```' + summaryJson + '```',
        },
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: guidanceLines.join('\n'),
        },
      },
      {
        type: 'actions',
        elements: [
          {
            type: 'button',
            action_id: 'broker_approve_guide',
            text: { type: 'plain_text', text: 'Get SSH Signing Instructions', emoji: false },
            value: JSON.stringify({ action: 'approve', card_id: card.card_id }),
          },
          {
            type: 'button',
            action_id: 'broker_deny',
            style: 'danger',
            text: { type: 'plain_text', text: 'Deny (Persistent OWNER_DENIED)', emoji: false },
            value: JSON.stringify({ action: 'deny', card_id: card.card_id }),
          },
        ],
      },
    ],
  };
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
