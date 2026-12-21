// IMMUNE Guard Common Spec v2 — Representative Archetype 4 (Send): webhook.send
// Demonstrates Pillar 3 weak-evidence boundary (E2 delivery-history API vs E1 one-way opt-in),
// Pillar 4 target/body preview binding, and Pillar 1 count-based Grant v2 budget accounting.
// Note: This sample marks reversible=true (e.g. staging/retractable event sink) to demonstrate
// count-based Grant v2 budgets. Irreversible third-party sends MUST set reversible=false in
// actuators.json, which disables grants under the default policy.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { isAbsolute, normalize } from 'node:path';

const CHANNEL_RE = /^[A-Za-z0-9._\/-]{1,120}$/;
const CTRL_RE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/;
const ATTEMPT_RE = /^[0-9a-f]{16,64}$/;
const sha = (s) => createHash('sha256').update(s).digest('hex');

export const meta = Object.freeze({
  op_kind: 'webhook.send',
  tool: 'webhook_send',
  exit: 'EXIT-SEND-PARTNER',
  control: Object.freeze(['channel']),
  target_kind: 'webhook_channel',
  target_ns: Object.freeze(['webhook:']),
  risk_class: 'send',
  reversible: true,
  widens_authority: false,
  precondition_mode: 'none',
  args: Object.freeze(['channel', 'message', 'message_count']),
  target_from: Object.freeze({ arg: 'channel', prefix: 'webhook:' }),
  reconcile: Object.freeze({ lookup: 'attempt_key' }),
  exec_timeout_ms: 15000,
});

export function sanitizeSecret(text, secret) {
  let out = String(text ?? '');
  if (secret && typeof secret === 'string' && secret.length >= 8) {
    out = out.split(secret).join('[REDACTED_TOKEN]');
  }
  out = out.replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
  return out;
}

function loadToken(cfg) {
  if (!cfg || typeof cfg !== 'object') return { ok: false, code: 'ACTUATOR_CONFIG_MISSING' };
  const p = cfg.token_file;
  if (typeof p !== 'string' || !p || !isAbsolute(p) || normalize(p) !== p || p.split('/').includes('..')) {
    return { ok: false, code: 'ACTUATOR_CONFIG_BAD' };
  }
  let st;
  try { st = lstatSync(p); } catch { return { ok: false, code: 'ACTUATOR_KEY_MISSING' }; }
  if (st.isSymbolicLink() || !st.isFile() || (st.mode & 0o077)) {
    return { ok: false, code: 'ACTUATOR_KEY_BAD_PERMS' };
  }
  const token = readFileSync(p, 'utf8').trim();
  if (!token || token.length < 8 || token.length > 256 || CTRL_RE.test(token)) {
    return { ok: false, code: 'ACTUATOR_KEY_BAD' };
  }
  return { ok: true, token };
}

function validateBaseUrl(cfg) {
  if (!cfg || typeof cfg.api_base !== 'string') return null;
  let u;
  try { u = new URL(cfg.api_base); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  return u.origin;
}

async function apiRequest(cfg, method, path, { headers = {}, body = undefined } = {}) {
  const origin = validateBaseUrl(cfg);
  if (!origin) return { ok: false, code: 'ACTUATOR_CONFIG_BAD' };
  const tk = loadToken(cfg);
  if (!tk.ok) return tk;
  const timeoutMs = Number.isInteger(cfg.http_timeout_ms) && cfg.http_timeout_ms >= 500 && cfg.http_timeout_ms <= 30000
    ? cfg.http_timeout_ms
    : 5000;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(origin + path, {
      method,
      headers: {
        authorization: 'Bearer ' + tk.token,
        ...(body !== undefined ? { 'content-type': 'application/json; charset=utf-8' } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: 'error',
      signal: ac.signal,
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: true, status: res.status, json };
  } catch {
    return { ok: false, code: 'TRANSPORT_ERROR' };
  } finally {
    clearTimeout(timer);
  }
}

export function resolveTarget(req) {
  const a = req && req.args && typeof req.args === 'object' ? req.args : null;
  if (!a) return { ok: false, code: 'ARGS_BAD' };
  if (
    typeof a.channel !== 'string' ||
    !CHANNEL_RE.test(a.channel) ||
    a.channel.includes('..') ||
    a.channel.startsWith('/') ||
    a.channel.endsWith('/')
  ) {
    return { ok: false, code: 'CHANNEL_BAD' };
  }
  if (typeof a.message !== 'string' || a.message.length < 1 || a.message.length > 4000 || CTRL_RE.test(a.message)) {
    return { ok: false, code: 'MESSAGE_BAD' };
  }
  if (!Number.isSafeInteger(a.message_count) || a.message_count < 1 || a.message_count > 100) {
    return { ok: false, code: 'MESSAGE_COUNT_BAD' };
  }

  const target_id = 'webhook:' + a.channel;
  const content = JSON.stringify({
    channel: a.channel,
    message: a.message,
    message_count: a.message_count,
  });
  const body_digest = sha(content);

  return {
    ok: true,
    plan: {
      target_kind: meta.target_kind,
      target_id,
      body: { content, content_type: 'application/json' },
      body_digest,
      bind: {
        channel: a.channel,
        message: a.message,
        message_count: a.message_count,
        body_digest,
      },
      preview_note: 'Send ' + a.message_count + ' webhook message(s) to ' + a.channel,
      facts: {
        channel: a.channel,
        message_count: a.message_count,
      },
      args: {
        channel: a.channel,
        message: a.message,
        message_count: a.message_count,
      },
    },
  };
}

export async function execute(plan, key, ctx) {
  const cfg = ctx && ctx.config ? ctx.config : null;
  const b = plan && plan.bind ? plan.bind : null;
  const attemptId = typeof key === 'string' && ATTEMPT_RE.test(key) ? key : null;
  if (!cfg || !b || !attemptId) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'EXECUTE_BAD_INPUT' };
  }

  const claims = {
    attempt_id: attemptId,
    channel: b.channel,
    message_count: b.message_count,
    body_digest: b.body_digest,
  };

  const r = await apiRequest(
    cfg,
    'POST',
    '/v1/webhooks/' + encodeURIComponent(b.channel),
    {
      headers: {
        'x-idempotency-key': attemptId,
      },
      body: {
        message: b.message,
        message_count: b.message_count,
        body_digest: b.body_digest,
      },
    },
  );

  if (!r.ok) {
    return { outcome: 'UNKNOWN', record_ref: attemptId, claims, code: r.code || 'TRANSPORT_ERROR' };
  }
  if ((r.status === 200 || r.status === 202) && r.json && r.json.accepted === true) {
    return { outcome: 'DELIVERED', record_ref: attemptId, claims, code: 'OK' };
  }
  if (r.status === 409) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'IDEMPOTENCY_CONFLICT' };
  }
  if (r.status === 400 || r.status === 401 || r.status === 404) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'HTTP_' + r.status };
  }
  return { outcome: 'UNKNOWN', record_ref: attemptId, claims, code: 'HTTP_' + r.status };
}

export async function verify(receipt, ctx) {
  const cfg = ctx && ctx.config ? ctx.config : null;
  const attemptId = (receipt && typeof receipt.attempt_id === 'string' && ATTEMPT_RE.test(receipt.attempt_id))
    ? receipt.attempt_id
    : (receipt && typeof receipt.lookup_k === 'string' && ATTEMPT_RE.test(receipt.lookup_k))
      ? receipt.lookup_k
      : (receipt && typeof receipt.record_ref === 'string' && ATTEMPT_RE.test(receipt.record_ref))
        ? receipt.record_ref
        : null;

  if (!cfg || !attemptId) {
    return { reachable: false, found: false, observed: {} };
  }

  const r = await apiRequest(cfg, 'GET', '/v1/deliveries/' + attemptId);
  if (!r.ok) {
    return { reachable: false, found: false, observed: {} };
  }
  // One-way webhook receiver (no delivery-history API): report E1 / not verifiable via history
  if (r.status === 501) {
    return {
      reachable: true,
      found: false,
      lookup_complete: false,
      evidence_tier: 'E1',
      attempt_id_matched: false,
      observed: {},
    };
  }
  if (r.status === 200 && r.json && r.json.found === true && r.json.delivery && typeof r.json.delivery === 'object') {
    const d = r.json.delivery;
    return {
      reachable: true,
      found: true,
      evidence_tier: 'E2',
      attempt_id_matched: d.attempt_id === attemptId,
      observed: {
        attempt_id: d.attempt_id,
        channel: d.channel,
        message_count: d.message_count,
        body_digest: d.body_digest,
      },
    };
  }
  if (r.status === 404 && r.json && r.json.found === false && r.json.lookup_complete === true) {
    return {
      reachable: true,
      found: false,
      lookup_complete: true,
      evidence_tier: 'E2',
      attempt_id_matched: true,
      observed: {},
    };
  }
  return { reachable: false, found: false, observed: {} };
}
