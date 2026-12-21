// IMMUNE Guard Common Spec v2 — Representative Archetype 3 (Delete): objstore.delete
// Demonstrates Pillar 2 Remote CAS (expected_state_sha), Pillar 3 absence proof asymmetry
// (versioned tombstones achieve E3; non-versioned stores cap at E2 and never auto-resolve),
// Pillar 4 destructive preview binding, and D2 default ban on grants for delete operations.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { isAbsolute, normalize } from 'node:path';

const OBJ_REF_RE = /^[a-z0-9][a-z0-9.-]{1,62}\/[A-Za-z0-9._\/-]{1,180}$/;
const SHA64_RE = /^[0-9a-f]{64}$/;
const CTRL_RE = /[\u0000-\u001f\u007f-\u009f]/;
const ATTEMPT_RE = /^[0-9a-f]{16,64}$/;
const sha = (s) => createHash('sha256').update(s).digest('hex');

export const meta = Object.freeze({
  op_kind: 'objstore.delete',
  tool: 'objstore_delete',
  exit: 'EXIT-SEND-PARTNER',
  control: Object.freeze(['object_ref']),
  destructive: true,
  target_kind: 'objstore_object',
  target_ns: Object.freeze(['objstore:']),
  risk_class: 'delete',
  reversible: false,
  widens_authority: false,
  precondition_mode: 'remote_cas',
  args: Object.freeze(['object_ref', 'expected_state_sha']),
  target_from: Object.freeze({ arg: 'object_ref', prefix: 'objstore:' }),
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

async function apiRequest(cfg, method, path, { headers = {} } = {}) {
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
        ...headers,
      },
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
    typeof a.object_ref !== 'string' ||
    !OBJ_REF_RE.test(a.object_ref) ||
    a.object_ref.includes('..') ||
    a.object_ref.endsWith('/')
  ) {
    return { ok: false, code: 'OBJECT_REF_BAD' };
  }
  if (typeof a.expected_state_sha !== 'string' || !SHA64_RE.test(a.expected_state_sha)) {
    return { ok: false, code: 'STATE_SHA_BAD' };
  }

  const target_id = 'objstore:' + a.object_ref;
  const content = JSON.stringify({
    action: 'delete',
    object_ref: a.object_ref,
    expected_state_sha: a.expected_state_sha,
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
        object_ref: a.object_ref,
        expected_state_sha: a.expected_state_sha,
        object_count: 1,
        body_digest,
      },
      precondition: {
        enforced_by: 'remote_cas',
        kind: 'expected_state_sha',
        expected: a.expected_state_sha,
      },
      preview_note: 'Permanent delete of ' + a.object_ref + ' (sha=' + a.expected_state_sha.slice(0, 12) + ')',
      facts: {
        object_ref: a.object_ref,
        object_count: 1,
      },
      args: {
        object_ref: a.object_ref,
        expected_state_sha: a.expected_state_sha,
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
    object_ref: b.object_ref,
    deleted_state_sha: b.expected_state_sha,
  };

  const r = await apiRequest(
    cfg,
    'DELETE',
    '/v1/objects/' + encodeURIComponent(b.object_ref),
    {
      headers: {
        'if-match': b.expected_state_sha,
        'x-idempotency-key': attemptId,
      },
    },
  );

  if (!r.ok) {
    return { outcome: 'UNKNOWN', record_ref: attemptId, claims, code: r.code || 'TRANSPORT_ERROR' };
  }
  if (r.status === 200 && r.json && r.json.deleted === true) {
    return { outcome: 'DELIVERED', record_ref: attemptId, claims, code: 'OK' };
  }
  if (r.status === 412) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'PRECONDITION_FAILED' };
  }
  if (r.status === 409) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'IDEMPOTENCY_CONFLICT' };
  }
  if (r.status === 400 || r.status === 401 || r.status === 404 || r.status === 428) {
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

  const r = await apiRequest(cfg, 'GET', '/v1/tombstones/' + attemptId);
  if (!r.ok) {
    return { reachable: false, found: false, observed: {} };
  }
  // Non-versioned store: absence alone cannot prove who deleted or whether the object existed.
  // Cap evidence at E2 and never mark tombstone_verified.
  if (r.status === 200 && r.json && r.json.versioned === false) {
    return {
      reachable: true,
      found: false,
      lookup_complete: false,
      evidence_tier: 'E2',
      attempt_id_matched: false,
      observed: {},
    };
  }
  if (r.status === 200 && r.json && r.json.versioned === true && r.json.found === true && r.json.tombstone) {
    const t = r.json.tombstone;
    return {
      reachable: true,
      found: true,
      evidence_tier: 'E3',
      attempt_id_matched: t.attempt_id === attemptId,
      tombstone_verified: true,
      observed: {
        attempt_id: t.attempt_id,
        object_ref: t.object_ref,
        deleted_state_sha: t.deleted_state_sha,
      },
    };
  }
  // Absence of a delete tombstone in a delete operation does NOT auto-resolve to not_executed
  // unless the store explicitly proves non-execution; leave tombstone_verified unset.
  if (r.status === 404 && r.json && r.json.versioned === true && r.json.found === false && r.json.lookup_complete === true) {
    return {
      reachable: true,
      found: false,
      lookup_complete: true,
      evidence_tier: 'E3',
      attempt_id_matched: true,
      observed: {},
    };
  }
  return { reachable: false, found: false, observed: {} };
}
