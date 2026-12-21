// IMMUNE Guard Common Spec v2 — Representative Archetype 2 (State Change): ghstate.issue_update
// Demonstrates Pillar 2 Broker Recheck (pre-PATCH live GET ETag verification; real GitHub REST PATCH rejects If-Match with HTTP 400),
// Pillar 3 E3 attempt-keyed verification, and Pillar 4 hybrid preview binding.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { isAbsolute, normalize } from 'node:path';

const ISSUE_REF_RE = /^([A-Za-z0-9_.-]{1,64}\/[A-Za-z0-9_.-]{1,64})\/issues\/([1-9][0-9]{0,7})$/;
const STATE_SET = new Set(['open', 'closed']);
const ETAG_RE = /^"?[A-Za-z0-9_.-]{1,64}"?$/;
const CTRL_RE = /[\u0000-\u001f\u007f-\u009f]/;
const ATTEMPT_RE = /^[0-9a-f]{16,64}$/;
const sha = (s) => createHash('sha256').update(s).digest('hex');

export const meta = Object.freeze({
  op_kind: 'ghstate.issue_update',
  tool: 'ghstate_issue_update',
  exit: 'EXIT-SEND-PARTNER',
  control: Object.freeze(['issue_ref']),
  target_kind: 'ghstate_issue',
  target_ns: Object.freeze(['ghstate:']),
  risk_class: 'state_change',
  reversible: true,
  widens_authority: false,
  precondition_mode: 'broker_recheck',
  args: Object.freeze(['issue_ref', 'state', 'title', 'expected_etag']),
  target_from: Object.freeze({ arg: 'issue_ref', prefix: 'ghstate:' }),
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
    return { ok: true, status: res.status, json, etag: res.headers.get('etag') };
  } catch {
    return { ok: false, code: 'TRANSPORT_ERROR' };
  } finally {
    clearTimeout(timer);
  }
}

export function resolveTarget(req) {
  const a = req && req.args && typeof req.args === 'object' ? req.args : null;
  if (!a) return { ok: false, code: 'ARGS_BAD' };
  if (typeof a.issue_ref !== 'string') return { ok: false, code: 'ISSUE_REF_BAD' };
  const m = a.issue_ref.match(ISSUE_REF_RE);
  if (!m) return { ok: false, code: 'ISSUE_REF_BAD' };
  const repo = m[1];
  const issue_number = Number(m[2]);
  if (typeof a.state !== 'string' || !STATE_SET.has(a.state)) return { ok: false, code: 'STATE_BAD' };
  if (typeof a.title !== 'string' || a.title.length < 1 || a.title.length > 200 || CTRL_RE.test(a.title)) {
    return { ok: false, code: 'TITLE_BAD' };
  }
  if (typeof a.expected_etag !== 'string' || !ETAG_RE.test(a.expected_etag)) {
    return { ok: false, code: 'ETAG_BAD' };
  }

  const target_id = 'ghstate:' + a.issue_ref;
  const content = JSON.stringify({
    issue_ref: a.issue_ref,
    state: a.state,
    title: a.title,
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
        issue_ref: a.issue_ref,
        repo,
        issue_number,
        state: a.state,
        title: a.title,
        expected_etag: a.expected_etag,
        body_digest,
      },
      precondition: {
        enforced_by: 'broker_recheck',
        kind: 'etag',
        expected: a.expected_etag,
      },
      preview_note: 'Update issue ' + a.issue_ref + ' to state=' + a.state,
      facts: {
        issue_number,
        state: a.state,
      },
      args: {
        issue_ref: a.issue_ref,
        state: a.state,
        title: a.title,
        expected_etag: a.expected_etag,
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
    repo: b.repo,
    issue_number: b.issue_number,
    state: b.state,
    title: b.title,
    body_digest: b.body_digest,
  };

  // Pillar 2 broker_recheck (L-1): real GitHub REST PATCH /repos/{owner}/{repo}/issues/{n}
  // rejects If-Match with HTTP 400 ("Conditional request headers are not allowed in unsafe
  // requests unless supported by the endpoint"). Therefore the Broker performs a live GET
  // immediately before PATCH and refuses fail-closed (NOT_SENT) if the ETag drifted.
  // Limitation: GET -> PATCH is non-atomic (unlike true server-atomic remote_cas such as S3 VersionId).
  const pre = await apiRequest(cfg, 'GET', '/v1/repos/' + b.repo + '/issues/' + b.issue_number);
  if (!pre.ok) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: pre.code || 'PRECONDITION_CHECK_FAILED' };
  }
  if (pre.status === 404 || pre.status === 401 || pre.status === 403) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'HTTP_' + pre.status };
  }
  if (pre.status !== 200) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'PRECONDITION_CHECK_HTTP_' + pre.status };
  }
  const liveEtag = pre.etag || (pre.json && typeof pre.json.etag === 'string' ? pre.json.etag : null);
  if (liveEtag !== b.expected_etag) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'PRECONDITION_FAILED' };
  }

  const r = await apiRequest(
    cfg,
    'PATCH',
    '/v1/repos/' + b.repo + '/issues/' + b.issue_number,
    {
      headers: {
        'x-idempotency-key': attemptId,
      },
      body: {
        state: b.state,
        title: b.title,
        body_digest: b.body_digest,
      },
    },
  );

  if (!r.ok) {
    return { outcome: 'UNKNOWN', record_ref: attemptId, claims, code: r.code || 'TRANSPORT_ERROR' };
  }
  if (r.status === 200 && r.json && r.json.committed === true && r.json.attempt && r.json.attempt.attempt_id === attemptId) {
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

  const r = await apiRequest(cfg, 'GET', '/v1/attempts/' + attemptId);
  if (!r.ok) {
    return { reachable: false, found: false, observed: {} };
  }
  if (r.status === 200 && r.json && r.json.found === true && r.json.attempt && typeof r.json.attempt === 'object') {
    const a = r.json.attempt;
    return {
      reachable: true,
      found: true,
      evidence_tier: 'E3',
      attempt_id_matched: a.attempt_id === attemptId,
      observed: {
        attempt_id: a.attempt_id,
        repo: a.repo,
        issue_number: a.issue_number,
        state: a.state,
        title: a.title,
        body_digest: a.body_digest,
      },
    };
  }
  if (r.status === 404 && r.json && r.json.found === false && r.json.lookup_complete === true) {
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
