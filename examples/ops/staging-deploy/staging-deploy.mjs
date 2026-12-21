// IMMUNE Guard Common Spec v2 External Actuator: deploy.staging_release
// Async / long-running staging deployment with independent environment & artifact SHA read-back verification.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const ENV_RE = /^[a-z][a-z0-9._-]{0,31}$/;
const SHA_RE = /^(?:[0-9a-f]{40,64}|sha256:[0-9a-f]{64})$/;
const NOTE_MAX = 200;

export const meta = Object.freeze({
  op_kind: 'deploy.staging_release',
  tool: 'deploy_staging_release',
  args: Object.freeze(['env', 'artifact_sha', 'expected_current_sha', 'note']),
  target_kind: 'deploy_env',
  target_ns: Object.freeze(['deploy:']),
  target_from: Object.freeze({ arg: 'env', prefix: 'deploy:' }),
  reversible: true,
  widens_authority: false,
  risk_class: 'state_change',
  execution_mode: 'async',
  precondition_mode: 'broker_recheck',
  reconcile: Object.freeze({ lookup: 'attempt_key' }),
  exit: 'EXIT-SEND-PARTNER',
  control: Object.freeze(['APPROVAL']),
});

function loadConfig(ctx) {
  const c = (ctx && ctx.config) || {};
  const rawBase = (typeof c.api_base === 'string' && c.api_base.trim())
    ? c.api_base.trim()
    : (typeof process.env.GUARD_STAGING_DEPLOY_URL === 'string' ? process.env.GUARD_STAGING_DEPLOY_URL.trim() : '');
  const apiBase = /^https?:\/\//.test(rawBase) ? rawBase.replace(/\/+$/, '') : null;
  if (!apiBase) throw Object.assign(new Error('DEPLOY_CONFIG_BAD'), { code: 'DEPLOY_CONFIG_BAD' });
  let token = '';
  const tokenFile = (typeof c.token_file === 'string' && c.token_file.trim())
    ? c.token_file.trim()
    : (typeof process.env.GUARD_STAGING_DEPLOY_TOKEN_FILE === 'string' ? process.env.GUARD_STAGING_DEPLOY_TOKEN_FILE.trim() : '');
  if (tokenFile) {
    token = readFileSync(tokenFile, 'utf8').trim();
  } else if (typeof process.env.GUARD_STAGING_DEPLOY_TOKEN === 'string' && process.env.GUARD_STAGING_DEPLOY_TOKEN.trim()) {
    token = process.env.GUARD_STAGING_DEPLOY_TOKEN.trim();
  }
  const timeoutMs = Number.isInteger(c.http_timeout_ms) && c.http_timeout_ms >= 500 && c.http_timeout_ms <= 30000
    ? c.http_timeout_ms
    : 5000;
  return { apiBase, token, timeoutMs };
}

async function httpJson(url, { method = 'GET', token = '', body = null, timeoutMs = 5000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const headers = { accept: 'application/json' };
    if (token) headers.authorization = 'Bearer ' + token;
    if (body !== null) headers['content-type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
    let json = null;
    try { json = await res.json(); } catch { json = null; }
    return { ok: res.ok, status: res.status, json };
  } finally {
    clearTimeout(timer);
  }
}

export function resolveTarget(req) {
  const a = req && req.args && typeof req.args === 'object' ? req.args : null;
  if (!a) return { ok: false, code: 'ARGS_BAD' };
  const requestId = typeof req.request_id === 'string' ? req.request_id : '';
  const env = typeof a.env === 'string' ? a.env : '';
  const artifact_sha = typeof a.artifact_sha === 'string' ? a.artifact_sha : '';
  const expected_current_sha = typeof a.expected_current_sha === 'string' ? a.expected_current_sha : '';
  const note = typeof a.note === 'string' ? a.note : '';

  if (!ENV_RE.test(env)) return { ok: false, code: 'DEPLOY_ENV_BAD' };
  if (!SHA_RE.test(artifact_sha)) return { ok: false, code: 'DEPLOY_SHA_BAD' };
  if (!SHA_RE.test(expected_current_sha)) return { ok: false, code: 'PRECONDITION_REQUIRED' };
  if (note.length > NOTE_MAX) return { ok: false, code: 'DEPLOY_NOTE_TOO_LONG' };

  // resolveTarget is synchronous and derives the plan from the signed arguments alone. The live
  // expected_current_sha check (broker_recheck) runs in execute(), immediately before the deploy job starts.
  const target_id = 'deploy:' + env;
  const content = JSON.stringify({ env, artifact_sha, expected_current_sha, note });
  const body_digest = createHash('sha256').update(content).digest('hex');
  const bind = Object.freeze({ env, artifact_sha, expected_current_sha, body_digest });
  const expected_claims = Object.freeze({ env, artifact_sha });

  return {
    ok: true,
    plan: {
      target_kind: meta.target_kind,
      target_id,
      body: { content, content_type: 'application/json' },
      body_digest,
      bind,
      expected_claims,
      lookup_key: requestId || undefined,
      precondition: { enforced_by: 'broker_recheck', kind: 'expected_current_sha', expected: expected_current_sha },
      facts: { env, artifact_sha, expected_current_sha },
      preview_note: note ? note : ('Deploy ' + artifact_sha.slice(0, 12) + ' to ' + env),
      payload: { env, artifact_sha, expected_current_sha, note },
    },
  };
}

export async function execute(plan, requestId, ctx) {
  const cfg = loadConfig(ctx);
  const { env, artifact_sha, expected_current_sha } = plan.payload;

  // Broker-side precondition recheck (TOCTOU guard before starting async deploy)
  let pre;
  try {
    pre = await httpJson(cfg.apiBase + '/environments/' + encodeURIComponent(env) + '/current', {
      token: cfg.token,
      timeoutMs: cfg.timeoutMs,
    });
  } catch {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'DEPLOY_ENV_UNREACHABLE' };
  }
  if (!pre.ok || !pre.json || pre.json.active_artifact_sha !== expected_current_sha) {
    return {
      outcome: 'NOT_SENT',
      record_ref: null,
      claims: {},
      code: 'PRECONDITION_STALE',
      detail: { http_status: pre.status },
    };
  }

  let res;
  try {
    res = await httpJson(cfg.apiBase + '/deployments', {
      method: 'POST',
      token: cfg.token,
      timeoutMs: cfg.timeoutMs,
      body: { env, artifact_sha, expected_current_sha, idempotency_key: requestId },
    });
  } catch {
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: 'DEPLOY_START_UNKNOWN' };
  }

  if (res.status === 412 || res.status === 409) {
    return {
      outcome: 'NOT_SENT',
      record_ref: null,
      claims: {},
      code: res.status === 412 ? 'PRECONDITION_STALE' : 'IDEMPOTENCY_CONFLICT',
      detail: { http_status: res.status },
    };
  }
  if (res.status === 202 && res.json && typeof res.json.job_id === 'string') {
    return {
      outcome: 'PENDING',
      record_ref: res.json.job_id,
      claims: { env, artifact_sha },
      code: 'JOB_STARTED',
      detail: { http_status: 202, job_status: res.json.status || 'started' },
    };
  }
  return {
    outcome: 'UNKNOWN',
    record_ref: null,
    claims: {},
    code: 'DEPLOY_START_UNEXPECTED',
    detail: { http_status: res.status },
  };
}

export async function verify(receipt, ctx) {
  const cfg = loadConfig(ctx);
  const jobId = typeof receipt?.record_ref === 'string' && receipt.record_ref ? receipt.record_ref : null;
  const attemptKey = typeof receipt?.lookup_key === 'string' && receipt.lookup_key
    ? receipt.lookup_key
    : (typeof receipt?.attempt_id === 'string' ? receipt.attempt_id : null);

  let jobRes;
  try {
    const url = jobId
      ? cfg.apiBase + '/deployments/' + encodeURIComponent(jobId)
      : cfg.apiBase + '/deployments/by-key/' + encodeURIComponent(attemptKey || '');
    jobRes = await httpJson(url, { token: cfg.token, timeoutMs: cfg.timeoutMs });
  } catch {
    return { reachable: false, found: false, observed: {}, evidence_tier: 'E0' };
  }

  if (jobRes.status === 404) {
    return { reachable: true, found: false, lookup_complete: true, observed: {}, evidence_tier: 'E3', attempt_id_matched: true };
  }
  if (!jobRes.ok || !jobRes.json) {
    return { reachable: false, found: false, observed: {}, evidence_tier: 'E0' };
  }

  const job = jobRes.json;
  const status = job.status;
  if (status === 'started' || status === 'running' || status === 'in_progress') {
    return {
      reachable: true,
      found: true,
      pending: true,
      job_status: status === 'in_progress' ? 'running' : status,
      observed: {},
      expected: { env: job.env, artifact_sha: job.artifact_sha },
      evidence_tier: 'E2',
      attempt_id_matched: true,
    };
  }

  if (status === 'timed_out') {
    // Wait exceeded / completion uncertain: NEVER claim side_effect_free so the Broker retains any Grant reservation.
    return {
      reachable: true,
      found: true,
      failed: true,
      job_status: 'timed_out',
      error_code: 'JOB_TIMED_OUT',
      side_effect_free: false,
      not_executed: false,
      observed: {},
      expected: { env: job.env, artifact_sha: job.artifact_sha },
      evidence_tier: 'E3',
      attempt_id_matched: true,
    };
  }

  if (status === 'failed') {
    // Only claim side_effect_free + not_executed when the deployment server explicitly reports pre-start rejection
    // AND an independent read-back of the live target environment confirms zero side effects.
    let verifiedSideEffectFree = false;
    let readbackAt = null;
    if (job.not_executed === true && job.side_effect_free === true) {
      try {
        const liveCheck = await httpJson(cfg.apiBase + '/environments/' + encodeURIComponent(job.env) + '/current', {
          token: cfg.token,
          timeoutMs: cfg.timeoutMs,
        });
        if (
          liveCheck.ok &&
          liveCheck.json &&
          typeof liveCheck.json.active_artifact_sha === 'string' &&
          liveCheck.json.active_artifact_sha !== job.artifact_sha &&
          liveCheck.json.deployment_id !== job.job_id &&
          (!job.expected_current_sha || liveCheck.json.active_artifact_sha === job.expected_current_sha)
        ) {
          verifiedSideEffectFree = true;
          readbackAt = liveCheck.json.updated_at || null;
        }
      } catch {
        verifiedSideEffectFree = false;
      }
    }
    return {
      reachable: true,
      found: true,
      failed: true,
      job_status: 'failed',
      error_code: typeof job.error_code === 'string' && job.error_code ? job.error_code : 'JOB_FAILED',
      side_effect_free: verifiedSideEffectFree,
      not_executed: verifiedSideEffectFree,
      ...(verifiedSideEffectFree ? { lookup_complete: true } : {}),
      ...(readbackAt ? { readback_at: readbackAt } : {}),
      observed: {},
      expected: { env: job.env, artifact_sha: job.artifact_sha },
      evidence_tier: 'E3',
      attempt_id_matched: true,
    };
  }

  // Job reported succeeded -> perform INDEPENDENT read-back of the live target environment.
  let liveRes;
  try {
    liveRes = await httpJson(cfg.apiBase + '/environments/' + encodeURIComponent(job.env) + '/current', {
      token: cfg.token,
      timeoutMs: cfg.timeoutMs,
    });
  } catch {
    return { reachable: false, found: false, observed: {}, evidence_tier: 'E0' };
  }
  if (!liveRes.ok || !liveRes.json || typeof liveRes.json.active_artifact_sha !== 'string') {
    return { reachable: false, found: false, observed: {}, evidence_tier: 'E0' };
  }

  return {
    reachable: true,
    found: true,
    pending: false,
    job_status: 'succeeded',
    observed: {
      env: liveRes.json.env,
      artifact_sha: liveRes.json.active_artifact_sha,
    },
    expected: {
      env: job.env,
      artifact_sha: job.artifact_sha,
    },
    readback_at: liveRes.json.updated_at,
    evidence_tier: 'E3',
    attempt_id_matched: true,
    lookup_complete: true,
  };
}
