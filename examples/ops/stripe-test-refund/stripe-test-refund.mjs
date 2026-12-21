// IMMUNE Guard Generic v1 External Adapter: Stripe Test Mode Refund (stripetest.refund)
// Lives completely outside Guard core (src/) and is registered via actuator_manifest.
//
// Security invariants (fail-closed):
//  1. H7 avoidance: op_kind='stripetest.refund', tool='stripe_test_refund', target_ns=['stripe-test:'],
//     bind uses {pi_id, refund_minor, currency_code, reason_sha256, api_origin} (NEVER payment_intent/amount/currency).
//  2. Test-mode key allowlist: ONLY ^(sk|rk)_test_[A-Za-z0-9_]{8,}$ allowed. sk_live_/rk_live_/empty/malformed
//     are rejected BEFORE any HTTP request. Key is loaded ONLY on Broker side (0600/0400 file or Broker env).
//  3. Endpoint pinning: defaults strictly to https://api.stripe.com. Explicit override allowed ONLY for
//     loopback hostnames (127.0.0.1, ::1, [::1], localhost) with http:/https: and no credentials/path/query.
//  4. Zero key leakage: raw keys/Bearer headers/raw HTTP bodies are never returned or logged, and every
//     string the adapter returns (codes, record_ref, claims, observed, detail.note, caught exceptions) is
//     additionally passed through sanitizeSecret() as defense in depth.
//  5. Fail-closed UNKNOWN boundary: 429, 5xx, timeout, network error, invalid JSON, status==='pending',
//     and unexhausted pagination (has_more:true without match) return UNKNOWN / UNREACHABLE, NEVER NOT_FOUND.

import { createHash } from 'node:crypto';
import { openSync, fstatSync, lstatSync, readSync, closeSync, constants as FS } from 'node:fs';
import { isAbsolute } from 'node:path';

const sha = (s) => createHash('sha256').update(s).digest('hex');

const PI_RE = /^pi_[A-Za-z0-9_]{1,64}$/;
const REFUND_ID_RE = /^re_[A-Za-z0-9_]{1,64}$/;
const CUR_RE = /^[A-Za-z]{3}$/;
const VALID_REASONS = new Set(['', 'duplicate', 'fraudulent', 'requested_by_customer']);
const LIVE_KEY_RE = /^(sk|rk)_live_/;
const TEST_KEY_RE = /^(sk|rk)_test_[A-Za-z0-9_]{8,}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);
const DEFAULT_API_ORIGIN = 'https://api.stripe.com';
const DEFAULT_HTTP_TIMEOUT_MS = 10000;
const DEFAULT_MAX_LIST_PAGES = 5;
const MAX_KEY_FILE_BYTES = 4096;

export const meta = Object.freeze({
  op_kind: 'stripetest.refund',
  tool: 'stripe_test_refund',
  exit: 'EXIT-SEND-PARTNER',
  control: Object.freeze(['pi_id']),
  target_kind: 'stripe_test_pi',
  target_ns: Object.freeze(['stripe-test:']),
  risk_class: 'money',
  reversible: false,
  widens_authority: false,
  precondition_mode: 'broker_recheck',
  args: Object.freeze(['pi_id', 'refund_minor', 'currency_code', 'reason']),
  target_from: Object.freeze({ arg: 'pi_id', prefix: 'stripe-test:' }),
  reconcile: Object.freeze({ lookup: 'attempt_key' }),
  exec_timeout_ms: 15000,
});

export function sanitizeSecret(text, secret) {
  let out = String(text ?? '');
  if (secret && typeof secret === 'string' && secret.length >= 8) {
    out = out.split(secret).join('[REDACTED_STRIPE_KEY]');
  }
  out = out.replace(/(sk|rk)_(test|live)_[A-Za-z0-9_]+/g, '[REDACTED_STRIPE_KEY]');
  out = out.replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
  return out;
}

const NOTE_MAX_CHARS = 200;

/** Defense in depth: sanitize every string value of a flat object returned to the Broker. */
export function sanitizeStrings(obj, secret) {
  const out = {};
  for (const [k, v] of Object.entries(obj && typeof obj === 'object' ? obj : {})) {
    out[k] = typeof v === 'string' ? sanitizeSecret(v, secret) : v;
  }
  return out;
}

function sanitizeRef(ref, secret) {
  return typeof ref === 'string' ? sanitizeSecret(ref, secret) : null;
}

/** Sanitized, length-bounded note built from a Stripe error body or an exception message. */
function safeNote(text, secret) {
  let s = sanitizeSecret(text, secret).replace(/[\u0000-\u001f\u007f]/g, ' ');
  if (s.length > NOTE_MAX_CHARS) s = s.slice(0, NOTE_MAX_CHARS);
  return s;
}

function stripeErrorNote(json, secret) {
  const e = json && typeof json === 'object' && json.error && typeof json.error === 'object' ? json.error : null;
  if (!e) return null;
  const parts = [];
  for (const f of ['type', 'code', 'message']) if (typeof e[f] === 'string') parts.push(e[f]);
  return parts.length ? safeNote(parts.join(': '), secret) : null;
}

function withNote(detail, note) {
  return note ? { ...detail, note } : detail;
}

export function validateApiKey(rawKey) {
  if (typeof rawKey !== 'string' || rawKey.length === 0) {
    return { ok: false, code: 'STRIPE_KEY_MISSING' };
  }
  if (LIVE_KEY_RE.test(rawKey)) {
    return { ok: false, code: 'STRIPE_LIVE_KEY_FORBIDDEN' };
  }
  if (!TEST_KEY_RE.test(rawKey)) {
    return { ok: false, code: 'STRIPE_KEY_INVALID' };
  }
  return { ok: true, key: rawKey };
}

export function validateApiBase(rawBase) {
  if (rawBase === undefined || rawBase === null || rawBase === '') {
    return { ok: true, origin: DEFAULT_API_ORIGIN };
  }
  if (typeof rawBase !== 'string') {
    return { ok: false, code: 'STRIPE_API_BASE_INVALID' };
  }
  let u;
  try {
    u = new URL(rawBase);
  } catch {
    return { ok: false, code: 'STRIPE_API_BASE_INVALID' };
  }
  if (u.username || u.password) {
    return { ok: false, code: 'STRIPE_API_BASE_FORBIDDEN' };
  }
  if (u.pathname !== '/' || u.search !== '' || u.hash !== '') {
    return { ok: false, code: 'STRIPE_API_BASE_FORBIDDEN' };
  }
  if (u.origin === DEFAULT_API_ORIGIN) {
    return { ok: true, origin: DEFAULT_API_ORIGIN };
  }
  if ((u.protocol === 'http:' || u.protocol === 'https:') && LOOPBACK_HOSTS.has(u.hostname)) {
    return { ok: true, origin: u.origin };
  }
  return { ok: false, code: 'STRIPE_API_BASE_FORBIDDEN' };
}

function readKeyFileSecure(keyFile) {
  if (typeof keyFile !== 'string' || !isAbsolute(keyFile)) {
    return { ok: false, code: 'STRIPE_KEY_FILE_BAD' };
  }
  let lst;
  try {
    lst = lstatSync(keyFile);
  } catch {
    return { ok: false, code: 'STRIPE_KEY_FILE_MISSING' };
  }
  if (!lst.isFile() || lst.isSymbolicLink()) {
    return { ok: false, code: 'STRIPE_KEY_FILE_UNSAFE' };
  }
  if (typeof process.getuid === 'function' && lst.uid !== process.getuid()) {
    return { ok: false, code: 'STRIPE_KEY_FILE_BAD_OWNER' };
  }
  const mode = lst.mode & 0o777;
  if (mode !== 0o600 && mode !== 0o400) {
    return { ok: false, code: 'STRIPE_KEY_FILE_BAD_PERMS' };
  }
  if (lst.size === 0 || lst.size > MAX_KEY_FILE_BYTES) {
    return { ok: false, code: 'STRIPE_KEY_FILE_BAD_SIZE' };
  }
  let fd;
  try {
    fd = openSync(keyFile, FS.O_RDONLY | FS.O_NOFOLLOW);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.ino !== lst.ino || fst.size !== lst.size) {
      return { ok: false, code: 'STRIPE_KEY_FILE_UNSAFE' };
    }
    const buf = Buffer.alloc(fst.size);
    let offset = 0;
    while (offset < fst.size) {
      const n = readSync(fd, buf, offset, fst.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    if (offset !== fst.size) return { ok: false, code: 'STRIPE_KEY_FILE_READ_FAILED' };
    const raw = buf.toString('utf8').replace(/\r?\n$/, '');
    return validateApiKey(raw);
  } catch {
    return { ok: false, code: 'STRIPE_KEY_FILE_READ_FAILED' };
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

function loadConfig(ctx) {
  const c = ctx && ctx.config && typeof ctx.config === 'object' && !Array.isArray(ctx.config) ? ctx.config : null;
  if (!c) return { ok: false, code: 'STRIPE_NOT_CONFIGURED' };

  const rawBase = c.api_base !== undefined ? c.api_base : process.env.STRIPE_TEST_REFUND_API_BASE;
  const baseChk = validateApiBase(rawBase);
  if (!baseChk.ok) return baseChk;

  let keyChk;
  if (c.key_file !== undefined) {
    keyChk = readKeyFileSecure(c.key_file);
  } else {
    const envName = typeof c.key_env === 'string' && /^[A-Z_][A-Z0-9_]{0,63}$/.test(c.key_env)
      ? c.key_env
      : 'STRIPE_TEST_REFUND_API_KEY';
    keyChk = validateApiKey(process.env[envName] ?? '');
  }
  if (!keyChk.ok) return keyChk;

  const httpTimeoutMs = Number.isSafeInteger(c.http_timeout_ms) && c.http_timeout_ms >= 100 && c.http_timeout_ms <= 120000
    ? c.http_timeout_ms
    : DEFAULT_HTTP_TIMEOUT_MS;
  const maxListPages = Number.isSafeInteger(c.max_list_pages) && c.max_list_pages >= 1 && c.max_list_pages <= 20
    ? c.max_list_pages
    : DEFAULT_MAX_LIST_PAGES;
  const maxRefundMinor = Number.isSafeInteger(c.max_refund_minor) && c.max_refund_minor >= 1
    ? c.max_refund_minor
    : null;
  const allowedCurrencies = Array.isArray(c.allowed_currencies) && c.allowed_currencies.length > 0
    ? new Set(c.allowed_currencies.filter((x) => typeof x === 'string' && CUR_RE.test(x)).map((x) => x.toLowerCase()))
    : null;
  const allowedPis = c.payment_intents && typeof c.payment_intents === 'object' && !Array.isArray(c.payment_intents)
    ? c.payment_intents
    : null;

  return {
    ok: true,
    api_origin: baseChk.origin,
    api_key: keyChk.key,
    http_timeout_ms: httpTimeoutMs,
    max_list_pages: maxListPages,
    max_refund_minor: maxRefundMinor,
    allowed_currencies: allowedCurrencies,
    allowed_pis: allowedPis,
  };
}

async function stripeRequest(cfg, method, path, { formBody = null, idempotencyKey = null } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.http_timeout_ms);
  const headers = {
    Authorization: `Bearer ${cfg.api_key}`,
    Accept: 'application/json',
  };
  let body;
  if (formBody !== null) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = formBody.toString();
  }
  if (idempotencyKey) {
    headers['Idempotency-Key'] = idempotencyKey;
  }
  try {
    const res = await fetch(`${cfg.api_origin}${path}`, {
      method,
      headers,
      body,
      redirect: 'error',
      signal: controller.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    // Defense in depth: the sanitized error note is the ONLY text derived from the response body that may leave here.
    const note = res.status >= 400 ? stripeErrorNote(json, cfg.api_key) : null;
    return { ok: true, status: res.status, json, note };
  } catch (err) {
    const isAbort = err && (err.name === 'AbortError' || err.code === 'ABORT_ERR');
    const msg = err && typeof err.message === 'string' ? err.message : String(err ?? '');
    const cause = err && err.cause && typeof err.cause.message === 'string' ? ' / ' + err.cause.message : '';
    return {
      ok: false,
      timeout: isAbort,
      code: isAbort ? 'STRIPE_HTTP_TIMEOUT' : 'STRIPE_NETWORK_ERROR',
      note: safeNote(msg + cause, cfg.api_key),
    };
  } finally {
    clearTimeout(timer);
  }
}

export function resolveTarget(req, ctx) {
  try {
    const r = resolveTargetInner(req, ctx);
    if (r && r.ok === false) return { ok: false, code: sanitizeSecret(r.code) };
    return r;
  } catch (err) {
    return { ok: false, code: 'STRIPE_ADAPTER_EXCEPTION' };
  }
}

function resolveTargetInner(req, ctx) {
  const cfg = loadConfig(ctx);
  if (!cfg.ok) return { ok: false, code: cfg.code };

  const a = req && req.args && typeof req.args === 'object' && !Array.isArray(req.args) ? req.args : {};
  if (typeof a.pi_id !== 'string' || !PI_RE.test(a.pi_id)) {
    return { ok: false, code: 'STRIPE_PI_ID_BAD' };
  }
  if (!Number.isSafeInteger(a.refund_minor) || a.refund_minor < 1) {
    return { ok: false, code: 'STRIPE_AMOUNT_BAD' };
  }
  if (cfg.max_refund_minor !== null && a.refund_minor > cfg.max_refund_minor) {
    return { ok: false, code: 'STRIPE_AMOUNT_OVER_CONFIG_CAP' };
  }
  if (typeof a.currency_code !== 'string' || !CUR_RE.test(a.currency_code)) {
    return { ok: false, code: 'STRIPE_CURRENCY_BAD' };
  }
  const cur = a.currency_code.toLowerCase();
  if (cfg.allowed_currencies && !cfg.allowed_currencies.has(cur)) {
    return { ok: false, code: 'STRIPE_CURRENCY_NOT_ALLOWED' };
  }
  if (cfg.allowed_pis) {
    if (!Object.hasOwn(cfg.allowed_pis, a.pi_id)) {
      return { ok: false, code: 'STRIPE_PI_NOT_CONFIGURED' };
    }
    const piCfg = cfg.allowed_pis[a.pi_id];
    if (!piCfg || typeof piCfg !== 'object' || !Number.isSafeInteger(piCfg.max_amount) || typeof piCfg.currency !== 'string') {
      return { ok: false, code: 'STRIPE_PI_CONFIG_BAD' };
    }
    if (piCfg.currency.toLowerCase() !== cur) {
      return { ok: false, code: 'STRIPE_CURRENCY_MISMATCH' };
    }
    if (a.refund_minor > piCfg.max_amount) {
      return { ok: false, code: 'STRIPE_AMOUNT_OVER_PI_CAP' };
    }
  }
  const reason = a.reason === undefined || a.reason === null ? '' : a.reason;
  if (typeof reason !== 'string' || !VALID_REASONS.has(reason)) {
    return { ok: false, code: 'STRIPE_REASON_BAD' };
  }

  const reason_sha256 = sha(reason);
  const target_id = `stripe-test:${a.pi_id}`;
  const content = `stripe-test refund ${a.pi_id} ${a.refund_minor} ${cur}${reason ? ' (' + reason + ')' : ''}`;
  const attempt_id = typeof req.request_id === 'string' ? req.request_id : '';
  const expected_claims = {
    pi_id: a.pi_id,
    refund_minor: a.refund_minor,
    currency_code: cur,
    refund_status: 'succeeded',
    attempt_id,
  };

  const piCap = cfg.allowed_pis && Object.hasOwn(cfg.allowed_pis, a.pi_id) ? cfg.allowed_pis[a.pi_id].max_amount : 'any';
  const precondition = {
    enforced_by: 'broker_recheck',
    kind: 'pi_refund_cap',
    expected: `${a.pi_id}:${cur}:${piCap}`,
  };
  const preview_note = reason ? `Stripe test refund (${reason})` : 'Stripe test mode refund';
  return {
    ok: true,
    plan: {
      precondition,
      preview_note,
      target_kind: meta.target_kind,
      target_id,
      facts: {
        refund_minor: a.refund_minor,
        currency_code: cur,
      },
      body: {
        content,
        pi_id: a.pi_id,
        refund_minor: a.refund_minor,
        currency_code: cur,
        reason,
      },
      body_digest: sha(JSON.stringify(['stripetest.refund', a.pi_id, a.refund_minor, cur, reason_sha256])),
      deny_key: sha(JSON.stringify(['stripetest.refund', a.pi_id, a.refund_minor, cur, reason])),
      // H7 avoidance: bind intentionally omits 'payment_intent', 'amount', and 'currency'.
      bind: {
        pi_id: a.pi_id,
        refund_minor: a.refund_minor,
        currency_code: cur,
        reason_sha256,
        api_origin: cfg.api_origin,
      },
      lookup_key: attempt_id,
      expected_claims,
    },
  };
}

export async function execute(plan, key, ctx) {
  try {
    return sanitizeExecuteResult(await executeInner(plan, key, ctx));
  } catch (err) {
    // The request may have been sent: never NOT_SENT on an unexpected exception.
    const msg = err && typeof err.message === 'string' ? err.message : String(err ?? '');
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: 'STRIPE_ADAPTER_EXCEPTION', detail: { note: safeNote(msg) } };
  }
}

function sanitizeExecuteResult(r) {
  const out = { ...r };
  if (typeof out.code === 'string') out.code = sanitizeSecret(out.code);
  out.record_ref = sanitizeRef(out.record_ref, null);
  if (out.claims && typeof out.claims === 'object') out.claims = sanitizeStrings(out.claims);
  if (out.detail && typeof out.detail === 'object') out.detail = sanitizeStrings(out.detail);
  return out;
}

async function executeInner(plan, key, ctx) {
  const cfg = loadConfig(ctx);
  if (!cfg.ok) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: cfg.code };
  }
  const b = plan && plan.body && typeof plan.body === 'object' ? plan.body : null;
  if (!b || typeof b.pi_id !== 'string' || !Number.isSafeInteger(b.refund_minor) || typeof b.currency_code !== 'string') {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'STRIPE_PLAN_BAD' };
  }

  const form = new URLSearchParams();
  form.set('payment_intent', b.pi_id);
  form.set('amount', String(b.refund_minor));
  form.set('metadata[immune_attempt_id]', String(key));
  if (typeof b.reason === 'string' && b.reason.length > 0 && VALID_REASONS.has(b.reason)) {
    form.set('reason', b.reason);
  }

  const r = await stripeRequest(cfg, 'POST', '/v1/refunds', {
    formBody: form,
    idempotencyKey: String(key),
  });

  if (!r.ok) {
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: r.code, detail: withNote({}, r.note) };
  }
  if (r.status === 429) {
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: 'STRIPE_HTTP_429', detail: withNote({ http_status: 429 }, r.note) };
  }
  if (r.status >= 500) {
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: 'STRIPE_HTTP_5XX', detail: withNote({ http_status: r.status }, r.note) };
  }
  if (r.status >= 400) {
    return { outcome: 'NOT_SENT', record_ref: null, claims: {}, code: 'STRIPE_HTTP_4XX', detail: withNote({ http_status: r.status }, r.note) };
  }
  if (r.status !== 200 || !r.json || typeof r.json !== 'object' || typeof r.json.id !== 'string' || !REFUND_ID_RE.test(r.json.id)) {
    return { outcome: 'UNKNOWN', record_ref: null, claims: {}, code: 'STRIPE_BAD_RESPONSE', detail: { http_status: r.status } };
  }

  const obj = r.json;
  if (obj.status === 'pending') {
    return { outcome: 'PENDING', record_ref: obj.id, claims: {}, code: 'STRIPE_REFUND_PENDING', detail: { http_status: 200 } };
  }
  if (obj.status !== 'succeeded') {
    return { outcome: 'UNKNOWN', record_ref: obj.id, claims: {}, code: 'STRIPE_REFUND_NOT_SUCCEEDED', detail: { http_status: 200 } };
  }

  return {
    outcome: 'DELIVERED',
    record_ref: obj.id,
    claims: {
      pi_id: typeof obj.payment_intent === 'string' ? obj.payment_intent : '',
      refund_minor: typeof obj.amount === 'number' ? obj.amount : -1,
      currency_code: typeof obj.currency === 'string' ? obj.currency.toLowerCase() : '',
      refund_status: typeof obj.status === 'string' ? obj.status : '',
      attempt_id: typeof obj.metadata?.immune_attempt_id === 'string' ? obj.metadata.immune_attempt_id : '',
    },
    detail: { http_status: 200 },
  };
}

function observeRefund(obj, attemptId = null) {
  if (!obj || typeof obj !== 'object') {
    return { reachable: false, found: false, observed: {} };
  }
  // Common Spec v2 Pillar 3: unfinalized refund -> non-terminal PENDING (never falsely MATCH or NOT_FOUND).
  if (obj.status === 'pending') {
    return { reachable: true, pending: true, found: false, lookup_complete: false, evidence_tier: 'E2', observed: {} };
  }
  const obsAttempt = typeof obj.metadata?.immune_attempt_id === 'string' ? obj.metadata.immune_attempt_id : '';
  const attemptMatched = attemptId ? obsAttempt === attemptId : obsAttempt.length > 0;
  return {
    reachable: true,
    found: true,
    lookup_complete: true,
    evidence_tier: attemptMatched ? 'E3' : 'E2',
    attempt_id_matched: attemptMatched,
    observed: sanitizeStrings({
      pi_id: typeof obj.payment_intent === 'string' ? obj.payment_intent : '',
      refund_minor: typeof obj.amount === 'number' ? obj.amount : -1,
      currency_code: typeof obj.currency === 'string' ? obj.currency.toLowerCase() : '',
      refund_status: typeof obj.status === 'string' ? obj.status : '',
      attempt_id: typeof obj.metadata?.immune_attempt_id === 'string' ? obj.metadata.immune_attempt_id : '',
    }),
  };
}

function piFromTargetId(targetId) {
  if (typeof targetId !== 'string' || !targetId.startsWith('stripe-test:')) return null;
  const pi = targetId.slice('stripe-test:'.length);
  return PI_RE.test(pi) ? pi : null;
}

export async function verify(rc, ctx) {
  try {
    return await verifyInner(rc, ctx);
  } catch {
    return { reachable: false, found: false, observed: {} };
  }
}

async function verifyInner(rc, ctx) {
  const cfg = loadConfig(ctx);
  if (!cfg.ok) return { reachable: false, found: false, observed: {} };

  const attemptId = (rc && typeof rc.lookup_k === 'string' && rc.lookup_k)
    || (rc && typeof rc.attempt_id === 'string' && rc.attempt_id)
    || null;
  const recordRef = rc && typeof rc.record_ref === 'string' && REFUND_ID_RE.test(rc.record_ref)
    ? rc.record_ref
    : null;
  const piId = piFromTargetId(rc && rc.target_id);

  // Path 1: Direct lookup by record_ref (GET /v1/refunds/{id})
  if (recordRef) {
    const r = await stripeRequest(cfg, 'GET', `/v1/refunds/${encodeURIComponent(recordRef)}`);
    if (!r.ok) return { reachable: false, found: false, observed: {} };
    if (r.status === 200) {
      if (!r.json || typeof r.json !== 'object' || r.json.id !== recordRef) {
        return { reachable: false, found: false, observed: {} };
      }
      return observeRefund(r.json, attemptId);
    }
    if (r.status !== 404) {
      // 429, 5xx, 401/403/400 -> fail-closed UNREACHABLE (UNKNOWN)
      return { reachable: false, found: false, observed: {} };
    }
    // HTTP 404 on record_ref: fall through to PaymentIntent list check if piId is known;
    // otherwise fail-closed UNREACHABLE if we cannot prove non-existence cleanly.
    if (!piId || !attemptId) {
      return { reachable: false, found: false, observed: {} };
    }
  }

  // Path 2: List lookup by payment_intent + metadata.immune_attempt_id (GET /v1/refunds?payment_intent=...)
  if (!piId || !attemptId) {
    return { reachable: false, found: false, observed: {} };
  }

  let startingAfter = null;
  for (let page = 0; page < cfg.max_list_pages; page++) {
    const qs = new URLSearchParams({ payment_intent: piId, limit: '100' });
    if (startingAfter) qs.set('starting_after', startingAfter);
    const r = await stripeRequest(cfg, 'GET', `/v1/refunds?${qs.toString()}`);
    if (!r.ok) return { reachable: false, found: false, observed: {} };
    if (r.status !== 200 || !r.json || typeof r.json !== 'object' || !Array.isArray(r.json.data) || typeof r.json.has_more !== 'boolean') {
      // 429, 5xx, 4xx, malformed JSON -> fail-closed UNREACHABLE (UNKNOWN)
      return { reachable: false, found: false, observed: {} };
    }

    const hit = r.json.data.find((item) => item && typeof item === 'object' && item.metadata && item.metadata.immune_attempt_id === attemptId);
    if (hit) {
      return observeRefund(hit, attemptId);
    }

    if (r.json.has_more === false) {
      // Exhausted complete list with 0 matches -> safe to report NOT_FOUND with lookup_complete: true
      return { reachable: true, found: false, lookup_complete: true, evidence_tier: 'E3', attempt_id_matched: true, observed: {} };
    }

    // has_more === true and not found on this page: advance cursor if possible
    const last = r.json.data[r.json.data.length - 1];
    if (!last || typeof last.id !== 'string' || !REFUND_ID_RE.test(last.id)) {
      // Unexhausted list with no valid cursor -> fail-closed UNREACHABLE (UNKNOWN)
      return { reachable: false, found: false, observed: {} };
    }
    startingAfter = last.id;
  }

  // Reached max_list_pages while has_more was still true -> fail-closed UNREACHABLE (UNKNOWN), NEVER NOT_FOUND!
  return { reachable: false, found: false, observed: {} };
}
