// ORIMUSU Broker: zero-dependency local Web approval UI (guard approve --web).
// Uses Node.js built-in http/crypto/fs/path ONLY.
//
// Security invariants (fail-closed):
// - Binds strictly to 127.0.0.1 on a random port by default (port: 0), or on an optional fixed --port <port>.
// - Per-launch 256-bit random session token printed ONLY to the launch terminal stdout (#token=...).
//   Never written to workspace files, broker logs, policy journals, or MCP responses.
// - --open writes only a single-use, 60-second bootstrap code to an owner-only launch file, removed on use, expiry and shutdown.
// - Strict Host header check (127.0.0.1:<port>) on every request (DNS rebinding defense).
// - Strict Origin header check (http://127.0.0.1:<port>) on all POST and cross-origin API requests (CSRF defense).
// - Constant-time token comparison (crypto.timingSafeEqual) on all /api/* endpoints.
// - State-changing actions accept POST ONLY (GET returns 405 Method Not Allowed).
// - Strict CSP with per-request nonce (default-src 'none', frame-ancestors 'none', no unsafe-inline scripts).
// - WYSIWYS (Dynamic Linking): POST /api/approve requires expected_statement_sha256; immediately before
//   signing, the server re-fetches the live pending card, recomputes its canonical statement SHA-256,
//   and compares in constant time. Any mismatch fails closed (HTTP 409, 0 signatures, 0 executions).
// - Uses ONLY existing approval paths: approve.sock ([mcp-broker]) and mcp-gate/cards ([mcp-gate])
//   with owner SSH key validation (0600/0400, regular file, non-symlink).
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  existsSync, readdirSync, writeFileSync, readFileSync, lstatSync, openSync, closeSync, fsyncSync, renameSync, unlinkSync, chmodSync,
  constants as fsConstants,
} from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { checkSupportedOs } from './platform.mjs';
import { safeMkdirSync } from './safe-mkdir.mjs';
import { cardApprovalRefusal } from './mcp/card-approval-check.mjs';
import { gatePaths, loadGateConfig, cardBytes, readCard, cardRecorded, readDenial, writeDenialFile, recordDeniedTarget } from './mcp/generic-gate.mjs';
import { sshSign, reviewText, REVIEW_MAX, NS_CALL } from './mcp/gate-core.mjs';
import { ts as mcpTs, actor as mcpActor, journal as mcpJournal, cardState as gateCardState } from './cli/guard-mcp-cards.mjs';
import {
  formatBrokerApprovalCard,
  formatGateApprovalCard,
  formatTimezoneAbbr,
  highRiskConfirmToken,
  isHighRiskGateCard,
  oneLine,
} from './approval-card-format.mjs';
import { outcomeFields, describeOutcome, outcomeNeedsAttention } from './mcp/outcome-view.mjs';
import { declaredOperationMatches } from './security/approval-ux.mjs';
import {
  approveNamespace,
  askReceiver,
  hasRecentGateTargetRejection,
  isCardExpired,
  signStatementWithKey,
  validateOwnerKey,
} from '../tools/guard-approve-mcp.mjs';

const NS_DEFAULT = 'immune-guard-approve-v1';
const HEX64_RE = /^[0-9a-f]{64}$/;
const BROKER_PID_RE = /^p_[0-9a-f]{32}$/;
const GATE_CID_RE = /^[0-9a-f]{32}$/;
const MAX_BODY_BYTES = 16 * 1024;
const PORT_STR_RE = /^(?:0|[1-9][0-9]{0,4})$/;

/**
 * Strictly validate --port for the local loopback Web UI.
 * Accepts integer 0 (ephemeral) or 1..65535; rejects all other values fail-closed.
 */
export function parseWebPort(raw) {
  if (raw === undefined || raw === null) return 0;
  if (typeof raw === 'number') {
    if (Number.isInteger(raw) && raw >= 0 && raw <= 65535) return raw;
    throw Object.assign(new Error('--port must be an integer 0 or 1..65535'), { code: 'GUARD_PORT_INVALID', exitCode: 2 });
  }
  if (typeof raw === 'string' && PORT_STR_RE.test(raw)) {
    const n = Number(raw);
    if (Number.isInteger(n) && n >= 0 && n <= 65535) return n;
  }
  throw Object.assign(new Error('--port must be an integer 0 or 1..65535'), { code: 'GUARD_PORT_INVALID', exitCode: 2 });
}

const sha = (b) => createHash('sha256').update(b).digest('hex');

function formatLocalHHMM(ms) {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return hh + ':' + mm;
}

/**
 * Strip control characters, collapse whitespace to single spaces, trim, and cap length.
 * Used for OS native notifications and 1-line terminal logs so output stays single-line and safe.
 */
export function sanitizeNotificationText(str, maxLen = 140) {
  const s = String(str ?? '')
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (s.length <= maxLen) return s;
  const keep = Math.max(0, maxLen - 3);
  let pre = s.slice(0, keep);
  const last = pre.charCodeAt(pre.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) pre = pre.slice(0, -1);
  return pre + '...';
}

/**
 * Build an execFile-only (no shell, zero interpolation) OS native notification command.
 * - darwin: osascript with 'on run argv' (title/body passed strictly as argv)
 * - linux:  notify-send -- <title> <body>
 * - other:  null (silent no-op)
 */
export function buildNativeNotifyCommand(platform, title, body) {
  const safeTitle = sanitizeNotificationText(title, 80) || 'ORIMUSU Broker';
  const safeBody = sanitizeNotificationText(body, 140);
  if (platform === 'darwin') {
    return {
      file: 'osascript',
      args: [
        '-e', 'on run argv',
        '-e', 'display notification (item 1 of argv) with title (item 2 of argv)',
        '-e', 'end run',
        '--',
        safeBody,
        safeTitle,
      ],
    };
  }
  if (platform === 'linux') {
    return {
      file: 'notify-send',
      args: ['--', safeTitle, safeBody],
    };
  }
  return null;
}

export function isNativeNotifyDisabled(env = process.env) {
  const raw = String(env?.GUARD_NO_NATIVE_NOTIFY ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

/**
 * Fire a best-effort OS native notification without ever crashing the server on ENOENT or failure.
 */
export function sendNativeNotification({
  title,
  body,
  platform = process.platform,
  disabled = false,
  env = process.env,
  execFileFn = execFile,
} = {}) {
  if (disabled || isNativeNotifyDisabled(env)) {
    return { sent: false, reason: 'disabled' };
  }
  const cmd = buildNativeNotifyCommand(platform, title, body);
  if (!cmd) {
    return { sent: false, reason: 'unsupported_platform' };
  }
  try {
    execFileFn(cmd.file, cmd.args, { timeout: 5000, windowsHide: true }, () => {});
    return { sent: true, command: cmd };
  } catch {
    return { sent: false, reason: 'exec_error' };
  }
}

/**
 * Build an execFile-only (no shell) command that opens a local launch file in the default browser.
 * Process arguments are visible to other users, so no secret ever goes into them.
 */
export function buildBrowserOpenCommand(platform, launchFile) {
  if (typeof launchFile !== 'string' || !isAbsolute(launchFile) || !launchFile.endsWith('.html')) {
    return null;
  }
  if (platform === 'darwin') return { file: 'open', args: [launchFile] };
  if (platform === 'linux') return { file: 'xdg-open', args: [launchFile] };
  return null;
}

export const BOOTSTRAP_TTL_MS = 60000;

/**
 * Write the owner-only launch page that redirects the browser to the loopback UI with a single-use bootstrap code.
 * -> the file path, or null when the workspace is not a private directory of this user.
 */
export function writeLaunchFile(wsDir, port, code) {
  if (typeof wsDir !== 'string' || !wsDir) return null;
  const d = resolve(wsDir);
  try {
    const st = lstatSync(d);
    if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid() || (st.mode & 0o022) !== 0) return null;
    const file = join(d, 'web-approve-open-' + randomBytes(8).toString('hex') + '.html');
    const target = 'http://127.0.0.1:' + Number(port) + '/#bootstrap=' + code;
    const html = '<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=' + target + '"><title>ORIMUSU Broker</title><a href="' + target + '">Open the approval UI</a>\n';
    const fd = openSync(file, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW, 0o600);
    try { writeFileSync(fd, html); } finally { closeSync(fd); }
    return file;
  } catch {
    return null;
  }
}
const dropFile = (f) => { if (f) { try { unlinkSync(f); } catch {} } };

/**
 * Best-effort browser launch via execFile; failures never stop or crash the server.
 */
export function openBrowserUrl(launchFile, { platform = process.platform, execFileFn = execFile } = {}) {
  const cmd = buildBrowserOpenCommand(platform, launchFile);
  if (!cmd) return { opened: false, reason: 'unsupported_platform' };
  try {
    execFileFn(cmd.file, cmd.args, { timeout: 5000, windowsHide: true }, (e) => { if (e) dropFile(launchFile); });
    return { opened: true, command: cmd };
  } catch {
    return { opened: false, reason: 'exec_error' };
  }
}

/**
 * Format a concise 1-line terminal lifecycle log for --web mode:
 * e.g. "[17:45:02 JST] Pending  Deploy to staging · 22222222 → 33333333
"
 */
export function formatTerminalLogLine(eventType, summary, atMs = Date.now(), opts = {}) {
  const d = new Date(atMs);
  let hms = '';
  let tz = '';
  try {
    const fmt = new Intl.DateTimeFormat('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      ...(opts.timeZone ? { timeZone: opts.timeZone } : {}),
    });
    const parts = fmt.formatToParts(d);
    const h = parts.find((p) => p.type === 'hour')?.value ?? '00';
    const m = parts.find((p) => p.type === 'minute')?.value ?? '00';
    const s = parts.find((p) => p.type === 'second')?.value ?? '00';
    hms = (h === '24' ? '00' : h) + ':' + m + ':' + s;
    tz = formatTimezoneAbbr(d, opts.timeZone);
  } catch {
    const pad = (x) => String(x).padStart(2, '0');
    hms = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    tz = 'UTC';
  }
  const ev = sanitizeNotificationText(eventType, 16).padEnd(8);
  const sum = sanitizeNotificationText(summary, 140);
  return '[' + hms + (tz ? ' ' + tz : '') + '] ' + ev + ' ' + sum + '\n';
}

/**
 * Default cap for notification dedup sets (server notifiedKeys / resolvedKeys, browser seenIds).
 */
export const NOTIFIED_KEYS_MAX = 1000;

/**
 * Bound a notification dedup Set for long-running servers and browser tabs.
 *
 * Invariant after the call (maxSize = M):
 *   - every key in activeKeys that was in keys stays in keys (active pending cards are never re-notified);
 *   - keys.size <= max(M, A), where A is the number of active keys currently held in keys;
 *   - when keys.size > M, only inactive keys are removed, least-recently-seen first (FIFO over the Set order,
 *     which touchNotifiedKeys keeps as last-seen order), so recently seen inactive keys are retained and a transient poll miss does not cause a re-notification;
 *   - when A > M, every inactive key is removed and all A active keys are kept.
 * Mutates and returns keys.
 */
export function pruneNotifiedKeys(keys, activeKeys, maxSize = NOTIFIED_KEYS_MAX) {
  const cap = Number.isInteger(maxSize) && maxSize >= 0 ? maxSize : NOTIFIED_KEYS_MAX;
  if (!(keys instanceof Set) || keys.size <= cap) return keys;
  const active = activeKeys instanceof Set ? activeKeys : new Set(activeKeys || []);
  for (const k of keys) {
    if (keys.size <= cap) break;
    if (!active.has(k)) keys.delete(k);
  }
  return keys;
}

/**
 * Move every currently active key to the end of the Set so the Set order is last-seen order.
 * A long-pending card that a poll transiently misses is then among the most recently seen keys and
 * is not evicted by pruneNotifiedKeys while older inactive keys remain.
 */
export function touchNotifiedKeys(keys, activeKeys) {
  if (!(keys instanceof Set)) return keys;
  for (const k of activeKeys || []) {
    if (keys.has(k)) { keys.delete(k); keys.add(k); }
  }
  return keys;
}

/**
 * Wrap a stream or callback so EPIPE / destroyed-stream errors never crash the server.
 */
export function createSafeWriter(target) {
  if (typeof target === 'function') {
    return (s) => {
      try {
        target(s);
      } catch (e) {
        if (e && (e.code === 'EPIPE' || e.code === 'ERR_STREAM_DESTROYED')) return;
      }
    };
  }
  if (target && typeof target.write === 'function') {
    if (typeof target.on === 'function') {
      target.on('error', (e) => {
        if (e && (e.code === 'EPIPE' || e.code === 'ERR_STREAM_DESTROYED')) return;
      });
    }
    return (s) => {
      try {
        target.write(s);
      } catch (e) {
        if (e && (e.code === 'EPIPE' || e.code === 'ERR_STREAM_DESTROYED')) return;
      }
    };
  }
  return () => {};
}

function constTimeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function baseSecurityHeaders(csp) {
  return {
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Frame-Options': 'DENY',
  };
}

const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload) + '\n';
  res.writeHead(statusCode, {
    ...baseSecurityHeaders(API_CSP),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body)),
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        done = true;
        rejectBody(Object.assign(new Error('BODY_TOO_LARGE'), { status: 413, code: 'BODY_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) {
        rejectBody(Object.assign(new Error('BODY_REQUIRED'), { status: 400, code: 'BODY_REQUIRED' }));
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          rejectBody(Object.assign(new Error('BODY_NOT_OBJECT'), { status: 400, code: 'BODY_BAD' }));
          return;
        }
        resolveBody(parsed);
      } catch {
        rejectBody(Object.assign(new Error('BODY_BAD_JSON'), { status: 400, code: 'BODY_BAD' }));
      }
    });
    req.on('error', () => {
      if (done) return;
      done = true;
      rejectBody(Object.assign(new Error('BODY_READ_ERROR'), { status: 400, code: 'BODY_BAD' }));
    });
  });
}

function extractRequestToken(req) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const hdr = req.headers['x-guard-token'];
  if (typeof hdr === 'string' && hdr.trim()) {
    return hdr.trim();
  }
  return '';
}

function listPendingGateCards(gateDir, nowMs) {
  const cards = [];
  if (!gateDir) return { active: false, cards };
  const P = gatePaths(gateDir);
  if (!existsSync(P.config)) return { active: false, cards };
  let cfg;
  try {
    cfg = loadGateConfig(gateDir);
  } catch {
    return { active: false, cards };
  }
  if (!existsSync(P.cards)) return { active: true, cards };
  let files = [];
  try {
    files = readdirSync(P.cards).filter((x) => /^[0-9a-f]{32}\.json$/.test(x)).sort();
  } catch {
    return { active: true, cards };
  }
  for (const f of files) {
    const id = f.slice(0, 32);
    const c = readCard(P, id);
    if (!c) continue;
    if (gateCardState(P, c) !== 'waiting') continue;
    if (!cardRecorded(P, cfg, c)) continue;
    if (c.review && (typeof c.review !== 'object' || c.review.after_sha256 !== c.tool_def_sha256)) continue;
    if (typeof c.preview !== 'string' || c.preview.length > REVIEW_MAX || sha(Buffer.from(c.preview, 'utf8')) !== c.args_sha256) continue;
    if (isCardExpired(c, nowMs)) continue;
    if (!declaredOperationMatches(c.declared_op, cfg.arg_rules?.[c.server + '/' + c.tool] ?? null)) continue;
    const recentRejection = hasRecentGateTargetRejection(P, c, nowMs);
    const cardSha256 = sha(cardBytes(c));
    cards.push(formatGateApprovalCard(c, { recentRejection, cardSha256, nowMs }));
  }
  return { active: true, cards };
}

async function listPendingBrokerCards(socket, nowMs) {
  const cards = [];
  if (!socket) return { connected: false, cards };
  const r = await askReceiver(socket, { v: 1, op: 'list' }, 5000);
  if (!r || r.ok !== true || !Array.isArray(r.cards)) {
    return { connected: false, cards };
  }
  for (const c of r.cards) {
    if (!c || typeof c.pending_id !== 'string') continue;
    if (typeof c.statement !== 'string' || sha(Buffer.from(c.statement, 'utf8')) !== c.statement_sha256) continue;
    if (isCardExpired(c, nowMs)) continue;
    cards.push(formatBrokerApprovalCard(c, { nowMs }));
  }
  return { connected: true, cards };
}

async function handleBrokerApprove({ socket, key, ns, pendingId, expectedSha, confirmPhrase, now }) {
  if (!socket) return { status: 400, body: { ok: false, code: 'BROKER_NOT_CONFIGURED' } };
  if (!BROKER_PID_RE.test(pendingId)) return { status: 400, body: { ok: false, code: 'PENDING_ID_BAD' } };

  // Re-fetch live card immediately before signing (WYSIWYS / TOCTOU guard)
  const r = await askReceiver(socket, { v: 1, op: 'list' }, 5000);
  if (!r || r.ok !== true || !Array.isArray(r.cards)) {
    return { status: 503, body: { ok: false, code: 'RECEIVER_UNAVAILABLE' } };
  }
  const c = r.cards.find((x) => x && x.pending_id === pendingId);
  if (!c) {
    return { status: 409, body: { ok: false, code: 'CARD_NOT_PENDING' } };
  }
  if (typeof c.statement !== 'string') {
    return { status: 409, body: { ok: false, code: 'STATEMENT_MISSING' } };
  }
  const liveSha = sha(Buffer.from(c.statement, 'utf8'));
  if (!constTimeEqualStr(liveSha, String(c.statement_sha256 ?? ''))) {
    return { status: 409, body: { ok: false, code: 'STATEMENT_HASH_MISMATCH' } };
  }
  if (!constTimeEqualStr(liveSha, expectedSha)) {
    return { status: 409, body: { ok: false, code: 'WYSIWYS_MISMATCH', message: 'Pending request changed after display; reload and review before approving.' } };
  }
  if (isCardExpired(c, now())) {
    return { status: 409, body: { ok: false, code: 'CARD_EXPIRED' } };
  }

  const view = formatBrokerApprovalCard(c, { nowMs: now() });
  if (view.highRisk) {
    const expectedPhrase = highRiskConfirmToken(c.pending_id);
    if (typeof confirmPhrase !== 'string' || !constTimeEqualStr(confirmPhrase.trim(), expectedPhrase)) {
      return {
        status: 400,
        body: {
          ok: false,
          code: 'HIGH_RISK_CONFIRM_REQUIRED',
          message: 'High-risk operation requires exact confirmation phrase: ' + expectedPhrase,
        },
      };
    }
  }

  const kv = validateOwnerKey(key);
  if (!kv.ok) {
    return { status: 500, body: { ok: false, code: kv.code, message: kv.msg } };
  }

  const sig = signStatementWithKey(key, ns, c.statement);
  if (!sig) {
    return { status: 500, body: { ok: false, code: 'SIGN_FAILED' } };
  }

  const rr = await askReceiver(socket, {
    v: 1,
    op: 'approve',
    pending_id: c.pending_id,
    op_kind: c.op_kind,
    target: c.target,
    statement_sha256: liveSha,
    sig,
  }, 60000);

  const f = outcomeFields(rr);
  const asked = rr && rr.ok === true;
  if (asked && (rr.status === 'executed' || rr.status === 'started')) {
    const note = f.attempt_ref || f.verification ? { ...f, message: describeOutcome(rr.status, f), attention: outcomeNeedsAttention(rr.status, f) } : {};
    return { status: 200, body: { ok: true, status: rr.status, pending_id: c.pending_id, ...note }, summary: view.summary };
  }
  // no usable answer after the approval was sent: the operation may have run
  const lost = !rr || typeof rr !== 'object' || (!asked && ['RECEIVER_TIMEOUT', 'RECEIVER_CLOSED', 'RECEIVER_ANSWER_BAD', 'M8_RECEIVER_INTERNAL', 'M8_RECORD_FAILED', 'M8_OUTCOME_DUPLICATE'].includes(rr.code)
    || (rr.code === 'RECEIVER_UNREACHABLE' && !['ENOENT', 'ECONNREFUSED', 'EACCES', 'ENOTDIR'].includes(rr.errno)));
  if (lost || (asked && rr.status !== 'refused')) {
    const code = f.code ?? 'OUTCOME_UNKNOWN';
    const o = { ...f, code };
    return { status: 502, body: { ok: false, status: 'unknown', ...o, message: describeOutcome('unknown', o), attention: true }, summary: view.summary, spent: true };
  }
  if (asked) {
    const o = { ...f, code: f.code ?? 'RECEIVER_REFUSED' };
    return { status: 400, body: { ok: false, status: 'refused', ...o, message: describeOutcome('refused', o) }, summary: view.summary, spent: true };
  }
  const code = typeof rr.code === 'string' ? oneLine(rr.code, 64) : 'RECEIVER_REFUSED';
  const httpStatus = (code === 'UNKNOWN_PENDING_ID' || code === 'EXPIRED' || code === 'CARD_EXPIRED') ? 409 : 400;
  return { status: httpStatus, body: { ok: false, status: 'refused', code, message: 'Refused [' + code + '].' }, ...(code === 'CHARTER_EXPIRED' ? { summary: view.summary, spent: true } : {}) };
}

async function handleBrokerReject({ socket, pendingId, now = Date.now }) {
  if (!socket) return { status: 400, body: { ok: false, code: 'BROKER_NOT_CONFIGURED' } };
  if (!BROKER_PID_RE.test(pendingId)) return { status: 400, body: { ok: false, code: 'PENDING_ID_BAD' } };

  let summary = 'Request ' + pendingId.slice(0, 12);
  try {
    const lr = await askReceiver(socket, { v: 1, op: 'list' }, 3000);
    if (lr && lr.ok === true && Array.isArray(lr.cards)) {
      const c = lr.cards.find((x) => x && x.pending_id === pendingId);
      if (c) summary = formatBrokerApprovalCard(c, { nowMs: now() }).summary;
    }
  } catch {}

  const rr = await askReceiver(socket, { v: 1, op: 'deny', pending_id: pendingId }, 15000);
  if (rr && rr.ok === true && rr.status === 'withdrawn') {
    return { status: 200, body: { ok: true, status: 'withdrawn', pending_id: pendingId }, summary };
  }
  const code = rr && typeof rr.code === 'string' ? oneLine(rr.code, 64) : 'RECEIVER_REFUSED';
  const httpStatus = (code === 'UNKNOWN_PENDING_ID' || code === 'EXPIRED' || code === 'CARD_EXPIRED') ? 409 : 400;
  return { status: httpStatus, body: { ok: false, code } };
}

async function handleGateApprove({ gateDir, key, pendingId, expectedSha, confirmPhrase, now }) {
  if (!gateDir) return { status: 400, body: { ok: false, code: 'GATE_NOT_CONFIGURED' } };
  if (!GATE_CID_RE.test(pendingId)) return { status: 400, body: { ok: false, code: 'PENDING_ID_BAD' } };

  const P = gatePaths(gateDir);
  if (!existsSync(P.config)) return { status: 400, body: { ok: false, code: 'GATE_NOT_CONFIGURED' } };
  let cfg;
  try {
    cfg = loadGateConfig(gateDir);
  } catch (e) {
    return { status: 500, body: { ok: false, code: e?.code || 'MCP_GATE_CONFIG_BAD' } };
  }

  // Re-fetch live gate card immediately before signing (WYSIWYS / TOCTOU guard)
  const card = readCard(P, pendingId);
  if (!card) return { status: 409, body: { ok: false, code: 'CARD_NOT_PENDING' } };
  if (readDenial(P, card.card_id)) return { status: 409, body: { ok: false, code: 'CARD_ALREADY_DENIED' } };
  if (existsSync(join(P.spent, card.card_id))) return { status: 409, body: { ok: false, code: 'CARD_ALREADY_USED' } };
  if (existsSync(join(P.cards, card.card_id + '.sig'))) return { status: 409, body: { ok: false, code: 'CARD_ALREADY_SIGNED' } };
  if (gateCardState(P, card) !== 'waiting') return { status: 409, body: { ok: false, code: 'CARD_NOT_PENDING' } };
  if (!cardRecorded(P, cfg, card)) return { status: 409, body: { ok: false, code: 'CARD_UNRECORDED' } };
  if (card.review && (typeof card.review !== 'object' || card.review.after_sha256 !== card.tool_def_sha256)) {
    return { status: 409, body: { ok: false, code: 'REVIEW_DIGEST_MISMATCH' } };
  }
  if (typeof card.preview !== 'string' || card.preview.length > REVIEW_MAX || sha(Buffer.from(card.preview, 'utf8')) !== card.args_sha256) {
    return { status: 409, body: { ok: false, code: 'ARGS_DIGEST_MISMATCH' } };
  }
  if (isCardExpired(card, now())) {
    return { status: 409, body: { ok: false, code: 'CARD_EXPIRED' } };
  }

  if (!declaredOperationMatches(card.declared_op, cfg.arg_rules?.[card.server + '/' + card.tool] ?? null)) {
    return { status: 409, body: { ok: false, code: 'OPERATION_MISMATCH' } };
  }
  const liveSha = sha(cardBytes(card));
  if (!constTimeEqualStr(liveSha, expectedSha)) {
    return { status: 409, body: { ok: false, code: 'WYSIWYS_MISMATCH', message: 'Pending gate card changed after display; reload and review before approving.' } };
  }

  const recentRejection = hasRecentGateTargetRejection(P, card, now());
  const highRisk = isHighRiskGateCard(card, recentRejection);
  if (highRisk) {
    const expectedPhrase = highRiskConfirmToken(card.card_id);
    if (typeof confirmPhrase !== 'string' || !constTimeEqualStr(confirmPhrase.trim(), expectedPhrase)) {
      return {
        status: 400,
        body: {
          ok: false,
          code: 'HIGH_RISK_CONFIRM_REQUIRED',
          message: 'High-risk operation requires exact confirmation phrase: ' + expectedPhrase,
        },
      };
    }
  }

  const kv = validateOwnerKey(key);
  if (!kv.ok) {
    return { status: 500, body: { ok: false, code: kv.code, message: kv.msg } };
  }

  const why = await cardApprovalRefusal(gateDir, cfg, card);
  if (why) return { status: 409, body: { ok: false, code: why } };

  let sig;
  try {
    sig = sshSign(key, NS_CALL, cardBytes(card));
  } catch {
    return { status: 500, body: { ok: false, code: 'SIGN_FAILED' } };
  }

  try {
    mcpJournal(P, {
      event: 'card-approve',
      actor: mcpActor('guard approve --web'),
      card_id: card.card_id,
      tool: card.server + '/' + card.tool,
      args_sha256: card.args_sha256,
      tool_def_sha256: card.tool_def_sha256,
      review: !!card.review,
    }, (code, msg) => {
      throw new Error(code + ': ' + msg);
    });
  } catch {
    return { status: 500, body: { ok: false, code: 'JOURNAL_WRITE_FAILED' } };
  }

  try {
    writeFileSync(join(P.cards, card.card_id + '.sig'), sig, { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if (e && e.code === 'EEXIST') return { status: 409, body: { ok: false, code: 'CARD_ALREADY_SIGNED' } };
    return { status: 500, body: { ok: false, code: 'SIG_WRITE_FAILED' } };
  }

  const view = formatGateApprovalCard(card, { recentRejection: false, cardSha256: liveSha, nowMs: now() });
  return { status: 200, body: { ok: true, status: 'approved', pending_id: card.card_id }, summary: view.summary };
}

function handleGateReject({ gateDir, pendingId, now }) {
  if (!gateDir) return { status: 400, body: { ok: false, code: 'GATE_NOT_CONFIGURED' } };
  if (!GATE_CID_RE.test(pendingId)) return { status: 400, body: { ok: false, code: 'PENDING_ID_BAD' } };

  const P = gatePaths(gateDir);
  if (!existsSync(P.config)) return { status: 400, body: { ok: false, code: 'GATE_NOT_CONFIGURED' } };
  const card = readCard(P, pendingId);
  if (!card) return { status: 409, body: { ok: false, code: 'CARD_NOT_PENDING' } };
  if (readDenial(P, card.card_id)) return { status: 409, body: { ok: false, code: 'CARD_ALREADY_DENIED' } };
  if (existsSync(join(P.spent, card.card_id))) return { status: 409, body: { ok: false, code: 'CARD_ALREADY_USED' } };
  if (isCardExpired(card, now())) return { status: 409, body: { ok: false, code: 'CARD_EXPIRED' } };

  try {
    safeMkdirSync(P.denied, { mode: 0o700 });
    writeDenialFile(
      P,
      join(P.denied, card.card_id),
      JSON.stringify({
        card_id: card.card_id,
        at: mcpTs(),
        reason: 'denied via local web ui',
        actor: mcpActor('guard approve --web'),
      }) + '\n',
    );
  } catch (e) {
    if (e && e.code === 'EEXIST') return { status: 409, body: { ok: false, code: 'CARD_ALREADY_DENIED' } };
    return { status: 500, body: { ok: false, code: 'DENY_WRITE_FAILED' } };
  }
  try {
    recordDeniedTarget(P, card, 'denied via local web ui', mcpActor('guard approve --web'));
  } catch {
    // Card denial file is already written.
  }

  try {
    mcpJournal(P, {
      event: 'card-deny',
      actor: mcpActor('guard approve --web'),
      card_id: card.card_id,
      tool: card.server + '/' + card.tool,
      args_sha256: card.args_sha256,
      reason: 'denied via local web ui',
    }, (code, msg) => {
      throw new Error(code + ': ' + msg);
    });
  } catch {
    // Denial file is already persisted; return success so retries remain blocked.
  }

  const view = formatGateApprovalCard(card, { recentRejection: false, nowMs: now() });
  return { status: 200, body: { ok: true, status: 'denied', pending_id: card.card_id }, summary: view.summary };
}

// ---------------------------------------------------------------------------
// Recent Decisions persistence across "guard approve --web" restarts.
// Owner-only file <ws>/.guard-web-recent-decisions.json (0600, regular file, symlinks rejected on read and write,
// atomic sibling-temp + fsync + rename). Stores ONLY non-secret fields: ts, time, decision, summary.
// Fail-safe: a missing, corrupt, unexpected, or symlinked file simply yields an empty history; the server never crashes.
// ---------------------------------------------------------------------------
const RECENT_FILE_NAME = '.guard-web-recent-decisions.json';
const RECENT_MAX = 50;
const RECENT_MAX_BYTES = 64 * 1024;
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const HHMM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

function recentFilePath(wsDir) {
  return wsDir ? join(resolve(wsDir), RECENT_FILE_NAME) : null;
}

function parentDirIsSafe(file) {
  try {
    const st = lstatSync(resolve(file, '..'));
    return st.isDirectory() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

function recentOutcome(o) {
  if (!o || typeof o !== 'object' || !['executed', 'started', 'unknown', 'refused'].includes(o.status)) return {};
  const f = outcomeFields(o);
  return { outcome: { status: o.status, ...f, message: describeOutcome(o.status, f), attention: o.status !== 'started' && (o.status === 'refused' || outcomeNeedsAttention(o.status, f)) } };
}

function sanitizeRecentEntry(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return null;
  if (e.decision !== 'Approved' && e.decision !== 'Rejected') return null;
  if (typeof e.time !== 'string' || !HHMM_RE.test(e.time)) return null;
  if (typeof e.summary !== 'string') return null;
  const ts = typeof e.ts === 'string' && ISO_TS_RE.test(e.ts) ? e.ts : null;
  return { ts, time: e.time, decision: e.decision, summary: e.summary.replace(/[\r\n]+/g, ' ').slice(0, 160), ...recentOutcome(e.outcome) };
}

export function loadRecentDecisions(wsDir) {
  const file = recentFilePath(wsDir);
  if (!file || !parentDirIsSafe(file)) return [];
  let fd = null;
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > RECENT_MAX_BYTES) return [];
    fd = openSync(file, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const raw = readFileSync(fd, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.v !== 1 || !Array.isArray(parsed.decisions)) return [];
    const out = [];
    for (const e of parsed.decisions) {
      const s = sanitizeRecentEntry(e);
      if (s) out.push(s);
      if (out.length >= RECENT_MAX) break;
    }
    return out;
  } catch {
    return [];
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch {} }
  }
}

export function saveRecentDecisions(wsDir, entries) {
  const file = recentFilePath(wsDir);
  if (!file || !parentDirIsSafe(file)) return false;
  let tmp = null;
  try {
    try {
      const st = lstatSync(file);
      if (st.isSymbolicLink() || !st.isFile()) return false;
    } catch (e) {
      if (!e || e.code !== 'ENOENT') return false;
    }
    const list = [];
    for (const e of Array.isArray(entries) ? entries : []) {
      const s = sanitizeRecentEntry({ ts: e && e.ts ? e.ts : null, ...(e || {}) });
      if (s) list.push({ ts: s.ts, time: s.time, decision: s.decision, summary: s.summary });
      if (list.length >= RECENT_MAX) break;
    }
    const body = JSON.stringify({ v: 1, decisions: list }) + '\n';
    tmp = file + '.tmp.' + process.pid + '.' + randomBytes(8).toString('hex');
    const fd = openSync(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW, 0o600);
    try {
      writeFileSync(fd, body, 'utf8');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(tmp, 0o600);
    renameSync(tmp, file);
    tmp = null;
    chmodSync(file, 0o600);
    return true;
  } catch {
    return false;
  } finally {
    if (tmp !== null) { try { unlinkSync(tmp); } catch {} }
  }
}

function buildHtml(nonce) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ORIMUSU Broker</title>
<style nonce="${nonce}">
:root {
  color-scheme: light;
  --bg: #ffffff;
  --surface: #ffffff;
  --surface-2: #f5f7fa;
  --text: #14181f;
  --muted: #525d6d;
  --border: #d7dce3;
  --accent: #1d5fd6;
  --ok-bg: #e7f6ec;
  --ok-fg: #146334;
  --danger: #c62828;
  --danger-bg: #fdecec;
  --danger-fg: #991b1b;
  --warn-bg: #fff5db;
  --warn-fg: #7a4f01;
  --note-bg: #eef3fb;
  --note-border: #b8cdf0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 20px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}
header h1 {
  margin: 0;
  font-size: 17px;
  font-weight: 650;
}
.controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
button {
  font: inherit;
  font-size: 13px;
  padding: 7px 12px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  cursor: pointer;
}
button:hover { opacity: 0.92; }
button:disabled { opacity: 0.5; cursor: not-allowed; }
button.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
  font-weight: 600;
}
button.danger {
  background: var(--danger);
  border-color: var(--danger);
  color: #ffffff;
  font-weight: 600;
}
.status-pill {
  font-size: 12px;
  color: var(--muted);
  padding: 4px 8px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
}
main {
  max-width: 860px;
  margin: 20px auto;
  padding: 0 16px 40px;
}
.banner {
  padding: 12px 14px;
  border-radius: 8px;
  margin-bottom: 14px;
  font-size: 13px;
  border: 1px solid var(--border);
  background: var(--surface);
}
.banner.error {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger);
}
.empty {
  text-align: center;
  padding: 44px 18px;
  color: var(--muted);
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: 10px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  margin-bottom: 14px;
}
.card.high-risk {
  border-left: 4px solid var(--danger);
}
.card-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.summary {
  font-size: 16px;
  font-weight: 650;
  margin: 0;
  word-break: break-word;
}
.badges {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}
.badge {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  padding: 3px 7px;
  border-radius: 999px;
  border: 1px solid var(--border);
}
.badge.high {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger);
}
.badge.rev {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-color: var(--ok-fg);
}
.badge.irrev {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger);
}
.meta-row {
  margin-top: 8px;
  font-size: 13px;
  color: var(--muted);
}
.risk-line {
  margin-top: 8px;
  font-size: 13px;
}
.warn-box {
  margin-top: 8px;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--warn-bg);
  color: var(--warn-fg);
  font-size: 13px;
  font-weight: 500;
}
.note-box {
  margin-top: 10px;
  padding: 9px 11px;
  border-radius: 6px;
  background: var(--note-bg);
  border: 1px solid var(--note-border);
  font-size: 13px;
}
.recent-outcome.attention { font-weight: 700; color: #b45309; }
.note-body, pre.note-box { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 240px; overflow: auto; }
.note-label {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 3px;
}
details {
  margin-top: 12px;
  border-top: 1px solid var(--border);
  padding-top: 8px;
  font-size: 12px;
}
details summary {
  cursor: pointer;
  color: var(--muted);
  font-weight: 600;
}
.kv {
  margin: 8px 0;
  display: grid;
  grid-template-columns: minmax(150px, max-content) minmax(0, 1fr);
  gap: 6px 14px;
  font-size: 12px;
}
.kv-label {
  color: var(--muted);
  font-weight: 600;
  white-space: nowrap;
}
.kv-value {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  word-break: break-all;
  overflow-wrap: anywhere;
}
details.raw-details {
  margin-top: 10px;
  border-top: 1px dashed var(--border);
  padding-top: 8px;
}
pre {
  margin: 8px 0 0;
  padding: 10px;
  border-radius: 6px;
  background: var(--surface-2);
  overflow-x: auto;
  max-height: 260px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
}
.actions {
  margin-top: 14px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.confirm-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid var(--danger);
  background: var(--surface);
  color: var(--text);
  min-width: 28ch;
  width: 32ch;
  max-width: 100%;
}
.card-msg {
  margin-top: 8px;
  font-size: 12px;
  color: var(--danger-fg);
}
.recent-section {
  margin-top: 28px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}
.recent-heading {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 650;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.recent-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.recent-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 5px 8px;
  border-radius: 6px;
  background: var(--surface-2);
  font-size: 12px;
  line-height: 1.3;
  white-space: nowrap;
  overflow: hidden;
}
.recent-time {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  color: var(--muted);
  flex: 0 0 auto;
}
.recent-badge {
  font-size: 11px;
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 4px;
  flex: 0 0 auto;
}
.recent-badge.approved {
  background: var(--ok-bg);
  color: var(--ok-fg);
}
.recent-badge.rejected {
  background: var(--danger-bg);
  color: var(--danger-fg);
}
.recent-summary {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--text);
  min-width: 0;
}
</style>
</head>
<body>
<header>
  <h1>ORIMUSU Broker</h1>
  <div class="controls">
    <button id="soundToggle" type="button">Sound: On</button>
    <button id="notifyBtn" type="button">Desktop Alerts: Off</button>
    <span id="connStatus" class="status-pill">Connecting...</span>
  </div>
</header>
<main>
  <div id="globalBanner" class="banner" hidden></div>
  <div id="cards"></div>
  <section id="recentSection" class="recent-section" hidden>
    <h2 class="recent-heading">Recent Decisions</h2>
    <ul id="recentList" class="recent-list"></ul>
  </section>
</main>
<script nonce="${nonce}">
(function () {
  'use strict';

  // Extract session token from URL fragment, persist in tab-scoped sessionStorage for reload resilience,
  // and strip the fragment immediately so it never sits in history/URL bar.
  var TOKEN_STORAGE_KEY = 'immune_guard_web_token';
  var sessionToken = '';
  var sessionExpired = false;
  function tokenFromHash() {
    if (window.location.hash && window.location.hash.indexOf('token=') !== -1) {
      var m = /(?:#|&)token=([0-9a-fA-F]+)/.exec(window.location.hash);
      if (m && m[1]) return m[1];
    }
    return '';
  }
  function readStoredToken() {
    try {
      var v = window.sessionStorage && window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
      return typeof v === 'string' && /^[0-9a-fA-F]+$/.test(v) ? v : '';
    } catch (e) {
      return '';
    }
  }
  function writeStoredToken(t) {
    try {
      if (window.sessionStorage) {
        if (t) window.sessionStorage.setItem(TOKEN_STORAGE_KEY, t);
        else window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch (e) {}
  }
  function stripHash() {
    try { window.history.replaceState(null, '', window.location.pathname || '/'); } catch (e) {}
  }
  var bootstrapCode = '';
  var bm = /^#bootstrap=([0-9a-f]{64})$/.exec(window.location.hash || '');
  if (bm) { bootstrapCode = bm[1]; stripHash(); }
  var initialHashToken = tokenFromHash();
  if (initialHashToken) {
    sessionToken = initialHashToken;
    writeStoredToken(initialHashToken);
    stripHash();
  } else {
    sessionToken = readStoredToken();
    if (window.location.hash && window.location.hash.indexOf('token=') !== -1) stripHash();
  }

  var soundEnabled = true;
  var desktopEnabled = false;
  var seenIds = new Set();
  var openDetails = new Set();
  var openRawDetails = new Set();
  var confirmDrafts = new Map();
  var cardMessages = new Map();
  var audioUnlocked = false;
  var audioCtx = null;

  var soundBtn = document.getElementById('soundToggle');
  var notifyBtn = document.getElementById('notifyBtn');
  var connStatus = document.getElementById('connStatus');
  var banner = document.getElementById('globalBanner');
  var cardsRoot = document.getElementById('cards');
  var recentSection = document.getElementById('recentSection');
  var recentList = document.getElementById('recentList');
  var lastRecentSig = '';

  function showBanner(msg, isErr) {
    if (!msg) { banner.hidden = true; banner.textContent = ''; banner.className = 'banner'; return; }
    banner.hidden = false;
    banner.textContent = msg;
    banner.className = isErr ? 'banner error' : 'banner';
  }

  // Lazy AudioContext unlock: NEVER instantiate on initial page load or while Sound is Off.
  // Instantiated and resumed only inside an explicit user gesture (click / keydown / Sound On).
  function unlockAudio() {
    if (!soundEnabled) return false;
    if (!audioCtx) {
      var Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return false;
      try { audioCtx = new Ctx(); } catch (e) { return false; }
    }
    try {
      if (audioCtx.state === 'suspended' && typeof audioCtx.resume === 'function') {
        audioCtx.resume();
      }
    } catch (e) {}
    audioUnlocked = true;
    return true;
  }

  function onUserGesture(ev) {
    if (ev && ev.target === soundBtn) return;
    if (soundEnabled && !audioUnlocked) {
      unlockAudio();
    }
  }
  if (typeof document.addEventListener === 'function') {
    document.addEventListener('click', onUserGesture, false);
    document.addEventListener('keydown', onUserGesture, false);
  }

  // Synthesized 2-tone Web Audio chime (zero external audio files).
  function playChime(highRisk) {
    if (!soundEnabled || !audioUnlocked || !audioCtx) return;
    try {
      var now = audioCtx.currentTime;
      var tones = highRisk ? [660, 440] : [523.25, 659.25];
      tones.forEach(function (freq, idx) {
        var osc = audioCtx.createOscillator();
        var gain = audioCtx.createGain();
        osc.type = highRisk ? 'triangle' : 'sine';
        osc.frequency.setValueAtTime(freq, now + idx * 0.14);
        gain.gain.setValueAtTime(0.001, now + idx * 0.14);
        gain.gain.exponentialRampToValueAtTime(0.08, now + idx * 0.14 + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.14 + 0.13);
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start(now + idx * 0.14);
        osc.stop(now + idx * 0.14 + 0.14);
      });
    } catch (e) {}
  }

  function updateNotifyLabel() {
    if (typeof window.Notification === 'undefined') {
      notifyBtn.textContent = 'Desktop Alerts: Unsupported';
      notifyBtn.disabled = true;
      return;
    }
    if (window.Notification.permission === 'denied') {
      notifyBtn.textContent = 'Desktop Alerts: Blocked';
      desktopEnabled = false;
      return;
    }
    if (window.Notification.permission === 'granted' && desktopEnabled) {
      notifyBtn.textContent = 'Desktop Alerts: Enabled';
    } else {
      notifyBtn.textContent = 'Desktop Alerts: Off';
    }
  }

  soundBtn.addEventListener('click', function () {
    soundEnabled = !soundEnabled;
    soundBtn.textContent = soundEnabled ? 'Sound: On' : 'Sound: Off';
    if (soundEnabled && unlockAudio()) playChime(false);
  });

  notifyBtn.addEventListener('click', function () {
    if (typeof window.Notification === 'undefined') return;
    if (window.Notification.permission === 'granted') {
      desktopEnabled = !desktopEnabled;
      updateNotifyLabel();
      return;
    }
    window.Notification.requestPermission().then(function (perm) {
      desktopEnabled = (perm === 'granted');
      updateNotifyLabel();
    }).catch(function () { updateNotifyLabel(); });
  });
  updateNotifyLabel();

  function notifyNewCard(card) {
    playChime(!!card.highRisk);
    if (desktopEnabled && typeof window.Notification !== 'undefined' && window.Notification.permission === 'granted') {
      try {
        var title = card.highRisk ? 'HIGH RISK \\u00b7 ORIMUSU Broker' : 'ORIMUSU Broker';
        var notif = new window.Notification(title, {
          body: card.summary || card.op_kind,
        });
        notif.onclick = function () {
          try { if (typeof window.focus === 'function') window.focus(); } catch (e) {}
          try { if (typeof notif.close === 'function') notif.close(); } catch (e) {}
        };
      } catch (e) {}
    }
  }

  function apiFetch(path, opts) {
    var headers = Object.assign({ 'Authorization': 'Bearer ' + sessionToken }, (opts && opts.headers) || {});
    return window.fetch(path, Object.assign({}, opts, { headers: headers, credentials: 'omit' }));
  }

  function submitDecision(card, action) {
    var key = card.source + ':' + card.pending_id;
    var payload = {
      source: card.source,
      pending_id: card.pending_id,
    };
    if (action === 'approve') {
      payload.expected_statement_sha256 = card.statement_sha256;
      if (card.highRisk) {
        payload.confirm_phrase = (confirmDrafts.get(key) || '').trim();
      }
    }
    apiFetch(action === 'approve' ? '/api/approve' : '/api/reject', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }).then(function (res) {
      return res.json().then(function (data) { return { status: res.status, data: data }; });
    }).then(function (r) {
      if (r.status === 401) {
        sessionToken = '';
        sessionExpired = true;
        writeStoredToken('');
        connStatus.textContent = 'Disconnected';
        showBanner('Session expired (HTTP 401) — paste the new URL from your terminal (including #token=...).', true);
        return;
      }
      if (r.data && r.data.ok) {
        confirmDrafts.delete(key);
        cardMessages.delete(key);
        pollCards();
      } else {
        cardMessages.set(key, (r.data && (r.data.message || r.data.code)) || ('Request failed (HTTP ' + r.status + ')'));
        pollCards();
      }
    }).catch(function () {
      cardMessages.set(key, 'Local server unreachable.');
      pollCards();
    });
  }

  // Phase 3b (I-3): rendered card DOM entries keyed by card key, so unchanged cards keep their DOM
  // (focus, caret, typed confirmation text, <details> open state) across 1.5 s polls.
  var renderedCards = new Map();
  var emptyNode = null;

  function cardKey(card) {
    return card.source + ':' + card.pending_id;
  }

  // Everything that defines the approval snapshot and its risk controls, EXCLUDING the live expiry text
  // (expiresDisplay changes every minute and must not force a re-render).
  function cardSnapshotSignature(card) {
    var d = card.details || {};
    return JSON.stringify([
      card.source,
      card.pending_id,
      card.statement_sha256,
      d.statement_sha256 === undefined ? null : d.statement_sha256,
      !!card.highRisk,
      !!card.recentRejection,
      card.confirmToken === undefined ? null : card.confirmToken,
      card.summary,
      card.riskLine,
      card.warning === undefined ? null : card.warning,
      card.reversible === undefined ? null : card.reversible,
      card.reversibilityLabel === undefined ? null : card.reversibilityLabel,
      card.badge === undefined ? null : card.badge,
      card.requesterNote === undefined ? null : card.requesterNote,
      card.amount === undefined ? null : card.amount,
      card.sourceLabel,
      card.op_kind,
      card.target,
      d.source === undefined ? null : d.source,
      d.op_kind === undefined ? null : d.op_kind,
      d.target === undefined ? null : d.target,
      Array.isArray(d.full_shas) ? d.full_shas : null,
      d.full_payload === undefined ? null : d.full_payload,
      card.argsLabel || null,
      card.what_full || null,
      card.riskClass || null,
      card.reversibility || null,
    ]);
  }

  function expiryText(card) {
    return 'Expires: ' + card.expiresDisplay + (card.amount ? ('  ·  Amount: ' + card.amount) : '');
  }

  function buildCardEntry(card) {
    var key = cardKey(card);
    var el = document.createElement('section');
      el.className = card.highRisk ? 'card high-risk' : 'card';

      var top = document.createElement('div');
      top.className = 'card-top';
      var sum = document.createElement('h2');
      sum.className = 'summary';
      sum.textContent = card.summary;
      top.appendChild(sum);

      var badges = document.createElement('div');
      badges.className = 'badges';
      if (card.highRisk) {
        var bHr = document.createElement('span');
        bHr.className = 'badge high';
        bHr.textContent = 'HIGH RISK';
        badges.appendChild(bHr);
      }
      if (card.reversibilityLabel === 'REVERSIBLE') {
        var bRev = document.createElement('span');
        bRev.className = 'badge rev';
        bRev.textContent = 'REVERSIBLE';
        badges.appendChild(bRev);
      } else if (card.reversibilityLabel === 'IRREVERSIBLE') {
        var bIrr = document.createElement('span');
        bIrr.className = 'badge irrev';
        bIrr.textContent = 'IRREVERSIBLE';
        badges.appendChild(bIrr);
      }
      top.appendChild(badges);
      el.appendChild(top);

      var risk = document.createElement('div');
      risk.className = 'risk-line';
      risk.textContent = card.riskLine;
      el.appendChild(risk);

      if (card.warning) {
        var warn = document.createElement('div');
        warn.className = 'warn-box';
        warn.textContent = card.warning;
        el.appendChild(warn);
      }

      var meta = document.createElement('div');
      meta.className = 'meta-row';
      meta.textContent = expiryText(card);
      el.appendChild(meta);

      if (card.riskClass) {
        var rc = document.createElement('div');
        rc.className = 'meta-row';
        rc.textContent = 'Risk class: ' + card.riskClass + ' · ' + card.reversibility;
        el.appendChild(rc);
      }
      if (card.source === 'mcp-broker' && card.what_full && card.what_full !== card.summary) {
        var wb = document.createElement('pre');
        wb.className = 'note-box';
        wb.textContent = 'What happens: ' + card.what_full;
        el.appendChild(wb);
      }
      if (card.argsLabel) {
        var argsBox = document.createElement('div');
        argsBox.className = 'note-box';
        var argsLabel = document.createElement('div');
        argsLabel.className = 'note-label';
        argsLabel.textContent = card.argsLabel;
        var argsBody = document.createElement('div');
        argsBody.className = 'note-body';
        argsBody.textContent = card.what_full || card.what || '';
        argsBox.appendChild(argsLabel);
        argsBox.appendChild(argsBody);
        el.appendChild(argsBox);
      }
      if (card.requesterNote) {
        var noteBox = document.createElement('div');
        noteBox.className = 'note-box';
        var noteLabel = document.createElement('div');
        noteLabel.className = 'note-label';
        noteLabel.textContent = "Agent's description (agent-supplied)";
        var noteBody = document.createElement('div');
        noteBody.className = 'note-body';
        noteBody.textContent = card.requesterNoteFull || card.requesterNote;
        noteBox.appendChild(noteLabel);
        noteBox.appendChild(noteBody);
        el.appendChild(noteBox);
      }

      function humanShaLabel(rawLabel) {
        var s = String(rawLabel || '').trim();
        var map = {
          artifact_sha: 'Artifact SHA',
          artifact_sha256: 'Artifact SHA-256',
          current_sha: 'Current SHA',
          previous_sha: 'Previous SHA',
          from_sha: 'From SHA',
          target_sha: 'Target SHA',
          new_sha: 'New SHA',
          to_sha: 'To SHA',
          commit_sha: 'Commit SHA',
          head_sha: 'Head SHA',
          args_sha256: 'Arguments SHA-256',
          tool_def_sha256: 'Tool Definition SHA-256',
        };
        if (Object.prototype.hasOwnProperty.call(map, s)) return map[s];
        var words = s.split(/[\\s_-]+/).filter(Boolean).map(function (w) {
          var lw = w.toLowerCase();
          if (lw === 'sha') return 'SHA';
          if (lw === 'sha256') return 'SHA-256';
          if (lw === 'id') return 'ID';
          if (lw === 'url') return 'URL';
          return lw.charAt(0).toUpperCase() + lw.slice(1);
        });
        return words.length ? words.join(' ') : 'SHA';
      }

      function formatRawStatement(raw) {
        var text = String(raw || '');
        if (!text) return '';
        var nl = text.indexOf('\\n');
        if (nl > 0 && text.slice(0, nl).indexOf('IMMUNE-APPROVAL-') === 0) {
          var head = text.slice(0, nl);
          var rest = text.slice(nl + 1).trim();
          try {
            return head + '\\n' + JSON.stringify(JSON.parse(rest), null, 2);
          } catch (e) {
            return text;
          }
        }
        try {
          var parsed = JSON.parse(text);
          if (parsed && typeof parsed === 'object') return JSON.stringify(parsed, null, 2);
        } catch (e) {}
        return text;
      }

      var details = document.createElement('details');
      details.className = 'card-details';
      if (openDetails.has(key)) details.open = true;
      details.addEventListener('toggle', function () {
        if (details.open) openDetails.add(key); else openDetails.delete(key);
      });
      var dSum = document.createElement('summary');
      dSum.textContent = 'Details';
      details.appendChild(dSum);

      var kv = document.createElement('div');
      kv.className = 'kv';
      var d = card.details || {};
      var pairs = [
        ['Operation', d.op_kind || card.op_kind],
        ['Target', d.target || card.target],
        ['Expires', card.expiresDisplay || ''],
      ];
      if (card.amount) {
        pairs.push(['Amount', card.amount]);
      }
      if (Array.isArray(d.full_shas)) {
        d.full_shas.forEach(function (item) { pairs.push([humanShaLabel(item.label), item.value]); });
      }
      pairs.push(['Source', d.source || card.sourceLabel]);
      pairs.push(['Pending ID', d.pending_id || card.pending_id]);
      pairs.push(['Statement hash', d.statement_sha256 || card.statement_sha256]);
      var detailExpiryNode = null;
      pairs.forEach(function (pair) {
        var kEl = document.createElement('div');
        kEl.className = 'kv-label';
        kEl.textContent = pair[0];
        var vEl = document.createElement('div');
        vEl.className = 'kv-value';
        vEl.textContent = pair[1];
        if (pair[0] === 'Expires') detailExpiryNode = vEl;
        kv.appendChild(kEl); kv.appendChild(vEl);
      });
      details.appendChild(kv);

      var rawDetails = document.createElement('details');
      rawDetails.className = 'raw-details';
      if (openRawDetails.has(key)) rawDetails.open = true;
      rawDetails.addEventListener('toggle', function () {
        if (rawDetails.open) openRawDetails.add(key); else openRawDetails.delete(key);
      });
      var rawSum = document.createElement('summary');
      rawSum.textContent = card.argsLabel ? card.argsLabel + ' (raw)' : 'Technical / Raw signed statement';
      rawDetails.appendChild(rawSum);

      var pre = document.createElement('pre');
      pre.textContent = formatRawStatement(d.full_payload || '');
      rawDetails.appendChild(pre);
      details.appendChild(rawDetails);
      el.appendChild(details);

      var actions = document.createElement('div');
      actions.className = 'actions';
      var inp = null;

      if (card.highRisk) {
        var inp = document.createElement('input');
        inp.type = 'text';
        inp.className = 'confirm-input';
        inp.placeholder = 'Type: ' + card.confirmToken;
        inp.value = confirmDrafts.get(key) || '';
        inp.addEventListener('input', function () {
          confirmDrafts.set(key, inp.value);
          approveBtn.disabled = inp.value.trim() !== card.confirmToken;
        });
        actions.appendChild(inp);
      }

      var approveBtn = document.createElement('button');
      approveBtn.type = 'button';
      approveBtn.className = 'primary';
      approveBtn.textContent = card.highRisk ? 'Confirm & Approve' : 'Approve';
      if (card.highRisk) {
        approveBtn.disabled = (confirmDrafts.get(key) || '').trim() !== card.confirmToken;
      }
      approveBtn.addEventListener('click', function () {
        approveBtn.disabled = true;
        submitDecision(card, 'approve');
      });
      actions.appendChild(approveBtn);

      var rejectBtn = document.createElement('button');
      rejectBtn.type = 'button';
      rejectBtn.className = 'danger';
      rejectBtn.textContent = 'Reject';
      rejectBtn.addEventListener('click', function () {
        rejectBtn.disabled = true;
        submitDecision(card, 'reject');
      });
      actions.appendChild(rejectBtn);

      el.appendChild(actions);

      return {
        el: el, sig: cardSnapshotSignature(card), expiryNode: meta, detailExpiryNode: detailExpiryNode, msgNode: null, input: inp || null,
        approveBtn: approveBtn, rejectBtn: rejectBtn, highRisk: !!card.highRisk, confirmToken: card.confirmToken,
      };
  }

  // Keep the per-card result message in sync without rebuilding the card.
  function syncCardMessage(entry, key) {
    if (cardMessages.has(key)) {
      if (!entry.msgNode) {
        entry.msgNode = document.createElement('div');
        entry.msgNode.className = 'card-msg';
        entry.el.appendChild(entry.msgNode);
      }
      var text = cardMessages.get(key);
      if (entry.msgNode.textContent !== text) entry.msgNode.textContent = text;
    } else if (entry.msgNode) {
      if (entry.msgNode.parentNode) entry.msgNode.parentNode.removeChild(entry.msgNode);
      entry.msgNode = null;
    }
  }

  // A reused card keeps the button state a fresh render would give it: after a refused or failed decision
  // the buttons are usable again (previously every poll rebuilt the card and re-enabled them).
  function resetButtonsAfterResult(entry, key) {
    if (!cardMessages.has(key)) return;
    entry.rejectBtn.disabled = false;
    entry.approveBtn.disabled = entry.highRisk
      ? ((entry.input ? entry.input.value : (confirmDrafts.get(key) || '')).trim() !== entry.confirmToken)
      : false;
  }

  function forgetCard(key) {
    renderedCards.delete(key);
    confirmDrafts.delete(key);
    openDetails.delete(key);
    openRawDetails.delete(key);
    cardMessages.delete(key);
  }

  // Place desired children of cardsRoot in order, moving a node only when it is not already in place
  // (a moved node loses focus in browsers).
  function placeChildren(desired) {
    for (var i = 0; i < desired.length; i++) {
      var node = desired[i];
      if (cardsRoot.childNodes[i] === node) continue;
      if (i < cardsRoot.childNodes.length) cardsRoot.insertBefore(node, cardsRoot.childNodes[i]);
      else cardsRoot.appendChild(node);
    }
    while (cardsRoot.childNodes.length > desired.length) {
      cardsRoot.removeChild(cardsRoot.childNodes[cardsRoot.childNodes.length - 1]);
    }
  }

  function renderCards(cards) {
    var count = cards.length;
    document.title = count > 0 ? ('(' + count + ') ORIMUSU Broker') : 'ORIMUSU Broker';

    if (count === 0) {
      renderedCards.forEach(function (_entry, key) { forgetCard(key); });
      if (!emptyNode) {
        emptyNode = document.createElement('div');
        emptyNode.className = 'empty';
        emptyNode.textContent = 'No pending approval requests. Waiting calmly...';
      }
      placeChildren([emptyNode]);
      return;
    }

    var present = new Set();
    var desired = [];
    cards.forEach(function (card) {
      var key = cardKey(card);
      if (present.has(key)) return;
      present.add(key);
      var sig = cardSnapshotSignature(card);
      var entry = renderedCards.get(key);
      if (entry && entry.sig === sig) {
        // Same card, same approval snapshot: reuse the existing DOM in place and update only the live expiry text.
        var exp = expiryText(card);
        if (entry.expiryNode.textContent !== exp) entry.expiryNode.textContent = exp;
        if (entry.detailExpiryNode && entry.detailExpiryNode.textContent !== (card.expiresDisplay || '')) {
          entry.detailExpiryNode.textContent = card.expiresDisplay || '';
        }
      } else {
        // New card, or its snapshot / risk controls changed: drop any draft typed for the old snapshot
        // and render the new snapshot (WYSIWYS: never carry an old confirmation over).
        if (entry) {
          confirmDrafts.delete(key);
          cardMessages.delete(key);
        }
        entry = buildCardEntry(card);
        renderedCards.set(key, entry);
      }
      syncCardMessage(entry, key);
      resetButtonsAfterResult(entry, key);
      desired.push(entry.el);
    });
    var gone = [];
    renderedCards.forEach(function (_entry, key) { if (!present.has(key)) gone.push(key); });
    gone.forEach(function (key) { forgetCard(key); });
    placeChildren(desired);
  }

  function renderRecent(items) {
    var list = Array.isArray(items) ? items : [];
    var sig = JSON.stringify(list);
    if (sig === lastRecentSig) return;
    lastRecentSig = sig;
    if (!recentSection || !recentList) return;
    if (list.length === 0) {
      recentSection.hidden = true;
      recentList.textContent = '';
      return;
    }
    recentSection.hidden = false;
    recentList.textContent = '';
    list.forEach(function (item) {
      var li = document.createElement('li');
      li.className = 'recent-item';
      var tEl = document.createElement('span');
      tEl.className = 'recent-time';
      tEl.textContent = String(item.time || '');
      var bEl = document.createElement('span');
      var isApproved = item.decision === 'Approved';
      bEl.className = isApproved ? 'recent-badge approved' : 'recent-badge rejected';
      bEl.textContent = isApproved ? 'Approved' : 'Rejected';
      var sEl = document.createElement('span');
      sEl.className = 'recent-summary';
      sEl.textContent = String(item.summary || '');
      li.appendChild(tEl);
      li.appendChild(bEl);
      li.appendChild(sEl);
      if (item.outcome && item.outcome.message) {
        var oEl = document.createElement('span');
        oEl.className = item.outcome.attention ? 'recent-outcome attention' : 'recent-outcome';
        oEl.textContent = ' — ' + String(item.outcome.message);
        li.appendChild(oEl);
      }
      recentList.appendChild(li);
    });
  }

  function pollCards() {
    if (!sessionToken) {
      if (sessionExpired) {
        connStatus.textContent = 'Disconnected';
        showBanner('Session expired (HTTP 401) — paste the new URL from your terminal (including #token=...).', true);
      } else {
        connStatus.textContent = 'No token';
        showBanner('Missing session token. Open the full URL printed in your terminal (including #token=...).', true);
      }
      return;
    }
    apiFetch('/api/cards', { method: 'GET' })
      .then(function (res) {
        if (res.status === 401) {
          sessionToken = '';
          sessionExpired = true;
          writeStoredToken('');
          connStatus.textContent = 'Disconnected';
          showBanner('Session expired (HTTP 401) — paste the new URL from your terminal (including #token=...).', true);
          return null;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (data) {
        if (!data) return;
        sessionExpired = false;
        showBanner('', false);
        connStatus.textContent = 'Connected';
        var cards = Array.isArray(data.cards) ? data.cards : [];
        cards.forEach(function (c) {
          var id = c.source + ':' + c.pending_id;
          if (!seenIds.has(id)) {
            seenIds.add(id);
            notifyNewCard(c);
          }
        });
        // Bound the tab-lifetime dedup set: active cards are always kept, oldest inactive ids are evicted FIFO.
        var seenActive = new Set();
        cards.forEach(function (c) { seenActive.add(c.source + ':' + c.pending_id); });
        // Keep seenIds in last-seen order so a transiently missed active card is not an eviction candidate.
        seenActive.forEach(function (id) { if (seenIds.has(id)) { seenIds.delete(id); seenIds.add(id); } });
        if (seenIds.size > 1000) {
          var seenIter = seenIds.values();
          while (seenIds.size > 1000) {
            var seenNext = seenIter.next();
            if (seenNext.done) break;
            if (!seenActive.has(seenNext.value)) seenIds.delete(seenNext.value);
          }
        }
        renderCards(cards);
        renderRecent(data.recent_decisions);
      })
      .catch(function (err) {
        connStatus.textContent = 'Disconnected';
        showBanner('Unable to reach local approval server (' + (err && err.message || 'error') + ').', true);
      });
  }

  // Same-tab reconnect after a fixed-port restart: pasting the new #token=... URL into the already open tab
  // fires hashchange (no reload). Adopt the new token, save to sessionStorage, strip it from the URL,
  // clear the error, and poll now. The server still rejects the OLD token with 401.
  if (typeof window.addEventListener === 'function') {
    window.addEventListener('hashchange', function () {
      var next = tokenFromHash();
      if (!next) return;
      sessionToken = next;
      sessionExpired = false;
      writeStoredToken(next);
      stripHash();
      showBanner('', false);
      connStatus.textContent = 'Connecting...';
      pollCards();
    });
  }

  if (bootstrapCode) {
    window.fetch('/api/bootstrap', { method: 'POST', headers: { 'Authorization': 'Bearer ' + bootstrapCode }, credentials: 'omit' })
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (data) {
        if (data && data.ok && typeof data.token === 'string' && /^[0-9a-f]+$/.test(data.token)) {
          sessionToken = data.token;
          sessionExpired = false;
          writeStoredToken(data.token);
        }
      })
      .catch(function () {})
      .then(function () { pollCards(); window.setInterval(pollCards, 1500); });
  } else {
    pollCards();
    window.setInterval(pollCards, 1500);
  }
})();
</script>
</body>
</html>
`;
}

/**
 * Start the local Web approval UI server on 127.0.0.1:0.
 * Returns { port, url, token, server, close() }.
 */
export async function startWebApproveServer({
  socket,
  key,
  dir,
  gateDir,
  ns,
  port = 0,
  now = Date.now,
  platform = process.platform,
  noNativeNotify = false,
  pollIntervalMs = 1500,
  onLog = null,
  notifiedKeysMax = NOTIFIED_KEYS_MAX,
  execFileFn = execFile,
  env = process.env,
  timeZone,
} = {}) {
  const listenPort = parseWebPort(port);
  const os = checkSupportedOs(platform);
  if (!os.ok) {
    throw Object.assign(new Error(os.code + ': ' + os.next), { code: os.code, exitCode: 2 });
  }

  const effectiveGateDir = gateDir !== undefined ? gateDir : (dir ? resolve(dir) : null);
  const hasSocket = typeof socket === 'string' && socket.length > 0;
  if (!hasSocket && !effectiveGateDir) {
    throw Object.assign(new Error('--dir or --socket is required.'), { code: 'GUARD_USAGE', exitCode: 2 });
  }
  if (hasSocket && !isAbsolute(socket)) {
    throw Object.assign(new Error('--socket must be an absolute path.'), { code: 'GUARD_USAGE', exitCode: 2 });
  }

  const kv = validateOwnerKey(key);
  if (!kv.ok) {
    throw Object.assign(new Error(kv.code + ': ' + kv.msg), { code: kv.code, exitCode: 2 });
  }

  const nsr = hasSocket ? approveNamespace({ socket, dir, ns }) : { ns: NS_DEFAULT, source: 'default' };
  if (nsr.error) {
    throw Object.assign(new Error(nsr.error + ': expected namespace ' + nsr.expected), { code: nsr.error, exitCode: 1 });
  }

  const sessionToken = randomBytes(32).toString('hex');
  // one single-use, short-lived code that the browser started by --open exchanges for the session token
  let bootstrap = null;
  const endBootstrap = () => {
    if (!bootstrap) return;
    clearTimeout(bootstrap.timer);
    dropFile(bootstrap.file);
    bootstrap = null;
  };
  let boundPort = 0;
  // Persist under the owner workspace (dir, else gateDir); restored newest-first on start.
  const recentWsDir = typeof dir === 'string' && dir ? dir : (typeof gateDir === 'string' && gateDir ? gateDir : null);
  const recentDecisions = loadRecentDecisions(recentWsDir).map((e, i) => ({ id: -(i + 1), ...e }));
  let decisionSeq = 0;
  const safeLog = typeof onLog === 'function' ? createSafeWriter(onLog) : null;
  const emitLog = (eventType, summary, atMs = now()) => {
    if (!safeLog) return;
    safeLog(formatTerminalLogLine(eventType, summary, atMs, { timeZone }));
  };

  const notifiedKeys = new Set();
  const trackedPending = new Map();
  const resolvedKeys = new Set();
  let polling = false;
  let closed = false;

  const pollOnce = async () => {
    if (polling || closed) return;
    polling = true;
    try {
      const nowMs = now();
      const brokerRes = hasSocket ? await listPendingBrokerCards(socket, nowMs) : { connected: false, cards: [] };
      const gateRes = effectiveGateDir ? listPendingGateCards(effectiveGateDir, nowMs) : { active: false, cards: [] };
      const cards = [...brokerRes.cards, ...gateRes.cards];
      const currentKeys = new Set();

      for (const c of cards) {
        const k = c.source + ':' + c.pending_id;
        currentKeys.add(k);
        if (!notifiedKeys.has(k)) {
          notifiedKeys.add(k);
          trackedPending.set(k, {
            summary: c.summary,
            expires_at: c.expires_at,
            high_risk: Boolean(c.highRisk),
          });
          emitLog('Pending', c.summary, nowMs);
          sendNativeNotification({
            title: c.highRisk ? 'HIGH RISK · ORIMUSU Broker' : 'ORIMUSU Broker',
            body: c.summary,
            platform,
            disabled: noNativeNotify,
            env,
            execFileFn,
          });
        }
      }

      for (const [k, meta] of [...trackedPending.entries()]) {
        if (!currentKeys.has(k)) {
          trackedPending.delete(k);
          if (resolvedKeys.has(k)) {
            resolvedKeys.delete(k);
          } else {
            emitLog('Expired', meta.summary, nowMs);
          }
        } else if (meta.expires_at && isCardExpired(meta.expires_at, nowMs)) {
          trackedPending.delete(k);
          if (!resolvedKeys.has(k)) {
            emitLog('Expired', meta.summary, nowMs);
          }
        }
      }
      // Keep the dedup sets bounded for long-running servers (active pending keys are never evicted).
      touchNotifiedKeys(notifiedKeys, currentKeys);
      pruneNotifiedKeys(notifiedKeys, currentKeys, notifiedKeysMax);
      pruneNotifiedKeys(resolvedKeys, currentKeys, notifiedKeysMax);
    } catch {
      // Best-effort watcher; never crash the server.
    } finally {
      polling = false;
    }
  };

  const recordDecision = (decision, summary, source, pendingId, outcome = null) => {
    const atMs = now();
    if (source && pendingId) {
      const k = source + ':' + pendingId;
      resolvedKeys.add(k);
      trackedPending.delete(k);
    }
    recentDecisions.unshift({
      id: ++decisionSeq,
      ts: new Date(atMs).toISOString(),
      time: formatLocalHHMM(atMs),
      decision,
      summary: String(summary || '').replace(/[\r\n]+/g, ' ').slice(0, 160),
      ...recentOutcome(outcome),
    });
    if (recentDecisions.length > RECENT_MAX) recentDecisions.length = RECENT_MAX;
    if (recentWsDir) saveRecentDecisions(recentWsDir, recentDecisions);
    const oc = recentOutcome(outcome).outcome;
    emitLog(decision, summary, atMs);
    if (oc) emitLog(oc.attention ? 'CHECK' : 'Result', oc.message, atMs);
  };

  const server = createServer(async (req, res) => {
    try {
      const expectedHost = '127.0.0.1:' + boundPort;
      const expectedOrigin = 'http://127.0.0.1:' + boundPort;

      // 1. Strict Host header validation on EVERY request (DNS rebinding defense)
      if (req.headers.host !== expectedHost) {
        sendJson(res, 403, { ok: false, code: 'FORBIDDEN_HOST' });
        return;
      }

      const rawUrl = typeof req.url === 'string' ? req.url : '/';
      const qIdx = rawUrl.indexOf('?');
      const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
      const method = (req.method || 'GET').toUpperCase();

      // 2. HTML root page (nonced strict CSP, no token required on GET /, token stays in #fragment)
      if (pathname === '/' || pathname === '/index.html') {
        if (method !== 'GET') {
          sendJson(res, 405, { ok: false, code: 'METHOD_NOT_ALLOWED' }, { Allow: 'GET' });
          return;
        }
        const nonce = randomBytes(16).toString('base64');
        const html = buildHtml(nonce);
        const csp = "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        res.writeHead(200, {
          ...baseSecurityHeaders(csp),
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': String(Buffer.byteLength(html)),
        });
        res.end(html);
        return;
      }

      if (pathname === '/api/bootstrap') {
        if (method !== 'POST') {
          sendJson(res, 405, { ok: false, code: 'METHOD_NOT_ALLOWED' }, { Allow: 'POST' });
          return;
        }
        if (req.headers.origin !== expectedOrigin) {
          sendJson(res, 403, { ok: false, code: 'FORBIDDEN_ORIGIN' });
          return;
        }
        const b = bootstrap;
        if (!b || now() >= b.expires || !constTimeEqualStr(extractRequestToken(req), b.code)) {
          if (b && now() >= b.expires) endBootstrap();
          sendJson(res, 401, { ok: false, code: 'UNAUTHORIZED' });
          return;
        }
        endBootstrap();
        sendJson(res, 200, { ok: true, token: sessionToken });
        return;
      }

      // 3. API routes: enforce strict method, Origin, and constant-time token checks
      if (pathname === '/api/cards') {
        if (method !== 'GET') {
          sendJson(res, 405, { ok: false, code: 'METHOD_NOT_ALLOWED' }, { Allow: 'GET' });
          return;
        }
        if (req.headers.origin !== undefined && req.headers.origin !== expectedOrigin) {
          sendJson(res, 403, { ok: false, code: 'FORBIDDEN_ORIGIN' });
          return;
        }
        const sfs = req.headers['sec-fetch-site'];
        if (sfs !== undefined && sfs !== 'same-origin' && sfs !== 'none') {
          sendJson(res, 403, { ok: false, code: 'FORBIDDEN_ORIGIN' });
          return;
        }
        if (!constTimeEqualStr(extractRequestToken(req), sessionToken)) {
          sendJson(res, 401, { ok: false, code: 'UNAUTHORIZED' });
          return;
        }

        const nowMs = now();
        const brokerRes = hasSocket ? await listPendingBrokerCards(socket, nowMs) : { connected: false, cards: [] };
        const gateRes = effectiveGateDir ? listPendingGateCards(effectiveGateDir, nowMs) : { active: false, cards: [] };
        sendJson(res, 200, {
          ok: true,
          broker_connected: brokerRes.connected,
          gate_active: gateRes.active,
          cards: [...brokerRes.cards, ...gateRes.cards],
          recent_decisions: recentDecisions,
          server_time: new Date(nowMs).toISOString(),
        });
        return;
      }

      if (pathname === '/api/approve' || pathname === '/api/reject') {
        // State-changing endpoints MUST be POST only (GET is strictly forbidden)
        if (method !== 'POST') {
          sendJson(res, 405, { ok: false, code: 'METHOD_NOT_ALLOWED' }, { Allow: 'POST' });
          return;
        }
        // Strict Origin header REQUIRED on all state-changing POST requests
        if (req.headers.origin !== expectedOrigin) {
          sendJson(res, 403, { ok: false, code: 'FORBIDDEN_ORIGIN' });
          return;
        }
        // Constant-time token verification
        if (!constTimeEqualStr(extractRequestToken(req), sessionToken)) {
          sendJson(res, 401, { ok: false, code: 'UNAUTHORIZED' });
          return;
        }

        let body;
        try {
          body = await readJsonBody(req);
        } catch (e) {
          sendJson(res, e.status || 400, { ok: false, code: e.code || 'BODY_BAD' });
          return;
        }

        const source = typeof body.source === 'string' ? body.source : '';
        const pendingId = typeof body.pending_id === 'string' ? body.pending_id : '';
        if (source !== 'mcp-broker' && source !== 'mcp-gate') {
          sendJson(res, 400, { ok: false, code: 'SOURCE_BAD' });
          return;
        }

        if (pathname === '/api/approve') {
          const expectedSha = typeof body.expected_statement_sha256 === 'string' ? body.expected_statement_sha256 : '';
          if (!HEX64_RE.test(expectedSha)) {
            sendJson(res, 400, { ok: false, code: 'EXPECTED_SHA_REQUIRED' });
            return;
          }
          const confirmPhrase = typeof body.confirm_phrase === 'string' ? body.confirm_phrase : undefined;
          const result = source === 'mcp-broker'
            ? await handleBrokerApprove({ socket: hasSocket ? socket : null, key, ns: nsr.ns, pendingId, expectedSha, confirmPhrase, now })
            : await handleGateApprove({ gateDir: effectiveGateDir, key, pendingId, expectedSha, confirmPhrase, now });
          if (result.status === 200 && result.body && result.body.ok) {
            const b = result.body;
            recordDecision('Approved', result.summary, source, pendingId, b.message ? b : null);
          } else if (result.spent) {
            recordDecision('Approved', result.summary, source, pendingId, result.body);
          }
          sendJson(res, result.status, result.body);
          return;
        }

        // POST /api/reject
        const result = source === 'mcp-broker'
          ? await handleBrokerReject({ socket: hasSocket ? socket : null, pendingId, now })
          : handleGateReject({ gateDir: effectiveGateDir, pendingId, now });
        if (result.status === 200 && result.body && result.body.ok) {
          recordDecision('Rejected', result.summary, source, pendingId);
        }
        sendJson(res, result.status, result.body);
        return;
      }

      sendJson(res, 404, { ok: false, code: 'NOT_FOUND' });
    } catch {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, code: 'INTERNAL_ERROR' });
      }
    }
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(listenPort, '127.0.0.1', () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });

  const addr = server.address();
  boundPort = typeof addr === 'object' && addr ? addr.port : 0;
  const url = 'http://127.0.0.1:' + boundPort + '/#token=' + sessionToken;

  let watchTimer = null;
  if (typeof pollIntervalMs === 'number' && pollIntervalMs > 0) {
    watchTimer = setInterval(() => {
      void pollOnce();
    }, pollIntervalMs);
    if (typeof watchTimer.unref === 'function') watchTimer.unref();
    void pollOnce();
  }

  const close = () => new Promise((resolveClose) => {
    closed = true;
    endBootstrap();
    if (watchTimer) {
      clearInterval(watchTimer);
      watchTimer = null;
    }
    try {
      server.close(() => resolveClose());
    } catch {
      resolveClose();
    }
  });

  const launchFile = () => {
    endBootstrap();
    const code = randomBytes(32).toString('hex');
    const file = writeLaunchFile(recentWsDir, boundPort, code);
    if (!file) return null;
    const timer = setTimeout(endBootstrap, BOOTSTRAP_TTL_MS);
    timer.unref?.();
    bootstrap = { code, file, expires: now() + BOOTSTRAP_TTL_MS, timer };
    return file;
  };
  return { port: boundPort, url, token: sessionToken, server, close, pollNow: pollOnce, launchFile };
}

/**
 * CLI runner for "guard approve --web --dir <ws>".
 * Prints the launch URL ONLY to stdout and keeps running until SIGINT/SIGTERM.
 */
export async function runWebApproveServer({
  socket,
  key,
  dir,
  gateDir,
  ns,
  port = 0,
  open = false,
  noNativeNotify = false,
  pollIntervalMs = 1500,
  out,
  err,
  stdout,
  stderr,
  now = Date.now,
  platform = process.platform,
  execFileFn = execFile,
  env = process.env,
  timeZone,
  attachSignals = true,
  signal,
} = {}) {
  const writeOut = createSafeWriter(typeof out === 'function' ? out : (stdout ?? process.stdout));
  const writeErr = createSafeWriter(typeof err === 'function' ? err : (stderr ?? process.stderr));

  let srv;
  try {
    srv = await startWebApproveServer({
      socket,
      key,
      dir,
      gateDir,
      ns,
      port,
      now,
      platform,
      noNativeNotify,
      pollIntervalMs,
      onLog: writeOut,
      execFileFn,
      env,
      timeZone,
    });
  } catch (e) {
    writeErr('guard approve --web: ' + (e?.message || 'failed to start') + '\n');
    return e?.exitCode || 1;
  }

  writeOut('ORIMUSU Broker local Web approval UI started (127.0.0.1:' + srv.port + ').\n');
  writeOut('Open in your browser: ' + srv.url + '\n');
  writeOut('Keep this URL private; token is printed only here. Press Ctrl+C to stop.\n');

  if (open) {
    const file = platform === 'darwin' || platform === 'linux' ? srv.launchFile() : null;
    if (!file || !openBrowserUrl(file, { platform, execFileFn }).opened) {
      dropFile(file);
      writeErr('guard approve --web: could not open the browser; open the URL above yourself.\n');
    } else {
      writeOut('Opening the browser with a single-use launch link. If it does not connect, open the URL above.\n');
    }
  }

  await new Promise((resolveWait) => {
    const onStop = () => {
      if (attachSignals) {
        process.off('SIGINT', onStop);
        process.off('SIGTERM', onStop);
      }
      if (signal) signal.removeEventListener('abort', onStop);
      resolveWait();
    };
    if (attachSignals) {
      process.on('SIGINT', onStop);
      process.on('SIGTERM', onStop);
    }
    if (signal) {
      if (signal.aborted) {
        onStop();
        return;
      }
      signal.addEventListener('abort', onStop, { once: true });
    }
  });

  await srv.close();
  writeOut('Stopped local Web approval UI.\n');
  return 0;
}
