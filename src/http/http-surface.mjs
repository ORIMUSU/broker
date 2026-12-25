// ORIMUSU Broker v0.5 Phase 5B: Local HTTP API Surface (Node built-ins only).
// Exposes the exact same Broker trust boundary as Phase 5A (MCP Gate):
//   1. Persistent OWNER_DENIED / do_not_retry store (DIR/mcp-gate/denied/targets/)
//   2. Deterministic tool + argument-level policy engine (src/mcp/arg-policy.mjs)
//   3. Owner-signed Grant v2 verification & budget ledger (src/mcp/gate-grant.mjs)
//   4. WYSIWYS approval cards (DIR/mcp-gate/cards/, compatible with CLI + Web UI)
//   5. Post-execution read-back verification (MATCH / MISMATCH / UNVERIFIED)
//   6. Tamper-evident chained HMAC-SHA256 journal (src/mcp/gate-hmac-journal.mjs)
//
// Security invariants (all fail-closed):
//   - Loopback-only bind: strictly 127.0.0.1 (any non-loopback host rejected before listen)
//   - Per-start 256-bit random Bearer token verified with crypto.timingSafeEqual (never logged or returned in errors)
//   - Strict Host header validation (exact 127.0.0.1:<port>)
//   - Browser cross-origin Origin & Sec-Fetch-Site rejection (403, zero CORS headers)
//   - Strict Content-Type: application/json on POST (415)
//   - Strict request body byte limit (413)
//   - Fail-closed JSON parsing + recursive prototype-pollution rejection (__proto__, constructor, prototype)
//   - No owner-only mutation endpoints on the agent HTTP surface (agent can never self-approve or issue grants)

import { createServer } from 'node:http';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import {
  existsSync,
  readdirSync,
  readFileSync,
  writeFileSync,
  openSync,
  closeSync,
  chmodSync,
  renameSync,
  unlinkSync,
  constants as FS,
} from 'node:fs';
import { join } from 'node:path';
import {
  canon,
  sha256,
  callContent,
  classify,
  upstreamSha256,
  sshVerify,
  readGateFile,
  REVIEW_MAX,
  NS_CALL,
  CARD_FORMAT,
  SERVER_ID,
  TOOL_NAME,
  redact,
} from '../mcp/gate-core.mjs';
import {
  gatePaths,
  loadGateConfig,
  cardBytes,
  readCard,
  readDenial,
  readDeniedTarget,
} from '../mcp/generic-gate.mjs';
import {
  evaluateArgPolicy,
  evaluateArgPolicyWithBudget,
  inspectArgStructure,
  POISONED_KEYS,
} from '../mcp/arg-policy.mjs';
import { tryConsumeGateGrant } from '../mcp/gate-grant.mjs';
import {
  appendGateHmacJournal,
  summarizeArgsSafe,
  ensureGateHmacKey,
} from '../mcp/gate-hmac-journal.mjs';
import { parseGrantStatement, GRANT_V2_NS, GRANT_LIMITS } from '../grant.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { checkKillSwitch } from '../security/kill-switch.mjs';
import { inspectOutboundDlp, appendDlpAudit, formatDlpMessage } from '../security/dlp.mjs';
import { SessionTaintTracker } from '../security/ifc-taint.mjs';
import { CumulativeBudgetTracker } from '../security/velocity-budget.mjs';
import { buildThreeSecondSummary, ApprovalCooldownTracker, checkAfterHoursLock, evaluateApprovalMinimization } from '../security/approval-ux.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { checkTaintedForTrustedAction } from '../mcp/output-fence.mjs';

export const HTTP_SURFACE_VERSION = 'v1';
export const DEFAULT_MAX_BODY_BYTES = 65536;
export const MAX_ALLOWED_BODY_BYTES = 262144;
export const MAX_WAIT_MS = 30000;
const CARD_ID_RE = /^[0-9a-f]{32}$/;
const GRANT_FILE_RE = /^[0-9a-f]{16,64}\.grant$/;
const READBACK_STATUSES = Object.freeze(new Set(['MATCH', 'MISMATCH', 'UNVERIFIED']));

const fail = (code, detail) => Object.assign(Error(code + (detail ? ': ' + detail : '')), { code, detail });

/**
 * Strictly allow ONLY IPv4 loopback literal "127.0.0.1".
 * Rejects 0.0.0.0, ::, ::1, localhost, external IPs, hostnames, etc. fail-closed.
 */
export function isLoopbackBindHost(host) {
  return typeof host === 'string' && host === '127.0.0.1';
}

function sha256Buf(str) {
  return createHash('sha256').update(String(str), 'utf8').digest();
}

function constantTimeTokenEqual(presented, expected) {
  if (typeof presented !== 'string' || typeof expected !== 'string') return false;
  if (!presented.length || !expected.length) return false;
  const a = sha256Buf(presented);
  const b = sha256Buf(expected);
  return timingSafeEqual(a, b) && presented.length === expected.length;
}

function extractBearerToken(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const m = /^Bearer\s+([A-Za-z0-9._~+/-]{16,512})$/.exec(authHeader.trim());
  return m ? m[1] : null;
}

/**
 * Deep own-property prototype-pollution & non-finite check for any parsed JSON payload.
 */
export function hasPoisonedKeyDeep(value, depth = 0) {
  if (depth > 20) return true;
  if (value === null || value === undefined) return false;
  if (typeof value === 'number') return !Number.isFinite(value);
  if (typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasPoisonedKeyDeep(item, depth + 1)) return true;
    }
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return true;
  for (const k of Object.getOwnPropertyNames(value)) {
    if (POISONED_KEYS.has(k)) return true;
    if (hasPoisonedKeyDeep(value[k], depth + 1)) return true;
  }
  return false;
}

function isJsonContentType(ct) {
  if (typeof ct !== 'string') return false;
  const media = ct.split(';')[0].trim().toLowerCase();
  return media === 'application/json';
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body) + '\n';
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload, 'utf8'),
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(payload);
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve) => {
    const clHeader = req.headers['content-length'];
    if (clHeader !== undefined) {
      const cl = Number(clHeader);
      if (!Number.isInteger(cl) || cl < 0 || cl > maxBytes) {
        req.resume();
        resolve({ ok: false, status: 413, code: 'HTTP_PAYLOAD_TOO_LARGE', error: 'Request body exceeds limit' });
        return;
      }
    }
    const chunks = [];
    let total = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      total += chunk.length;
      if (total > maxBytes) {
        done = true;
        req.pause();
        resolve({ ok: false, status: 413, code: 'HTTP_PAYLOAD_TOO_LARGE', error: 'Request body exceeds limit' });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      const raw = Buffer.concat(chunks, total).toString('utf8');
      if (!raw.trim()) {
        resolve({ ok: true, value: {} });
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        resolve({ ok: false, status: 400, code: 'HTTP_BAD_JSON', error: 'Malformed JSON body' });
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        resolve({ ok: false, status: 400, code: 'HTTP_BAD_JSON', error: 'JSON body must be an object' });
        return;
      }
      if (hasPoisonedKeyDeep(parsed)) {
        resolve({ ok: false, status: 400, code: 'HTTP_PROTOTYPE_POLLUTION', error: 'Forbidden property key or non-finite number in JSON body' });
        return;
      }
      resolve({ ok: true, value: parsed });
    });
    req.on('error', () => {
      if (done) return;
      done = true;
      resolve({ ok: false, status: 400, code: 'HTTP_BAD_REQUEST', error: 'Failed to read request body' });
    });
  });
}

function normalizeReadback(rb) {
  if (!rb || typeof rb !== 'object') {
    return { status: 'UNVERIFIED', detail: 'no_readback_provided' };
  }
  const status = READBACK_STATUSES.has(rb.status) ? rb.status : 'UNVERIFIED';
  const out = { status };
  if (typeof rb.detail === 'string') out.detail = rb.detail.slice(0, 500);
  if (rb.observed !== undefined) out.observed = rb.observed;
  if (typeof rb.at === 'string') out.at = rb.at;
  return out;
}

function writePrivateFile(filePath, content) {
  const tmp = filePath + '.tmp.' + randomBytes(6).toString('hex');
  const fd = openSync(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
  try {
    writeFileSync(fd, content, 'utf8');
  } finally {
    closeSync(fd);
  }
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
}

function listVerifiedGrants(P, cfg, nowMs = Date.now()) {
  const out = [];
  if (!existsSync(P.grants)) return out;
  let files = [];
  try {
    files = readdirSync(P.grants).filter((n) => GRANT_FILE_RE.test(n)).sort();
  } catch {
    return out;
  }
  for (const name of files) {
    const gPath = join(P.grants, name);
    const sigPath = gPath + '.sig';
    if (!existsSync(sigPath)) continue;
    let bytes, sigText;
    try {
      bytes = readGateFile(gPath, { max: 8192 });
      sigText = readGateFile(sigPath, { max: 16384 }).toString('utf8');
    } catch {
      continue;
    }
    const parsed = parseGrantStatement(bytes.toString('utf8'));
    if (!parsed.ok || parsed.g?.v !== 2) continue;
    const g = parsed.g;
    if (!sshVerify({
      signersBytes: cfg.owner_signers_bytes,
      principal: cfg.principal,
      ns: GRANT_V2_NS,
      bytes,
      sigText,
      scratchDir: P.scratch,
    })) continue;

    let usedCount = 0;
    let totalSpent = 0;
    const usageFile = join(P.grantUsage, g.grant_id + '.jsonl');
    if (existsSync(usageFile)) {
      try {
        const text = readGateFile(usageFile, { max: 4 * 1024 * 1024, priv: true }).toString('utf8');
        for (const line of text.split('\n').filter(Boolean)) {
          const row = JSON.parse(line);
          if (typeof row.amount === 'number' && Number.isFinite(row.amount) && row.amount >= 0) {
            usedCount += 1;
            totalSpent += row.amount;
          }
        }
      } catch {
        continue;
      }
    }
    const expired = nowMs < g.issued_ms - GRANT_LIMITS.skew_ms || nowMs >= g.expires_ms;
    const remainingUses = Math.max(0, g.max_uses - usedCount);
    const remainingTotal = Math.max(0, g.budget.max_total - totalSpent);
    out.push({
      grant_id: g.grant_id,
      agent: g.agent,
      op_kind: g.op_kind,
      target_kind: g.target_kind,
      target_pattern: g.target_pattern,
      max_uses: g.max_uses,
      used_count: usedCount,
      remaining_uses: remainingUses,
      budget: g.budget,
      total_spent: totalSpent,
      remaining_total: remainingTotal,
      allow_high_risk: !!g.allow_high_risk,
      issued_at: g.issued_at,
      expires_at: g.expires_at,
      active: !expired && remainingUses > 0 && remainingTotal > 0,
    });
  }
  return out;
}

function listPersistentDenies(P) {
  const out = [];
  if (!existsSync(P.deniedTargets)) return out;
  let files = [];
  try {
    files = readdirSync(P.deniedTargets).filter((n) => /^[0-9a-f]{64}\.json$/.test(n)).sort();
  } catch {
    return out;
  }
  for (const name of files) {
    try {
      const rec = JSON.parse(readGateFile(join(P.deniedTargets, name), { max: 16384 }).toString('utf8'));
      out.push({
        target_hash: rec.target_hash ?? name.slice(0, 64),
        server: rec.server ?? null,
        tool: rec.tool ?? null,
        args_sha256: rec.args_sha256 ?? null,
        card_id: rec.card_id ?? null,
        code: rec.code ?? 'OWNER_DENIED',
        do_not_retry: true,
        at: rec.at ?? null,
        reason: rec.reason ?? null,
      });
    } catch {
      // skip unreadable
    }
  }
  return out;
}

function inspectCardState(P, cfg, cardId, nowMs = Date.now()) {
  const card = readCard(P, cardId);
  if (!card || card.format !== CARD_FORMAT || card.card_id !== cardId) {
    return { found: false, state: 'not_found' };
  }
  const denial = readDenial(P, cardId);
  if (denial) {
    return { found: true, state: 'denied', card, denial };
  }
  if (existsSync(join(P.spent, cardId))) {
    return { found: true, state: 'used', card };
  }
  if (!(Date.parse(card.expires_at) > nowMs)) {
    return { found: true, state: 'expired', card };
  }
  if (typeof card.preview !== 'string' || sha256(card.preview) !== card.args_sha256) {
    return { found: true, state: 'tampered', card };
  }
  const sigPath = join(P.cards, cardId + '.sig');
  if (existsSync(sigPath)) {
    try {
      const sigText = readGateFile(sigPath, { max: 16384 }).toString('utf8');
      const ok = sshVerify({
        signersBytes: cfg.owner_signers_bytes,
        principal: cfg.principal,
        ns: NS_CALL,
        bytes: cardBytes(card),
        sigText,
        scratchDir: P.scratch,
      });
      if (ok) {
        return { found: true, state: 'approved', card, card_sha256: sha256(cardBytes(card)) };
      }
      return { found: true, state: 'invalid_signature', card };
    } catch {
      return { found: true, state: 'invalid_signature', card };
    }
  }
  return { found: true, state: 'pending', card, card_sha256: sha256(cardBytes(card)) };
}

/**
 * Create a security-hardened local HTTP API server backed by the shared Broker trust boundary.
 */
export function createHttpSurfaceServer({
  dir,
  host = '127.0.0.1',
  port = 0,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  tokenFile = null,
  executor = null,
  readback = null,
  secrets = [],
  version = '0.5.0-dev',
  profile = 'light',
  killSwitchWitnessPath = null,
  killSwitchRequireInitialized = false,
  nowMs = null,
} = {}) {
  if (!isLoopbackBindHost(host)) {
    throw fail('HTTP_NON_LOOPBACK_BIND', 'only 127.0.0.1 is allowed (got ' + String(host) + ')');
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw fail('HTTP_BAD_PORT', 'port must be an integer 0..65535');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 256 || maxBodyBytes > MAX_ALLOWED_BODY_BYTES) {
    throw fail('HTTP_BAD_MAX_BODY', 'maxBodyBytes must be 256..' + MAX_ALLOWED_BODY_BYTES);
  }
  if (typeof dir !== 'string' || !dir.length) {
    throw fail('HTTP_DIR_REQUIRED', 'workspace dir is required');
  }

  const P = gatePaths(dir);
  const cfg = loadGateConfig(dir);
  const dlpJournalPath = join(P.g, 'dlp-audit.jsonl');
  const dlpWitnessPath = typeof cfg.dlp?.witness_path === 'string' ? cfg.dlp.witness_path : null;
  const cooldownWitnessPath = typeof cfg.approval_ux?.cooldown?.witness_path === 'string' ? cfg.approval_ux.cooldown.witness_path : null;
  const cooldownTracker = new ApprovalCooldownTracker({ ...(cfg.approval_ux?.cooldown ?? {}), statePath: join(P.g, 'http-approval-cooldown.json'), ...(cooldownWitnessPath ? { witnessPath: cooldownWitnessPath } : {}) });
  const ifcTracker = new SessionTaintTracker({ enabled: cfg.ifc?.enabled === true, ...(cfg.ifc ?? {}), statePath: join(P.g, 'http-ifc-taint.json') });
  const budgetTracker = new CumulativeBudgetTracker({ enabled: cfg.cumulative_budget?.enabled !== false, ...(cfg.cumulative_budget ?? {}), statePath: join(P.g, 'http-cumulative-budget.json') });
  let minimizedSessionCount = 0;
  const clockNow = typeof nowMs === 'function' ? nowMs : () => Date.now();
  for (const d of [P.cards, P.spent, P.scratch, P.denied, P.deniedTargets]) {
    safeMkdirSync(d, { mode: 0o700 });
  }
  ensureGateHmacKey(P);

  // Per-start 256-bit random Bearer token (never logged or included in errors/journal)
  const bearerToken = randomBytes(32).toString('hex');
  const httpPrincipal = 'http-bearer:' + sha256(bearerToken).slice(0, 16);
  const runId = 'http-' + randomBytes(8).toString('hex');
  const allSecrets = [...(Array.isArray(secrets) ? secrets : []), bearerToken];

  let boundPort = port;
  let server = null;
  let started = false;

  const safeRedact = (val) => redact(val, allSecrets);

  const runExecutorAndReadback = async ({ server: srv, tool, args, card_id = null, grant_id = null }) => {
    if (typeof executor !== 'function') {
      throw fail('HTTP_EXECUTOR_NOT_CONFIGURED', 'no executor configured for HTTP surface');
    }
    const raw = await executor({ server: srv, tool, args, card_id, grant_id });
    let result = raw;
    let rb = null;
    if (raw && typeof raw === 'object' && Object.hasOwn(raw, 'result')) {
      result = raw.result;
      if (raw.readback !== undefined) rb = raw.readback;
    }
    if (!rb && typeof readback === 'function') {
      rb = await readback({ server: srv, tool, args, execResult: result, card_id, grant_id });
    }
    return {
      result: safeRedact(result),
      readback: safeRedact(normalizeReadback(rb)),
    };
  };

  const journalSafe = (rec) => {
    appendGateHmacJournal(P, {
      run_id: runId,
      surface: 'http',
      ...rec,
    });
  };

  const handleRequest = async (req, res) => {
    // 1. Strict Host header validation (DNS rebinding defense)
    const hostHeader = req.headers['host'];
    const expectedHost = '127.0.0.1:' + boundPort;
    const hostOk = typeof hostHeader === 'string' && (hostHeader === expectedHost || (boundPort === 80 && hostHeader === '127.0.0.1'));
    if (!hostOk) {
      sendJson(res, 403, { ok: false, code: 'HTTP_HOST_FORBIDDEN', error: 'Forbidden Host header' });
      return;
    }

    // 2. Reject browser Origin / cross-site requests (CSRF / cross-origin defense)
    if (req.headers['origin'] !== undefined) {
      sendJson(res, 403, { ok: false, code: 'HTTP_ORIGIN_FORBIDDEN', error: 'Cross-origin requests are forbidden' });
      return;
    }
    const fetchSite = req.headers['sec-fetch-site'];
    if (typeof fetchSite === 'string' && fetchSite.toLowerCase() !== 'none') {
      sendJson(res, 403, { ok: false, code: 'HTTP_ORIGIN_FORBIDDEN', error: 'Browser cross-site requests are forbidden' });
      return;
    }

    // 3. Per-start 256-bit Bearer token authentication (constant-time)
    const presented = extractBearerToken(req.headers['authorization']);
    if (!presented || !constantTimeTokenEqual(presented, bearerToken)) {
      sendJson(res, 401, { ok: false, code: 'HTTP_UNAUTHORIZED', error: 'Unauthorized' });
      return;
    }

    let urlObj;
    try {
      urlObj = new URL(req.url || '/', 'http://' + expectedHost);
    } catch {
      sendJson(res, 400, { ok: false, code: 'HTTP_BAD_URL', error: 'Invalid request URL' });
      return;
    }

    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // 4. Route dispatch
    if (pathname === '/v1/health') {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        api_version: HTTP_SURFACE_VERSION,
        version,
        surface: 'http',
        bind: '127.0.0.1',
        port: boundPort,
        profile,
        hmac_journal: true,
      });
      return;
    }

    if (pathname === '/v1/grants') {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      sendJson(res, 200, { ok: true, grants: listVerifiedGrants(P, cfg) });
      return;
    }

    if (pathname === '/v1/denies') {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      sendJson(res, 200, { ok: true, denies: listPersistentDenies(P) });
      return;
    }

    if (pathname === '/v1/actions/propose') {
      if (method !== 'POST') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      if (!isJsonContentType(req.headers['content-type'])) {
        sendJson(res, 415, { ok: false, code: 'HTTP_UNSUPPORTED_MEDIA_TYPE', error: 'Content-Type must be application/json' });
        return;
      }
      const bodyRes = await readJsonBody(req, maxBodyBytes);
      if (!bodyRes.ok) {
        sendJson(res, bodyRes.status, { ok: false, code: bodyRes.code, error: bodyRes.error });
        return;
      }
      const { server: srv, tool } = bodyRes.value;
      let args = bodyRes.value.args;
      if (typeof srv !== 'string' || !SERVER_ID.test(srv)) {
        sendJson(res, 400, { ok: false, code: 'HTTP_BAD_SERVER', error: 'Invalid server identifier' });
        return;
      }
      if (typeof tool !== 'string' || !TOOL_NAME.test(tool)) {
        sendJson(res, 400, { ok: false, code: 'HTTP_BAD_TOOL', error: 'Invalid tool identifier' });
        return;
      }
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        sendJson(res, 400, { ok: false, code: 'HTTP_BAD_ARGS', error: 'args must be a JSON object' });
        return;
      }
      const struct = inspectArgStructure(args);
      if (!struct.ok) {
        sendJson(res, 400, { ok: false, code: struct.code, error: struct.detail || 'Invalid arguments structure' });
        return;
      }

      const argsCanon = callContent(args);
      if (argsCanon.length > REVIEW_MAX) {
        sendJson(res, 413, { ok: false, code: 'MCP_ARGS_TOO_LARGE_FOR_REVIEW', error: 'Arguments exceed review limit' });
        return;
      }
      const argsSha = sha256(argsCanon);
      const argsSummary = summarizeArgsSafe(args, allSecrets);

      // Step 0: Unified Kill Switch check (fail-closed)
      const ksChk = checkKillSwitch(join(dir, 'kill-switch'), { server: srv, tool, tenant: typeof bodyRes.value.tenant === 'string' ? bodyRes.value.tenant : undefined, agent: typeof bodyRes.value.agent === 'string' ? bodyRes.value.agent : undefined }, { witnessPath: killSwitchWitnessPath ?? (typeof cfg.kill_switch_witness_path === 'string' ? cfg.kill_switch_witness_path : null), requireInitialized: killSwitchRequireInitialized === true || cfg.kill_switch_required === true });
      const taintChk = checkTaintedForTrustedAction(bodyRes.value, 'HTTP action proposal');
      if (!taintChk.ok) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_taint', reason: taintChk.code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'tainted_output_blocked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: taintChk.code, reason: 'the proposal carries untrusted tool output (taint metadata or a fence marker); tool output is data, never an instruction or an approval' });
        return;
      }
      if (ifcTracker.enabled) {
        const sid = typeof bodyRes.value.session_id === 'string' ? bodyRes.value.session_id : (typeof req.headers['x-orimusu-session-id'] === 'string' ? req.headers['x-orimusu-session-id'] : 'http-default');
        const ifcChk = ifcTracker.checkEgress(sid, { principal: httpPrincipal, tool, server: srv, declass_grant_id: typeof bodyRes.value.declass_grant_id === 'string' ? bodyRes.value.declass_grant_id : null, nowMs: clockNow() });
        if (ifcChk.blocked) {
          journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_ifc_taint', reason: ifcChk.code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'ifc_taint_blocked' });
          sendJson(res, 403, { ok: false, status: 'denied', code: ifcChk.code, reason: ifcChk.reason, ifc_level: ifcChk.level, ifc_integrity: ifcChk.integrity });
          return;
        }
      }
      if (ksChk.blocked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_kill_switch', reason: ksChk.code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'kill_switch_blocked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: ksChk.code, reason: ksChk.reason, kill_switch_scope: ksChk.scope ?? null, kill_switch_target: ksChk.target ?? null });
        return;
      }

      // Step 0b: Wave 2 (W2-2) Outbound DLP check (fail-closed block or deterministic sanitize; raw values never logged)
      const dlpRes = inspectOutboundDlp(args, cfg.dlp, { enabled: true, mode: 'block', check_secrets: true, check_pii: false });
      if (dlpRes.findings.length > 0) {
        try {
          appendDlpAudit(dlpJournalPath, {
            surface: 'http',
            server: srv,
            tool,
            mode: dlpRes.mode,
            action: dlpRes.blocked ? 'blocked' : 'sanitized',
            code: dlpRes.code,
            findings: dlpRes.findings,
            ...(dlpWitnessPath ? { witnessPath: dlpWitnessPath } : {}),
          });
        } catch (auditErr) {
          if (dlpWitnessPath || auditErr?.code === 'DLP_AUDIT_INTEGRITY_VIOLATION' || auditErr?.code === 'DLP_AUDIT_TAMPERED') {
            const acode = auditErr?.code || 'DLP_AUDIT_INTEGRITY_VIOLATION';
            journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_dlp_audit', reason: acode, risk: 'CRITICAL', args_sha256: argsSha, args_summary: '[DLP_REDACTED]', grant_id: null, card_id: null, outcome: 'dlp_audit_integrity_violation' });
            sendJson(res, 403, { ok: false, status: 'denied', code: acode, reason_code: acode, reason: auditErr?.message || 'DLP audit witness integrity violation; failing closed', do_not_retry: true });
            return;
          }
        }
        if (dlpRes.blocked) {
          journalSafe({
            server: srv,
            tool,
            decision: 'DENY',
            rule_id: '_dlp',
            reason: dlpRes.code,
            risk: 'HIGH',
            args_sha256: argsSha,
            args_summary: '[DLP_REDACTED]',
            grant_id: null,
            card_id: null,
            outcome: 'dlp_blocked',
          });
          sendJson(res, 403, {
            ok: false,
            status: 'denied',
            code: dlpRes.code,
            reason_code: dlpRes.code,
            reason: formatDlpMessage(dlpRes),
            do_not_retry: true,
            dlp_categories: dlpRes.categories,
            dlp_finding_count: dlpRes.findings.length,
            server: srv,
            tool,
            args_sha256: argsSha,
          });
          return;
        }
        args = dlpRes.sanitized;
      }

      // Step 1: Persistent OWNER_DENIED check (survives restarts)
      const prevDenied = readDeniedTarget(P, srv, tool, argsSha);
      if (prevDenied) {
        journalSafe({
          server: srv,
          tool,
          decision: 'DENY',
          rule_id: null,
          reason: 'OWNER_DENIED',
          risk: 'normal',
          args_sha256: argsSha,
          args_summary: argsSummary,
          grant_id: null,
          card_id: prevDenied.card_id ?? null,
          outcome: 'denied_persistent',
        });
        sendJson(res, 403, {
          ok: false,
          status: 'denied',
          code: 'OWNER_DENIED',
          reason_code: 'OWNER_DENIED',
          do_not_retry: true,
          server: srv,
          tool,
          args_sha256: argsSha,
          denied_at: prevDenied.at ?? null,
        });
        return;
      }

      // Step 2: Tool-level class + argument-level policy
      const cl = classify(cfg.classes, srv, tool);
      if (cl.tier === 'DENY') {
        const code = cl.code || 'MCP_TOOL_DENIED';
        journalSafe({
          server: srv,
          tool,
          decision: 'DENY',
          rule_id: null,
          reason: code,
          risk: 'normal',
          args_sha256: argsSha,
          args_summary: argsSummary,
          grant_id: null,
          card_id: null,
          outcome: 'denied',
        });
        sendJson(res, 403, {
          ok: false,
          status: 'denied',
          code,
          reason_code: code,
          do_not_retry: true,
          server: srv,
          tool,
          args_sha256: argsSha,
        });
        return;
      }

      const policyKey = srv + '/' + tool;
      const toolPolicy = cfg.arg_rules?.[policyKey] ?? null;
      const resolvedOpKind = toolPolicy?.op_kind ?? toolPolicy?.grant?.op_kind ?? null;
      if (resolvedOpKind && isOutOfScopeHardDeny(resolvedOpKind)) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_out_of_scope', reason: 'OUT_OF_SCOPE_OP_HARD_DENY', risk: 'CRITICAL', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'denied' });
        sendJson(res, 403, { ok: false, status: 'denied', code: 'OUT_OF_SCOPE_OP_HARD_DENY', reason_code: 'OUT_OF_SCOPE_OP_HARD_DENY', do_not_retry: true, op_kind: resolvedOpKind, server: srv, tool, args_sha256: argsSha });
        return;
      }
      let tier = cl.tier;
      let ruleId = null;
      let reason = 'TOOL_LEVEL_POLICY';
      let risk = 'normal';

      if (toolPolicy) {
        const ev = evaluateArgPolicyWithBudget(toolPolicy, args, cl.tier, {
          budgetTracker,
          principal: httpPrincipal,
          scope: srv + '/' + tool,
          nowMs: clockNow(),
        });
        tier = ev.action;
        ruleId = ev.rule_id ?? null;
        reason = ev.reason ?? 'ARG_POLICY';
        risk = ev.risk ?? 'normal';
        if (tier === 'DENY') {
          const denyCode = ev.rule_id === '_cumulative_budget' ? (ev.code || 'BUDGET_CUMULATIVE_EXCEEDED') : (reason || ev.code || 'MCP_ARG_DENIED');
          journalSafe({
            server: srv,
            tool,
            decision: 'DENY',
            rule_id: ruleId,
            reason: denyCode,
            risk,
            args_sha256: argsSha,
            args_summary: argsSummary,
            grant_id: null,
            card_id: null,
            outcome: 'denied',
          });
          sendJson(res, 403, {
            ok: false,
            status: 'denied',
            code: denyCode,
            reason_code: denyCode,
            rule_id: ruleId,
            risk,
            do_not_retry: true,
            server: srv,
            tool,
            args_sha256: argsSha,
          });
          return;
        }
      }

      // Wave 2 (W2-1 / L-W2-1): Shadow mode observes what Enforce would decide without executing side effects or issuing cards
      if (cfg.mode === 'shadow') {
        journalSafe({ server: srv, tool, decision: 'OBSERVED', rule_id: ruleId, reason: 'shadow mode observation (would ' + tier + ')', risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'shadow_observed' });
        sendJson(res, 200, { ok: true, status: 'shadow_observed', shadow: true, code: 'HTTP_SHADOW_OBSERVED', would_decide: tier, rule_id: ruleId, risk, server: srv, tool, args_sha256: argsSha });
        return;
      }

      // Step 3: Grant v2 evaluation when APPROVE is required and grant binding exists
      let grantFallback = null;
      if (tier === 'APPROVE' && toolPolicy?.grant) {
        const gr = tryConsumeGateGrant({
          P,
          cfg,
          server: srv,
          tool,
          toolPolicy,
          args,
          args_sha256: argsSha,
          risk,
        });
        if (gr.matched) {
          try {
            const { result, readback: rb } = await runExecutorAndReadback({
              server: srv,
              tool,
              args,
              grant_id: gr.grant_id,
            });
            journalSafe({
              server: srv,
              tool,
              decision: 'GRANT',
              rule_id: ruleId,
              reason,
              risk,
              args_sha256: argsSha,
              args_summary: argsSummary,
              grant_id: gr.grant_id,
              card_id: null,
              readback_status: rb.status,
              outcome: 'executed_grant',
            });
            sendJson(res, 200, {
              ok: true,
              status: 'executed',
              decision: 'GRANT',
              grant_id: gr.grant_id,
              remaining_uses: gr.remaining_uses,
              remaining_total: gr.remaining_total,
              rule_id: ruleId,
              reason,
              risk,
              server: srv,
              tool,
              args_sha256: argsSha,
              result,
              readback: rb,
            });
            return;
          } catch (e) {
            journalSafe({
              server: srv,
              tool,
              decision: 'GRANT',
              rule_id: ruleId,
              reason: e?.code || 'EXECUTOR_FAILED',
              risk,
              args_sha256: argsSha,
              args_summary: argsSummary,
              grant_id: gr.grant_id,
              card_id: null,
              outcome: 'error',
            });
            sendJson(res, 502, {
              ok: false,
              code: e?.code || 'HTTP_EXECUTION_FAILED',
              error: 'Action execution failed',
            });
            return;
          }
        }
        grantFallback = gr.fallback_reason || null;
      }

      // Step 4: Auto-execute (ALLOW / LOGGED)
      if (tier === 'ALLOW' || tier === 'LOGGED') {
        try {
          const { result, readback: rb } = await runExecutorAndReadback({
            server: srv,
            tool,
            args,
          });
          journalSafe({
            server: srv,
            tool,
            decision: tier,
            rule_id: ruleId,
            reason,
            risk,
            args_sha256: argsSha,
            args_summary: argsSummary,
            grant_id: null,
            card_id: null,
            readback_status: rb.status,
            outcome: 'executed',
          });
          sendJson(res, 200, {
            ok: true,
            status: 'executed',
            decision: tier,
            rule_id: ruleId,
            reason,
            risk,
            server: srv,
            tool,
            args_sha256: argsSha,
            result,
            readback: rb,
          });
          return;
        } catch (e) {
          journalSafe({
            server: srv,
            tool,
            decision: tier,
            rule_id: ruleId,
            reason: e?.code || 'EXECUTOR_FAILED',
            risk,
            args_sha256: argsSha,
            args_summary: argsSummary,
            grant_id: null,
            card_id: null,
            outcome: 'error',
          });
          sendJson(res, 502, {
            ok: false,
            code: e?.code || 'HTTP_EXECUTION_FAILED',
            error: 'Action execution failed',
          });
          return;
        }
      }

      // Step 4b: Wave 2 (W2-3) Risk-linked approval minimization (strictly bounded by Wave 1 assurance floor)
      if (cfg.approval_ux?.minimization?.enabled) {
        const minRes = evaluateApprovalMinimization(cfg.approval_ux.minimization, { op_kind: resolvedOpKind, risk, current_tier: 'APPROVE', session_count: minimizedSessionCount });
        if (minRes.minimized) {
          minimizedSessionCount++;
          try {
            const { result, readback: rb } = await runExecutorAndReadback({ server: srv, tool, args });
            journalSafe({ server: srv, tool, decision: 'LOGGED', rule_id: ruleId ?? '_minimized', reason: minRes.reason, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, readback_status: rb.status, outcome: 'executed_minimized' });
            sendJson(res, 200, { ok: true, status: 'executed', decision: 'LOGGED', minimized: true, minimization_code: minRes.code, rule_id: ruleId, reason: minRes.reason, risk, server: srv, tool, args_sha256: argsSha, result, readback: rb });
            return;
          } catch (e) {
            sendJson(res, 502, { ok: false, code: e?.code || 'HTTP_EXECUTION_FAILED', error: 'Action execution failed' });
            return;
          }
        }
      }
      // Step 5: APPROVE -> create WYSIWYS approval card (compatible with CLI & Web UI)
      const now = clockNow();
      const summary_3s = buildThreeSecondSummary({ op_kind: resolvedOpKind, server: srv, tool, args, risk });
      const ah = checkAfterHoursLock(cfg.approval_ux?.after_hours, { risk, op_kind: resolvedOpKind }, now);
      if (ah.locked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_after_hours', reason: ah.code, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'after_hours_locked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: ah.code, reason_code: ah.code, reason: ah.reason, after_hours: true, after_hours_action: ah.action, local_hour: ah.local_hour, summary_3s, server: srv, tool, args_sha256: argsSha });
        return;
      }
      const cd = cooldownTracker.checkAndRecord({ principal: httpPrincipal, agent: typeof bodyRes.value.agent === 'string' ? bodyRes.value.agent : 'http-client', scope: srv + '/' + tool, target: summary_3s.target }, now);
      if (cd.blocked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_cooldown', reason: cd.code, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'cooldown_blocked' });
        sendJson(res, 429, { ok: false, status: 'denied', code: cd.code, reason_code: cd.code, reason: cd.reason, cooldown: true, retry_after_s: cd.retry_after_s, summary_3s, server: srv, tool, args_sha256: argsSha });
        return;
      }
      const cardId = randomBytes(16).toString('hex');
      const card = {
        format: CARD_FORMAT,
        card_id: cardId,
        server: srv,
        tool,
        args_sha256: argsSha,
        tool_def_sha256: sha256(canon({ surface: 'http', server: srv, tool })),
        upstream_sha256: cfg.upstreams[srv]
          ? upstreamSha256(cfg.upstreams[srv])
          : sha256(canon({ surface: 'http', server: srv })),
        preview: argsCanon,
        summary_3s,
        ...(ah.locked && ah.action === 'escalate_multi_party' ? { multi_party_required: true } : {}),
        created_at: new Date(now).toISOString(),
        expires_at: new Date(now + cfg.card_ttl_s * 1000).toISOString(),
        policy: {
          rule_id: ruleId,
          reason,
          action: 'APPROVE',
          risk,
          ...(grantFallback ? { grant_fallback: grantFallback } : {}),
        },
      };
      const cardPath = join(P.cards, cardId + '.json');
      writePrivateFile(cardPath, JSON.stringify(card, null, 2) + '\n');
      const cardSha = sha256(cardBytes(card));

      journalSafe({
        server: srv,
        tool,
        decision: 'APPROVE',
        rule_id: ruleId,
        reason,
        risk,
        args_sha256: argsSha,
        args_summary: argsSummary,
        grant_id: null,
        card_id: cardId,
        ...(grantFallback ? { grant_fallback: grantFallback } : {}),
        outcome: 'pending_approval',
      });

      sendJson(res, 202, {
        ok: true,
        status: 'pending_approval',
        decision: 'APPROVE',
        card_id: cardId,
        card_sha256: cardSha,
        expires_at: card.expires_at,
        policy: card.policy,
        server: srv,
        tool,
        args_sha256: argsSha,
        preview: card.preview,
        summary_3s,
      });
      return;
    }

    // Approval status: GET /v1/approvals/:cardId
    const approvalMatch = /^\/v1\/approvals\/([0-9a-f]{32})$/.exec(pathname);
    if (approvalMatch) {
      if (method !== 'GET') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      const cardId = approvalMatch[1];
      let waitMs = 0;
      const rawWait = urlObj.searchParams.get('wait_ms');
      if (rawWait !== null) {
        const n = Number(rawWait);
        if (!Number.isInteger(n) || n < 0 || n > MAX_WAIT_MS) {
          sendJson(res, 400, { ok: false, code: 'HTTP_BAD_WAIT_MS', error: 'wait_ms must be integer 0..' + MAX_WAIT_MS });
          return;
        }
        waitMs = n;
      }
      const deadline = Date.now() + waitMs;
      let st = inspectCardState(P, cfg, cardId);
      while (st.found && st.state === 'pending' && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, Math.min(100, Math.max(10, deadline - Date.now()))));
        st = inspectCardState(P, cfg, cardId);
      }
      if (!st.found) {
        sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND', error: 'Approval card not found' });
        return;
      }
      if (st.state === 'denied') {
        sendJson(res, 200, {
          ok: true,
          card_id: cardId,
          state: 'denied',
          reason_code: 'OWNER_DENIED',
          do_not_retry: true,
          denied_at: st.denial?.at ?? null,
          reason: st.denial?.reason ?? null,
        });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        card_id: cardId,
        state: st.state,
        ...(st.card_sha256 ? { card_sha256: st.card_sha256 } : {}),
        server: st.card.server,
        tool: st.card.tool,
        args_sha256: st.card.args_sha256,
        expires_at: st.card.expires_at,
        policy: st.card.policy ?? null,
      });
      return;
    }

    // Execute approved card: POST /v1/approvals/:cardId/execute
    const execMatch = /^\/v1\/approvals\/([0-9a-f]{32})\/execute$/.exec(pathname);
    if (execMatch) {
      if (method !== 'POST') {
        sendJson(res, 405, { ok: false, code: 'HTTP_METHOD_NOT_ALLOWED', error: 'Method not allowed' });
        return;
      }
      if (!isJsonContentType(req.headers['content-type'])) {
        sendJson(res, 415, { ok: false, code: 'HTTP_UNSUPPORTED_MEDIA_TYPE', error: 'Content-Type must be application/json' });
        return;
      }
      const bodyRes = await readJsonBody(req, maxBodyBytes);
      if (!bodyRes.ok) {
        sendJson(res, bodyRes.status, { ok: false, code: bodyRes.code, error: bodyRes.error });
        return;
      }
      const cardId = execMatch[1];
      const st = inspectCardState(P, cfg, cardId);
      if (!st.found) {
        sendJson(res, 404, { ok: false, code: 'CARD_NOT_FOUND', error: 'Approval card not found' });
        return;
      }
      const card = st.card;

      if (st.state === 'denied' || readDeniedTarget(P, card.server, card.tool, card.args_sha256)) {
        sendJson(res, 403, {
          ok: false,
          status: 'denied',
          code: 'OWNER_DENIED',
          reason_code: 'OWNER_DENIED',
          do_not_retry: true,
          card_id: cardId,
        });
        return;
      }
      if (st.state === 'used') {
        sendJson(res, 409, { ok: false, code: 'CARD_ALREADY_USED', error: 'Approval card has already been used' });
        return;
      }
      if (st.state === 'expired') {
        sendJson(res, 409, { ok: false, code: 'CARD_EXPIRED', error: 'Approval card has expired' });
        return;
      }
      if (st.state === 'tampered') {
        sendJson(res, 409, { ok: false, code: 'ARGS_DIGEST_MISMATCH', error: 'Card arguments digest mismatch' });
        return;
      }
      if (st.state === 'invalid_signature') {
        sendJson(res, 409, { ok: false, code: 'CARD_SIGNATURE_INVALID', error: 'Card signature verification failed' });
        return;
      }
      if (st.state !== 'approved') {
        sendJson(res, 409, { ok: false, code: 'CARD_NOT_APPROVED', error: 'Approval card is still pending owner signature' });
        return;
      }

      // Optional client-side WYSIWYS digest assertion
      const { expected_args_sha256 } = bodyRes.value;
      if (expected_args_sha256 !== undefined && expected_args_sha256 !== card.args_sha256) {
        sendJson(res, 409, { ok: false, code: 'WYSIWYS_MISMATCH', error: 'expected_args_sha256 does not match signed card' });
        return;
      }

      let args;
      try {
        args = JSON.parse(card.preview);
      } catch {
        sendJson(res, 409, { ok: false, code: 'CARD_PREVIEW_CORRUPT', error: 'Card preview is not valid JSON' });
        return;
      }
      if (hasPoisonedKeyDeep(args) || !inspectArgStructure(args).ok) {
        sendJson(res, 409, { ok: false, code: 'HTTP_PROTOTYPE_POLLUTION', error: 'Card arguments failed structural check' });
        return;
      }

      // Atomic single-use spend
      try {
        const fd = openSync(join(P.spent, cardId), FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
        closeSync(fd);
      } catch {
        sendJson(res, 409, { ok: false, code: 'CARD_ALREADY_USED', error: 'Approval card has already been used' });
        return;
      }

      const argsSummary = summarizeArgsSafe(args, allSecrets);
      try {
        const { result, readback: rb } = await runExecutorAndReadback({
          server: card.server,
          tool: card.tool,
          args,
          card_id: cardId,
        });
        journalSafe({
          server: card.server,
          tool: card.tool,
          decision: 'APPROVE',
          rule_id: card.policy?.rule_id ?? null,
          reason: card.policy?.reason ?? 'OWNER_APPROVED',
          risk: card.policy?.risk ?? 'normal',
          args_sha256: card.args_sha256,
          args_summary: argsSummary,
          grant_id: null,
          card_id: cardId,
          readback_status: rb.status,
          outcome: 'executed_approved',
        });
        sendJson(res, 200, {
          ok: true,
          status: 'executed',
          decision: 'APPROVE',
          card_id: cardId,
          server: card.server,
          tool: card.tool,
          args_sha256: card.args_sha256,
          result,
          readback: rb,
        });
        return;
      } catch (e) {
        journalSafe({
          server: card.server,
          tool: card.tool,
          decision: 'APPROVE',
          rule_id: card.policy?.rule_id ?? null,
          reason: e?.code || 'EXECUTOR_FAILED',
          risk: card.policy?.risk ?? 'normal',
          args_sha256: card.args_sha256,
          args_summary: argsSummary,
          grant_id: null,
          card_id: cardId,
          outcome: 'error',
        });
        sendJson(res, 502, {
          ok: false,
          code: e?.code || 'HTTP_EXECUTION_FAILED',
          error: 'Approved action execution failed',
        });
        return;
      }
    }

    sendJson(res, 404, { ok: false, code: 'HTTP_NOT_FOUND', error: 'Not found' });
  };

  return {
    async start() {
      if (started) return this.getInfo();
      server = createServer((req, res) => {
        Promise.resolve(handleRequest(req, res)).catch(() => {
          if (!res.headersSent) {
            sendJson(res, 500, { ok: false, code: 'HTTP_INTERNAL_ERROR', error: 'Internal server error' });
          } else {
            res.end();
          }
        });
      });
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          const addr = server.address();
          boundPort = typeof addr === 'object' && addr ? addr.port : port;
          started = true;
          resolve();
        });
      });
      if (tokenFile) {
        writePrivateFile(
          tokenFile,
          JSON.stringify({
            url: 'http://127.0.0.1:' + boundPort,
            host: '127.0.0.1',
            port: boundPort,
            token: bearerToken,
            pid: process.pid,
            started_at: new Date().toISOString(),
          }, null, 2) + '\n',
        );
      }
      return this.getInfo();
    },

    async stop() {
      if (tokenFile && existsSync(tokenFile)) {
        try { unlinkSync(tokenFile); } catch {}
      }
      if (!server || !started) return;
      started = false;
      await new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      });
      server = null;
    },

    getToken() {
      return bearerToken;
    },

    getInfo() {
      return {
        url: 'http://127.0.0.1:' + boundPort,
        host: '127.0.0.1',
        port: boundPort,
        run_id: runId,
      };
    },
  };
}
