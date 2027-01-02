// ORIMUSU Broker v0.5 Phase 5B: Local HTTP API Surface (Node built-ins only).
// Exposes the MCP Gate's trust boundary over HTTP:
//   0. Owner-signed pin of the policy and executor (guard pin http), checked on proposal and execution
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

import { randomIdHex, randomPrefixedId } from '../id-random.mjs';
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
  stricter,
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
  loadDef,
  loadGateConfig,
  gateIfcSettings,
  apartWarning,
  cardRecorded,
  HTTP_CARD_ISSUER,
  cardBytes,
  readCard,
  readDenial,
  readDeniedTarget,
  listDeniedTargets,
  idempotencyDigest,
  readIdempotency,
  IDEMPOTENCY_ALIASES,
  withAdmission,
  withAnchoredAdmission,
  spendAdmitted,
  newCharges,
  checkIdempotency,
  claimIdempotency,
  spendCard,
  loadPinDoc, pinServer, pinStamp, gateInWorkspace, gateDlpWitness,
} from '../mcp/generic-gate.mjs';
import {
  argPolicyOpKind,
  evaluateArgPolicy,
  evaluateArgPolicyWithBudget,
  inspectArgStructure,
  POISONED_KEYS,
} from '../mcp/arg-policy.mjs';
import { tryConsumeGateGrant, signedGrant, activeUsage } from '../mcp/gate-grant.mjs';
import {
  appendGateHmacJournal,
  checkGateHmacJournal,
  summarizeArgsSafe,

} from '../mcp/gate-hmac-journal.mjs';
import { openGateAnchor, pinAnchorMismatch } from '../mcp/gate-anchor.mjs';
import { remoteCardApproved } from '../mcp/remote-card.mjs';
import { parseGrantStatement, grantChain, GRANT_V2_NS, GRANT_LIMITS } from '../grant.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { gateKillSwitchCheck } from '../security/kill-switch-wiring.mjs';
import { gateIdentity } from '../security/tenant-isolation.mjs';
import { inspectOutboundDlp, ENTRY_DLP_DEFAULTS, auditDlpFinding, formatDlpMessage } from '../security/dlp.mjs';
import { createInFlightLimit } from '../security/backpressure.mjs';
import { createExecutionBreaker } from '../security/circuit-breaker.mjs';
import { gateIfc, ifcCall } from '../security/ifc-taint.mjs';
import { openUsage } from '../mcp/gate-usage.mjs';
import { buildGateSummary, cooldownTargetFromArgs, declaredOperation, checkAfterHoursLock, evaluateApprovalMinimization } from '../security/approval-ux.mjs';
import { isOutOfScopeHardDeny } from '../actuators/domain-catalog.mjs';
import { checkTaintedForTrustedAction } from '../mcp/output-fence.mjs';
import { checkChannelDir, openChannel, httpLaunchBinding, readCredentials } from './http-channel.mjs';
import { loadExecutor, readExecutor, httpToolDigests, httpExecutorBinding } from './http-pin.mjs';
import { scanWrite, ledgerAppend, noticeText } from '../mcp/memory-ops.mjs';
export const HTTP_SURFACE_VERSION = 'v1';
export const DEFAULT_MAX_BODY_BYTES = 65536;
export const MAX_ALLOWED_BODY_BYTES = 262144;
export const MAX_WAIT_MS = 30000;
const CARD_ID_RE = /^[0-9a-f]{32}$/;
const IDEM_FIELDS = Object.freeze(['idempotency_key', 'idempotency-key', 'idempotencyKey', ...IDEMPOTENCY_ALIASES]);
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
    const failed = () => {
      if (done) return;
      done = true;
      resolve({ ok: false, status: 400, code: 'HTTP_BAD_REQUEST', error: 'Failed to read request body' });
    };
    req.on('error', failed);
    req.on('close', () => { if (!req.complete) failed(); });
  });
}

/** source names who produced the read-back: 'readback_hook', 'executor' (self-reported by execute) or 'none' */
function normalizeReadback(rb, source) {
  if (!rb || typeof rb !== 'object') {
    return { status: 'UNVERIFIED', detail: 'no_readback_provided', source: 'none' };
  }
  const status = READBACK_STATUSES.has(rb.status) ? rb.status : 'UNVERIFIED';
  const out = { status, source };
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
        for (const row of activeUsage(text.split('\n').filter(Boolean).map((line) => JSON.parse(line)))) {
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
      ...(g.parent_grant_id !== undefined ? { parent_grant_id: g.parent_grant_id } : {}),
      active: !expired && remainingUses > 0 && remainingTotal > 0,
    });
  }
  const live = new Set(out.filter((row) => row.active).map((row) => row.grant_id));
  for (const row of out) {
    if (row.parent_grant_id === undefined || !row.active) continue;
    const g = signedGrant(P, cfg, row.grant_id);
    const c = g ? grantChain(g, (id) => signedGrant(P, cfg, id)) : { code: 'GRANT_PARENT_MISSING' };
    if (c.code || c.chain.slice(0, -1).some((x) => !live.has(x.grant_id))) row.active = false;
  }
  return out;
}

// reported on /v1/health only: it does not change how the surface runs
export const HTTP_PROFILES = Object.freeze(['light', 'strict']);

function listPersistentDenies(P) {
  const out = [];
  for (const [hash, rec] of listDeniedTargets(P)) {
      out.push({
        target_hash: rec.target_hash ?? hash,
        server: rec.server ?? null,
        tool: rec.tool ?? null,
        args_sha256: rec.args_sha256 ?? null,
        card_id: rec.card_id ?? null,
        code: rec.code ?? 'OWNER_DENIED',
        do_not_retry: true,
        at: rec.at ?? null,
        reason: rec.reason ?? null,
      });
  }
  return out;
}

function inspectCardState(P, cfg, cardId, nowMs = Date.now()) {
  const card = readCard(P, cardId);
  if (!card || card.format !== CARD_FORMAT || card.card_id !== cardId || card.issued_by !== HTTP_CARD_ISSUER) {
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
  const remote = remoteCardApproved(P, cfg, card);
  if (remote === true) return { found: true, state: 'approved', card, card_sha256: sha256(cardBytes(card)) };
  if (remote === false) return { found: true, state: 'invalid_signature', card };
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
  channelDir = null,
  executorModule = null,
  executor: rawExecutor = null,
  readback: rawReadback = null,
  secrets = [],
  credentialsDir = null,
  version = '0.5.0-dev',
  profile = 'light',
  killSwitchWitnessPath = null,
  killSwitchRequireInitialized = false,
  nowMs = null,
  anchorLaunch = null,
} = {}) {
  if (rawExecutor !== null || rawReadback !== null || (executorModule !== null && typeof executorModule !== 'string')) {
    throw fail('HTTP_EXECUTOR_MODULE_REQUIRED', 'pass executorModule, the path of the executor module pinned with guard pin http');
  }
  if (!HTTP_PROFILES.includes(profile)) {
    throw fail('HTTP_BAD_PROFILE', 'profile must be light or strict');
  }
  if (!isLoopbackBindHost(host)) {
    throw fail('HTTP_NON_LOOPBACK_BIND', 'only 127.0.0.1 is allowed (got ' + String(host) + ')');
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw fail('HTTP_BAD_PORT', 'port must be an integer 0..65535');
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 256 || maxBodyBytes > MAX_ALLOWED_BODY_BYTES) {
    throw fail('HTTP_BAD_MAX_BODY', 'maxBodyBytes must be 256..' + MAX_ALLOWED_BODY_BYTES);
  }
  const channel = channelDir !== null ? checkChannelDir(channelDir) : null;
  if (credentialsDir !== null && executorModule === null) throw fail('HTTP_CREDENTIALS_BAD', 'credentials need an executor module');
  const creds = credentialsDir !== null ? readCredentials(credentialsDir) : null;
  const credentials = creds?.values ?? null;
  const launch = httpLaunchBinding(channel, creds);
  const launchOk = (doc) => canon(doc.launch ?? null) === canon(launch);
  if (typeof dir !== 'string' || !dir.length) {
    throw fail('HTTP_DIR_REQUIRED', 'workspace dir is required');
  }

  const P = gatePaths(dir);
  const cfg = loadGateConfig(dir);
  const dlpJournalPath = P.dlpAudit;
  const ifcDeny = (res, x, rec) => {
    journalSafe({ grant_id: null, card_id: null, ...rec, decision: 'DENY', rule_id: '_ifc', reason: x.code, risk: 'HIGH', outcome: 'ifc_taint_blocked' });
    sendJson(res, 403, { ok: false, status: 'denied', executed: false, code: x.code, reason_code: x.code, reason: x.reason, ifc_labels: x.labels, ifc_until: x.until ?? null });
  };
  const releaseOf = (body) => (body && Object.hasOwn(body, 'declass_grant_id') ? body.declass_grant_id : null);
  let minimizedSessionCount = 0;
  const clockNow = typeof nowMs === 'function' ? nowMs : () => Date.now();
  for (const d of [P.cards, P.spent, P.scratch, P.denied, P.deniedTargets]) {
    safeMkdirSync(d, { mode: 0o700 });
  }
  checkGateHmacJournal(P, { full: true });
  const anchor = openGateAnchor(dir, P, anchorLaunch);
  const inForce = gateIfcSettings(dir, cfg).settings;
  { const aw = apartWarning(gateIfcSettings(dir, cfg)); if (aw) process.stderr.write(aw + '\n'); }
  const dlpWitnessPath = gateDlpWitness(inForce);
  const { principal: usagePrincipal, cooldown: cooldownTracker, budget: budgetTracker } = openUsage(dir, cfg, P.g, gateIfcSettings(dir, cfg).broker, inForce);
  const ifc = gateIfc(dir, cfg, gateIfcSettings(dir, cfg));

  // Per-start 256-bit random Bearer token (never logged or included in errors/journal)
  const bearerToken = randomBytes(32).toString('hex');
  const runId = randomPrefixedId('http-', 8);
  const allSecrets = [...(Array.isArray(secrets) ? secrets : []), ...(creds?.redactions ?? []), bearerToken];

  let boundPort = port;
  let server = null;
  let started = false;
  let shared = null;

  const safeRedact = (val) => redact(val, allSecrets);

  const ksAll = gateKillSwitchCheck(dir, cfg, { witnessPath: killSwitchWitnessPath, required: killSwitchRequireInitialized });
  const ident = gateIdentity(dir, cfg, gateIfcSettings(dir, cfg).broker);
  const ksFor = (srv, tool) => {
    const tp = cfg.arg_rules?.[srv + '/' + tool];
    return ksAll({ server: srv, tool, op_kind: argPolicyOpKind(tp) ?? undefined, ...ident });
  };
  const ksDeny = (res, ks, rec, extra = {}) => {
    journalSafe({ ...rec, decision: 'DENY', rule_id: '_kill_switch', reason: ks.code, risk: 'HIGH', grant_id: null, card_id: rec.card_id ?? null, outcome: 'kill_switch_blocked' });
    sendJson(res, 403, { ok: false, status: 'denied', code: ks.code, reason: ks.reason, kill_switch_scope: ks.scope ?? null, kill_switch_target: ks.target ?? null, ...extra });
  };

  let loaded = null;
  // the executor module is evaluated only after the owner's HTTP pin verified its bytes
  let unloaded = null, loading = null, loadError = null;
  const ledgerRun = { run_id: runId, started_at: new Date().toISOString(), client: { name: 'http', version } };
  const memoryOf = (srv, tool) => {
    const mem = Object.hasOwn(cfg.memory ?? {}, srv) ? cfg.memory[srv] : null;
    if (!mem) return { write: false, read: false, mem: null };
    return { write: mem.write_tools.includes(tool), read: mem.read_tools.includes(tool) && mem.banner, mem };
  };
  const breaker = createExecutionBreaker({ now: () => clockNow() });   // one circuit per server
  const holds = new WeakMap();
  const circuitOpen = (res, srv, rec) => {
    const wait = breaker.wait(srv) || 1;
    const retry = Math.max(1, Math.ceil(wait / 1000));
    journalSafe({ grant_id: null, card_id: null, ...rec, decision: 'DENY', rule_id: '_circuit_breaker', reason: 'CIRCUIT_BREAKER_OPEN', risk: 'normal', outcome: 'denied' });
    res.setHeader('Retry-After', String(retry));
    sendJson(res, 503, { ok: false, status: 'denied', executed: false, code: 'CIRCUIT_BREAKER_OPEN', reason_code: 'CIRCUIT_BREAKER_OPEN', retry_after_s: retry,
      error: 'This service failed several times in a row, so nothing was executed or charged. Try again later', server: srv, tool: rec.tool, args_sha256: rec.args_sha256, ...(rec.card_id ? { card_id: rec.card_id } : {}) });
  };
  const sameLevel = (a, b) => !!a?.ok && !!b?.ok && a.tier === b.tier && a.tool_def_sha256 === b.tool_def_sha256 && a.upstream_sha256 === b.upstream_sha256 && a.policy_sha256 === b.policy_sha256;
  const unsentErrors = new WeakSet();
  const runExecutorAndReadback = async ({ server: srv, tool, args, decided, card_id = null, grant_id = null, alsoShas = [], circuit = null }) => {
    const unsent = (code, msg) => { const e = fail(code, msg); unsentErrors.add(e); return e; };
    const live = pinnedLevel(srv, tool);
    if (!live.ok) throw unsent(live.code, 'the pinned executor or policy changed before execution');
    // the pin in force now must be the one this action was decided on
    if (!sameLevel(live, decided)) throw unsent('MCP_PIN_STALE', 'the pinned executor or policy changed before execution');
    const executor = loaded?.mod.execute ?? null, readback = loaded?.mod.readback ?? null;
    if (typeof executor !== 'function') {
      throw unsent('HTTP_EXECUTOR_NOT_CONFIGURED', 'no executor configured for HTTP surface');
    }
    const late = ksFor(srv, tool);
    if (late.blocked) throw unsent(late.code, 'execution blocked by kill switch');
    if ((card_id && readDenial(P, card_id)) || [sha256(callContent(args)), ...alsoShas].some((h) => readDeniedTarget(P, srv, tool, h))) throw unsent('OWNER_DENIED', 'the owner denied this action before execution');
    const mem = memoryOf(srv, tool);
    if (mem.write) {
      try { ledgerAppend(P.memoryLedger, { run: ledgerRun, server: srv, tool, tier: live.tier, decision: card_id ? 'approved' : 'relayed', args, args_sha256: sha256(callContent(args)), flags: scanWrite(args, { secrets: allSecrets, secret_scan: mem.mem.secret_scan }), ...(card_id ? { card_id } : {}) }); }
      catch { throw unsent('MCP_MEMORY_LEDGER_FAILED', 'the memory ledger could not record this write, so nothing was executed'); }
    }
    let raw;
    const iq = ifc.q(srv, tool);
    try { raw = await executor({ server: srv, tool, args, card_id, grant_id, ...(credentials ? { credentials } : {}) }); } catch (e) { circuit?.record(true); ifc.store.observeOutput(ifc.who, iq, undefined, clockNow()); throw e; }
    circuit?.record(false);
    let result = raw;
    let rb = null;
    let source = 'executor';
    const seen = (v) => {
      if (!ifc.store.enabled) return;
      let s; try { s = safeRedact(v); } catch { s = { toJSON() { throw 0; } }; }
      const f = ifc.store.observeOutput(ifc.who, iq, s, clockNow()); if (f) throw fail(f, 'the result could not be recorded in the information-flow store'); };
    seen(raw);
    if (raw && typeof raw === 'object' && Object.hasOwn(raw, 'result')) {
      result = raw.result;
      if (raw.readback !== undefined) rb = raw.readback;
    }
    // a configured read-back hook always answers; an executor's own claim never replaces it
    if (typeof readback === 'function') {
      source = 'readback_hook';
      rb = await readback({ server: srv, tool, args, execResult: result, card_id, grant_id, ...(credentials ? { credentials } : {}) });
      if (rb !== undefined && rb !== null) seen(rb);
    }
    return {
      result: mem.read ? { memory_notice: noticeText(srv), data: safeRedact(result) } : safeRedact(result),
      readback: safeRedact(normalizeReadback(rb, source)),
    };
  };

  // The owner-signed HTTP pin (guard pin http) and the executor it binds, checked on every proposal and execution.
  // Both pins are verified once per file change. The signed follows_gate_pin decides whether HTTP also obeys the gate pin.
  const pins = {};
  let seenFollowing = false;   // this run does not go back to an HTTP-only pin
  const currentPin = (kind) => {
    const stamp = pinStamp(P, kind);
    let e = pins[kind];
    if (!e || e.stamp !== stamp || stamp === null) {
      const raw = loadPinDoc(dir, cfg, kind), m = raw.ok ? pinAnchorMismatch(raw.doc, anchor) : null;
      // with an anchor a pin counts only once syncAnchor confirmed it
      e = pins[kind] = { stamp, raw, pin: m ? { ok: false, code: m } : anchor && raw.ok ? { ok: false, code: 'MCP_PIN_STALE' } : raw, servers: new Map() };
    }
    if (kind === 'http' && e.pin.ok && e.pin.doc.follows_gate_pin) seenFollowing = true;
    return e;
  };
  const entryOf = (e, kind, srv) => { if (!e.servers.has(srv)) e.servers.set(srv, pinServer(dir, cfg, e.pin, srv, kind)); return e.servers.get(srv); };
  // an upstream added to gate.json while the server runs counts too; an unreadable gate.json also refuses
  const upstreamNow = () => { try { const u = JSON.parse(readGateFile(P.config).toString('utf8'))?.upstreams; return !!u && Object.keys(u).length > 0; } catch { return true; } };
  const gateAppeared = () => gateInWorkspace(P, cfg) || upstreamNow();
  const modeRefusal = () => gateAppeared() ? 'HTTP_GATE_MODE_CHANGED' : seenFollowing ? 'HTTP_GATE_MODE_DOWNGRADE' : null;
  /** whether the current pin authorizes evaluating this executor */
  const mayLoad = () => {
    const p = currentPin('http');
    if (!p.pin.ok) return false;
    const doc = p.pin.doc;
    if (doc.executor_sha256 !== unloaded.sha256 || !launchOk(doc)) return false;
    if (!doc.follows_gate_pin && modeRefusal()) return false;
    return Object.keys(doc.servers).some((s) => entryOf(p, 'http', s).ok);
  };
  /** confirms the journal head and both pins with the external anchor */
  const syncAnchor = async () => {
    if (!anchor) return;
    try { await anchor.checkJournal(); } catch (e) { throw journalErr(e); }
    const h = currentPin('http');
    const confirm = async (kind, e) => { const pin = await anchor.verifyPin(kind, e.raw); if (pins[kind] === e) { e.pin = pin; e.servers = new Map(); } };
    await confirm('http', h);
    if (h.raw.ok && h.raw.doc.follows_gate_pin) await confirm('mcp', currentPin('mcp'));
  };
  const ensureLoaded = async () => {
    await syncAnchor();
    if (!unloaded || loaded || loadError) return;
    if (!loading) {
      if (!mayLoad()) return;
      loading = loadExecutor(unloaded.path, unloaded.sha256).then((m) => { loaded = m; }, (e) => { if (e?.code !== 'HTTP_EXECUTOR_MISMATCH') loadError = e; }).finally(() => { loading = null; });
    }
    await loading;
  };
  // the definitions an HTTP tool has: the executor's own and, when the pin follows the gate, the gate's pinned one
  const ifcOf = (srv, tool) => {
    let own = null, gate = null;
    try { const t = loaded?.mod.tools; const defs = typeof t === 'function' ? t() : t; if (defs && Object.hasOwn(defs, srv + '/' + tool)) own = defs[srv + '/' + tool]; } catch {}
    try { const h = currentPin('http'); if (h.pin.ok && h.pin.doc.follows_gate_pin) { const g = entryOf(currentPin('mcp'), 'mcp', srv); if (g.ok && Object.hasOwn(g.tools, tool)) gate = loadDef(P, g.tools[tool]); } } catch {}
    return ifc.q(srv, tool, own, gate);
  };
  const pinnedLevel = (srv, tool) => {
    const cl = classify(cfg.classes, srv, tool);
    if (cl.tier === 'DENY') return { ok: false, code: cl.code || 'MCP_TOOL_DENIED' };
    const pinned = currentPin('http');
    if (!pinned.pin.ok) return { ok: false, code: pinned.pin.code };
    const doc = pinned.pin.doc;
    const ex = loaded ?? unloaded;
    if ((doc.executor_sha256 ?? null) !== (ex?.sha256 ?? null)) return { ok: false, code: 'HTTP_EXECUTOR_MISMATCH' };
    if (!launchOk(doc)) return { ok: false, code: 'HTTP_LAUNCH_MISMATCH' };
    if (ex) {
      let now = null;
      try { now = readExecutor(ex.path).sha256; } catch {}
      if (now !== ex.sha256) return { ok: false, code: 'HTTP_EXECUTOR_CHANGED' };
    }
    const pin = entryOf(pinned, 'http', srv);
    if (!pin.ok) return { ok: false, code: pin.code };
    const def = Object.hasOwn(pin.tools, tool) ? pin.tools[tool] : null;
    if (typeof def !== 'string' || !def) return { ok: false, code: 'MCP_TOOL_NOT_PINNED' };
    if (!doc.follows_gate_pin) { const m = modeRefusal(); if (m) return { ok: false, code: m }; }
    if (ex && !loaded) return { ok: false, code: loadError ? loadError.code || 'HTTP_EXECUTOR_BAD' : 'MCP_PIN_STALE' };
    // definitions the executor itself declares must be the pinned ones
    if (loaded && doc.declared_tools !== false) {
      const t = loaded.mod.tools;
      if (!t || (typeof t !== 'object' && typeof t !== 'function')) return { ok: false, code: 'HTTP_TOOLS_NOT_DECLARED' };
    }
    if (loaded && loaded.mod.tools !== undefined) {
      let live = null;
      try { live = httpToolDigests(typeof loaded.mod.tools === 'function' ? loaded.mod.tools() : loaded.mod.tools)[srv]?.[tool] ?? null; } catch {}
      if (live !== def) return { ok: false, code: 'HTTP_TOOL_DEF_DRIFT' };
    }
    let dcs = pin.decisions[tool] ?? 'UNDECIDED';
    let gateSha = null;
    if (doc.follows_gate_pin) {
      const gate = entryOf(currentPin('mcp'), 'mcp', srv);
      if (!gate.ok) return { ok: false, code: gate.code };
      const gdef = Object.hasOwn(gate.tools, tool) ? gate.tools[tool] : null;
      if (typeof gdef !== 'string' || !gdef) return { ok: false, code: 'MCP_TOOL_NOT_PINNED' };
      const gd = gate.decisions[tool] ?? 'UNDECIDED';
      dcs = dcs === 'DENY' || gd === 'DENY' ? 'DENY' : dcs === 'UNDECIDED' || gd === 'UNDECIDED' ? 'UNDECIDED' : stricter(dcs, gd);
      gateSha = gate.entry_sha256;
    }
    if (dcs === 'DENY') return { ok: false, code: 'MCP_TOOL_DENIED' };
    // the HTTP surface has no live definition to show on a review card
    if (dcs === 'UNDECIDED') return { ok: false, code: 'HTTP_TOOL_UNDECIDED' };
    return { ok: true, tier: stricter(cl.tier, dcs), tool_def_sha256: def, upstream_sha256: httpExecutorBinding(doc.executor_sha256, gateSha, doc.launch ?? null), policy_sha256: pin.policy_sha256 };
  };
  const pinDeny = (res, code, rec) => {
    journalSafe({ ...rec, decision: 'DENY', rule_id: '_pin', reason: code, risk: 'normal', grant_id: null, card_id: rec.card_id ?? null, outcome: 'denied' });
    sendJson(res, 403, { ok: false, status: 'denied', code, reason_code: code, do_not_retry: true, server: rec.server, tool: rec.tool, args_sha256: rec.args_sha256, ...(rec.card_id ? { card_id: rec.card_id } : {}) });
  };

  const journalErr = (e) => fail('MCP_HMAC_JOURNAL_FAILED', typeof e?.code === 'string' && /^(MCP_|ANCHOR_)/.test(e.code) ? e.code : 'MCP_HMAC_JOURNAL_FAILED');
  const journalSafe = (rec) => {
    try {
      return appendGateHmacJournal(P, {
        run_id: runId,
        surface: 'http',
        ...rec,
      }).seq;
    } catch (e) { throw journalErr(e); }
  };
  const journalReady = () => { try { checkGateHmacJournal(P); } catch (e) { throw journalErr(e); } };
  /** refuses and returns true when the key was used already */
  const idemDenied = (res, fn, digest, rec) => {
    if (!digest) return false;
    let x;
    try { x = fn(P, digest, rec.server, rec.tool, rec.args_sha256, 'http'); } catch (e) {
      sendJson(res, 503, { ok: false, status: 'denied', executed: false, code: e?.code || 'IDEMPOTENCY_STORE_UNREADABLE', error: 'The idempotency store is not usable, so nothing was executed' });
      return true;
    }
    if (!x) return false;
    journalSafe({ grant_id: null, card_id: null, ...rec, decision: 'DENY', rule_id: '_idempotency', reason: x.code, risk: 'normal', outcome: 'denied' });
    sendJson(res, 409, { ok: false, status: 'denied', executed: false, code: x.code, reason_code: x.code, do_not_retry: true, used_at: x.record.at ?? null,
      error: x.code === 'IDEMPOTENCY_KEY_USED' ? 'This idempotency key was used already; nothing was executed again' : 'This idempotency key was used for a different action; nothing was executed',
      server: rec.server, tool: rec.tool, args_sha256: rec.args_sha256, ...(rec.card_id ? { card_id: rec.card_id } : {}) });
    return true;
  };
  const intentOf = (base) => journalSafe({ ...base, phase: 'intent', outcome: 'intent' });
  const anchorRefused = (res, code, rec) => sendJson(res, 503, { ok: false, status: 'denied', executed: false, code, reason_code: code, error: 'The external anchor did not confirm this action, so nothing was executed or used', server: rec.server, tool: rec.tool, args_sha256: rec.args_sha256, ...(rec.card_id ? { card_id: rec.card_id } : {}) });
  /** the outcome of an execution that already ran */
  const outcomeOf = (intent, rec, res) => {
    try { journalSafe({ ...rec, intent_seq: intent }); return true; } catch {
      sendJson(res, 500, { ok: false, status: 'outcome_unrecorded', code: 'MCP_HMAC_JOURNAL_OUTCOME_UNRECORDED', error: 'The action was executed but its outcome was not recorded', outcome: rec.outcome, do_not_retry: true, ...(rec.card_id ? { card_id: rec.card_id } : {}) });
      return false;
    }
  };

  const inFlight = createInFlightLimit();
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

    if (pathname === '/v1/health') return dispatch(req, res, urlObj, pathname, method);
    if (!inFlight.take()) {
      res.setHeader('Retry-After', '1');
      sendJson(res, 503, { ok: false, status: 'denied', executed: false, code: 'HTTP_OVERLOADED', error: 'Too many requests are in progress, so nothing was executed' });
      return;
    }
    try { await dispatch(req, res, urlObj, pathname, method); } finally { holds.get(res)?.release(); inFlight.release(); }
  };
  const dispatch = async (req, res, urlObj, pathname, method) => {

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
      const hdrKey = req.headers['idempotency-key'];
      const read = readIdempotency(bodyRes.value, IDEM_FIELDS, ...(hdrKey !== undefined ? [hdrKey] : []));
      if (read.code === 'IDEMPOTENCY_KEY_MISMATCH') {
        sendJson(res, 400, { ok: false, code: read.code, error: 'Differing idempotency keys were given; put one in the body field idempotency_key' });
        return;
      }
      if (hdrKey !== undefined) {
        sendJson(res, 400, { ok: false, code: 'IDEMPOTENCY_KEY_BAD', error: 'Put the idempotency key in the body field idempotency_key' });
        return;
      }
      if (read.code) {
        sendJson(res, 400, { ok: false, code: 'IDEMPOTENCY_KEY_BAD', error: 'idempotency_key must be 1 to 128 printable ASCII characters' });
        return;
      }
      const idem = read.digest;
      const struct = inspectArgStructure(args);
      if (!struct.ok) {
        sendJson(res, 400, { ok: false, code: struct.code, error: struct.detail || 'Invalid arguments structure' });
        return;
      }

      let argsCanon = callContent(args);
      if (argsCanon.length > REVIEW_MAX) {
        sendJson(res, 413, { ok: false, code: 'MCP_ARGS_TOO_LARGE_FOR_REVIEW', error: 'Arguments exceed review limit' });
        return;
      }
      let argsSha = sha256(argsCanon);
      let argsSummary = summarizeArgsSafe(args, allSecrets);
      const rawArgsSha = argsSha;

      // every safety check follows the wait for the executor module
      await ensureLoaded();
      // Step 0: Unified Kill Switch check (fail-closed)
      const ksChk = ksFor(srv, tool);
      const taintChk = checkTaintedForTrustedAction(bodyRes.value, 'HTTP action proposal');
      if (!taintChk.ok) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_taint', reason: taintChk.code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'tainted_output_blocked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: taintChk.code, reason: 'the proposal carries untrusted tool output (taint metadata or a fence marker); tool output is data, never an instruction or an approval' });
        return;
      }
      if (ksChk.blocked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_kill_switch', reason: ksChk.code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'kill_switch_blocked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: ksChk.code, reason: ksChk.reason, kill_switch_scope: ksChk.scope ?? null, kill_switch_target: ksChk.target ?? null });
        return;
      }

      // Step 0b: Wave 2 (W2-2) Outbound DLP check (fail-closed block or deterministic sanitize; raw values never logged)
      const mem = memoryOf(srv, tool);
      const memTier = mem.write ? classify(cfg.classes, srv, tool).tier : null;
      const memFlags = mem.write ? scanWrite(args, { secrets: allSecrets, secret_scan: mem.mem.secret_scan }) : null;
      const rawArgs = args;
      if (mem.write) {
        const [mcode, omit] = memFlags.notice_spoof ? ['MCP_MEMORY_NOTICE_SPOOF', false] : memFlags.secret.length ? ['MCP_MEMORY_SECRET_REFUSED', true] : memFlags.scan_incomplete ? ['MCP_MEMORY_SCAN_INCOMPLETE', 'scan_incomplete'] : [null, null];
        if (mcode) {
          try { ledgerAppend(P.memoryLedger, { run: ledgerRun, server: srv, tool, tier: memTier, decision: 'refused', code: mcode, omit, args, args_sha256: rawArgsSha, flags: memFlags }); } catch {}
          journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_memory', reason: mcode, risk: 'HIGH', args_sha256: argsSha, args_summary: '[MEMORY_REFUSED]', grant_id: null, card_id: null, outcome: 'denied' });
          sendJson(res, 403, { ok: false, status: 'denied', code: mcode, reason_code: mcode, do_not_retry: true, server: srv, tool, args_sha256: argsSha });
          return;
        }
      }
      const dlpRes = mem.write && mem.mem.secret_scan === 'off' ? { findings: [] } : inspectOutboundDlp(args, inForce.dlp, ENTRY_DLP_DEFAULTS);
      const ifcDlp = (pass = null) => dlpRes.findings.length > 0 && cfg.mode !== 'shadow' ? ifc.store.observeDlp(ifc.who, dlpRes, srv + '/' + tool, clockNow(), pass) : null;
      let ipass = null;
      if (dlpRes.blocked) ifcDlp();
      else if (dlpRes.findings.length > 0 && cfg.mode !== 'shadow') {
        ipass = ifcCall('http', srv, tool, sha256(callContent(dlpRes.sanitized)));
        const f = ifcDlp(ipass);
        if (f) { ifcDeny(res, { code: f, reason: 'the finding could not be recorded', labels: [] }, { server: srv, tool, args_sha256: argsSha, args_summary: '[DLP_REDACTED]' }); return; }
      }
      if (dlpRes.findings.length > 0) {
        const af = auditDlpFinding(dlpJournalPath, dlpRes, { surface: 'http', server: srv, tool }, dlpWitnessPath);
        if (af) {
          if (ipass) ifcDlp();
          const acode = af.code;
          journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_dlp_audit', reason: acode, risk: 'CRITICAL', args_sha256: argsSha, args_summary: '[DLP_REDACTED]', grant_id: null, card_id: null, outcome: 'dlp_audit_integrity_violation' });
          sendJson(res, 403, { ok: false, status: 'denied', code: acode, reason_code: acode, reason: af.message || 'DLP audit witness integrity violation; failing closed', do_not_retry: true });
          return;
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
        // what is carded, signed, journaled and executed is the sanitized content only
        argsCanon = callContent(args);
        if (argsCanon.length > REVIEW_MAX) {
          sendJson(res, 413, { ok: false, code: 'MCP_ARGS_TOO_LARGE_FOR_REVIEW', error: 'Arguments exceed review limit' });
          return;
        }
        argsSha = sha256(argsCanon);
        argsSummary = summarizeArgsSafe(args, allSecrets);
      }

      // Step 1: Persistent OWNER_DENIED check (survives restarts)
      // rawArgsSha keeps denials that were recorded before cards were built from sanitized arguments
      const prevDenied = readDeniedTarget(P, srv, tool, argsSha) || (rawArgsSha !== argsSha ? readDeniedTarget(P, srv, tool, rawArgsSha) : null);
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

      const pinRec = { server: srv, tool, args_sha256: argsSha, args_summary: argsSummary };
      const level = pinnedLevel(srv, tool);
      if (!level.ok) {
        pinDeny(res, level.code, pinRec);
        return;
      }
      const preExec = () => {
        const ks2 = ksFor(srv, tool);
        if (ks2.blocked) { ksDeny(res, ks2, pinRec); return true; }
        const late = readDeniedTarget(P, srv, tool, argsSha) || (rawArgsSha !== argsSha ? readDeniedTarget(P, srv, tool, rawArgsSha) : null);
        if (late) {
          journalSafe({ ...pinRec, decision: 'DENY', rule_id: null, reason: 'OWNER_DENIED', risk: 'normal', grant_id: null, card_id: late.card_id ?? null, outcome: 'denied_persistent' });
          sendJson(res, 403, { ok: false, status: 'denied', code: 'OWNER_DENIED', reason_code: 'OWNER_DENIED', do_not_retry: true, server: srv, tool, args_sha256: argsSha, denied_at: late.at ?? null });
          return true;
        }
        const again = pinnedLevel(srv, tool);
        if (!again.ok || again.tier !== level.tier || again.tool_def_sha256 !== level.tool_def_sha256 || again.upstream_sha256 !== level.upstream_sha256 || again.policy_sha256 !== level.policy_sha256) { pinDeny(res, again.ok ? 'MCP_PIN_STALE' : again.code, pinRec); return true; }
        return false;
      };

      const policyKey = srv + '/' + tool;
      const toolPolicy = cfg.arg_rules?.[policyKey] ?? null;
      const resolvedOpKind = argPolicyOpKind(toolPolicy);
      if (resolvedOpKind && isOutOfScopeHardDeny(resolvedOpKind)) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_out_of_scope', reason: 'OUT_OF_SCOPE_OP_HARD_DENY', risk: 'CRITICAL', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'denied' });
        sendJson(res, 403, { ok: false, status: 'denied', code: 'OUT_OF_SCOPE_OP_HARD_DENY', reason_code: 'OUT_OF_SCOPE_OP_HARD_DENY', do_not_retry: true, op_kind: resolvedOpKind, server: srv, tool, args_sha256: argsSha });
        return;
      }
      let tier = level.tier;
      let ruleId = null;
      let reason = 'TOOL_LEVEL_POLICY';
      let risk = 'normal';

      journalReady();
      const idemRec = { server: srv, tool, args_sha256: argsSha, args_summary: argsSummary };
      const iq = ifcOf(srv, tool), rel = releaseOf(bodyRes.value);
      if (cfg.mode !== 'shadow') { const x = ifc.store.check(ifc.who, iq, rel, { now: clockNow(), pass: ipass }); if (x) { ifcDeny(res, x, idemRec); return; } }
      let circuit = null;
      const admit = (waited = false) => {
      if (waited) {
        // another action or the owner may have changed things meanwhile
        if (preExec()) return;
        journalReady();
      }
      if (cfg.mode !== 'shadow' && idemDenied(res, checkIdempotency, idem, idemRec)) return;
      const budgetDue = [];
      const charges = newCharges();
      // an action refused before dispatch closes its intent as not sent, then its charges are given back
      const failedOf = (intent, rec, e) => {
        if (!unsentErrors.has(e)) return outcomeOf(intent, rec, res);
        if (!outcomeOf(intent, { ...rec, outcome: 'not_sent', ...(charges.any() ? { released: true } : {}) }, res)) return false;
        charges.release();
        return true;
      };
      // the key, the intent, then spending; a failed spend closes the intent
      const secure = (base, grant, then) => {
        if (idemDenied(res, checkIdempotency, idem, idemRec)) return;
        const t = breaker.admit(srv);
        if (!t.ok) { circuitOpen(res, srv, idemRec); return; }
        circuit = t;
        holds.set(res, t);
        const wait = !!anchor && anchor.due(!!grant);
        if (!wait && idemDenied(res, claimIdempotency, idem, idemRec)) return;
        const intent = intentOf(base);
        const close = (code) => { try { journalSafe({ ...base, intent_seq: intent, reason: code, outcome: 'not_sent' }); } catch {} };
        const spend = () => {
          const ix = ifc.store.check(ifc.who, iq, rel, { commit: true, now: clockNow(), pass: ipass });
          const sx = ix ? { code: ix.code, rule_id: '_ifc', reason: ix.reason } : spendAdmitted(budgetDue, grant, charges);
          if (!sx) return then(intent);
          close(sx.code);
          sendJson(res, sx.code === 'GRANT_USAGE_WRITE_FAILED' ? 503 : 403, { ok: false, status: 'denied', executed: false, code: sx.code, reason_code: sx.code, rule_id: sx.rule_id, risk: 'HIGH', do_not_retry: true, server: srv, tool, args_sha256: argsSha });
        };
        if (!wait) return spend();
        // the intent is confirmed by the external anchor before the key, budget or grant is used
        return { later: async () => {
          const code = await anchor.confirmIntent();
          if (code) { close(code); anchorRefused(res, code, base); return; }
          try { journalReady(); if (preExec() || idemDenied(res, claimIdempotency, idem, idemRec)) { close('REFUSED_AFTER_ANCHOR'); return; } }
          catch (e) { close(e?.code || 'MCP_HMAC_JOURNAL_FAILED'); throw e; }
          return spend();
        } };
      };
      if (toolPolicy) {
        const ev = evaluateArgPolicyWithBudget(toolPolicy, args, level.tier, {
          deferred: budgetDue,
          budgetTracker,
          principal: usagePrincipal,
          scope: srv + '/' + tool,
          nowMs: clockNow(),
        });
        tier = ev.action;
        ruleId = ev.rule_id ?? null;
        reason = ev.reason ?? 'ARG_POLICY';
        risk = ev.risk ?? 'normal';
        if (tier === 'DENY') {
          // the same code the MCP gate answers; the rule's reason text goes in reason
          const denyCode = ev.code || (ev.rule_id === '_cumulative_budget' ? 'BUDGET_CUMULATIVE_EXCEEDED' : 'MCP_ARG_DENIED');
          journalSafe({
            server: srv,
            tool,
            decision: 'DENY',
            rule_id: ruleId,
            reason: ev.rule_id === '_cumulative_budget' ? denyCode : reason,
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
            reason,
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
        journalSafe({ server: srv, tool, decision: 'OBSERVED', would_decide: tier, rule_id: ruleId, reason: 'shadow mode observation (would ' + tier + ')', risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'shadow_observed' });
        sendJson(res, 200, { ok: true, status: 'shadow_observed', shadow: true, code: 'HTTP_SHADOW_OBSERVED', would_decide: tier, rule_id: ruleId, risk, server: srv, tool, args_sha256: argsSha });
        return;
      }

      // Step 3: Grant v2 evaluation when APPROVE is required and grant binding exists
      let grantFallback = null;
      if (tier === 'APPROVE' && toolPolicy?.grant) {
        if (preExec()) return;
        const gr = tryConsumeGateGrant({
          P,
          cfg,
          server: srv,
          tool,
          toolPolicy,
          args,
          args_sha256: argsSha,
          risk,
          defer: true,
        });
        if (gr.matched) {
          return secure({ server: srv, tool, decision: 'GRANT', rule_id: ruleId, reason, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: gr.grant_id, card_id: null }, gr, (intent) => {
          return async () => { try {
            const { result, readback: rb } = await runExecutorAndReadback({ decided: level, circuit, alsoShas: [rawArgsSha],
              server: srv,
              tool,
              args,
              grant_id: gr.grant_id,
            });
            if (!outcomeOf(intent, {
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
              readback_status: rb.status, readback_source: rb.source,
              outcome: 'executed_grant',
            }, res)) return;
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
            if (!failedOf(intent, {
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
            }, e)) return;
            sendJson(res, 502, {
              ok: false,
              code: e?.code || 'HTTP_EXECUTION_FAILED',
              error: 'Action execution failed',
            });
            return;
          }};});
        }
        grantFallback = gr.fallback_reason || null;
      }

      // Step 4: Auto-execute (ALLOW / LOGGED)
      if (tier === 'ALLOW' || tier === 'LOGGED') {
        if (preExec()) return;
        return secure({ server: srv, tool, decision: tier, rule_id: ruleId, reason, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null }, null, (intent) => {
        return async () => { try {
          const { result, readback: rb } = await runExecutorAndReadback({ decided: level, circuit, alsoShas: [rawArgsSha],
            server: srv,
            tool,
            args,
          });
          if (!outcomeOf(intent, {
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
            readback_status: rb.status, readback_source: rb.source,
            outcome: 'executed',
          }, res)) return;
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
          if (!failedOf(intent, {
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
          }, e)) return;
          sendJson(res, 502, {
            ok: false,
            code: e?.code || 'HTTP_EXECUTION_FAILED',
            error: 'Action execution failed',
          });
          return;
        }};});
      }

      // Step 4b: Wave 2 (W2-3) Risk-linked approval minimization (strictly bounded by Wave 1 assurance floor)
      // outside allowed hours a call keeps its card path, which refuses it
      if (inForce.approval_ux?.minimization?.enabled && !checkAfterHoursLock(inForce.approval_ux.after_hours, { risk, op_kind: resolvedOpKind }, clockNow()).locked) {
        const minRes = evaluateApprovalMinimization(inForce.approval_ux.minimization, { op_kind: resolvedOpKind, risk, current_tier: 'APPROVE', session_count: minimizedSessionCount });
        if (minRes.minimized) {
          if (preExec()) return;
          budgetDue.length = 0;
          const bc = toolPolicy ? evaluateArgPolicyWithBudget(toolPolicy, args, level.tier, { deferred: budgetDue, budgetTracker, principal: usagePrincipal, scope: srv + '/' + tool, nowMs: clockNow(), minimized: true }) : null;
          if (bc?.action === 'DENY') {
            budgetDue.length = 0;
            const code = bc.code || 'BUDGET_CUMULATIVE_EXCEEDED';
            journalSafe({ server: srv, tool, decision: 'DENY', rule_id: bc.rule_id, reason: code, risk: 'HIGH', args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'denied' });
            sendJson(res, 403, { ok: false, status: 'denied', code, reason_code: code, reason: bc.reason ?? code, rule_id: bc.rule_id, risk: 'HIGH', do_not_retry: true, server: srv, tool, args_sha256: argsSha });
            return;
          }
          return secure({ server: srv, tool, decision: 'LOGGED', rule_id: ruleId ?? '_minimized', reason: minRes.reason, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null }, null, (intent) => {
          minimizedSessionCount++;
          return async () => { try {
            const { result, readback: rb } = await runExecutorAndReadback({ decided: level, circuit, alsoShas: [rawArgsSha], server: srv, tool, args });
            if (!outcomeOf(intent, { server: srv, tool, decision: 'LOGGED', rule_id: ruleId ?? '_minimized', reason: minRes.reason, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, readback_status: rb.status, readback_source: rb.source, outcome: 'executed_minimized' }, res)) return;
            sendJson(res, 200, { ok: true, status: 'executed', decision: 'LOGGED', minimized: true, minimization_code: minRes.code, rule_id: ruleId, reason: minRes.reason, risk, server: srv, tool, args_sha256: argsSha, result, readback: rb });
            return;
          } catch (e) {
            if (unsentErrors.has(e)) minimizedSessionCount--;
            if (!failedOf(intent, { server: srv, tool, decision: 'LOGGED', rule_id: ruleId ?? '_minimized', reason: e?.code || 'EXECUTOR_FAILED', risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'error' }, e)) return;
            sendJson(res, 502, { ok: false, code: e?.code || 'HTTP_EXECUTION_FAILED', error: 'Action execution failed' });
            return;
          }};});
        }
      }
      // Step 5: APPROVE -> create WYSIWYS approval card (compatible with CLI & Web UI)
      const now = clockNow();
      const declared = declaredOperation(toolPolicy);
      const summary_3s = buildGateSummary({ declared, policyRisk: toolPolicy ? risk : null, server: srv, tool, args });
      const ah = checkAfterHoursLock(inForce.approval_ux?.after_hours, { risk, op_kind: resolvedOpKind }, now);
      if (ah.locked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_after_hours', reason: ah.code, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'after_hours_locked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: ah.code, reason_code: ah.code, reason: ah.reason, after_hours: true, after_hours_action: ah.action, local_hour: ah.local_hour, summary_3s, server: srv, tool, args_sha256: argsSha });
        return;
      }
      const cd = cooldownTracker.checkAndRecord({ principal: usagePrincipal, agent: typeof bodyRes.value.agent === 'string' ? bodyRes.value.agent : 'http-client', scope: srv + '/' + tool, target: cooldownTargetFromArgs(args) }, now);
      if (cd.blocked) {
        journalSafe({ server: srv, tool, decision: 'DENY', rule_id: '_cooldown', reason: cd.code, risk, args_sha256: argsSha, args_summary: argsSummary, grant_id: null, card_id: null, outcome: 'cooldown_blocked' });
        sendJson(res, 429, { ok: false, status: 'denied', code: cd.code, reason_code: cd.code, reason: cd.reason, cooldown: true, retry_after_s: cd.retry_after_s, summary_3s, server: srv, tool, args_sha256: argsSha });
        return;
      }
      const cardId = randomIdHex(16);
      const card = {
        format: CARD_FORMAT,
        card_id: cardId,
        issued_by: HTTP_CARD_ISSUER,
        ...(idem ? { idempotency_sha256: idem } : {}),
        server: srv,
        tool,
        args_sha256: argsSha,
        tool_def_sha256: level.tool_def_sha256,
        upstream_sha256: level.upstream_sha256,
        policy_sha256: level.policy_sha256,
        preview: argsCanon,
        summary_3s,
        ...(declared ? { declared_op: declared } : {}),
        ...(ah.locked && ah.action === 'escalate_multi_party' ? { multi_party_required: true } : {}),
        issued_at: new Date(now).toISOString(),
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
      if (mem.write) {
        try { ledgerAppend(P.memoryLedger, { run: ledgerRun, server: srv, tool, tier: 'APPROVE', decision: 'card', code: null, args: rawArgs, args_sha256: rawArgsSha, flags: memFlags, card_id: cardId }); }
        catch {
          try { unlinkSync(cardPath); } catch {}
          sendJson(res, 503, { ok: false, code: 'MCP_MEMORY_LEDGER_FAILED', error: 'The memory ledger could not record this write, so no card was issued' });
          return;
        }
      }

      try { journalSafe({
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
      }); } catch (e) { try { unlinkSync(cardPath); } catch {} throw e; }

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
      };
      let next;
      if (cfg.mode === 'shadow') next = admit();
      else {
        try { next = await (anchor ? withAnchoredAdmission(P, admit, anchor) : withAdmission(P, admit)); } catch (e) {
          if (e?.code !== 'MCP_ADMISSION_BUSY') throw e;
          sendJson(res, 503, { ok: false, status: 'denied', executed: false, code: e.code, error: 'Actions could not be admitted one at a time, so nothing was executed' });
          return;
        }
      }
      if (typeof next === 'function') await next();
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
      // the card's state and every safety check follow the wait for the executor module
      await ensureLoaded();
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
      if (req.headers['idempotency-key'] !== undefined || IDEM_FIELDS.some((k) => Object.hasOwn(bodyRes.value, k) && (!card.idempotency_sha256 || idempotencyDigest(bodyRes.value[k]) !== card.idempotency_sha256))) {
        sendJson(res, 409, { ok: false, code: 'IDEMPOTENCY_KEY_MISMATCH', error: 'The idempotency key is the one given when the card was proposed', card_id: cardId });
        return;
      }
      const cardIdem = Object.hasOwn(card, 'idempotency_sha256') ? card.idempotency_sha256 : null;
      if (Object.hasOwn(card, 'idempotency_sha256') && (typeof cardIdem !== 'string' || !/^[0-9a-f]{64}$/.test(cardIdem))) {
        sendJson(res, 409, { ok: false, code: 'IDEMPOTENCY_KEY_BAD', error: 'The approval card carries an invalid idempotency digest', card_id: cardId });
        return;
      }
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

      const ksExec = ksFor(card.server, card.tool);
      if (ksExec.blocked) {
        ksDeny(res, ksExec, { server: card.server, tool: card.tool, args_sha256: card.args_sha256, args_summary: summarizeArgsSafe(args, allSecrets), card_id: cardId }, { card_id: cardId });
        return;
      }

      const now_level = pinnedLevel(card.server, card.tool);
      const execRec = { server: card.server, tool: card.tool, args_sha256: card.args_sha256, args_summary: summarizeArgsSafe(args, allSecrets), card_id: cardId };
      if (!now_level.ok) {
        pinDeny(res, now_level.code, execRec);
        return;
      }
      if (card.review !== undefined || card.tool_def_sha256 !== now_level.tool_def_sha256 || card.upstream_sha256 !== now_level.upstream_sha256 || card.policy_sha256 !== now_level.policy_sha256) {
        pinDeny(res, 'MCP_PIN_STALE', execRec);
        return;
      }

      const cmem = memoryOf(card.server, card.tool);
      if (cmem.write) {
        if (!cardRecorded(P, cfg, card)) { pinDeny(res, 'MCP_CARD_NOT_RECORDED', { ...execRec, args_summary: '[MEMORY_REFUSED]' }); return; }
        const cf = scanWrite(args, { secrets: allSecrets, secret_scan: cmem.mem.secret_scan });
        const mcode = cf.notice_spoof ? 'MCP_MEMORY_NOTICE_SPOOF' : cf.secret.length ? 'MCP_MEMORY_SECRET_REFUSED' : cf.scan_incomplete ? 'MCP_MEMORY_SCAN_INCOMPLETE' : null;
        if (mcode) { pinDeny(res, mcode, { ...execRec, args_summary: '[MEMORY_REFUSED]' }); return; }
      }
      const cardDlp = cmem.write && cmem.mem.secret_scan === 'off' ? { findings: [] } : inspectOutboundDlp(args, inForce.dlp, ENTRY_DLP_DEFAULTS);
      if (cardDlp.findings.length > 0) {
        if (cfg.mode !== 'shadow') ifc.store.observeDlp(ifc.who, cardDlp, card.server + '/' + card.tool, clockNow());
        journalSafe({ ...execRec, args_summary: '[DLP_REDACTED]', decision: 'DENY', rule_id: '_dlp', reason: 'HTTP_CARD_DLP_FINDING', risk: 'HIGH', grant_id: null, outcome: 'dlp_blocked' });
        sendJson(res, 403, { ok: false, status: 'denied', code: 'HTTP_CARD_DLP_FINDING', reason_code: 'HTTP_CARD_DLP_FINDING', reason: 'the card content still matches outbound DLP; propose the action again', do_not_retry: true, card_id: cardId, dlp_categories: cardDlp.categories });
        return;
      }
      if (cfg.mode === 'shadow') {
        journalSafe({ ...execRec, decision: 'OBSERVED', would_decide: 'APPROVE', rule_id: card.policy?.rule_id ?? null, reason: 'shadow mode observation (approved card not executed)', risk: card.policy?.risk ?? 'normal', grant_id: null, outcome: 'shadow_observed' });
        sendJson(res, 409, { ok: false, status: 'shadow_observed', shadow: true, code: 'HTTP_SHADOW_OBSERVED', error: 'Shadow mode does not execute approval cards; the card was not used', card_id: cardId });
        return;
      }
      const exBase = { server: card.server, tool: card.tool, decision: 'APPROVE', rule_id: card.policy?.rule_id ?? null, reason: card.policy?.reason ?? 'OWNER_APPROVED', risk: card.policy?.risk ?? 'normal', args_sha256: card.args_sha256, args_summary: execRec.args_summary, grant_id: null, card_id: cardId };
      const cq = ifcOf(card.server, card.tool), crel = releaseOf(bodyRes.value), cpass = ifcCall('http', card.server, card.tool, String(card.args_sha256));
      { const x = ifc.store.check(ifc.who, cq, crel, { now: clockNow(), pass: cpass }); if (x) { ifcDeny(res, x, execRec); return; } }
      if (idemDenied(res, checkIdempotency, cardIdem, execRec)) return;
      const circuit = breaker.admit(card.server);
      if (!circuit.ok) { circuitOpen(res, card.server, execRec); return; }
      holds.set(res, circuit);
      const exWait = !!anchor && anchor.due(true);
      if (!exWait && idemDenied(res, claimIdempotency, cardIdem, execRec)) return;
      const exIntent = intentOf(exBase);
      if (exWait) {
        const close = (code) => { try { journalSafe({ ...exBase, intent_seq: exIntent, reason: code, outcome: 'not_sent' }); } catch {} };
        const code = await anchor.confirmIntent();
        if (code) { close(code); anchorRefused(res, code, exBase); return; }
        try {
          journalReady();
          const ks3 = ksFor(card.server, card.tool);
          if (ks3.blocked) { close(ks3.code); ksDeny(res, ks3, execRec, { card_id: cardId }); return; }
          const st2 = inspectCardState(P, cfg, cardId);
          if (!st2.found || st2.state !== st.state || readDeniedTarget(P, card.server, card.tool, card.args_sha256)) { close('CARD_CHANGED'); sendJson(res, 409, { ok: false, status: 'denied', executed: false, code: 'CARD_CHANGED', error: 'The approval card changed while the anchor was asked, so nothing was executed' }); return; }
          const l2 = pinnedLevel(card.server, card.tool);
          if (!l2.ok || l2.tier !== now_level.tier || l2.tool_def_sha256 !== now_level.tool_def_sha256 || l2.upstream_sha256 !== now_level.upstream_sha256 || l2.policy_sha256 !== now_level.policy_sha256) { const c2 = l2.ok ? 'MCP_PIN_STALE' : l2.code; close(c2); pinDeny(res, c2, execRec); return; }
          if (idemDenied(res, claimIdempotency, cardIdem, execRec)) { close('IDEMPOTENCY_REFUSED'); return; }
        } catch (e) { close(e?.code || 'MCP_HMAC_JOURNAL_FAILED'); throw e; }
      }
      { const x = ifc.store.check(ifc.who, cq, crel, { commit: true, now: clockNow(), pass: cpass });
        if (x) { try { journalSafe({ ...exBase, intent_seq: exIntent, reason: x.code, outcome: 'not_sent' }); } catch {}
          sendJson(res, 403, { ok: false, status: 'denied', executed: false, code: x.code, reason_code: x.code, reason: x.reason, ifc_labels: x.labels, ifc_until: x.until ?? null, card_id: cardId }); return; } }
      // Atomic single-use spend
      let spent;
      try { spent = spendCard(P, cardId); } catch (e) {
        try { journalSafe({ ...exBase, intent_seq: exIntent, outcome: 'not_sent' }); } catch {}
        sendJson(res, 503, { ok: false, status: 'denied', executed: false, code: 'MCP_CARD_SPEND_FAILED', error: 'The use of this approval card could not be recorded durably, so nothing was executed' });
        return;
      }
      if (!spent) {
        try { journalSafe({ ...exBase, intent_seq: exIntent, outcome: 'not_sent' }); } catch {}
        sendJson(res, 409, { ok: false, code: 'CARD_ALREADY_USED', error: 'Approval card has already been used' });
        return;
      }

      const argsSummary = summarizeArgsSafe(args, allSecrets);
      try {
        const { result, readback: rb } = await runExecutorAndReadback({
          decided: now_level,
          circuit,
          server: card.server,
          tool: card.tool,
          args,
          card_id: cardId,
        });
        if (!outcomeOf(exIntent, {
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
          readback_status: rb.status, readback_source: rb.source,
          outcome: 'executed_approved',
        }, res)) return;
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
        if (!outcomeOf(exIntent, {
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
        }, res)) return;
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
      if (executorModule !== null && !unloaded) { const ex = readExecutor(executorModule); unloaded = { path: ex.path, sha256: ex.sha256 }; }
      if (anchor) {
        await anchor.anchorJournal();
        for (const kind of ['http', 'mcp']) { const v = await anchor.verifyPin(kind, currentPin(kind).raw); if (!v.ok && (v.code === 'MCP_PIN_ROLLED_BACK' || /^ANCHOR_/.test(v.code))) throw fail(v.code, 'the external anchor does not confirm the ' + kind + ' pin'); }
      }
      currentPin('http');
      await ensureLoaded();
      if (loadError) throw loadError;
      { const p = currentPin('http'); if (launch ? !p.pin.ok || !launchOk(p.pin.doc) : p.pin.ok && !launchOk(p.pin.doc)) throw fail('HTTP_LAUNCH_MISMATCH', 'the HTTP pin does not cover this --channel-dir and --credentials-dir (' + (p.pin.ok ? 'different settings' : p.pin.code) + '); run guard pin http with the same options'); }
      server = createServer((req, res) => {
        Promise.resolve(handleRequest(req, res)).catch((e) => {
          if (!res.headersSent && e?.code === 'MCP_HMAC_JOURNAL_FAILED') {
            sendJson(res, 503, { ok: false, code: 'MCP_HMAC_JOURNAL_FAILED', error: 'The journal could not record this request, so nothing was executed' });
          } else if (!res.headersSent && e?.code === 'MCP_DENIAL_UNREADABLE') {
            sendJson(res, 503, { ok: false, executed: false, code: 'MCP_DENIAL_UNREADABLE', error: 'A denial record cannot be read, so nothing was executed' });
          } else if (!res.headersSent) {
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
      if (channel) {
        try {
          shared = await openChannel(channel, { url: 'http://127.0.0.1:' + boundPort, host: '127.0.0.1', port: boundPort, token: bearerToken, started_at: new Date().toISOString() });
        } catch (e) { await this.stop(); throw e; }
      }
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
      if (shared) { const c = shared; shared = null; await c.close(); }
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
      if (anchor) await anchor.flush();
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
