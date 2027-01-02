// IMMUNE Wave 2 (W2-3): Approval Fatigue Prevention UX
// Provides:
//   1. 3-Second Summary (WHAT / TARGET / IMPACT / REVERSIBILITY linked to Wave 1 3-axis manifest)
//      with ANSI / Bidi / zero-width / C0-C1 terminal spoofing sanitization
//   2. Repeated-operation Cooldown (fine-grained + aggregate per-principal/scope burst cap)
//   3. Configurable After-Hours / Quiet-Hours Lock (deterministic clock injection; Fail-Closed)
//   4. Risk-Linked Approval Minimization (strictly bounded by Wave 1 3-axis assurance floor)
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { readWitnessAnchor, writeWitnessAnchor } from './witness-anchor.mjs';
import { withProcessLock, atomicWriteFsync } from './process-lock.mjs';
import { getActuatorAssurance, enforceAssuranceFloor, ASSURANCE_FLOOR_RANK } from '../actuators/manifest.mjs';
import { GRANT_HIGH_RISK_OPS } from '../grant.mjs';
import { getPathValue } from '../mcp/arg-policy.mjs';
import { inspectOutboundDlp } from './dlp.mjs';

const OP_DESCRIPTIONS = Object.freeze({
  'file.move': 'Move or rename a workspace file',
  'file.delete': 'Move a workspace file to Broker .trash',
  'file.write': 'Write or overwrite a workspace file',
  'git.push': 'Push git refs to a remote repository',
  'git.push_commits': 'Push reviewed git commits to a remote repository',
  'github.pr_create': 'Create a GitHub pull request',
  'github.release': 'Publish a GitHub release',
  'discord.post': 'Post a message to Discord',
  'slack.post': 'Post a message to Slack',
  'mail.send': 'Send an outbound email message',
  'http.request': 'Send an outbound HTTP request',
  'payment.refund': 'Issue a Stripe payment refund',
  'resource.delete': 'Delete an external resource (database, bucket, or branch)',
  'authority.grant': 'Grant or widen an identity/access authority',
  'mcp.call': 'Invoke an upstream MCP tool',
});

// [M-W2-3] Strip ANSI CSI/OSC escapes, Bidi controls, zero-width chars, and C0/C1 control chars
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const BIDI_AND_ZW_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\uFEFF\u2060]/g;
const CTRL_CHARS_RE = /[\x00-\x1F\x7F-\x9F]/g;

export function sanitizeTerminalText(val) {
  return String(val ?? '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(/\x1b/g, '')
    .replace(BIDI_AND_ZW_RE, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CTRL_CHARS_RE, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function oneLine(val, maxLen = 120) {
  const s = sanitizeTerminalText(val);
  return s.length <= maxLen ? s : s.slice(0, maxLen - 3) + '...';
}

export const CALL_ARGS_LABEL = 'Call arguments (caller-supplied)';

/** a target-like argument, used only to count repeated requests for the cooldown */
export function cooldownTargetFromArgs(args) {
  return sanitizedTarget(inferTargetFromArgs(args, null));
}
function sanitizedTarget(raw) {
  return oneLine(inspectOutboundDlp(raw, { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: true }).sanitized, 96);
}

function inferTargetFromArgs(args, explicitTarget) {
  if (typeof explicitTarget === 'string' && explicitTarget.trim()) {
    return oneLine(explicitTarget, 96);
  }
  if (!args || typeof args !== 'object') return 'unspecified';
  const candidates = [
    'target', 'target_id', 'repo', 'repository', 'branch', 'ref',
    'charge_id', 'payment_intent', 'channel', 'channel_id', 'url', 'endpoint',
    'path', 'file', 'to', 'recipient', 'resource', 'id', 'name',
  ];
  for (const k of candidates) {
    if (typeof args[k] === 'string' && args[k].trim()) {
      return oneLine(k + '=' + args[k], 96);
    }
  }
  const keys = Object.keys(args).slice(0, 3);
  return keys.length ? oneLine('args(' + keys.join(', ') + ')', 96) : 'none';
}

const UNIT_RE = /^[A-Za-z0-9_.-]{1,32}$/;
/** 'N UNIT' of a structured amount, or null */
export function declaredAmountText(amount) {
  if (!amount || typeof amount !== 'object') return null;
  const n = amount.value;
  if (!Number.isSafeInteger(n) || n < 0) return null;
  if (amount.unit === undefined || amount.unit === null) return String(n);
  return typeof amount.unit === 'string' && UNIT_RE.test(amount.unit) ? n + ' ' + amount.unit : null;
}

/** what the owner's policy declares about one tool's operation: its kind and where its amount is */
export function declaredOperation(toolPolicy) {
  if (!toolPolicy || typeof toolPolicy !== 'object') return null;
  const g = toolPolicy.grant && typeof toolPolicy.grant === 'object' ? toolPolicy.grant : null;
  const op_kind = toolPolicy.op_kind ?? g?.op_kind;
  if (typeof op_kind !== 'string') return null;
  return { op_kind, ...(g && typeof g.amount_path === 'string' ? { amount_path: g.amount_path, ...(typeof g.unit === 'string' ? { unit: g.unit } : {}) } : {}) };
}

/** the amount named by a declared operation in args: {value, unit} or null */
export function declaredAmount(declared, args) {
  if (!declared || typeof declared !== 'object' || typeof declared.amount_path !== 'string') return null;
  const r = getPathValue(args, declared.amount_path);
  if (!r.found || !Number.isSafeInteger(r.value) || r.value < 1) return null;
  const a = { value: r.value, ...(typeof declared.unit === 'string' && UNIT_RE.test(declared.unit) ? { unit: declared.unit } : {}) };
  return declaredAmountText(a) ? a : null;
}

function manifestHigh(op_kind, assurance) {
  if (!op_kind) return false;
  if (!assurance || !assurance.registered) return true;
  const ax = assurance.axes;
  return GRANT_HIGH_RISK_OPS.has(op_kind) || ax.widens_authority !== false || ax.risk_class === 'money' || ax.risk_class === 'delete'
    || ax.reversibility === 'irreversible' || ASSURANCE_FLOOR_RANK[assurance.floor] >= ASSURANCE_FLOOR_RANK.critical_approval;
}

/** the 3-second summary of an MCP gate or HTTP call; amount only from the owner's declaration */
export function buildGateSummary({ declared = null, policyRisk = null, server, tool, args, review = false }) {
  const op_kind = declared && typeof declared.op_kind === 'string' ? declared.op_kind : null;
  const assurance = op_kind ? getActuatorAssurance(op_kind) : null;
  const own = typeof policyRisk === 'string' && policyRisk ? policyRisk.toUpperCase() : null;
  const risk = own === 'HIGH' || review || manifestHigh(op_kind, assurance) ? 'HIGH' : own ?? (op_kind ? 'NORMAL' : 'UNDECLARED');
  return buildThreeSecondSummary({ op_kind, server, tool, args, amount: declaredAmount(declared, args), risk, review, toolTarget: true });
}

/** false when a card's declared operation is not the one the owner policy declares now */
export function declaredOperationMatches(declared, toolPolicy) {
  if (declared === undefined) return true;
  const want = declaredOperation(toolPolicy);
  if (!want || !declared || typeof declared !== 'object' || Array.isArray(declared)) return false;
  const ks = Object.keys(want);
  return Object.keys(declared).length === ks.length && ks.every((k) => Object.hasOwn(declared, k) && declared[k] === want[k]);
}

function impactOf(amount, risk, assurance) {
  const parts = [];
  const shown = declaredAmountText(amount);
  if (shown) parts.push('amount=' + shown);
  const normRisk = sanitizeTerminalText(risk || 'normal').toUpperCase() || 'NORMAL';
  parts.push('risk=' + normRisk);
  if (assurance?.axes?.widens_authority) parts.push('WIDENS_AUTHORITY');
  if (assurance?.axes?.risk_class) parts.push('class=' + sanitizeTerminalText(assurance.axes.risk_class));
  return oneLine(parts.join(' | '), 120);
}

/**
 * Build a deterministic 3-second human-readable summary for approval cards, CLI, and HTTP.
 * Automatically sanitizes terminal/Bidi spoofing characters and any accidental secrets/PII.
 */
export function buildThreeSecondSummary({
  op_kind = null,
  server = null,
  tool = null,
  target = null,
  args = null,
  amount = null,
  risk = 'normal',
  review = false,
  toolTarget = false,
} = {}) {
  const assurance = op_kind ? getActuatorAssurance(op_kind) : null;
  const safeServer = server ? sanitizeTerminalText(server) : null;
  const safeTool = tool ? sanitizeTerminalText(tool) : null;
  const rawWhat = op_kind && Object.hasOwn(OP_DESCRIPTIONS, op_kind)
    ? OP_DESCRIPTIONS[op_kind]
    : (safeServer && safeTool ? 'Run MCP tool ' + safeServer + '/' + safeTool : (safeTool ? 'Run tool ' + safeTool : 'Execute guarded operation'));
  const what = oneLine(review ? '[DEFINITION CHANGED] ' + rawWhat : rawWhat, 120);

  const safeTarget = sanitizedTarget(toolTarget ? oneLine('mcp://' + (safeServer ?? '') + '/' + (safeTool ?? ''), 96) : inferTargetFromArgs(args, target));
  let callArgs;
  if (toolTarget) {
    const text = args && typeof args === 'object' ? JSON.stringify(args) : '{}';
    callArgs = { label: CALL_ARGS_LABEL, text: oneLine(inspectOutboundDlp(text, { enabled: true, mode: 'sanitize', check_secrets: true, check_pii: true }).sanitized, 200) };
  }

  const impact = impactOf(amount, risk, assurance);

  let reversibility;
  let floor = 'human_approval';
  if (assurance && assurance.registered) {
    floor = assurance.floor;
    reversibility = oneLine(
      assurance.axes.reversibility.toUpperCase() +
      ' (atomicity: ' + assurance.axes.atomicity +
      ', verify: ' + assurance.axes.independent_verification +
      ', floor: ' + assurance.floor + ')',
      140
    );
  } else if (op_kind) {
    floor = 'hard_deny';
    reversibility = 'UNREGISTERED / IRREVERSIBLE (floor: hard_deny)';
  } else {
    reversibility = 'UNDECLARED (treat as IRREVERSIBLE; floor: human_approval)';
  }

  const lines = [
    'WHAT:          ' + what,
    'TARGET:        ' + safeTarget,
    'IMPACT:        ' + impact,
    'REVERSIBILITY: ' + reversibility,
  ];
  const head = '[' + impact + '; ' + (assurance?.axes?.reversibility ?? 'undeclared') + ']';
  const one_liner = oneLine(head + ' ' + what + ' -> ' + safeTarget, Math.max(140, head.length + 60));

  return Object.freeze({
    what,
    target: safeTarget,
    impact,
    reversibility,
    assurance_floor: floor,
    axes: assurance ? assurance.axes : null,
    one_liner,
    lines,
    ...(callArgs ? { arguments: callArgs } : {}),
  });
}

/**
 * Format a 3-second summary as a compact multi-line block for CLI / approval cards.
 * Applies sanitizeTerminalText to every line defensively (even for pre-stored cards).
 */
export function formatThreeSecondSummaryBlock(summary) {
  if (!summary || !Array.isArray(summary.lines)) return '';
  const cleanLines = summary.lines.map((l) => sanitizeTerminalText(l));
  return ['--- 3-Second Approval Summary ---', ...cleanLines, '---------------------------------'].join('\n');
}

/**
 * Sliding-window approval cooldown tracker to prevent approval burst / fatigue attacks.
 * [M-W2-1] Enforces BOTH:
 *   - fine-grained bucket (principal|scope|target)
 *   - aggregate per-principal/scope bucket (principal|scope) so neither unverified agent spoofing
 *     nor target/args.ref mutation can bypass APPROVAL_COOLDOWN_ACTIVE.
 */
export class ApprovalCooldownTracker {
  constructor(opts = {}) {
    this.enabled = opts.enabled === true;
    this.windowMs = Math.max(1, Number(opts.window_s ?? 60)) * 1000;
    this.maxRequests = Math.max(1, Number(opts.max_requests ?? 5));
    this.scopeMaxRequests = Math.max(1, Number(opts.scope_max_requests ?? this.maxRequests));
    this.cooldownMs = Math.max(1, Number(opts.cooldown_s ?? 120)) * 1000;
    this.statePath = typeof opts.statePath === 'string' ? opts.statePath : null;
    // Wave 3 (L4-06): External witness anchor to detect statePath deletion or rollback fail-closed
    this.witnessPath = typeof opts.witnessPath === 'string' ? opts.witnessPath : null;
    this.witnessKeyHex = typeof opts.witnessKeyHex === 'string' ? opts.witnessKeyHex : null;
    this.tampered = null;
    // Wave 3 (L4-05): Multi-window velocity defense enabled by default (short burst + medium slow-drip + long sustained)
    this.multiWindowEnabled = opts.multi_window !== false;
    if (Array.isArray(opts.windows) && opts.windows.length > 0) {
      this.extraWindows = opts.windows.map((w, i) => ({
        name: String(w.name || 'w' + (i + 1)),
        windowMs: Math.max(1, Number(w.window_s ?? 600)) * 1000,
        maxRequests: Math.max(1, Number(w.max_requests ?? this.maxRequests * 2)),
        cooldownMs: Math.max(1, Number(w.cooldown_s ?? Math.round(this.cooldownMs / 1000))) * 1000,
      }));
    } else if (this.multiWindowEnabled) {
      const shortS = Math.round(this.windowMs / 1000);
      const shortCdS = Math.round(this.cooldownMs / 1000);
      this.extraWindows = [
        {
          name: 'medium',
          windowMs: Math.max(shortS * 10, Number(opts.medium_window_s ?? shortS * 10)) * 1000,
          maxRequests: Math.max(this.maxRequests, Number(opts.medium_max_requests ?? this.maxRequests * 2)),
          cooldownMs: Math.max(shortCdS, Number(opts.medium_cooldown_s ?? shortCdS * 2)) * 1000,
        },
        {
          name: 'long',
          windowMs: Math.max(shortS * 60, Number(opts.long_window_s ?? shortS * 60)) * 1000,
          maxRequests: Math.max(this.maxRequests * 2, Number(opts.long_max_requests ?? this.maxRequests * 5)),
          cooldownMs: Math.max(shortCdS * 2, Number(opts.long_cooldown_s ?? shortCdS * 4)) * 1000,
        },
      ];
    } else {
      this.extraWindows = [];
    }
    this.buckets = new Map();
    this.strictState = opts.strictState === true;
    this.shared = opts.shared === true;
    if (this.statePath) this._load();
  }

  _sha256(str) {
    return createHash('sha256').update(str).digest('hex');
  }

  _verifyWitness(rawText) {
    if (!this.witnessPath) return { ok: true };
    const w = readWitnessAnchor(this.witnessPath, { witnessKeyHex: this.witnessKeyHex });
    if (!w.ok) {
      return { ok: false, code: 'COOLDOWN_STATE_TAMPERED', reason: 'cooldown witness corrupt: ' + w.reason };
    }
    if (w.missing) return { ok: true };
    if (rawText === null) {
      return { ok: false, code: 'COOLDOWN_STATE_TAMPERED', reason: 'cooldown state file deleted while external witness exists' };
    }
    if (this._sha256(rawText) !== w.record.state_sha256) {
      return { ok: false, code: 'COOLDOWN_STATE_TAMPERED', reason: 'cooldown state file tampered or rolled back against external witness' };
    }
    return { ok: true };
  }

  _load() {
    this.holdFrom = null;
    let rawText = null;
    const present = existsSync(this.statePath);
    if (present) {
      try { rawText = readFileSync(this.statePath, 'utf8'); } catch { rawText = null; }
    }
    const wChk = this._verifyWitness(rawText);
    if (!wChk.ok) {
      this.tampered = wChk;
      return;
    }
    if (!rawText) { if (this.strictState && present) this.tampered = { ok: false, code: 'COOLDOWN_STATE_UNREADABLE', reason: 'cooldown state unreadable' }; return; }
    try {
      const raw = JSON.parse(rawText);
      if (this.strictState && !(raw && typeof raw === 'object' && raw.buckets && typeof raw.buckets === 'object')) throw new Error('shape');
      if (raw && typeof raw === 'object' && raw.buckets && typeof raw.buckets === 'object') {
        if (Number.isFinite(raw.hold_from)) this.holdFrom = raw.hold_from;
        for (const [k, v] of Object.entries(raw.buckets)) {
          if (v && Array.isArray(v.timestamps)) {
            this.buckets.set(k, {
              timestamps: v.timestamps.filter((t) => Number.isFinite(t)),
              cooldownUntil: Number.isFinite(v.cooldownUntil) ? v.cooldownUntil : 0,
            });
          }
        }
      }
    } catch {
      if (this.witnessPath) {
        this.tampered = { ok: false, code: 'COOLDOWN_STATE_TAMPERED', reason: 'cooldown state unreadable' };
      } else if (this.strictState) {
        this.tampered = { ok: false, code: 'COOLDOWN_STATE_UNREADABLE', reason: 'cooldown state unreadable' };
      }
    }
  }

  _save() {
    if (!this.statePath) return;
    try {
      const obj = { v: 1, ...(this.holdFrom ? { hold_from: this.holdFrom } : {}), buckets: Object.fromEntries(this.buckets.entries()) };
      const rawText = JSON.stringify(obj) + '\n';
      atomicWriteFsync(this.statePath, rawText, { tmpPrefix: '.cd-tmp-' });
      if (this.witnessPath) {
        writeWitnessAnchor(this.witnessPath, { state_sha256: this._sha256(rawText) }, { witnessKeyHex: this.witnessKeyHex });
      }
    } catch {
      // Non-fatal persistence error; in-memory state still enforces cooldown (strictState refuses the request instead)
      return false;
    }
    return true;
  }

  _maxRetentionMs() {
    let maxMs = this.windowMs;
    for (const w of this.extraWindows) {
      if (w.windowMs > maxMs) maxMs = w.windowMs;
    }
    return maxMs;
  }

  _evalBucket(key, limit, scope, nowMs) {
    const cur = this.buckets.get(key) || { timestamps: [], cooldownUntil: 0 };
    if (cur.cooldownUntil > nowMs) {
      const retry_after_s = Math.max(1, Math.ceil((cur.cooldownUntil - nowMs) / 1000));
      return {
        ok: false,
        blocked: true,
        code: 'APPROVAL_COOLDOWN_ACTIVE',
        retry_after_s,
        count: cur.timestamps.length,
        reason: 'Approval cooldown active for ' + scope + ' (retry after ' + retry_after_s + 's)',
      };
    }
    const maxRet = this._maxRetentionMs();
    cur.timestamps = cur.timestamps.filter((t) => t > nowMs - maxRet);
    cur.timestamps.push(nowMs);

    // 1. Short burst window
    const shortCount = cur.timestamps.filter((t) => t > nowMs - this.windowMs).length;
    if (shortCount > limit) {
      cur.cooldownUntil = nowMs + this.cooldownMs;
      this.buckets.set(key, cur);
      const retry_after_s = Math.max(1, Math.ceil(this.cooldownMs / 1000));
      return {
        ok: false,
        blocked: true,
        code: 'APPROVAL_COOLDOWN_ACTIVE',
        window: 'short',
        retry_after_s,
        count: shortCount,
        reason: 'Repeated approval burst exceeded (' + shortCount + '>' + limit + ' in ' + Math.round(this.windowMs / 1000) + 's); cooldown ' + retry_after_s + 's',
      };
    }

    // 2. Wave 3 (L4-05): Multi-window slow-drip defense
    for (const w of this.extraWindows) {
      const wCount = cur.timestamps.filter((t) => t > nowMs - w.windowMs).length;
      if (wCount > w.maxRequests) {
        cur.cooldownUntil = nowMs + w.cooldownMs;
        this.buckets.set(key, cur);
        const retry_after_s = Math.max(1, Math.ceil(w.cooldownMs / 1000));
        return {
          ok: false,
          blocked: true,
          code: 'RATE_LIMIT_MULTI_WINDOW_EXCEEDED',
          window: w.name,
          retry_after_s,
          count: wCount,
          reason: 'Multi-window (' + w.name + ') velocity limit exceeded (' + wCount + '>' + w.maxRequests + ' in ' + Math.round(w.windowMs / 1000) + 's); cooldown ' + retry_after_s + 's',
        };
      }
    }

    this.buckets.set(key, cur);
    return { ok: true, blocked: false, code: null, retry_after_s: 0, count: shortCount };
  }

  checkAndRecord(input = {}, nowMs = Date.now()) {
    if (!this.shared || !this.statePath || !this.enabled) return this._checkAndRecord(input, nowMs);
    try {
      return withProcessLock(this.statePath + '.lock', () => {
        this.buckets = new Map();
        this.tampered = null;
        this._load();
        return this._checkAndRecord(input, nowMs);
      }, { timeoutMs: 5000 });
    } catch {
      return { ok: false, blocked: true, code: 'COOLDOWN_STATE_LOCKED', retry_after_s: Math.max(1, Math.ceil(this.cooldownMs / 1000)), count: 0, reason: 'cooldown state is unavailable' };
    }
  }

  _checkAndRecord({ principal = null, agent = 'unknown', scope = 'unknown', target = '' } = {}, nowMs = Date.now()) {
    if (!this.enabled) {
      return { ok: true, blocked: false, code: null, retry_after_s: 0, count: 0 };
    }
    if (this.tampered) {
      return {
        ok: false,
        blocked: true,
        code: this.tampered.code,
        retry_after_s: Math.max(1, Math.ceil(this.cooldownMs / 1000)),
        count: 0,
        reason: this.tampered.reason,
      };
    }
    if (this.statePath && this.witnessPath) {
      const rawText = existsSync(this.statePath) ? readFileSync(this.statePath, 'utf8') : null;
      const wChk = this._verifyWitness(rawText);
      if (!wChk.ok) {
        this.tampered = wChk;
        return {
          ok: false,
          blocked: true,
          code: wChk.code,
          retry_after_s: Math.max(1, Math.ceil(this.cooldownMs / 1000)),
          count: 0,
          reason: wChk.reason,
        };
      }
    }
    if (this.holdFrom) { const until = this.holdFrom + Math.max(this._maxRetentionMs(), this.cooldownMs);
      if (nowMs < until) return { ok: false, blocked: true, code: 'COOLDOWN_RESTORE_HOLD', retry_after_s: Math.max(1, Math.ceil((until - nowMs) / 1000)), count: 0, reason: 'the cooldown state was restored from a backup and is held for one window' }; }
    const authPrincipal = typeof principal === 'string' && principal ? principal : String(agent || 'unknown');
    const normScope = String(scope || 'unknown');
    const normTarget = String(target || '');

    // 1. Aggregate per-principal/scope bucket (immune to agent-spoofing and target/ref variation)
    const scopeKey = 'scope|' + authPrincipal + '|' + normScope;
    const scopeRes = this._evalBucket(scopeKey, this.scopeMaxRequests, normScope, nowMs);
    if (scopeRes.blocked) {
      this._save();
      return scopeRes;
    }

    // 2. Fine-grained per-principal/scope/target bucket
    const targetKey = 'target|' + authPrincipal + '|' + normScope + '|' + normTarget;
    const targetRes = this._evalBucket(targetKey, this.maxRequests, normScope, nowMs);
    if (this._save() === false && this.strictState && !targetRes.blocked) {
      return { ok: false, blocked: true, code: 'COOLDOWN_STATE_WRITE_FAILED', retry_after_s: Math.max(1, Math.ceil(this.cooldownMs / 1000)), count: 0, reason: 'cooldown state could not be written' };
    }
    return targetRes;
  }
}

/**
 * Evaluate after-hours execution lock.
 * When locked, fails closed: both 'deny' and 'escalate_multi_party' block immediate execution
 * (multi-party co-signing is not yet satisfied on this path).
 */
const RISK_RANK = Object.freeze({
  low: 0,
  normal: 1,
  medium: 1,
  high: 2,
  critical: 3,
});

function normRiskRank(r) {
  const k = String(r || 'normal').toLowerCase();
  return Object.hasOwn(RISK_RANK, k) ? RISK_RANK[k] : 1;
}

/**
 * Evaluate after-hours / quiet-hours lock using a deterministic clock (nowMs).
 */
export function checkAfterHoursLock(cfg, { risk = 'normal', op_kind = null } = {}, nowMs = Date.now()) {
  if (!cfg || cfg.enabled !== true) {
    return { ok: true, locked: false, action: 'allow', code: null, local_hour: null, local_day: null };
  }
  const offsetMin = Number.isFinite(Number(cfg.timezone_offset_minutes)) ? Number(cfg.timezone_offset_minutes) : 0;
  const shifted = new Date(nowMs + offsetMin * 60_000);
  const localHour = shifted.getUTCHours();
  const localDay = shifted.getUTCDay();

  const startHour = Number.isInteger(cfg.allowed_start_hour) ? cfg.allowed_start_hour : 9;
  const endHour = Number.isInteger(cfg.allowed_end_hour) ? cfg.allowed_end_hour : 18;
  const allowedDays = Array.isArray(cfg.allowed_days) ? cfg.allowed_days : [0, 1, 2, 3, 4, 5, 6];

  const dayOk = allowedDays.includes(localDay);
  const hourOk = startHour <= endHour
    ? (localHour >= startHour && localHour < endHour)
    : (localHour >= startHour || localHour < endHour);

  if (dayOk && hourOk) {
    return { ok: true, locked: false, action: 'allow', code: null, local_hour: localHour, local_day: localDay };
  }

  const minRisk = cfg.min_risk ?? 'normal';
  const assurance = op_kind ? getActuatorAssurance(op_kind) : null;
  const isIrreversible = assurance ? assurance.axes.reversibility === 'irreversible' : false;
  const triggers = isIrreversible || normRiskRank(risk) >= normRiskRank(minRisk);
  if (!triggers) {
    return { ok: true, locked: false, action: 'allow', code: null, local_hour: localHour, local_day: localDay };
  }

  const action = cfg.action === 'escalate_multi_party' ? 'escalate_multi_party' : 'deny';
  return {
    ok: false,
    locked: true,
    action,
    code: 'APPROVAL_AFTER_HOURS_LOCKED',
    local_hour: localHour,
    local_day: localDay,
    reason: 'Operation locked outside allowed hours (' + startHour + ':00-' + endHour + ':00, local hour=' + localHour + (action === 'escalate_multi_party' ? '; multi-party co-signing required and unavailable on this path, failing closed' : '') + ')',
  };
}

/**
 * Risk-linked approval minimization (strictly bounded by Wave 1 3-axis assurance floor).
 */
export function evaluateApprovalMinimization(cfg, {
  op_kind = null,
  risk = 'normal',
  current_tier = 'APPROVE',
  session_count = 0,
} = {}) {
  if (!cfg || cfg.enabled !== true) {
    return { minimized: false, effective_tier: current_tier, code: null, reason: 'minimization disabled' };
  }
  if (current_tier !== 'APPROVE') {
    return { minimized: false, effective_tier: current_tier, code: null, reason: 'tier is not APPROVE' };
  }
  if (!op_kind) {
    return {
      minimized: false,
      effective_tier: 'APPROVE',
      code: 'ASSURANCE_DOWNGRADE_REJECTED',
      reason: 'cannot minimize approval without a registered op_kind in the 3-axis assurance manifest',
    };
  }
  try {
    enforceAssuranceFloor({ op_kind, requested_level: 'logged' });
  } catch (e) {
    return {
      minimized: false,
      effective_tier: 'APPROVE',
      code: e?.code || 'ASSURANCE_DOWNGRADE_REJECTED',
      reason: 'Wave 1 3-axis assurance floor forbids minimizing ' + op_kind + ' below human approval',
    };
  }

  const maxRisk = cfg.max_risk ?? 'normal';
  if (normRiskRank(risk) > normRiskRank(maxRisk)) {
    return {
      minimized: false,
      effective_tier: 'APPROVE',
      code: 'MINIMIZATION_RISK_TOO_HIGH',
      reason: 'risk ' + risk + ' exceeds minimization max_risk ' + maxRisk,
    };
  }

  const maxAuto = Number.isInteger(cfg.max_auto_per_session) ? cfg.max_auto_per_session : 20;
  if (session_count >= maxAuto) {
    return {
      minimized: false,
      effective_tier: 'APPROVE',
      code: 'MINIMIZATION_BUDGET_EXCEEDED',
      reason: 'session minimization limit reached (' + session_count + '/' + maxAuto + ')',
    };
  }

  return {
    minimized: true,
    effective_tier: 'LOGGED',
    code: 'APPROVAL_MINIMIZED_LOGGED',
    reason: 'reversible atomic verified operation minimized to LOGGED under Wave 1 assurance floor',
  };
}
