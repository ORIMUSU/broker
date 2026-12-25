// ORIMUSU Broker Wave 3: Selective Label-Based IFC / Taint Tracking
// Reuses confidentiality lattice semantics from src/labels.mjs & src/flow.mjs.
// Blocks tainted external egress (sentinel-stripped indirect injection, non-regex secrets,
// encoded/chunked smuggling, and low-bandwidth covert channels) fail-closed unless explicitly declassified.
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { cLeq } from '../labels.mjs';

export const SENSITIVITY_LEVELS = Object.freeze(['public', 'internal', 'confidential', 'secret']);
const LEVEL_RANK = Object.freeze({ public: 0, internal: 1, confidential: 2, secret: 3 });

export function sensitivityRank(level) {
  return Object.hasOwn(LEVEL_RANK, level) ? LEVEL_RANK[level] : LEVEL_RANK.secret;
}

export function sensitivityLeq(a, b) {
  if ((a === 'public' || a === 'confidential') && (b === 'public' || b === 'confidential')) {
    return cLeq(a, b);
  }
  return sensitivityRank(a) <= sensitivityRank(b);
}

export function sensitivityJoin(a, b) {
  return sensitivityRank(a) >= sensitivityRank(b) ? (Object.hasOwn(LEVEL_RANK, a) ? a : 'secret') : b;
}

const DEFAULT_EGRESS_RE = /(?:^|[._/-])(?:http|https|webhook|mail|email|smtp|slack|chat|discord|telegram|sms|push|external|egress|exfil|send|post|upload|export|transfer|wire|pay|payment|refund|billing|publish|notify|broadcast|emit|dispatch|deliver|relay|forward|curl|socket|dns)(?:$|[._/-])/i;
const DEFAULT_SENSITIVE_SOURCE_RE = /(?:secret|confidential|vault|credential|private_key|.env|customer_record|payroll|hr_data|ssn|classified|read_secret|get_secret|read_confidential)/i;
const DEFAULT_UNTRUSTED_SOURCE_RE = /(?:web_fetch|fetch_url|browse|search_web|scrape|read_email|read_inbox|untrusted|external_read|rss_read)/i;

export function classifySourceTaint({ tool = '', server = '', op_kind = '', path = '', sensitivity = null, integrity = null, config = null } = {}) {
  const qualified = server && tool ? server + '/' + tool : (tool || op_kind || '');
  let level = 'public';
  let integ = 'trusted';

  if (sensitivity && Object.hasOwn(LEVEL_RANK, sensitivity)) {
    level = sensitivity;
  }
  if (integrity === 'untrusted' || integrity === 'trusted') {
    integ = integrity;
  }

  const sensTools = Array.isArray(config?.sensitive_tools) ? config.sensitive_tools : [];
  const untrustedTools = Array.isArray(config?.untrusted_tools) ? config.untrusted_tools : [];
  const sensPaths = Array.isArray(config?.sensitive_paths) ? config.sensitive_paths : [];

  if (sensTools.some((p) => p === qualified || p === tool || (p.endsWith('*') && qualified.startsWith(p.slice(0, -1))))) {
    level = sensitivityJoin(level, 'confidential');
  }
  if (untrustedTools.some((p) => p === qualified || p === tool || (p.endsWith('*') && qualified.startsWith(p.slice(0, -1))))) {
    integ = 'untrusted';
  }
  if (path && sensPaths.some((p) => path.includes(p))) {
    level = sensitivityJoin(level, 'confidential');
  }

  if (config?.auto_classify !== false) {
    if (level === 'public' && (DEFAULT_SENSITIVE_SOURCE_RE.test(qualified) || (path && DEFAULT_SENSITIVE_SOURCE_RE.test(path)))) {
      level = 'confidential';
    }
    if (integ === 'trusted' && DEFAULT_UNTRUSTED_SOURCE_RE.test(qualified)) {
      integ = 'untrusted';
    }
  }

  return { level, integrity: integ };
}

export function isExternalEgress({ tool = '', server = '', op_kind = '', exit = '', config = null } = {}) {
  const qualified = server && tool ? server + '/' + tool : (tool || op_kind || '');
  const egressTools = Array.isArray(config?.egress_tools) ? config.egress_tools : [];
  if (egressTools.some((p) => p === qualified || p === tool || p === op_kind || (p.endsWith('*') && qualified.startsWith(p.slice(0, -1))))) {
    return true;
  }
  if (typeof exit === 'string' && (exit.startsWith('EXIT-SEND') || exit === 'EXIT-NET')) {
    return true;
  }
  if (config?.auto_classify !== false) {
    if (DEFAULT_EGRESS_RE.test(tool) || DEFAULT_EGRESS_RE.test(op_kind)) return true;
  }
  return false;
}

export class SessionTaintTracker {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== false;
    this.blockConfidentialEgress = opts.block_confidential_egress !== false;
    this.blockUntrustedPromotion = opts.block_untrusted_promotion !== false;
    this.config = opts;
    this.statePath = typeof opts.statePath === 'string' ? opts.statePath : null;
    this.sessions = new Map();
    this.corrupted = null;
    if (this.statePath) this._load();
  }

  _load() {
    if (!existsSync(this.statePath)) return;
    let raw;
    try {
      raw = JSON.parse(readFileSync(this.statePath, 'utf8'));
    } catch (err) {
      // Wave 3 [M-W3-2]: Corrupted IFC state file MUST fail closed, never fail open
      this.corrupted = {
        code: 'IFC_TAINT_STATE_CORRUPTED',
        reason: 'IFC taint state file is corrupted or unreadable: ' + (err?.message || 'parse error'),
      };
      return;
    }
    if (!raw || typeof raw !== 'object' || !raw.sessions || typeof raw.sessions !== 'object' || Array.isArray(raw.sessions)) {
      this.corrupted = {
        code: 'IFC_TAINT_STATE_CORRUPTED',
        reason: 'IFC taint state file has invalid structure',
      };
      return;
    }
    for (const [sid, s] of Object.entries(raw.sessions)) {
      if (s && typeof s === 'object') {
        this.sessions.set(sid, {
          level: Object.hasOwn(LEVEL_RANK, s.level) ? s.level : 'confidential',
          integrity: s.integrity === 'untrusted' ? 'untrusted' : 'trusted',
          sources: Array.isArray(s.sources) ? s.sources.slice(-64) : [],
          declassifications: Array.isArray(s.declassifications) ? s.declassifications.slice(-32) : [],
          blocked_egress_count: Number.isInteger(s.blocked_egress_count) ? s.blocked_egress_count : 0,
        });
      }
    }
  }

  _save() {
    // [L-W3-R2-1]: never overwrite a corrupted state file with an empty/clean state; stay fail-closed.
    if (this.corrupted) return;
    if (!this.statePath) return;
    try {
      const dir = dirname(this.statePath);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = join(dir, '.ifc-tmp-' + process.pid + '-' + randomBytes(6).toString('hex'));
      const obj = { v: 1, sessions: Object.fromEntries(this.sessions.entries()) };
      writeFileSync(tmp, JSON.stringify(obj) + '\n', { mode: 0o600 });
      chmodSync(tmp, 0o600);
      renameSync(tmp, this.statePath);
    } catch {
      // Non-fatal persistence error
    }
  }

  getState(sessionId) {
    const sid = String(sessionId || 'default');
    const cur = this.sessions.get(sid);
    if (!cur) {
      return { level: 'public', integrity: 'trusted', sources: [], declassifications: [], blocked_egress_count: 0 };
    }
    return {
      level: cur.level,
      integrity: cur.integrity,
      sources: [...cur.sources],
      declassifications: [...cur.declassifications],
      blocked_egress_count: cur.blocked_egress_count,
    };
  }

  recordRead(sessionId, { source = 'unknown', level = 'public', integrity = 'trusted', content_sha256 = null, reason = '' } = {}, nowMs = Date.now()) {
    if (!this.enabled) return this.getState(sessionId);
    const sid = String(sessionId || 'default');
    const cur = this.sessions.get(sid) || {
      level: 'public',
      integrity: 'trusted',
      sources: [],
      declassifications: [],
      blocked_egress_count: 0,
    };
    const nextLevel = sensitivityJoin(cur.level, Object.hasOwn(LEVEL_RANK, level) ? level : 'confidential');
    const nextIntegrity = cur.integrity === 'untrusted' || integrity === 'untrusted' ? 'untrusted' : 'trusted';
    const provSha = typeof content_sha256 === 'string' && content_sha256
      ? content_sha256.slice(0, 16)
      : createHash('sha256').update(String(source) + ':' + String(nowMs)).digest('hex').slice(0, 16);

    cur.level = nextLevel;
    cur.integrity = nextIntegrity;
    if (nextLevel !== 'public' || nextIntegrity === 'untrusted') {
      cur.sources.push({
        at: new Date(nowMs).toISOString(),
        source: String(source).slice(0, 128),
        level: Object.hasOwn(LEVEL_RANK, level) ? level : 'confidential',
        integrity: integrity === 'untrusted' ? 'untrusted' : 'trusted',
        provenance_sha256: provSha,
        reason: String(reason || '').slice(0, 128),
      });
      if (cur.sources.length > 64) cur.sources = cur.sources.slice(-64);
    }
    this.sessions.set(sid, cur);
    this._save();
    return this.getState(sid);
  }

  registerDeclassification(sessionId, {
    grant_id,
    scope = '*',
    target = '*',
    max_level = 'confidential',
    allow_untrusted = false,
    single_use = true,
    expires_at = null,
    approved_by = 'owner',
  } = {}) {
    const sid = String(sessionId || 'default');
    if (!grant_id || typeof grant_id !== 'string') {
      const err = new Error('IFC_DECLASS_GRANT_BAD: grant_id is required');
      err.code = 'IFC_DECLASS_GRANT_BAD';
      throw err;
    }
    const cur = this.sessions.get(sid) || {
      level: 'public',
      integrity: 'trusted',
      sources: [],
      declassifications: [],
      blocked_egress_count: 0,
    };
    const rec = {
      grant_id,
      scope: String(scope || '*'),
      target: String(target || '*'),
      max_level: Object.hasOwn(LEVEL_RANK, max_level) ? max_level : 'confidential',
      allow_untrusted: allow_untrusted === true,
      single_use: single_use !== false,
      used: false,
      expires_at: expires_at || new Date(Date.now() + 300_000).toISOString(),
      approved_by: String(approved_by || 'owner'),
    };
    cur.declassifications.push(rec);
    this.sessions.set(sid, cur);
    this._save();
    return rec;
  }

  _matchDeclassification(cur, { grantId, scope, target, needLevel, needUntrusted, nowMs }) {
    if (!grantId || typeof grantId !== 'string') return null;
    for (const g of cur.declassifications) {
      if (g.grant_id !== grantId) continue;
      if (g.single_use && g.used) continue;
      if (g.expires_at && Date.parse(g.expires_at) <= nowMs) continue;
      if (g.scope !== '*' && g.scope !== scope) continue;
      if (g.target !== '*' && g.target !== target) continue;
      if (needLevel && !sensitivityLeq(needLevel, g.max_level)) continue;
      if (needUntrusted && !g.allow_untrusted) continue;
      if (g.single_use) g.used = true;
      return g;
    }
    return null;
  }

  propagateTaint(fromId, toId) {
    if (!fromId || !toId || fromId === toId) return;
    const src = this.sessions.get(String(fromId));
    if (!src) return;
    if (sensitivityRank(src.level) < LEVEL_RANK.confidential && src.integrity !== 'untrusted') return;
    const dst = this.sessions.get(String(toId)) || {
      level: 'public',
      integrity: 'trusted',
      sources: [],
      declassifications: [],
      blocked_egress_count: 0,
    };
    dst.level = sensitivityJoin(dst.level, src.level);
    dst.integrity = dst.integrity === 'untrusted' || src.integrity === 'untrusted' ? 'untrusted' : 'trusted';
    if (src.sources.length) {
      dst.sources = [...dst.sources, ...src.sources.slice(-4)].slice(-64);
    }
    this.sessions.set(String(toId), dst);
    this._save();
  }

  checkEgress(sessionId, {
    principal = null,
    tool = '',
    server = '',
    op_kind = '',
    exit = '',
    target = '*',
    is_egress = null,
    requires_trusted_integrity = false,
    declass_grant_id = null,
    nowMs = Date.now(),
  } = {}) {
    if (!this.enabled) {
      return { ok: true, blocked: false, code: null, level: 'public', integrity: 'trusted' };
    }
    // Wave 3 [M-W3-2]: Corrupted state ALWAYS fails closed
    if (this.corrupted) {
      return {
        ok: false,
        blocked: true,
        code: this.corrupted.code,
        level: 'secret',
        integrity: 'untrusted',
        reason: this.corrupted.reason,
      };
    }
    const sid = String(sessionId || 'default');
    const authPid = typeof principal === 'string' && principal ? principal : null;
    // Wave 3 [H-W3-3]: Propagate taint between sessionId and authenticated principal
    // so switching session_id or agent cannot escape IFC!
    if (authPid && sid !== authPid) {
      this.propagateTaint(sid, authPid);
      this.propagateTaint(authPid, sid);
    }
    const cur = (authPid && this.sessions.get(authPid)) || this.sessions.get(sid);
    if (!cur) {
      return { ok: true, blocked: false, code: null, level: 'public', integrity: 'trusted' };
    }

    const scope = server && tool ? server + '/' + tool : (tool || op_kind || 'unknown');
    const egress = typeof is_egress === 'boolean'
      ? is_egress
      : isExternalEgress({ tool, server, op_kind, exit, config: this.config });

    // 1. Confidentiality taint check: confidential/secret session -> external egress
    if (this.blockConfidentialEgress && egress && sensitivityRank(cur.level) >= LEVEL_RANK.confidential) {
      const grant = this._matchDeclassification(cur, {
        grantId: declass_grant_id,
        scope,
        target: String(target || '*'),
        needLevel: cur.level,
        needUntrusted: false,
        nowMs,
      });
      if (!grant) {
        cur.blocked_egress_count += 1;
        this._save();
        return {
          ok: false,
          blocked: true,
          code: 'IFC_TAINT_EGRESS_BLOCKED',
          level: cur.level,
          integrity: cur.integrity,
          blocked_egress_count: cur.blocked_egress_count,
          sources: cur.sources.slice(-4),
          reason: 'Session holds ' + cur.level + ' taint; external egress (' + scope + ') is blocked without an explicit declassification grant',
        };
      }
      this._save();
    }

    // 2. Integrity taint check: untrusted source -> trusted/privileged/egress action
    if (this.blockUntrustedPromotion && cur.integrity === 'untrusted' && (requires_trusted_integrity || egress)) {
      const grant = this._matchDeclassification(cur, {
        grantId: declass_grant_id,
        scope,
        target: String(target || '*'),
        needLevel: null,
        needUntrusted: true,
        nowMs,
      });
      if (!grant) {
        cur.blocked_egress_count += 1;
        this._save();
        return {
          ok: false,
          blocked: true,
          code: 'IFC_UNTRUSTED_TAINT_BLOCKED',
          level: cur.level,
          integrity: cur.integrity,
          blocked_egress_count: cur.blocked_egress_count,
          sources: cur.sources.slice(-4),
          reason: 'Session read untrusted content; promotion to trusted/egress action (' + scope + ') is blocked without explicit declassification',
        };
      }
      this._save();
    }

    return { ok: true, blocked: false, code: null, level: cur.level, integrity: cur.integrity };
  }
}
