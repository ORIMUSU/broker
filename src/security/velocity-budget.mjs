// ORIMUSU Broker Wave 3: Stateful Cumulative Budget & Multi-Window Velocity Limiter
// Stops split-transaction structuring (L3-01) and slow-drip boundary probing (L4-05).
// Supports optional HMAC external witness anchor to detect state deletion/rollback (L4-06).
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { readWitnessAnchor, writeWitnessAnchor } from './witness-anchor.mjs';

function sha256Hex(str) {
  return createHash('sha256').update(str).digest('hex');
}

export class CumulativeBudgetTracker {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== false;
    this.defaultWindowMs = Math.max(1, Number(opts.window_s ?? 3600)) * 1000;
    this.defaultMaxCumulative = Number.isFinite(opts.max_cumulative) ? Number(opts.max_cumulative) : null;
    this.defaultMultiplier = Number.isFinite(opts.single_call_multiplier) ? Number(opts.single_call_multiplier) : 2;
    this.statePath = typeof opts.statePath === 'string' ? opts.statePath : null;
    this.witnessPath = typeof opts.witnessPath === 'string' ? opts.witnessPath : null;
    this.witnessKeyHex = typeof opts.witnessKeyHex === 'string' ? opts.witnessKeyHex : null;
    this.buckets = new Map();
    this.tampered = null;
    if (this.statePath) this._load();
  }

  _verifyWitness(rawText) {
    if (!this.witnessPath) return { ok: true };
    const w = readWitnessAnchor(this.witnessPath, { witnessKeyHex: this.witnessKeyHex });
    if (!w.ok) return { ok: false, code: 'BUDGET_STATE_TAMPERED', reason: 'budget witness corrupt: ' + w.reason };
    if (w.missing) return { ok: true };
    if (rawText === null) {
      return { ok: false, code: 'BUDGET_STATE_TAMPERED', reason: 'budget state file deleted while witness exists' };
    }
    if (sha256Hex(rawText) !== w.record.state_sha256) {
      return { ok: false, code: 'BUDGET_STATE_TAMPERED', reason: 'budget state file does not match external witness' };
    }
    return { ok: true };
  }

  _load() {
    const exists = existsSync(this.statePath);
    let rawText = null;
    if (exists) {
      try { rawText = readFileSync(this.statePath, 'utf8'); } catch { rawText = null; }
    }
    const wChk = this._verifyWitness(rawText);
    if (!wChk.ok) {
      this.tampered = wChk;
      return;
    }
    if (!rawText) return;
    try {
      const parsed = JSON.parse(rawText);
      if (parsed && typeof parsed === 'object' && parsed.buckets && typeof parsed.buckets === 'object') {
        for (const [k, entries] of Object.entries(parsed.buckets)) {
          if (Array.isArray(entries)) {
            this.buckets.set(
              k,
              entries.filter((e) => e && Number.isFinite(e.at) && Number.isFinite(e.amount))
            );
          }
        }
      }
    } catch {
      if (this.witnessPath) {
        this.tampered = { ok: false, code: 'BUDGET_STATE_TAMPERED', reason: 'budget state JSON unreadable' };
      }
    }
  }

  _save() {
    if (!this.statePath) return;
    try {
      const dir = dirname(this.statePath);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const rawText = JSON.stringify({ v: 1, buckets: Object.fromEntries(this.buckets.entries()) }) + '\n';
      const tmp = join(dir, '.bgt-tmp-' + process.pid + '-' + randomBytes(6).toString('hex'));
      writeFileSync(tmp, rawText, { mode: 0o600 });
      chmodSync(tmp, 0o600);
      renameSync(tmp, this.statePath);
      if (this.witnessPath) {
        writeWitnessAnchor(this.witnessPath, { state_sha256: sha256Hex(rawText) }, { witnessKeyHex: this.witnessKeyHex });
      }
    } catch {
      // Non-fatal persistence error unless witness was violated
    }
  }

  checkAndRecord({
    principal = 'unknown',
    scope = 'unknown',
    field = 'amount',
    amount,
    maxCumulative = null,
    windowMs = null,
    nowMs = Date.now(),
  } = {}) {
    if (!this.enabled) {
      return { ok: true, blocked: false, code: null, current_total: 0, projected_total: 0 };
    }
    if (this.tampered) {
      return { ok: false, blocked: true, code: this.tampered.code, reason: this.tampered.reason };
    }
    if (this.statePath && this.witnessPath) {
      const rawText = existsSync(this.statePath) ? readFileSync(this.statePath, 'utf8') : null;
      const wChk = this._verifyWitness(rawText);
      if (!wChk.ok) {
        this.tampered = wChk;
        return { ok: false, blocked: true, code: wChk.code, reason: wChk.reason };
      }
    }
    const amt = Number(amount);
    if (!Number.isFinite(amt) || amt < 0) {
      return { ok: false, blocked: true, code: 'BUDGET_AMOUNT_INVALID', reason: 'cumulative budget amount must be a non-negative finite number' };
    }
    const limit = Number.isFinite(maxCumulative) ? Number(maxCumulative) : this.defaultMaxCumulative;
    if (limit === null || !Number.isFinite(limit)) {
      return { ok: true, blocked: false, code: null, current_total: 0, projected_total: amt };
    }
    const winMs = Number.isFinite(windowMs) && windowMs > 0 ? Number(windowMs) : this.defaultWindowMs;
    const key = String(principal || 'unknown') + '|' + String(scope || 'unknown') + '|' + String(field || 'amount');
    const cutoff = nowMs - winMs;
    const prev = (this.buckets.get(key) || []).filter((e) => e.at > cutoff);
    const currentTotal = prev.reduce((acc, e) => acc + e.amount, 0);
    const projectedTotal = currentTotal + amt;

    if (projectedTotal > limit) {
      this.buckets.set(key, prev);
      return {
        ok: false,
        blocked: true,
        code: 'BUDGET_CUMULATIVE_EXCEEDED',
        current_total: currentTotal,
        projected_total: projectedTotal,
        max_cumulative: limit,
        window_s: Math.round(winMs / 1000),
        reason: 'Cumulative budget exceeded for ' + scope + '.' + field + ' (' + projectedTotal + ' > ' + limit + ' in ' + Math.round(winMs / 1000) + 's)',
      };
    }

    prev.push({ at: nowMs, amount: amt });
    this.buckets.set(key, prev);
    this._save();
    return {
      ok: true,
      blocked: false,
      code: null,
      current_total: currentTotal,
      projected_total: projectedTotal,
      max_cumulative: limit,
      remaining: Math.max(0, limit - projectedTotal),
    };
  }
}

export class MultiWindowRateLimiter {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== false;
    const shortS = Math.max(1, Number(opts.window_s ?? 60));
    const shortMax = Math.max(1, Number(opts.max_requests ?? 5));
    const shortCd = Math.max(1, Number(opts.cooldown_s ?? 120));
    if (Array.isArray(opts.windows) && opts.windows.length > 0) {
      this.windows = opts.windows.map((w, i) => ({
        name: String(w.name || 'w' + (i + 1)),
        windowMs: Math.max(1, Number(w.window_s ?? 60)) * 1000,
        maxRequests: Math.max(1, Number(w.max_requests ?? 5)),
        cooldownMs: Math.max(1, Number(w.cooldown_s ?? shortCd)) * 1000,
      }));
    } else {
      this.windows = [
        { name: 'short', windowMs: shortS * 1000, maxRequests: shortMax, cooldownMs: shortCd * 1000 },
        {
          name: 'medium',
          windowMs: Math.max(shortS * 10, Number(opts.medium_window_s ?? shortS * 10)) * 1000,
          maxRequests: Math.max(shortMax, Number(opts.medium_max_requests ?? shortMax * 2)),
          cooldownMs: Math.max(shortCd, Number(opts.medium_cooldown_s ?? shortCd * 2)) * 1000,
        },
        {
          name: 'long',
          windowMs: Math.max(shortS * 60, Number(opts.long_window_s ?? shortS * 60)) * 1000,
          maxRequests: Math.max(shortMax * 2, Number(opts.long_max_requests ?? shortMax * 5)),
          cooldownMs: Math.max(shortCd * 2, Number(opts.long_cooldown_s ?? shortCd * 4)) * 1000,
        },
      ];
    }
    this.buckets = new Map();
  }

  checkAndRecord({ principal = 'unknown', scope = 'unknown' } = {}, nowMs = Date.now()) {
    if (!this.enabled) return { ok: true, blocked: false, code: null, retry_after_s: 0 };
    const maxWin = Math.max(...this.windows.map((w) => w.windowMs));
    const key = String(principal || 'unknown') + '|' + String(scope || 'unknown');
    const cur = this.buckets.get(key) || { timestamps: [], cooldownUntil: 0, trippedWindow: null };

    if (cur.cooldownUntil > nowMs) {
      const retry_after_s = Math.max(1, Math.ceil((cur.cooldownUntil - nowMs) / 1000));
      return {
        ok: false,
        blocked: true,
        code: 'RATE_LIMIT_MULTI_WINDOW_EXCEEDED',
        window: cur.trippedWindow || 'short',
        retry_after_s,
        reason: 'Multi-window rate limit active for ' + scope + ' (retry after ' + retry_after_s + 's)',
      };
    }

    cur.timestamps = cur.timestamps.filter((t) => t > nowMs - maxWin);
    cur.timestamps.push(nowMs);

    for (const w of this.windows) {
      const count = cur.timestamps.filter((t) => t > nowMs - w.windowMs).length;
      if (count > w.maxRequests) {
        cur.cooldownUntil = nowMs + w.cooldownMs;
        cur.trippedWindow = w.name;
        this.buckets.set(key, cur);
        const retry_after_s = Math.max(1, Math.ceil(w.cooldownMs / 1000));
        return {
          ok: false,
          blocked: true,
          code: 'RATE_LIMIT_MULTI_WINDOW_EXCEEDED',
          window: w.name,
          count,
          max_requests: w.maxRequests,
          window_s: Math.round(w.windowMs / 1000),
          retry_after_s,
          reason: 'Multi-window (' + w.name + ') rate limit exceeded (' + count + '>' + w.maxRequests + ' in ' + Math.round(w.windowMs / 1000) + 's)',
        };
      }
    }

    this.buckets.set(key, cur);
    return { ok: true, blocked: false, code: null, retry_after_s: 0, count: cur.timestamps.length };
  }
}
