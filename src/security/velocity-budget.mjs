// ORIMUSU Broker Wave 3: Stateful Cumulative Budget
// Stops split-transaction structuring (L3-01). Multi-window rate limiting is ApprovalCooldownTracker in approval-ux.mjs.
// Supports optional HMAC external witness anchor to detect state deletion/rollback (L4-06).
import { randomIdHex } from '../id-random.mjs';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { readWitnessAnchor, writeWitnessAnchor } from './witness-anchor.mjs';
import { atomicWriteFsync, withProcessLock } from './process-lock.mjs';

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
    this.strictState = opts.strictState === true;
    // shared: several processes use this state file, so each check reloads and writes it under a lock
    this.shared = opts.shared === true;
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
    this.holdFrom = null;
    const exists = existsSync(this.statePath);
    let rawText = null;
    if (exists) {
      try { rawText = readFileSync(this.statePath, 'utf8'); } catch { rawText = null; if (this.strictState) { this.tampered = { ok: false, code: 'BUDGET_STATE_UNREADABLE', reason: 'budget state unreadable' }; return; } }
    }
    const wChk = this._verifyWitness(rawText);
    if (!wChk.ok) {
      this.tampered = wChk;
      return;
    }
    if (!rawText) { if (this.strictState && exists) this.tampered = { ok: false, code: 'BUDGET_STATE_UNREADABLE', reason: 'budget state empty' }; return; }
    try {
      const parsed = JSON.parse(rawText);
      if (this.strictState && !(parsed && typeof parsed === 'object' && parsed.buckets && typeof parsed.buckets === 'object' && Object.values(parsed.buckets).every((l) => Array.isArray(l) && l.every((e) => e && Number.isFinite(e.at) && Number.isFinite(e.amount))))) throw new Error('shape');
      if (parsed && typeof parsed === 'object' && parsed.buckets && typeof parsed.buckets === 'object') {
        if (Number.isFinite(parsed.hold_from)) this.holdFrom = parsed.hold_from;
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
      } else if (this.strictState) {
        this.tampered = { ok: false, code: 'BUDGET_STATE_UNREADABLE', reason: 'budget state unreadable' };
      }
    }
  }

  _save() {
    if (!this.statePath) return;
    try {
      const rawText = JSON.stringify({ v: 1, ...(this.holdFrom ? { hold_from: this.holdFrom } : {}), buckets: Object.fromEntries(this.buckets.entries()) }) + '\n';
      atomicWriteFsync(this.statePath, rawText, { tmpPrefix: '.bgt-tmp-' });
      if (this.witnessPath) {
        writeWitnessAnchor(this.witnessPath, { state_sha256: sha256Hex(rawText) }, { witnessKeyHex: this.witnessKeyHex });
      }
      return true;
    } catch {
      // Non-fatal persistence error unless witness was violated or strictState is set
      return false;
    }
  }

  checkAndRecord(input = {}) {
    if (!this.shared || !this.statePath || !this.enabled) return this._checkAndRecord(input);
    try {
      return withProcessLock(this.statePath + '.lock', () => {
        this.buckets = new Map();
        this.tampered = null;
        this._load();
        return this._checkAndRecord(input);
      }, { timeoutMs: 5000 });
    } catch {
      return { ok: false, blocked: true, code: 'BUDGET_STATE_LOCKED', reason: 'budget state is unavailable' };
    }
  }

  _checkAndRecord({
    principal = 'unknown',
    scope = 'unknown',
    field = 'amount',
    amount,
    maxCumulative = null,
    windowMs = null,
    nowMs = Date.now(),
    record = true,
    carry = null,
    releasable = false,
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
    const tail = '|' + String(scope || 'unknown') + '|' + String(field || 'amount');
    const key = String(principal || 'unknown') + tail;
    if (this.holdFrom && nowMs < this.holdFrom + winMs) return { ok: false, blocked: true, code: 'BUDGET_RESTORE_HOLD', reason: 'the budget was restored from a backup and is held for one window' };
    const cutoff = nowMs - winMs;
    const prev = (this.buckets.get(key) || []).filter((e) => e.at > cutoff);
    // carry: earlier principals whose spending still counts against this one
    let currentTotal = prev.reduce((acc, e) => acc + e.amount, 0);
    if (carry) for (const c of carry) { const k = c + tail; if (k !== key) for (const e of this.buckets.get(k) || []) if (e.at > cutoff) currentTotal += e.amount; }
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

    let charge = null;
    if (record) {
      const entry = releasable ? { at: nowMs, amount: amt, id: randomIdHex(12) } : { at: nowMs, amount: amt };
      if (releasable) charge = { key, id: entry.id, amount: amt };
      prev.push(entry);
      this.buckets.set(key, prev);
      if (this._save() === false && this.strictState) {
        prev.pop();
        return { ok: false, blocked: true, code: 'BUDGET_STATE_WRITE_FAILED', reason: 'budget state could not be written' };
      }
    }
    return {
      ok: true,
      blocked: false,
      code: null,
      current_total: currentTotal,
      projected_total: projectedTotal,
      max_cumulative: limit,
      remaining: Math.max(0, limit - projectedTotal),
      ...(charge ? { charge } : {}),
    };
  }

  /** gives back one charge that checkAndRecord returned for releasable:true. true when it was removed. */
  release(charge) {
    if (!this.enabled || !charge || typeof charge.key !== 'string' || typeof charge.id !== 'string') return false;
    const drop = () => {
      if (this.tampered) return false;
      if (this.statePath && this.witnessPath) {
        const wChk = this._verifyWitness(existsSync(this.statePath) ? readFileSync(this.statePath, 'utf8') : null);
        if (!wChk.ok) { this.tampered = wChk; return false; }
      }
      const list = this.buckets.get(charge.key);
      const i = list ? list.findIndex((e) => e.id === charge.id) : -1;
      if (i < 0) return false;
      const [entry] = list.splice(i, 1);
      if (this._save() === false) { list.splice(i, 0, entry); return false; }
      return true;
    };
    try {
      if (!this.shared || !this.statePath) return drop();
      return withProcessLock(this.statePath + '.lock', () => {
        this.buckets = new Map();
        this.tampered = null;
        this._load();
        return drop();
      }, { timeoutMs: 5000 });
    } catch { return false; }
  }
}
