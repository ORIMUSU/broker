// ORIMUSU Broker Stage C-3: Bounded Backpressure, Per-Tenant Token Bucket & Fail-Closed Load Shedding
// Sheds excess traffic with BROKER_OVERLOADED BEFORE budget reservation, guaranteeing
// 0 reserved-budget leaks and 0 committed-state loss under saturation.
// Zero external dependencies.
import { validateTenantId } from './tenant-isolation.mjs';

function makeBackpressureConfigError(message, detail = {}) {
  const err = new Error(message);
  err.code = 'INVALID_CONFIG';
  err.detail = detail;
  return err;
}

function requireFiniteConfig(name, value, min, { integer = false } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw makeBackpressureConfigError(`${name} must be a finite number (got ${String(value)})`, {
      field: name,
      value,
    });
  }
  if (integer && !Number.isInteger(value)) {
    throw makeBackpressureConfigError(`${name} must be an integer (got ${value})`, {
      field: name,
      value,
    });
  }
  if (value < min) {
    throw makeBackpressureConfigError(`${name} must be >= ${min} (got ${value})`, {
      field: name,
      value,
      min,
    });
  }
  return value;
}

class TokenBucket {
  constructor({ ratePerSec, burst, nowFn = Date.now }) {
    this.ratePerSec = requireFiniteConfig('ratePerSec', ratePerSec, 0.001);
    this.burst = requireFiniteConfig('burst', burst, 1);
    this.tokens = this.burst;
    this.lastRefillMs = nowFn();
    this.nowFn = nowFn;
  }

  tryConsume(cost = 1) {
    const now = this.nowFn();
    const elapsedSec = Math.max(0, (now - this.lastRefillMs) / 1000);
    if (elapsedSec > 0) {
      this.tokens = Math.min(this.burst, this.tokens + elapsedSec * this.ratePerSec);
      this.lastRefillMs = now;
    }
    if (this.tokens >= cost) {
      this.tokens -= cost;
      return true;
    }
    return false;
  }
}

export class BackpressureController {
  constructor({
    maxConcurrent = 16,
    maxQueueDepth = 64,
    perTenantRatePerSec = 100,
    perTenantBurst = 20,
    nowFn = Date.now,
  } = {}) {
    this.maxConcurrent = requireFiniteConfig('maxConcurrent', maxConcurrent, 1, { integer: true });
    this.maxQueueDepth = requireFiniteConfig('maxQueueDepth', maxQueueDepth, 0, { integer: true });
    this.perTenantRatePerSec = requireFiniteConfig('perTenantRatePerSec', perTenantRatePerSec, 0.001);
    this.perTenantBurst = requireFiniteConfig('perTenantBurst', perTenantBurst, 1);
    if (typeof nowFn !== 'function') {
      throw makeBackpressureConfigError('nowFn must be a function', { field: 'nowFn' });
    }
    this.nowFn = nowFn;

    this._active = 0;
    this._queue = [];
    this._buckets = new Map();
    this._stats = {
      admitted: 0,
      shed_queue: 0,
      shed_rate_limit: 0,
      completed: 0,
      failed: 0,
    };
  }

  _getBucket(tenantId) {
    const tid = validateTenantId(tenantId);
    let bucket = this._buckets.get(tid);
    if (!bucket) {
      bucket = new TokenBucket({
        ratePerSec: this.perTenantRatePerSec,
        burst: this.perTenantBurst,
        nowFn: this.nowFn,
      });
      this._buckets.set(tid, bucket);
    }
    return bucket;
  }

  _drainQueue() {
    while (this._active < this.maxConcurrent && this._queue.length > 0) {
      const next = this._queue.shift();
      this._active += 1;
      next.resolve();
    }
  }

  /**
   * Admit and execute a unit of work under bounded concurrency, bounded queue depth,
   * and per-tenant token bucket limits.
   * Fail-Closed: returns { ok: false, code: 'BROKER_OVERLOADED', reason } before invoking fn.
   */
  async execute(tenantId, fn) {
    const bucket = this._getBucket(tenantId);
    if (!bucket.tryConsume(1)) {
      this._stats.shed_rate_limit += 1;
      return {
        ok: false,
        code: 'BROKER_OVERLOADED',
        reason: 'tenant_rate_limit',
      };
    }

    if (this._active >= this.maxConcurrent) {
      if (this._queue.length >= this.maxQueueDepth) {
        this._stats.shed_queue += 1;
        return {
          ok: false,
          code: 'BROKER_OVERLOADED',
          reason: 'queue_saturated',
        };
      }
      this._stats.admitted += 1;
      await new Promise((resolve) => {
        this._queue.push({ resolve });
      });
    } else {
      this._stats.admitted += 1;
      this._active += 1;
    }

    try {
      const result = await fn();
      this._stats.completed += 1;
      return { ok: true, result };
    } catch (err) {
      this._stats.failed += 1;
      throw err;
    } finally {
      this._active -= 1;
      this._drainQueue();
    }
  }

  getStats() {
    return {
      ...this._stats,
      active: this._active,
      queued: this._queue.length,
      shed_total: this._stats.shed_queue + this._stats.shed_rate_limit,
    };
  }
}

function makeBackpressureError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

/**
 * v0.9 Wave 4: Fail-Closed Backpressure Guard for TxCoordinator / ProcessLock / Host entrypoints.
 * Enforces:
 * - maxConcurrent (in-flight cap)
 * - maxQueueDepth (waiting queue cap -> throws BACKPRESSURE_QUEUE_FULL)
 * - Sliding-window rate limit per scopeKey (rateLimitMax / rateLimitWindowMs -> throws RATE_LIMIT_EXCEEDED)
 */
export class BackpressureGuard {
  constructor({
    maxConcurrent = 8,
    maxQueueDepth = 32,
    rateLimitMax = 60,
    rateLimitWindowMs = 1000,
    nowFn = () => Date.now(),
  } = {}) {
    this.maxConcurrent = requireFiniteConfig('maxConcurrent', maxConcurrent, 1, { integer: true });
    this.maxQueueDepth = requireFiniteConfig('maxQueueDepth', maxQueueDepth, 0, { integer: true });
    this.rateLimitMax = requireFiniteConfig('rateLimitMax', rateLimitMax, 1, { integer: true });
    this.rateLimitWindowMs = requireFiniteConfig('rateLimitWindowMs', rateLimitWindowMs, 1);
    if (typeof nowFn !== 'function') {
      throw makeBackpressureConfigError('nowFn must be a function', { field: 'nowFn' });
    }
    this.nowFn = nowFn;

    this._active = 0;
    this._queue = [];
    this._windows = new Map();
    this._stats = {
      admitted: 0,
      completed: 0,
      failed: 0,
      rejected_queue_full: 0,
      rejected_rate_limit: 0,
    };
  }

  _checkRateLimit(scopeKey) {
    const key = String(scopeKey || 'default');
    const now = this.nowFn();
    const cutoff = now - this.rateLimitWindowMs;
    let stamps = this._windows.get(key);
    if (!stamps) {
      stamps = [];
      this._windows.set(key, stamps);
    }
    while (stamps.length > 0 && stamps[0] <= cutoff) {
      stamps.shift();
    }
    if (stamps.length >= this.rateLimitMax) {
      this._stats.rejected_rate_limit += 1;
      throw makeBackpressureError(
        'RATE_LIMIT_EXCEEDED',
        `Rate limit exceeded for scope '${key}' (${this.rateLimitMax} per ${this.rateLimitWindowMs}ms)`,
        { scope: key, limit: this.rateLimitMax, window_ms: this.rateLimitWindowMs },
      );
    }
    stamps.push(now);
  }

  _drain() {
    while (this._active < this.maxConcurrent && this._queue.length > 0) {
      const next = this._queue.shift();
      this._active += 1;
      next.resolve();
    }
  }

  /**
   * Synchronous admission check (for lock-guarded / synchronous critical sections).
   * Returns a release() function; throws RATE_LIMIT_EXCEEDED or BACKPRESSURE_QUEUE_FULL fail-closed.
   */
  admitSync(scopeKey = 'default') {
    this._checkRateLimit(scopeKey);
    if (this._active >= this.maxConcurrent) {
      this._stats.rejected_queue_full += 1;
      throw makeBackpressureError(
        'BACKPRESSURE_QUEUE_FULL',
        `In-flight capacity exhausted (${this._active}/${this.maxConcurrent})`,
        { active: this._active, max_concurrent: this.maxConcurrent, queued: this._queue.length },
      );
    }
    this._active += 1;
    this._stats.admitted += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this._active = Math.max(0, this._active - 1);
      this._stats.completed += 1;
      this._drain();
    };
  }

  /**
   * Async admission & execution under bounded concurrency, bounded wait queue, and sliding-window rate limit.
   * Throws RATE_LIMIT_EXCEEDED or BACKPRESSURE_QUEUE_FULL fail-closed before invoking fn.
   */
  async execute(scopeKey, fn) {
    this._checkRateLimit(scopeKey);

    if (this._active >= this.maxConcurrent) {
      if (this._queue.length >= this.maxQueueDepth) {
        this._stats.rejected_queue_full += 1;
        throw makeBackpressureError(
          'BACKPRESSURE_QUEUE_FULL',
          `Backpressure queue full (active=${this._active}, queued=${this._queue.length}/${this.maxQueueDepth})`,
          { active: this._active, queued: this._queue.length, max_queue_depth: this.maxQueueDepth },
        );
      }
      this._stats.admitted += 1;
      await new Promise((resolve) => {
        this._queue.push({ resolve });
      });
    } else {
      this._active += 1;
      this._stats.admitted += 1;
    }

    try {
      const res = await fn();
      this._stats.completed += 1;
      return res;
    } catch (err) {
      this._stats.failed += 1;
      throw err;
    } finally {
      this._active = Math.max(0, this._active - 1);
      this._drain();
    }
  }

  getStats() {
    return {
      ...this._stats,
      active: this._active,
      queued: this._queue.length,
    };
  }
}
