// ORIMUSU Broker Stage C-3: Bounded Backpressure, Per-Tenant Token Bucket & Fail-Closed Load Shedding
// Sheds excess traffic with BROKER_OVERLOADED BEFORE budget reservation, guaranteeing
// 0 reserved-budget leaks and 0 committed-state loss under saturation.
// Zero external dependencies.
import { validateTenantId } from './tenant-isolation.mjs';

class TokenBucket {
  constructor({ ratePerSec, burst, nowFn = Date.now }) {
    this.ratePerSec = Math.max(0.001, Number(ratePerSec));
    this.burst = Math.max(1, Number(burst));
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
    this.maxConcurrent = Math.max(1, Number(maxConcurrent));
    this.maxQueueDepth = Math.max(0, Number(maxQueueDepth));
    this.perTenantRatePerSec = Math.max(0.001, Number(perTenantRatePerSec));
    this.perTenantBurst = Math.max(1, Number(perTenantBurst));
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
