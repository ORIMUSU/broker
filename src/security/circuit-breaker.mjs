// ORIMUSU Broker v0.9 Wave 5: Persistent Adaptive Circuit Breaker & Anomaly Guard
// Automatically transitions CLOSED -> OPEN (Fail-Closed: CIRCUIT_BREAKER_OPEN) upon detecting:
//   - Consecutive execution failures
//   - High sliding-window failure rate
//   - High-frequency denial spikes
//   - Budget burn-rate anomalies
// Recovers safely only via bounded HALF_OPEN probes after cooldownMs.
// State is SHA-256 sealed and atomically persisted via atomicWriteFsync (0600) across restarts.
// Zero external dependencies (Node.js built-ins only).
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { atomicWriteFsync, withProcessLock } from './process-lock.mjs';

export const CIRCUIT_STATES = Object.freeze({
  CLOSED: 'CLOSED',
  OPEN: 'OPEN',
  HALF_OPEN: 'HALF_OPEN',
});

function makeCircuitError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

function requireFinite(name, val, min, { integer = false, max = Infinity } = {}) {
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw makeCircuitError('INVALID_CONFIG', `${name} must be a finite number (got ${val})`, { field: name });
  }
  if (integer && !Number.isInteger(val)) {
    throw makeCircuitError('INVALID_CONFIG', `${name} must be an integer (got ${val})`, { field: name });
  }
  if (val < min || val > max) {
    throw makeCircuitError('INVALID_CONFIG', `${name} must be in [${min}, ${max}] (got ${val})`, { field: name });
  }
  return val;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(str) {
  return createHash('sha256').update(str).digest('hex');
}

export class AdaptiveCircuitBreaker {
  constructor({
    statePath = null,
    windowMs = 60_000,
    minSamples = 5,
    failureRateThreshold = 0.5,
    consecutiveFailureThreshold = 5,
    denialSpikeThreshold = 10,
    maxBurnPerWindow = 10_000,
    cooldownMs = 30_000,
    halfOpenMaxProbes = 2,
    halfOpenSuccessThreshold = 2,
    nowFn = () => Date.now(),
  } = {}) {
    this.statePath = statePath ? resolve(statePath) : null;
    this.lockPath = this.statePath ? this.statePath + '.lock' : null;
    this.windowMs = requireFinite('windowMs', windowMs, 1);
    this.minSamples = requireFinite('minSamples', minSamples, 1, { integer: true });
    this.failureRateThreshold = requireFinite('failureRateThreshold', failureRateThreshold, 0.01, { max: 1 });
    this.consecutiveFailureThreshold = requireFinite('consecutiveFailureThreshold', consecutiveFailureThreshold, 1, { integer: true });
    this.denialSpikeThreshold = requireFinite('denialSpikeThreshold', denialSpikeThreshold, 1, { integer: true });
    this.maxBurnPerWindow = requireFinite('maxBurnPerWindow', maxBurnPerWindow, 0);
    this.cooldownMs = requireFinite('cooldownMs', cooldownMs, 1);
    this.halfOpenMaxProbes = requireFinite('halfOpenMaxProbes', halfOpenMaxProbes, 1, { integer: true });
    this.halfOpenSuccessThreshold = requireFinite('halfOpenSuccessThreshold', halfOpenSuccessThreshold, 1, { integer: true });
    if (typeof nowFn !== 'function') {
      throw makeCircuitError('INVALID_CONFIG', 'nowFn must be a function');
    }
    this.nowFn = nowFn;

    this._state = this._defaultState();
    if (this.statePath && existsSync(this.statePath)) {
      this._loadStateUnlocked();
    }
  }

  _defaultState() {
    return {
      schema: 'orimusu-circuit-breaker-v1',
      status: CIRCUIT_STATES.CLOSED,
      trip_reason: null,
      opened_at_ms: null,
      open_until_ms: null,
      consecutive_failures: 0,
      half_open_probes: 0,
      half_open_successes: 0,
      outcomes: [], // { ts, ok, denied }
      burns: [], // { ts, cost }
    };
  }

  _withLock(fn) {
    if (!this.lockPath) return fn();
    return withProcessLock(this.lockPath, fn, { timeoutMs: 5_000, timeoutCode: 'CIRCUIT_LOCK_TIMEOUT' });
  }

  _loadStateUnlocked() {
    if (!this.statePath || !existsSync(this.statePath)) return;
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.statePath, 'utf8'));
    } catch (err) {
      throw makeCircuitError('CIRCUIT_STATE_CORRUPTED', `Failed to parse circuit breaker state: ${err.message}`);
    }
    const { state_sha256: recorded, ...body } = parsed || {};
    if (!recorded || recorded !== sha256Hex(canonicalJson(body))) {
      throw makeCircuitError('CIRCUIT_STATE_CORRUPTED', 'Circuit breaker state SHA-256 mismatch');
    }
    this._state = body;
  }

  _saveStateUnlocked() {
    if (!this.statePath) return;
    const sealed = { ...this._state, state_sha256: sha256Hex(canonicalJson(this._state)) };
    atomicWriteFsync(this.statePath, JSON.stringify(sealed, null, 2) + '\n', { mode: 0o600 });
  }

  _prune(now) {
    const cutoff = now - this.windowMs;
    this._state.outcomes = this._state.outcomes.filter((e) => e.ts > cutoff);
    this._state.burns = this._state.burns.filter((e) => e.ts > cutoff);
  }

  _tripUnlocked(reason, now) {
    this._state.status = CIRCUIT_STATES.OPEN;
    this._state.trip_reason = reason;
    this._state.opened_at_ms = now;
    this._state.open_until_ms = now + this.cooldownMs;
    this._state.half_open_probes = 0;
    this._state.half_open_successes = 0;
    this._saveStateUnlocked();
  }

  getSnapshot({ nowMs = this.nowFn() } = {}) {
    requireFinite('nowMs', nowMs, 0);
    return this._withLock(() => {
      this._loadStateUnlocked();
      this._prune(nowMs);
      const burnTotal = this._state.burns.reduce((acc, b) => acc + b.cost, 0);
      return {
        status: this._state.status,
        trip_reason: this._state.trip_reason,
        opened_at_ms: this._state.opened_at_ms,
        open_until_ms: this._state.open_until_ms,
        consecutive_failures: this._state.consecutive_failures,
        half_open_probes: this._state.half_open_probes,
        half_open_successes: this._state.half_open_successes,
        window_outcomes: this._state.outcomes.length,
        window_burn_total: burnTotal,
      };
    });
  }

  /**
   * Check whether an operation may proceed. Throws CIRCUIT_BREAKER_OPEN fail-closed when tripped.
   */
  admit({ estimatedCost = 0, nowMs = this.nowFn() } = {}) {
    requireFinite('nowMs', nowMs, 0);
    if (typeof estimatedCost !== 'number' || !Number.isFinite(estimatedCost) || estimatedCost < 0) {
      throw makeCircuitError('INVALID_CONFIG', 'estimatedCost must be a finite number >= 0');
    }
    return this._withLock(() => {
      this._loadStateUnlocked();
      this._prune(nowMs);

      if (this._state.status === CIRCUIT_STATES.OPEN) {
        if (nowMs < this._state.open_until_ms) {
          throw makeCircuitError(
            'CIRCUIT_BREAKER_OPEN',
            `Circuit breaker is OPEN (${this._state.trip_reason}); retry after ${this._state.open_until_ms - nowMs}ms`,
            { trip_reason: this._state.trip_reason, open_until_ms: this._state.open_until_ms },
          );
        }
        // Cooldown elapsed -> transition to HALF_OPEN for bounded probe
        this._state.status = CIRCUIT_STATES.HALF_OPEN;
        this._state.half_open_probes = 0;
        this._state.half_open_successes = 0;
      }

      if (this._state.status === CIRCUIT_STATES.HALF_OPEN) {
        if (this._state.half_open_probes >= this.halfOpenMaxProbes) {
          throw makeCircuitError(
            'CIRCUIT_BREAKER_OPEN',
            `Circuit breaker HALF_OPEN probe cap (${this.halfOpenMaxProbes}) exhausted`,
            { status: CIRCUIT_STATES.HALF_OPEN },
          );
        }
        this._state.half_open_probes += 1;
        this._saveStateUnlocked();
        return { admitted: true, status: CIRCUIT_STATES.HALF_OPEN, probe: true };
      }

      // CLOSED: pre-check burn-rate anomaly
      const currentBurn = this._state.burns.reduce((acc, b) => acc + b.cost, 0);
      if (currentBurn + estimatedCost > this.maxBurnPerWindow) {
        this._tripUnlocked('BURN_RATE_ANOMALY', nowMs);
        throw makeCircuitError(
          'CIRCUIT_BREAKER_OPEN',
          `Budget burn-rate anomaly (${currentBurn + estimatedCost} > ${this.maxBurnPerWindow} per ${this.windowMs}ms); circuit tripped OPEN`,
          { trip_reason: 'BURN_RATE_ANOMALY', current_burn: currentBurn, estimated_cost: estimatedCost },
        );
      }

      return { admitted: true, status: CIRCUIT_STATES.CLOSED, probe: false };
    });
  }

  /**
   * Record execution outcome and evaluate anomaly thresholds.
   */
  recordOutcome({ ok = true, denied = false, cost = 0, nowMs = this.nowFn() } = {}) {
    requireFinite('nowMs', nowMs, 0);
    if (typeof cost !== 'number' || !Number.isFinite(cost) || cost < 0) {
      throw makeCircuitError('INVALID_CONFIG', 'cost must be a finite number >= 0');
    }
    return this._withLock(() => {
      this._loadStateUnlocked();
      this._prune(nowMs);

      if (cost > 0) {
        this._state.burns.push({ ts: nowMs, cost });
      }
      this._state.outcomes.push({ ts: nowMs, ok: Boolean(ok), denied: Boolean(denied) });

      if (this._state.status === CIRCUIT_STATES.HALF_OPEN) {
        if (!ok || denied) {
          this._tripUnlocked(denied ? 'HALF_OPEN_DENIAL' : 'HALF_OPEN_PROBE_FAILURE', nowMs);
          return { status: this._state.status, trip_reason: this._state.trip_reason };
        }
        this._state.half_open_successes += 1;
        if (this._state.half_open_successes >= this.halfOpenSuccessThreshold) {
          this._state.status = CIRCUIT_STATES.CLOSED;
          this._state.trip_reason = null;
          this._state.opened_at_ms = null;
          this._state.open_until_ms = null;
          this._state.consecutive_failures = 0;
          this._state.half_open_probes = 0;
          this._state.half_open_successes = 0;
          this._state.outcomes = [];
        }
        this._saveStateUnlocked();
        return { status: this._state.status, trip_reason: this._state.trip_reason };
      }

      if (this._state.status === CIRCUIT_STATES.CLOSED) {
        if (!ok) {
          this._state.consecutive_failures += 1;
        } else {
          this._state.consecutive_failures = 0;
        }

        const totalBurn = this._state.burns.reduce((acc, b) => acc + b.cost, 0);
        const totalOutcomes = this._state.outcomes.length;
        const failures = this._state.outcomes.filter((e) => !e.ok).length;
        const denials = this._state.outcomes.filter((e) => e.denied).length;

        if (totalBurn > this.maxBurnPerWindow) {
          this._tripUnlocked('BURN_RATE_ANOMALY', nowMs);
        } else if (denials >= this.denialSpikeThreshold) {
          this._tripUnlocked('DENIAL_SPIKE_ANOMALY', nowMs);
        } else if (this._state.consecutive_failures >= this.consecutiveFailureThreshold) {
          this._tripUnlocked('CONSECUTIVE_FAILURE_ANOMALY', nowMs);
        } else if (totalOutcomes >= this.minSamples && failures / totalOutcomes >= this.failureRateThreshold) {
          this._tripUnlocked('FAILURE_RATE_ANOMALY', nowMs);
        } else {
          this._saveStateUnlocked();
        }
      }

      return { status: this._state.status, trip_reason: this._state.trip_reason };
    });
  }
}
