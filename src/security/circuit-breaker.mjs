// Circuit breaker for the execution points of actuate and HTTP: after several failures in a row on one service,
// new executions on it are refused for a while before anything is charged. One trial call is let through afterwards.
// State lives in the process; a restart starts closed.
export const CIRCUIT_FAILURES = 10;
export const CIRCUIT_OPEN_MS = 60_000;

const TRANSPORT = /(TIMEOUT|TIMED_OUT|NO_ANSWER|CONNECT_FAILED|CONNECTION_LOST|CONNECTION|DISCONNECT|UNAVAILABLE|UNREACHABLE|RATE_LIMITED|5XX|REMOTE_FAILED|FETCH_FAILED|NETWORK(_ERROR)?|UPSTREAM_ERROR|ECONNREFUSED|ECONNRESET|ENOTFOUND)$/;

/** whether an actuator's execute answer says the service failed: true, false when it worked, null when it says nothing either way */
export function actuatorFailure(outcome, code, httpStatus) {
  if (outcome === 'UNKNOWN') return true;
  if (outcome === 'DELIVERED' || outcome === 'PENDING' || outcome === 'OBSERVED') return false;
  if (transportCode(code) || (Number.isInteger(httpStatus) && (httpStatus === 408 || httpStatus === 429 || httpStatus >= 500))) return true;
  return null;
}
export function transportCode(code) { return typeof code === 'string' && TRANSPORT.test(code); }

export function createExecutionBreaker({ now = Date.now } = {}) {
  const failures = CIRCUIT_FAILURES, openMs = CIRCUIT_OPEN_MS;
  if (typeof now !== 'function') {
    throw Object.assign(new Error('INVALID_CONFIG: circuit breaker'), { code: 'INVALID_CONFIG' });
  }
  let last = 0;   // the host clock, never going backwards
  const clock = () => { const t = Number(now()); if (Number.isFinite(t) && t > last) last = t; return last; };
  const all = new Map();
  const of = (key) => { let s = all.get(key); if (!s) { s = { n: 0, until: 0, probe: null }; all.set(key, s); } return s; };
  // milliseconds until the next try; 0 when a call may go ahead
  const wait = (key) => {
    const s = all.get(key);
    if (!s || s.until === 0) return 0;
    const t = clock();
    if (t < s.until) return s.until - t;
    return s.probe ? openMs : 0;
  };
  const admit = (key) => {
    const w = wait(key);
    if (w > 0) return { ok: false, wait_ms: w };
    const s = of(key);
    let done = false;
    const t = {
      ok: true,
      /** true when the breaker opened after this call was admitted while it was closed */
      stale() { return !done && s.until !== 0 && s.probe !== t; },
      record(failed) {
        if (done) return;
        const probe = s.probe === t;
        release();
        if (failed === null || failed === undefined) return;
        if (probe) {
          if (failed) s.until = clock() + openMs; else { s.until = 0; s.n = 0; }
          return;
        }
        if (s.until !== 0) return;   // opened meanwhile by other calls
        if (failed) { s.n += 1; if (s.n >= failures) s.until = clock() + openMs; }
        else s.n = 0;
      },
      release,
    };
    function release() { done = true; if (s.probe === t) s.probe = null; }
    if (s.until !== 0) s.probe = t;
    return t;
  };
  return Object.freeze({ admit, wait });
}
