// Stripe-compatible local mock HTTP server (127.0.0.1 ephemeral port only).
// Implements POST /v1/refunds (form-urlencoded + Idempotency-Key + metadata[immune_attempt_id]),
// GET /v1/refunds/:id, GET /v1/refunds?payment_intent=...&limit=...&starting_after=...,
// plus deterministic fault injection for integration testing.

import http from 'node:http';
import { randomBytes } from 'node:crypto';

export function createMockStripeServer({
  expectedApiKey = 'sk_test_mock_stripe_key_0123456789',
  paymentIntents = {},
} = {}) {
  const refunds = new Map(); // id -> refund obj
  const refundOrder = [];    // insertion order (newest first when listing, like Stripe)
  const idempotency = new Map(); // Idempotency-Key -> { status, body }
  const requestLog = [];     // { method, path, idempotencyKey, hasAuth }
  const postFaults = [];     // FIFO queue of fault specs for POST /v1/refunds
  const getFaults = [];      // FIFO queue of fault specs for GET /v1/refunds*
  let forcedHasMore = false; // If true, list endpoint returns has_more: true even when no more items exist

  const piMap = new Map(Object.entries(paymentIntents));

  function makeRefundObj({ pi_id, amount, currency, reason, attempt_id, status = 'succeeded' }) {
    const id = 're_test_' + randomBytes(8).toString('hex');
    const obj = {
      id,
      object: 'refund',
      amount,
      currency: currency.toLowerCase(),
      payment_intent: pi_id,
      reason: reason || null,
      status,
      metadata: attempt_id ? { immune_attempt_id: attempt_id } : {},
      created: Math.floor(Date.now() / 1000),
    };
    refunds.set(id, obj);
    refundOrder.unshift(id);
    return obj;
  }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const auth = req.headers.authorization || '';
    const idemKey = typeof req.headers['idempotency-key'] === 'string' ? req.headers['idempotency-key'] : null;
    requestLog.push({
      method: req.method,
      path: url.pathname + url.search,
      idempotencyKey: idemKey,
      hasAuth: auth === `Bearer ${expectedApiKey}`,
    });

    if (auth !== `Bearer ${expectedApiKey}`) {
      return sendJson(res, 401, {
        error: { type: 'invalid_request_error', message: 'Invalid API Key provided.' },
      });
    }

    // POST /v1/refunds
    if (req.method === 'POST' && url.pathname === '/v1/refunds') {
      let raw = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => { raw += chunk; });
      req.on('end', () => {
        const fault = postFaults.length ? postFaults.shift() : null;

        if (fault === 'lost_before_commit') {
          req.socket.destroy();
          return;
        }
        if (fault === '429') {
          return sendJson(res, 429, { error: { type: 'rate_limit_error', message: 'Too many requests' } });
        }
        if (fault === '500') {
          return sendJson(res, 500, { error: { type: 'api_error', message: 'Internal server error' } });
        }
        if (fault && typeof fault === 'object' && fault.kind === 'echo_error') {
          // Misbehaving server: echoes the presented credentials inside the error body.
          return sendJson(res, fault.status, { error: { type: 'invalid_request_error', message: `Invalid credentials: ${auth} (key ${expectedApiKey})` } });
        }
        if (fault === 'timeout') {
          // Intentionally hold connection open past client timeout (do not commit)
          const t = setTimeout(() => { try { req.socket.destroy(); } catch {} }, 30000);
          t.unref();
          return;
        }

        if (idemKey && idempotency.has(idemKey)) {
          const cached = idempotency.get(idemKey);
          return sendJson(res, cached.status, cached.body);
        }

        const params = new URLSearchParams(raw);
        const pi_id = params.get('payment_intent') || '';
        const amountStr = params.get('amount') || '';
        const amount = Number(amountStr);
        const reason = params.get('reason') || '';
        const attempt_id = params.get('metadata[immune_attempt_id]') || '';

        const pi = piMap.get(pi_id);
        if (!pi) {
          return sendJson(res, 404, { error: { type: 'invalid_request_error', code: 'resource_missing', message: 'No such payment_intent' } });
        }
        if (!Number.isSafeInteger(amount) || amount < 1 || amount > pi.amount) {
          return sendJson(res, 400, { error: { type: 'invalid_request_error', code: 'amount_too_large', message: 'Invalid refund amount' } });
        }

        const initialStatus = fault === 'delayed_pending' ? 'pending' : 'succeeded';
        const obj = makeRefundObj({
          pi_id,
          amount,
          currency: pi.currency,
          reason,
          attempt_id,
          status: initialStatus,
        });

        if (idemKey) {
          idempotency.set(idemKey, { status: 200, body: obj });
        }

        if (fault === 'lost_after_commit') {
          // Refund IS committed in store, but connection drops before HTTP response is sent!
          req.socket.destroy();
          return;
        }

        return sendJson(res, 200, obj);
      });
      return;
    }

    // GET /v1/refunds/:id
    if (req.method === 'GET' && url.pathname.startsWith('/v1/refunds/')) {
      const fault = getFaults.length ? getFaults.shift() : null;
      if (fault === '429') return sendJson(res, 429, { error: { type: 'rate_limit_error', message: 'Too many requests' } });
      if (fault === '500') return sendJson(res, 500, { error: { type: 'api_error', message: 'Internal server error' } });
      if (fault === 'timeout') {
        const t = setTimeout(() => { try { req.socket.destroy(); } catch {} }, 30000);
        t.unref();
        return;
      }
      if (fault && typeof fault === 'object' && fault.kind === 'echo_error') {
        return sendJson(res, fault.status, { error: { type: 'invalid_request_error', message: `Invalid credentials: ${auth} (key ${expectedApiKey})` } });
      }
      if (fault === 'drop') {
        req.socket.destroy();
        return;
      }
      const id = decodeURIComponent(url.pathname.slice('/v1/refunds/'.length));
      const obj = refunds.get(id);
      if (!obj) {
        return sendJson(res, 404, { error: { type: 'invalid_request_error', code: 'resource_missing', message: 'No such refund' } });
      }
      return sendJson(res, 200, obj);
    }

    // GET /v1/refunds?payment_intent=...&limit=...&starting_after=...
    if (req.method === 'GET' && url.pathname === '/v1/refunds') {
      const fault = getFaults.length ? getFaults.shift() : null;
      if (fault === '429') return sendJson(res, 429, { error: { type: 'rate_limit_error', message: 'Too many requests' } });
      if (fault === '500') return sendJson(res, 500, { error: { type: 'api_error', message: 'Internal server error' } });
      if (fault === 'timeout') {
        const t = setTimeout(() => { try { req.socket.destroy(); } catch {} }, 30000);
        t.unref();
        return;
      }
      if (fault && typeof fault === 'object' && fault.kind === 'echo_error') {
        return sendJson(res, fault.status, { error: { type: 'invalid_request_error', message: `Invalid credentials: ${auth} (key ${expectedApiKey})` } });
      }
      if (fault === 'drop') {
        req.socket.destroy();
        return;
      }
      if (fault === 'has_more_unexhausted') {
        return sendJson(res, 200, { object: 'list', data: [], has_more: true });
      }

      const piFilter = url.searchParams.get('payment_intent');
      const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit') || '10')));
      const startingAfter = url.searchParams.get('starting_after');

      let items = refundOrder.map((id) => refunds.get(id)).filter(Boolean);
      if (piFilter) items = items.filter((r) => r.payment_intent === piFilter);
      if (startingAfter) {
        const idx = items.findIndex((r) => r.id === startingAfter);
        items = idx >= 0 ? items.slice(idx + 1) : [];
      }
      const page = items.slice(0, limit);
      const has_more = forcedHasMore || items.length > limit;
      return sendJson(res, 200, { object: 'list', data: page, has_more });
    }

    return sendJson(res, 404, { error: { type: 'invalid_request_error', message: 'Not found' } });
  });

  return {
    server,
    async start() {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      const addr = server.address();
      return { host: '127.0.0.1', port: addr.port, origin: `http://127.0.0.1:${addr.port}` };
    },
    async stop() {
      await new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
    queuePostFault(f) { postFaults.push(f); },
    queueGetFault(f) { getFaults.push(f); },
    setForcedHasMore(v) { forcedHasMore = !!v; },
    getRefunds() { return [...refunds.values()]; },
    getRefund(id) { return refunds.get(id); },
    tamperRefund(id, patch) {
      const obj = refunds.get(id);
      if (!obj) throw new Error('No such refund ' + id);
      Object.assign(obj, patch);
    },
    addDummyRefund(obj) {
      refunds.set(obj.id, obj);
      refundOrder.push(obj.id);
    },
    getRequestLog() { return [...requestLog]; },
    clearRequestLog() { requestLog.length = 0; },
    reset() {
      refunds.clear();
      refundOrder.length = 0;
      idempotency.clear();
      requestLog.length = 0;
      postFaults.length = 0;
      getFaults.length = 0;
      forcedHasMore = false;
    },
  };
}
