// Offline Webhook receiver mock server for webhook.send (Archetype 4: Send).
// Supports both delivery-history API mode (E2, default) and one-way mode (E1, requires explicit owner opt-in).
import { createServer } from 'node:http';

export function createMockWebhookServer({
  expectedToken = 'whk_test_mock_token',
  historyEnabled = true,
} = {}) {
  const deliveries = new Map(); // attempt_id -> delivery record
  const postFaults = [];
  let verifyUnreachable = false;
  let server = null;

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  const handler = async (req, res) => {
    const auth = req.headers['authorization'] || '';
    if (auth !== 'Bearer ' + expectedToken) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }

    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const path = u.pathname;

    // GET /v1/deliveries/:attempt_id
    const mDel = path.match(/^\/v1\/deliveries\/([0-9a-f]{16,64})$/);
    if (req.method === 'GET' && mDel) {
      if (verifyUnreachable) {
        req.socket.destroy();
        return;
      }
      if (!historyEnabled) {
        return sendJson(res, 501, { error: 'history_api_disabled', history_enabled: false });
      }
      const attemptId = mDel[1];
      const rec = deliveries.get(attemptId);
      if (!rec) {
        return sendJson(res, 404, { found: false, lookup_complete: true, attempt_id: attemptId });
      }
      return sendJson(res, 200, { found: true, delivery: rec });
    }

    // POST /v1/webhooks/:encoded_channel
    const mHook = path.match(/^\/v1\/webhooks\/(.+)$/);
    if (req.method === 'POST' && mHook) {
      const channel = decodeURIComponent(mHook[1]);
      const raw = await readBody(req);
      let body;
      try { body = JSON.parse(raw); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }

      const fault = postFaults.shift();
      if (fault === 'lost_before_commit') {
        req.socket.destroy();
        return;
      }

      const idemKey = req.headers['x-idempotency-key'];
      if (typeof idemKey !== 'string' || !/^[0-9a-f]{16,64}$/.test(idemKey)) {
        return sendJson(res, 400, { error: 'idempotency_key_required' });
      }

      if (deliveries.has(idemKey)) {
        const prev = deliveries.get(idemKey);
        if (prev.channel === channel && prev.body_digest === body.body_digest && prev.message_count === body.message_count) {
          return sendJson(res, 200, { accepted: true, idempotent_replay: true, delivery: prev });
        }
        return sendJson(res, 409, { error: 'idempotency_conflict' });
      }

      const rec = {
        attempt_id: idemKey,
        channel,
        message: body.message,
        message_count: body.message_count,
        body_digest: body.body_digest,
      };
      deliveries.set(idemKey, rec);

      if (fault === 'lost_after_commit') {
        req.socket.destroy();
        return;
      }

      const status = historyEnabled ? 200 : 202;
      return sendJson(res, status, { accepted: true, history_enabled: historyEnabled, delivery: rec });
    }

    return sendJson(res, 404, { error: 'unknown_route' });
  };

  return {
    start: () => new Promise((resolve, reject) => {
      server = createServer(handler);
      server.on('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        resolve({ port: addr.port, origin: 'http://127.0.0.1:' + addr.port });
      });
    }),
    stop: () => new Promise((resolve) => {
      if (!server) return resolve();
      server.close(() => { server = null; resolve(); });
    }),
    getDeliveries: () => [...deliveries.values()],
    tamperDelivery: (attemptId, patch) => {
      const rec = deliveries.get(attemptId);
      if (rec) Object.assign(rec, patch);
    },
    queuePostFault: (kind) => { postFaults.push(kind); },
    setVerifyUnreachable: (v) => { verifyUnreachable = !!v; },
    clearFaults: () => { postFaults.length = 0; verifyUnreachable = false; },
  };
}
