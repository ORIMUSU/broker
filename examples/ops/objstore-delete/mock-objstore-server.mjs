// Offline S3/KV-style object store mock server for objstore.delete (Archetype 3: Delete).
// Supports versioned tombstone mode (E3, default) and non-versioned mode (E2 cap, absence proof asymmetry).
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';

const sha = (s) => createHash('sha256').update(s).digest('hex');

export function createMockObjStoreServer({
  expectedToken = 'obs_test_mock_token',
  versioned = true,
  objects = {},
} = {}) {
  const objectMap = new Map();
  for (const [ref, v] of Object.entries(objects)) {
    objectMap.set(ref, {
      object_ref: ref,
      state_sha: v.state_sha || sha(ref + ':' + (v.content || '')),
      size: v.size ?? 128,
    });
  }

  const tombstones = new Map(); // attempt_id -> tombstone record (only populated when versioned === true)
  const nonVersionedDeletes = []; // for counting commits in non-versioned mode
  const deleteFaults = [];
  let verifyUnreachable = false;
  let server = null;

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

    // GET /v1/tombstones/:attempt_id
    const mTomb = path.match(/^\/v1\/tombstones\/([0-9a-f]{16,64})$/);
    if (req.method === 'GET' && mTomb) {
      if (verifyUnreachable) {
        req.socket.destroy();
        return;
      }
      const attemptId = mTomb[1];
      if (!versioned) {
        return sendJson(res, 200, { versioned: false, tombstone_supported: false, found: false });
      }
      const t = tombstones.get(attemptId);
      if (!t) {
        return sendJson(res, 404, { versioned: true, found: false, lookup_complete: true, attempt_id: attemptId });
      }
      return sendJson(res, 200, { versioned: true, found: true, tombstone: t });
    }

    // DELETE /v1/objects/:encoded_ref
    const mObj = path.match(/^\/v1\/objects\/(.+)$/);
    if (req.method === 'DELETE' && mObj) {
      const objectRef = decodeURIComponent(mObj[1]);
      const fault = deleteFaults.shift();
      if (fault === 'lost_before_commit') {
        req.socket.destroy();
        return;
      }

      const ifMatch = req.headers['if-match'];
      const idemKey = req.headers['x-idempotency-key'];
      if (typeof ifMatch !== 'string' || !/^[0-9a-f]{64}$/.test(ifMatch)) {
        return sendJson(res, 428, { error: 'precondition_required' });
      }
      if (typeof idemKey !== 'string' || !/^[0-9a-f]{16,64}$/.test(idemKey)) {
        return sendJson(res, 400, { error: 'idempotency_key_required' });
      }

      // Idempotency check (versioned mode)
      if (tombstones.has(idemKey)) {
        const prev = tombstones.get(idemKey);
        if (prev.object_ref === objectRef && prev.deleted_state_sha === ifMatch) {
          return sendJson(res, 200, { deleted: true, idempotent_replay: true, tombstone: prev });
        }
        return sendJson(res, 409, { error: 'idempotency_conflict' });
      }

      const existing = objectMap.get(objectRef);
      if (!existing || existing.state_sha !== ifMatch) {
        return sendJson(res, 412, {
          error: 'precondition_failed',
          exists: !!existing,
          expected: ifMatch,
          actual: existing ? existing.state_sha : null,
        });
      }

      // Perform delete
      objectMap.delete(objectRef);
      let tombstone = null;
      if (versioned) {
        tombstone = {
          attempt_id: idemKey,
          object_ref: objectRef,
          deleted_state_sha: ifMatch,
          tombstone_id: 'tmb_' + sha(idemKey + ':' + objectRef).slice(0, 16),
        };
        tombstones.set(idemKey, tombstone);
      } else {
        nonVersionedDeletes.push({ attempt_id: idemKey, object_ref: objectRef, deleted_state_sha: ifMatch });
      }

      if (fault === 'lost_after_commit') {
        req.socket.destroy();
        return;
      }

      return sendJson(res, 200, { deleted: true, versioned, tombstone });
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
    getTombstones: () => [...tombstones.values()],
    getDeleteCount: () => versioned ? tombstones.size : nonVersionedDeletes.length,
    hasObject: (ref) => objectMap.has(ref),
    tamperTombstone: (attemptId, patch) => {
      const t = tombstones.get(attemptId);
      if (t) Object.assign(t, patch);
    },
    queueDeleteFault: (kind) => { deleteFaults.push(kind); },
    setVerifyUnreachable: (v) => { verifyUnreachable = !!v; },
    clearFaults: () => { deleteFaults.length = 0; verifyUnreachable = false; },
  };
}
