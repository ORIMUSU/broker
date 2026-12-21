// Offline GitHub-like issue state mock server matching real GitHub REST L-1 behavior:
// GET returns ETag; PATCH rejects If-Match with HTTP 400 (requiring broker_recheck), and maintains an attempt-keyed audit log.
// Supports fault injection (lost_after_commit, lost_before_commit, verify_unreachable) and state tampering.
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';

const sha = (s) => createHash('sha256').update(s).digest('hex');

export function createMockGhStateServer({ expectedToken = 'ghs_test_mock_token', issues = {} } = {}) {
  const issueMap = new Map();
  for (const [k, v] of Object.entries(issues)) {
    const etag = v.etag || ('"' + sha(k + ':' + (v.state || 'open') + ':' + (v.title || '')).slice(0, 16) + '"');
    issueMap.set(k, {
      repo: v.repo,
      issue_number: v.issue_number,
      state: v.state || 'open',
      title: v.title || 'Untitled',
      etag,
      version: 1,
    });
  }

  const attempts = new Map(); // attempt_id -> committed record
  const patchFaults = [];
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

  function sendJson(res, status, obj, extraHeaders = {}) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      ...extraHeaders,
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

    // GET /v1/attempts/:attempt_id — attempt-keyed E3 verification endpoint
    const mAtt = path.match(/^\/v1\/attempts\/([0-9a-f]{16,64})$/);
    if (req.method === 'GET' && mAtt) {
      if (verifyUnreachable) {
        req.socket.destroy();
        return;
      }
      const attemptId = mAtt[1];
      const rec = attempts.get(attemptId);
      if (!rec) {
        return sendJson(res, 404, { found: false, lookup_complete: true, attempt_id: attemptId });
      }
      return sendJson(res, 200, { found: true, attempt: rec });
    }

    // GET or PATCH /v1/repos/:owner/:repo/issues/:number
    const mIss = path.match(/^\/v1\/repos\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/issues\/([1-9][0-9]{0,8})$/);
    if (mIss) {
      const repo = mIss[1];
      const issueNumber = Number(mIss[2]);
      const key = repo + '#' + issueNumber;
      const current = issueMap.get(key);

      if (req.method === 'GET') {
        if (!current) return sendJson(res, 404, { error: 'not_found' });
        return sendJson(res, 200, { ...current }, { etag: current.etag });
      }

      if (req.method === 'PATCH') {
        const raw = await readBody(req);
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return sendJson(res, 400, { error: 'invalid_json' });
        }

        const fault = patchFaults.shift();
        if (fault === 'lost_before_commit') {
          req.socket.destroy();
          return;
        }

        if (req.headers['if-match'] !== undefined) {
          return sendJson(res, 400, {
            error: 'conditional_header_not_allowed',
            message: 'Conditional request headers are not allowed in unsafe requests unless supported by the endpoint',
          });
        }
        const idemKey = req.headers['x-idempotency-key'];
        if (typeof idemKey !== 'string' || !/^[0-9a-f]{16,64}$/.test(idemKey)) {
          return sendJson(res, 400, { error: 'idempotency_key_required' });
        }

        // Idempotency check before CAS check
        if (attempts.has(idemKey)) {
          const prev = attempts.get(idemKey);
          if (
            prev.repo === repo &&
            prev.issue_number === issueNumber &&
            prev.state === body.state &&
            prev.title === body.title &&
            prev.body_digest === body.body_digest
          ) {
            return sendJson(res, 200, { committed: true, idempotent_replay: true, attempt: prev }, { etag: prev.new_etag });
          }
          return sendJson(res, 409, { error: 'idempotency_conflict' });
        }

        if (!current) {
          return sendJson(res, 404, { error: 'not_found' });
        }

        const prevEtag = current.etag;

        // Commit state transition
        const nextVersion = current.version + 1;
        const newEtag = '"' + sha(key + ':' + nextVersion + ':' + body.state + ':' + body.title + ':' + idemKey).slice(0, 16) + '"';
        current.state = body.state;
        current.title = body.title;
        current.version = nextVersion;
        current.etag = newEtag;

        const rec = {
          attempt_id: idemKey,
          repo,
          issue_number: issueNumber,
          state: body.state,
          title: body.title,
          body_digest: body.body_digest,
          prev_etag: prevEtag,
          new_etag: newEtag,
        };
        attempts.set(idemKey, rec);

        if (fault === 'lost_after_commit') {
          req.socket.destroy();
          return;
        }

        return sendJson(res, 200, { committed: true, attempt: rec }, { etag: newEtag });
      }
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
    getCommits: () => [...attempts.values()],
    getIssue: (repo, issueNumber) => issueMap.get(repo + '#' + issueNumber) || null,
    driftEtag: (repo, issueNumber, newEtag) => {
      const it = issueMap.get(repo + '#' + issueNumber);
      if (it) it.etag = newEtag;
    },
    tamperCommit: (attemptId, patch) => {
      const rec = attempts.get(attemptId);
      if (rec) Object.assign(rec, patch);
    },
    queuePatchFault: (kind) => { patchFaults.push(kind); },
    setVerifyUnreachable: (v) => { verifyUnreachable = !!v; },
    clearFaults: () => { patchFaults.length = 0; verifyUnreachable = false; },
  };
}
