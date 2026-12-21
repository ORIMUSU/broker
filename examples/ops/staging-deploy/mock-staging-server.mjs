// Offline mock staging deployment server for IMMUNE Guard Common Spec v2 (Phase 2: Async Job + Read-Back).
// Endpoints (loopback 127.0.0.1:0, Bearer token auth):
//   POST /deployments                     -> 202 Accepted { job_id, status: "started", env, artifact_sha, duplicate? }
//   GET  /deployments/:job_id             -> 200 { job_id, env, artifact_sha, status: "started"|"running"|"succeeded"|"failed"|"timed_out", error_code? }
//   GET  /deployments/by-key/:key         -> 200 same as above (or 404)
//   GET  /environments/:env/current       -> 200 { env, active_artifact_sha, deployment_id, updated_at }
// Fault-injection modes via setFaultMode(mode, opts):
//   "match"     (default): job transitions started -> running -> succeeded and activates approved artifact_sha
//   "mismatch"  : job succeeds, but independent read-back observes a different active_artifact_sha (concurrent deploy / rollback)
//   "failed"              : job transitions started -> running -> failed (mid-deploy failure; side effects possible)
//   "failed_not_executed" : job transitions started -> failed before execution (server confirms zero side effects)
//   "timed_out"           : job transitions started -> running -> timed_out (completion uncertain)
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';

const ENV_RE = /^[a-z][a-z0-9._-]{0,31}$/;
const SHA_RE = /^(?:[0-9a-f]{40,64}|sha256:[0-9a-f]{64})$/;

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c.toString('utf8');
      if (raw.length > 65536) reject(new Error('BODY_TOO_LARGE'));
    });
    req.on('end', () => {
      try { resolve(raw ? JSON.parse(raw) : {}); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) });
  res.end(data);
}

export function createMockStagingServer({
  expectedToken = 'stg_mock_token_0123456789',
  environments = {},
  pollsToRunning = 1,
  pollsToTerminal = 2,
} = {}) {
  const envs = new Map();
  for (const [name, info] of Object.entries(environments)) {
    envs.set(name, {
      env: name,
      active_artifact_sha: info.active_artifact_sha,
      deployment_id: info.deployment_id ?? 'dep_initial',
      updated_at: info.updated_at ?? new Date().toISOString(),
    });
  }
  const jobs = new Map();       // job_id -> job
  const byKey = new Map();      // idempotency_key -> job_id
  let faultMode = 'match';
  let faultOpts = {};
  let readbackUnreachable = false;
  let seq = 0;

  const server = createServer(async (req, res) => {
    try {
      const auth = req.headers.authorization || '';
      if (expectedToken && auth !== 'Bearer ' + expectedToken) {
        return sendJson(res, 401, { error: 'UNAUTHORIZED' });
      }
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const path = url.pathname;

      if (req.method === 'GET' && path.startsWith('/environments/') && path.endsWith('/current')) {
        if (readbackUnreachable) return sendJson(res, 503, { error: 'READBACK_UNAVAILABLE' });
        const envName = decodeURIComponent(path.slice('/environments/'.length, -'/current'.length));
        const cur = envs.get(envName);
        if (!cur) return sendJson(res, 404, { error: 'ENV_NOT_FOUND' });
        return sendJson(res, 200, { ...cur });
      }

      if (req.method === 'POST' && path === '/deployments') {
        const body = await readJson(req);
        const env = typeof body.env === 'string' ? body.env : '';
        const artifact_sha = typeof body.artifact_sha === 'string' ? body.artifact_sha : '';
        const expected_current_sha = typeof body.expected_current_sha === 'string' ? body.expected_current_sha : '';
        const idempotency_key = typeof body.idempotency_key === 'string' ? body.idempotency_key : '';
        if (!ENV_RE.test(env) || !SHA_RE.test(artifact_sha) || !idempotency_key) {
          return sendJson(res, 400, { error: 'BAD_REQUEST' });
        }
        const existingId = byKey.get(idempotency_key);
        if (existingId) {
          const ex = jobs.get(existingId);
          if (ex.env !== env || ex.artifact_sha !== artifact_sha) {
            return sendJson(res, 409, { error: 'IDEMPOTENCY_CONFLICT' });
          }
          return sendJson(res, 202, {
            job_id: ex.job_id,
            status: ex.status,
            env: ex.env,
            artifact_sha: ex.artifact_sha,
            idempotency_key: ex.idempotency_key,
            duplicate: true,
          });
        }
        const cur = envs.get(env);
        if (!cur) return sendJson(res, 404, { error: 'ENV_NOT_FOUND' });
        if (expected_current_sha && cur.active_artifact_sha !== expected_current_sha) {
          return sendJson(res, 412, {
            error: 'PRECONDITION_FAILED',
            expected_current_sha,
            observed_current_sha: cur.active_artifact_sha,
          });
        }
        seq += 1;
        const job_id = 'dep_' + String(seq).padStart(4, '0') + '_' + randomBytes(4).toString('hex');
        const job = {
          job_id,
          env,
          artifact_sha,
          expected_current_sha: expected_current_sha || null,
          idempotency_key,
          status: 'started',
          polls: 0,
          mode: faultMode,
          modeOpts: { ...faultOpts },
          error_code: null,
          not_executed: false,
          side_effect_free: false,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
        jobs.set(job_id, job);
        byKey.set(idempotency_key, job_id);
        return sendJson(res, 202, {
          job_id: job.job_id,
          status: job.status,
          env: job.env,
          artifact_sha: job.artifact_sha,
          idempotency_key: job.idempotency_key,
        });
      }

      if (req.method === 'GET' && path.startsWith('/deployments/by-key/')) {
        const key = decodeURIComponent(path.slice('/deployments/by-key/'.length));
        const jid = byKey.get(key);
        if (!jid) return sendJson(res, 404, { error: 'JOB_NOT_FOUND' });
        const job = jobs.get(jid);
        return sendJson(res, 200, {
          job_id: job.job_id,
          env: job.env,
          artifact_sha: job.artifact_sha,
          ...(job.expected_current_sha ? { expected_current_sha: job.expected_current_sha } : {}),
          idempotency_key: job.idempotency_key,
          status: job.status,
          ...(job.error_code ? { error_code: job.error_code } : {}),
          not_executed: job.not_executed,
          side_effect_free: job.side_effect_free,
          updated_at: job.updated_at,
        });
      }

      if (req.method === 'GET' && path.startsWith('/deployments/')) {
        const jid = decodeURIComponent(path.slice('/deployments/'.length));
        const job = jobs.get(jid);
        if (!job) return sendJson(res, 404, { error: 'JOB_NOT_FOUND' });
        if (job.status === 'started' || job.status === 'running') {
          job.polls += 1;
          if (job.polls >= pollsToTerminal) {
            if (job.mode === 'failed') {
              job.status = 'failed';
              job.error_code = 'JOB_FAILED';
              job.not_executed = false;
              job.side_effect_free = false;
            } else if (job.mode === 'failed_not_executed') {
              job.status = 'failed';
              job.error_code = 'JOB_REJECTED_PRE_START';
              job.not_executed = true;
              job.side_effect_free = true;
            } else if (job.mode === 'timed_out') {
              job.status = 'timed_out';
              job.error_code = 'JOB_TIMED_OUT';
              job.not_executed = false;
              job.side_effect_free = false;
            } else if (job.mode === 'mismatch') {
              job.status = 'succeeded';
              const cur = envs.get(job.env);
              const rogueSha = job.modeOpts.mismatch_sha || 'deadbeef'.repeat(5);
              if (cur) {
                cur.active_artifact_sha = rogueSha;
                cur.deployment_id = 'dep_concurrent_race';
                cur.updated_at = new Date().toISOString();
              }
            } else {
              job.status = 'succeeded';
              const cur = envs.get(job.env);
              if (cur) {
                cur.active_artifact_sha = job.artifact_sha;
                cur.deployment_id = job.job_id;
                cur.updated_at = new Date().toISOString();
              }
            }
          } else if (job.polls >= pollsToRunning) {
            job.status = 'running';
          }
          job.updated_at = new Date().toISOString();
        }
        return sendJson(res, 200, {
          job_id: job.job_id,
          env: job.env,
          artifact_sha: job.artifact_sha,
          ...(job.expected_current_sha ? { expected_current_sha: job.expected_current_sha } : {}),
          idempotency_key: job.idempotency_key,
          status: job.status,
          ...(job.error_code ? { error_code: job.error_code } : {}),
          not_executed: job.not_executed,
          side_effect_free: job.side_effect_free,
          updated_at: job.updated_at,
        });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND' });
    } catch {
      return sendJson(res, 500, { error: 'INTERNAL' });
    }
  });

  return {
    start: () => new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        resolve({ port: addr.port, origin: 'http://127.0.0.1:' + addr.port });
      });
    }),
    stop: () => new Promise((resolve) => server.close(() => resolve())),
    setFaultMode: (mode, opts = {}) => { faultMode = mode; faultOpts = opts; },
    setReadbackUnreachable: (v) => { readbackUnreachable = Boolean(v); },
    getJobs: () => [...jobs.values()].map((j) => ({ ...j })),
    getCurrent: (env) => envs.has(env) ? { ...envs.get(env) } : null,
  };
}
