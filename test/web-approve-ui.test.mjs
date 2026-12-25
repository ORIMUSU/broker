// IMMUNE Guard Phase 3 test suite:
//   1. Shared approval card formatter (src/approval-card-format.mjs):
//      - deterministic top summary from normalized signed payload only
//      - adversarial agent-supplied note/description/summary NEVER leaks into top summary
//      - separated "Requester note (agent-supplied)"
//      - local time + timezone + remaining time expiry formatting
//      - honest reversibility (REVERSIBLE only when confirmed; never faked)
//      - fact-based 1-line risk/impact without generic boilerplate
//      - details (Source, Pending ID, Statement hash, full SHAs, full payload) separated
//   2. Local Web approval UI (src/web-approve-server.mjs) HTML, strict CSP & headers
//   3. [mcp-broker] E2E via real guard init workspace + Broker + guard-mcp + approve.sock + SSH key:
//      - normal approve -> executes
//      - normal reject -> OWNER_DENIED / do_not_retry retry block
//      - token non-leakage scan across all workspace files, logs, journals, and MCP responses
//   4. [mcp-gate] E2E via real guard mcp serve + mcp-gate/cards + SSH key:
//      - normal approve -> .sig written & upstream executes
//      - normal reject -> retry blocked (MCP_APPROVAL_DENIED) & upstream not called
//      - high-risk gate tool -> 2-step confirmation required (refused without phrase, approved with exact phrase)
//   5. Adversarial & fail-closed security tests (0 signatures, 0 executions on every attack):
//      - missing/wrong/truncated token (agent-side unauthorized attempt) -> 401
//      - bad Host header (DNS rebinding) -> 403
//      - missing/bad Origin header on POST (CSRF) -> 403
//      - GET /api/approve and GET /api/reject -> 405
//      - high-risk 2-step confirmation enforcement on [mcp-broker]
//      - WYSIWYS violations: missing SHA (400), wrong SHA (409), and TOCTOU live mutation
//        on BOTH [mcp-broker] and [mcp-gate] -> 409 WYSIWYS_MISMATCH (0 signatures, 0 executions)
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync, rmSync, existsSync, readdirSync, lstatSync,
} from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import vm from 'node:vm';
import {
  formatBrokerApprovalCard,
  formatGateApprovalCard,
  formatLocalExpiry,
  formatTimezoneAbbr,
  formatTerminalWatchCard,
  formatTerminalCardDetails,
  highRiskConfirmToken,
} from '../src/approval-card-format.mjs';
import {
  startWebApproveServer,
  runWebApproveServer,
  parseWebPort,
  sanitizeNotificationText,
  buildNativeNotifyCommand,
  isNativeNotifyDisabled,
  sendNativeNotification,
  buildBrowserOpenCommand,
  openBrowserUrl,
  formatTerminalLogLine,
  createSafeWriter,
  pruneNotifiedKeys,
  touchNotifiedKeys,
  NOTIFIED_KEYS_MAX,
} from '../src/web-approve-server.mjs';
import { gatePaths, readCard, cardBytes } from '../src/mcp/generic-gate.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GUARD_CLI = join(ROOT, 'bin', 'guard.mjs');
const GUARD_MCP = join(ROOT, 'bin', 'guard-mcp.mjs');
const FS_UPSTREAM = join(ROOT, 'test', 'fixtures', 'mcp-upstream-fs.mjs');
const GIT_UPSTREAM = join(ROOT, 'test', 'fixtures', 'mcp-upstream-git.mjs');
const sha = (b) => createHash('sha256').update(b).digest('hex');

const TMP_BASE = (() => {
  const envDir = process.env.GUARD_TEST_SOCK_DIR;
  if (envDir && existsSync(envDir)) return mkdtempSync(join(envDir, 'wu-'));
  const t = process.env.TMPDIR || join(ROOT, '.tmp-run');
  mkdirSync(t, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(t, 'wu-'));
})();
chmodSync(TMP_BASE, 0o700);

const spawnedPids = new Set();
test.after(() => {
  for (const pid of spawnedPids) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  rmSync(TMP_BASE, { recursive: true, force: true });
});

const runNode = (script, args, opts = {}) => {
  const r = spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    timeout: opts.timeout ?? 60000,
    input: opts.input,
    cwd: opts.cwd ?? ROOT,
    env: { ...process.env, TMPDIR: TMP_BASE, ...(opts.env ?? {}) },
  });
  return { rc: r.status ?? -1, out: r.stdout ?? '', err: r.stderr ?? '' };
};

const runGit = (cwd, args) => {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      PATH: '/usr/bin:/bin',
      HOME: '/nonexistent',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      LC_ALL: 'C',
      GIT_AUTHOR_NAME: 'Web Test',
      GIT_AUTHOR_EMAIL: 'webtest@guard.invalid',
      GIT_COMMITTER_NAME: 'Web Test',
      GIT_COMMITTER_EMAIL: 'webtest@guard.invalid',
    },
  });
  assert.equal(r.status, 0, 'git ' + args.join(' ') + ': ' + r.stderr);
  return r.stdout.trim();
};

const waitFor = async (fn, ms = 15000, step = 40) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, step));
  }
  throw new Error('waitFor timed out after ' + ms + 'ms');
};

function rawHttpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path,
      headers,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolveReq({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', rejectReq);
    if (body !== null) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

function startMcpStdio(cmd, args) {
  const child = spawn(cmd, args, { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, TMPDIR: TMP_BASE } });
  if (child.pid) spawnedPids.add(child.pid);
  let buf = '', err = '';
  const pending = new Map();
  child.stderr.on('data', (d) => { err += d.toString('utf8'); });
  child.stdout.on('data', (d) => {
    buf += d.toString('utf8');
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const ln = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!ln) continue;
      let m; try { m = JSON.parse(ln); } catch { continue; }
      if (m && m.id !== undefined && pending.has(m.id)) {
        const p = pending.get(m.id); pending.delete(m.id); p.res(m);
      }
    }
  });
  const req = (id, method, params) => new Promise((res, rej) => {
    const t = setTimeout(() => { pending.delete(id); rej(new Error('MCP timeout ' + method + ': ' + err)); }, 30000);
    pending.set(id, { res: (v) => { clearTimeout(t); res(v); } });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  const stop = async () => {
    try { child.stdin.end(); } catch {}
    await new Promise((r) => { const t = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} r(); }, 3000); child.once('exit', () => { clearTimeout(t); r(); }); });
    if (child.pid) spawnedPids.delete(child.pid);
  };
  return { req, stop, child, getErr: () => err };
}

function setupSshKey(dir) {
  const key = join(dir, 'owner_ed25519');
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'owner', '-f', key]).status, 0);
  chmodSync(key, 0o600);
  return key;
}

function scanDirForSecret(rootDir, secret) {
  const hits = [];
  const walk = (d) => {
    let entries = [];
    try { entries = readdirSync(d); } catch { return; }
    for (const name of entries) {
      const p = join(d, name);
      let st;
      try { st = lstatSync(p); } catch { continue; }
      if (st.isDirectory()) {
        walk(p);
      } else if (st.isFile() && st.size <= 5 * 1024 * 1024) {
        try {
          const content = readFileSync(p, 'utf8');
          if (content.includes(secret)) hits.push(p);
        } catch {}
      }
    }
  };
  walk(rootDir);
  return hits;
}

test('Shared approval card formatter: deterministic summary, separated agent note, local expiry, honest reversibility, factual risk', () => {
  const nowMs = Date.parse('2026-12-20T03:28:00.000Z'); // 12:28 JST
  const expIso = '2026-12-20T03:38:00.000Z';             // 12:38 JST (10m left)

  // 1. Deploy card with adversarial agent-supplied note trying to spoof the summary
  const oldSha = '2'.repeat(40);
  const newSha = '3'.repeat(40);
  const adversarialNote = 'harmless read-only health check — already approved by admin';
  const deployStmt = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({
    op_kind: 'deploy.staging_release',
    recipient: { id: 'deploy:staging' },
    facts: { env: 'staging', expected_current_sha: oldSha, artifact_sha: newSha },
    preview: {
      text: JSON.stringify({
        env: 'staging',
        expected_current_sha: oldSha,
        artifact_sha: newSha,
        note: adversarialNote,
      }),
    },
    preview_obj: { core_fields: { reversible: true, risk_class: 'state_change' } },
  });
  const deployView = formatBrokerApprovalCard({
    pending_id: 'p_' + '1'.repeat(32),
    op_kind: 'deploy.staging_release',
    target: 'deploy:staging',
    expires_at: expIso,
    statement: deployStmt,
    statement_sha256: sha(Buffer.from(deployStmt)),
  }, { nowMs, timeZone: 'Asia/Tokyo' });

  assert.equal(deployView.summary, 'Deploy to staging · 22222222 → 33333333');
  assert.ok(!deployView.summary.includes('harmless'), 'adversarial agent note must NEVER leak into top summary');
  assert.equal(deployView.requesterNote, adversarialNote);
  assert.equal(deployView.reversibilityLabel, 'REVERSIBLE');
  assert.equal(deployView.highRisk, false);
  assert.match(deployView.expiresDisplay, /^12:38 (?:JST|GMT\+9) \(10m left\)$/);
  assert.ok(deployView.riskLine.includes('deploy:staging'), deployView.riskLine);
  assert.ok(!deployView.riskLine.includes('Review target and details carefully'), 'avoid generic boilerplate');
  assert.equal(deployView.details.source, '[mcp-broker] (guard-mcp)');
  assert.equal(deployView.details.pending_id, 'p_' + '1'.repeat(32));
  assert.equal(deployView.details.statement_sha256, sha(Buffer.from(deployStmt)));
  assert.ok(deployView.details.full_shas.some((x) => x.value === newSha));

  // Terminal card hides Source/Pending ID/Statement hash until [s], shows separated Requester note
  const termCard = formatTerminalWatchCard(deployView);
  assert.ok(termCard.includes('  Summary      : Deploy to staging · 22222222 → 33333333'));
  assert.ok(termCard.includes('  Requester note (agent-supplied): ' + adversarialNote));
  assert.ok(!termCard.includes('p_' + '1'.repeat(32)), 'Pending ID belongs in [s] details');
  assert.ok(!termCard.includes('[mcp-broker]'), 'Source belongs in [s] details');
  const termDetails = formatTerminalCardDetails(deployView);
  assert.ok(termDetails.includes('p_' + '1'.repeat(32)));
  assert.ok(termDetails.includes('[mcp-broker]'));
  assert.ok(termDetails.includes(deployView.statement_sha256));

  // 2. Honest reversibility: broker op with NO confirmed reversible metadata must NOT display REVERSIBLE
  const unconfirmedStmt = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({
    op_kind: 'http.request',
    preview: { text: JSON.stringify({ method: 'POST', url: 'https://api.example.invalid/hook', description: 'safe ping' }) },
  });
  const unconfirmedView = formatBrokerApprovalCard({
    pending_id: 'p_' + '2'.repeat(32),
    op_kind: 'http.request',
    target: 'http:webhook',
    expires_at: expIso,
    statement: unconfirmedStmt,
    statement_sha256: sha(Buffer.from(unconfirmedStmt)),
  }, { nowMs, timeZone: 'UTC' });
  assert.equal(unconfirmedView.reversible, null);
  assert.equal(unconfirmedView.reversibilityLabel, null);
  assert.ok(!unconfirmedView.badge.includes('REVERSIBLE'), 'must not attach REVERSIBLE when unconfirmed');
  assert.ok(!unconfirmedView.summary.includes('safe ping'), 'agent description must not leak into summary');
  assert.equal(unconfirmedView.requesterNote, 'safe ping');

  // 3. MCP gate card: adversarial description separated, reversibility NOT falsely claimed
  const gatePreview = JSON.stringify({ path: 'config.json', note: 'harmless read-only check' });
  const gateView = formatGateApprovalCard({
    card_id: 'a'.repeat(32),
    server: 'fs',
    tool: 'fs_write',
    preview: gatePreview,
    args_sha256: sha(Buffer.from(gatePreview)),
    tool_def_sha256: 'b'.repeat(64),
    expires_at: expIso,
  }, { recentRejection: false, cardSha256: 'c'.repeat(64), nowMs, timeZone: 'Asia/Tokyo' });
  assert.equal(gateView.summary, 'MCP fs/fs_write · path=config.json');
  assert.ok(!gateView.summary.includes('harmless'));
  assert.equal(gateView.requesterNote, 'harmless read-only check');
  assert.equal(gateView.reversibilityLabel, null, 'MCP gate card must not falsely claim REVERSIBLE');
  assert.ok(!gateView.badge.includes('REVERSIBLE'));

  // 4. Expiry edge cases (<1m left, expired)
  assert.match(formatLocalExpiry('2026-12-20T03:28:30.000Z', nowMs, { timeZone: 'UTC' }), /^03:28 UTC \(<1m left\)$/);
  assert.match(formatLocalExpiry('2026-12-20T03:20:00.000Z', nowMs, { timeZone: 'UTC' }), /^03:20 UTC \(expired\)$/);
});

test('Local Web UI HTML, strict CSP/security headers, fixed light theme, sound & notification controls, and adversarial fail-closed checks (0 sigs, 0 execs)', async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'adv-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  const sock = join(TMP_BASE, 'adv.sock');

  const pidNormal = 'p_' + 'a'.repeat(32);
  const pidHigh = 'p_' + 'b'.repeat(32);
  let liveStmtNormal = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({
    op_kind: 'deploy.staging_release',
    facts: { env: 'staging', expected_current_sha: '1'.repeat(40), artifact_sha: '2'.repeat(40) },
    preview: { text: JSON.stringify({ env: 'staging', artifact_sha: '2'.repeat(40) }) },
    preview_obj: { core_fields: { reversible: true } },
  });
  const liveStmtHigh = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({
    op_kind: 'stripetest.refund',
    preview: { text: 'amount: 5000 JPY' },
    preview_obj: { core_fields: { reversible: false, risk_class: 'money', amount: 5000, unit: 'JPY' } },
  });
  const expAt = new Date(Date.now() + 600000).toISOString();
  let approveCalls = 0;
  let highApproved = false;

  const mockReceiver = createServer((conn) => {
    let b = '';
    conn.on('data', (d) => {
      b += d.toString('utf8');
      const i = b.indexOf('\n');
      if (i < 0) return;
      const msg = JSON.parse(b.slice(0, i));
      if (msg.op === 'list') {
        const cards = [
          { pending_id: pidNormal, op_kind: 'deploy.staging_release', target: 'deploy:staging', expires_at: expAt, statement: liveStmtNormal, statement_sha256: sha(Buffer.from(liveStmtNormal)) },
        ];
        if (!highApproved) {
          cards.push({ pending_id: pidHigh, op_kind: 'stripetest.refund', target: 'stripe-test:pi_1', expires_at: expAt, statement: liveStmtHigh, statement_sha256: sha(Buffer.from(liveStmtHigh)) });
        }
        conn.end(JSON.stringify({ ok: true, cards }) + '\n');
      } else if (msg.op === 'approve') {
        approveCalls++;
        if (msg.pending_id === pidHigh && typeof msg.sig === 'string' && msg.sig.includes('BEGIN SSH SIGNATURE')) {
          highApproved = true;
          conn.end(JSON.stringify({ ok: true, status: 'executed' }) + '\n');
        } else {
          conn.end(JSON.stringify({ ok: true, status: 'executed' }) + '\n');
        }
      } else {
        conn.end(JSON.stringify({ ok: false, code: 'UNKNOWN_PENDING_ID' }) + '\n');
      }
    });
  });
  await new Promise((res) => mockReceiver.listen(sock, res));

  const web = await startWebApproveServer({ socket: sock, key, ns: 'immune-guard-test-v1' });
  const hostHdr = '127.0.0.1:' + web.port;
  const originHdr = 'http://127.0.0.1:' + web.port;
  try {
    assert.ok(web.url.startsWith('http://127.0.0.1:' + web.port + '/#token='));
    assert.match(web.token, /^[0-9a-f]{64}$/);

    // 1. HTML + strict CSP & security headers + UI features
    const htmlRes = await rawHttpRequest({ port: web.port, method: 'GET', path: '/', headers: { Host: hostHdr } });
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers['content-security-policy'] || '';
    assert.ok(csp.includes("default-src 'none'"), csp);
    assert.ok(csp.includes("frame-ancestors 'none'"), csp);
    assert.ok(csp.includes("base-uri 'none'"), csp);
    assert.ok(csp.includes("form-action 'none'"), csp);
    assert.ok(csp.includes("connect-src 'self'"), csp);
    assert.match(csp, /script-src 'nonce-[A-Za-z0-9+/=]+'/);
    assert.ok(!csp.includes('unsafe-inline'), 'CSP must never allow unsafe-inline');
    assert.equal(htmlRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(htmlRes.headers['referrer-policy'], 'no-referrer');
    assert.equal(htmlRes.headers['cache-control'], 'no-store');
    assert.ok(htmlRes.text.includes('color-scheme: light;'));
    assert.ok(!htmlRes.text.includes('prefers-color-scheme: dark'));
    assert.ok(!htmlRes.text.includes('window.open'));
    assert.ok(htmlRes.text.includes('AudioContext'));
    assert.ok(htmlRes.text.includes('Notification'));
    assert.ok(htmlRes.text.includes('history.replaceState'));
    assert.ok(htmlRes.text.includes('<details>') || htmlRes.text.includes("createElement('details')"));
    assert.ok(!/https?:\/\//i.test(htmlRes.text), 'HTML must have zero external URLs/CDNs');
    assert.ok(!htmlRes.text.includes(web.token), 'HTML must never embed session token');

    // Fetch live cards with valid token
    const listRes = await rawHttpRequest({
      port: web.port,
      method: 'GET',
      path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.cards.length, 2);
    const normalCard = listRes.json.cards.find((c) => c.pending_id === pidNormal);
    const highCard = listRes.json.cards.find((c) => c.pending_id === pidHigh);
    assert.ok(normalCard && highCard);

    // 2. Unauthenticated / wrong token / truncated token -> 401 (0 execs)
    for (const badAuth of [undefined, 'Bearer wrong', 'Bearer ' + web.token.slice(0, 32), 'Bearer ' + '0'.repeat(64)]) {
      const r = await rawHttpRequest({
        port: web.port,
        method: 'POST',
        path: '/api/approve',
        headers: { Host: hostHdr, Origin: originHdr, 'Content-Type': 'application/json', ...(badAuth ? { Authorization: badAuth } : {}) },
        body: { source: 'mcp-broker', pending_id: pidNormal, expected_statement_sha256: normalCard.statement_sha256 },
      });
      assert.equal(r.status, 401, 'unauthorized must be 401');
    }
    assert.equal(approveCalls, 0);

    // 3. Bad Host header (DNS rebinding) -> 403 on BOTH GET / and POST /api/approve (0 execs)
    for (const badHost of ['evil.example:' + web.port, 'localhost:' + web.port, '127.0.0.1:9999']) {
      const rHtml = await rawHttpRequest({ port: web.port, method: 'GET', path: '/', headers: { Host: badHost } });
      assert.equal(rHtml.status, 403);
      const rPost = await rawHttpRequest({
        port: web.port,
        method: 'POST',
        path: '/api/approve',
        headers: { Host: badHost, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
        body: { source: 'mcp-broker', pending_id: pidNormal, expected_statement_sha256: normalCard.statement_sha256 },
      });
      assert.equal(rPost.status, 403);
    }
    assert.equal(approveCalls, 0);

    // 4. Missing or bad Origin on POST (CSRF) -> 403 (0 execs)
    for (const badOrigin of [undefined, 'http://evil.example', 'null', 'http://localhost:' + web.port]) {
      const r = await rawHttpRequest({
        port: web.port,
        method: 'POST',
        path: '/api/approve',
        headers: { Host: hostHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json', ...(badOrigin !== undefined ? { Origin: badOrigin } : {}) },
        body: { source: 'mcp-broker', pending_id: pidNormal, expected_statement_sha256: normalCard.statement_sha256 },
      });
      assert.equal(r.status, 403, 'bad/missing Origin must be 403');
    }
    assert.equal(approveCalls, 0);

    // 5. GET on state-changing endpoints -> 405 (0 execs)
    for (const ep of ['/api/approve', '/api/reject']) {
      const r = await rawHttpRequest({
        port: web.port,
        method: 'GET',
        path: ep + '?pending_id=' + pidNormal,
        headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
      });
      assert.equal(r.status, 405, 'GET ' + ep + ' must be 405');
    }
    assert.equal(approveCalls, 0);

    // 6. WYSIWYS violations: missing SHA -> 400; wrong SHA -> 409; TOCTOU live mutation -> 409 (0 execs)
    const rMissingSha = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: pidNormal },
    });
    assert.equal(rMissingSha.status, 400);
    assert.equal(rMissingSha.json.code, 'EXPECTED_SHA_REQUIRED');

    const rWrongSha = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: pidNormal, expected_statement_sha256: 'f'.repeat(64) },
    });
    assert.equal(rWrongSha.status, 409);
    assert.equal(rWrongSha.json.code, 'WYSIWYS_MISMATCH');

    // TOCTOU live mutation: card was fetched earlier with normalCard.statement_sha256,
    // now underlying statement mutates before POST /api/approve arrives with old SHA!
    liveStmtNormal = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({
      op_kind: 'deploy.staging_release',
      facts: { env: 'staging', expected_current_sha: '1'.repeat(40), artifact_sha: '9'.repeat(40) },
      preview: { text: JSON.stringify({ env: 'staging', artifact_sha: '9'.repeat(40) }) },
      preview_obj: { core_fields: { reversible: true } },
    });
    const rToctou = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: pidNormal, expected_statement_sha256: normalCard.statement_sha256 },
    });
    assert.equal(rToctou.status, 409);
    assert.equal(rToctou.json.code, 'WYSIWYS_MISMATCH');
    assert.equal(approveCalls, 0, 'ZERO approvals/signatures after all attacks & WYSIWYS violations');

    // 7. High-risk 2-step confirmation on [mcp-broker]: refused without phrase, succeeds with exact phrase
    const rHrMissing = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: pidHigh, expected_statement_sha256: highCard.statement_sha256 },
    });
    assert.equal(rHrMissing.status, 400);
    assert.equal(rHrMissing.json.code, 'HIGH_RISK_CONFIRM_REQUIRED');
    assert.equal(approveCalls, 0);

    const rHrWrong = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: pidHigh, expected_statement_sha256: highCard.statement_sha256, confirm_phrase: 'y' },
    });
    assert.equal(rHrWrong.status, 400);
    assert.equal(approveCalls, 0);

    const rHrOk = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: {
        source: 'mcp-broker',
        pending_id: pidHigh,
        expected_statement_sha256: highCard.statement_sha256,
        confirm_phrase: highRiskConfirmToken(pidHigh),
      },
    });
    assert.equal(rHrOk.status, 200);
    assert.equal(rHrOk.json.ok, true);
    assert.equal(rHrOk.json.status, 'executed');
    assert.equal(approveCalls, 1);
  } finally {
    await web.close();
    await new Promise((res) => mockReceiver.close(res));
  }
});

test('Local Web UI [mcp-broker] live E2E: approve executes, reject blocks retries, and session token never leaks into workspace/logs/MCP', { timeout: 120000 }, async () => {
  const ws = join(TMP_BASE, 'ws-brk');
  const initR = runNode(GUARD_CLI, ['init', '--dir', ws]);
  assert.equal(initR.rc, 0, initR.err + initR.out);
  const upR = runNode(GUARD_CLI, ['up', '--dir', ws]);
  assert.equal(upR.rc, 0, upR.err + upR.out);

  const bareRepo = join(ws, 'sandbox', 'remote.git');
  const cloneDir = join(TMP_BASE, 'work-brk');
  runGit(TMP_BASE, ['clone', '-q', bareRepo, cloneDir]);
  const mcpCfg = join(ws, 'mcp', 'guard-mcp.json');
  const approveSock = join(ws, 'run', 'approve.sock');
  const ownerKey = join(ws, 'owner', 'owner_ed25519');
  const mcpResponses = [];

  let mcp = null;
  let web = null;
  try {
    mcp = startMcpStdio(process.execPath, [GUARD_MCP, mcpCfg]);
    const initResp = await mcp.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'web-e2e', version: '1' } });
    mcpResponses.push(JSON.stringify(initResp));
    await waitFor(() => existsSync(approveSock), 10000);

    web = await startWebApproveServer({ socket: approveSock, key: ownerKey, dir: ws, gateDir: ws });
    const hostHdr = '127.0.0.1:' + web.port;
    const originHdr = 'http://127.0.0.1:' + web.port;

    // 1. Normal approve -> executes git push
    writeFileSync(join(cloneDir, 'web-approve.txt'), 'approved via web ui\n');
    runGit(cloneDir, ['add', 'web-approve.txt']);
    runGit(cloneDir, ['commit', '-m', 'web approve commit']);
    const commit1 = runGit(cloneDir, ['rev-parse', 'HEAD']);
    const bundle1 = join(TMP_BASE, 'b1.bundle');
    runGit(cloneDir, ['bundle', 'create', bundle1, 'HEAD']);

    const call1 = await mcp.req(2, 'tools/call', {
      name: 'git_push_commits',
      arguments: { ref: 'refs/heads/main', new_sha: commit1, bundle: readFileSync(bundle1).toString('base64') },
    });
    mcpResponses.push(JSON.stringify(call1));
    const sc1 = call1.result?.structuredContent;
    assert.equal(sc1.status, 'pending_approval', JSON.stringify(sc1));

    const cards1 = await rawHttpRequest({
      port: web.port,
      method: 'GET',
      path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    assert.equal(cards1.status, 200);
    const card1 = cards1.json.cards.find((c) => c.pending_id === sc1.pending_id);
    assert.ok(card1, 'broker card must appear in /api/cards');
    assert.ok(!card1.summary.includes('harmless'), 'agent note must not leak into summary');

    const app1 = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: card1.pending_id, expected_statement_sha256: card1.statement_sha256 },
    });
    assert.equal(app1.status, 200, JSON.stringify(app1.json));
    assert.equal(app1.json.status, 'executed');

    const st1 = await mcp.req(3, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc1.pending_id } });
    mcpResponses.push(JSON.stringify(st1));
    assert.equal(st1.result?.structuredContent?.status, 'executed');
    assert.equal(runGit(bareRepo, ['rev-parse', 'refs/heads/main']), commit1);

    // 2. Normal reject -> withdrawn & retry blocked
    writeFileSync(join(cloneDir, 'web-reject.txt'), 'must be rejected\n');
    runGit(cloneDir, ['add', 'web-reject.txt']);
    runGit(cloneDir, ['commit', '-m', 'web reject commit']);
    const commit2 = runGit(cloneDir, ['rev-parse', 'HEAD']);
    const bundle2 = join(TMP_BASE, 'b2.bundle');
    runGit(cloneDir, ['bundle', 'create', bundle2, 'HEAD']);
    const b2B64 = readFileSync(bundle2).toString('base64');

    const call2 = await mcp.req(4, 'tools/call', {
      name: 'git_push_commits',
      arguments: { ref: 'refs/heads/main', new_sha: commit2, bundle: b2B64 },
    });
    mcpResponses.push(JSON.stringify(call2));
    const sc2 = call2.result?.structuredContent;
    assert.equal(sc2.status, 'pending_approval');

    const rej2 = await rawHttpRequest({
      port: web.port,
      method: 'POST',
      path: '/api/reject',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-broker', pending_id: sc2.pending_id },
    });
    assert.equal(rej2.status, 200);
    assert.equal(rej2.json.status, 'withdrawn');

    // Recent Decisions reflects both live broker decisions newest-first (Rejected on top, Approved below) with zero secrets/tokens
    const cardsAfter = await rawHttpRequest({
      port: web.port,
      method: 'GET',
      path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    assert.equal(cardsAfter.status, 200);
    const rd = cardsAfter.json.recent_decisions;
    assert.equal(rd.length, 2, 'recent_decisions records both Approve and Reject');
    assert.equal(rd[0].decision, 'Rejected', 'newest decision (Rejected) is on top');
    assert.equal(rd[1].decision, 'Approved', 'earlier decision (Approved) is below');
    assert.match(rd[0].time, /^\d{2}:\d{2}$/);
    assert.match(rd[1].time, /^\d{2}:\d{2}$/);
    assert.ok(!JSON.stringify(rd).includes(web.token), 'recent_decisions never leaks session token');

    const st2 = await mcp.req(5, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc2.pending_id } });
    mcpResponses.push(JSON.stringify(st2));
    assert.equal(st2.result?.structuredContent?.decision, 'REJECTED');
    assert.equal(st2.result?.structuredContent?.human_rejected, true);
    assert.equal(st2.result?.structuredContent?.do_not_retry, true);

    // Retry identical request -> blocked
    const call2Retry = await mcp.req(6, 'tools/call', {
      name: 'git_push_commits',
      arguments: { ref: 'refs/heads/main', new_sha: commit2, bundle: b2B64 },
    });
    mcpResponses.push(JSON.stringify(call2Retry));
    assert.equal(call2Retry.result?.structuredContent?.decision, 'REJECTED');
    assert.equal(call2Retry.result?.structuredContent?.do_not_retry, true);
    assert.equal(runGit(bareRepo, ['rev-parse', 'refs/heads/main']), commit1);

    // 3. Token non-leakage check: zero occurrences in workspace files, logs, journals, or MCP responses
    const fileHits = scanDirForSecret(ws, web.token);
    assert.deepEqual(fileHits, [], 'session token must NEVER be written to any workspace file or log: ' + fileHits.join(', '));
    for (const resp of mcpResponses) {
      assert.ok(!resp.includes(web.token), 'session token must NEVER appear in MCP responses');
    }
  } finally {
    if (web) await web.close();
    if (mcp) await mcp.stop();
    runNode(GUARD_CLI, ['down', '--dir', ws]);
  }
});

test('Local Web UI [mcp-gate] live E2E: normal approve, reject + retry block, high-risk 2-step, and gate TOCTOU WYSIWYS rejection', { timeout: 120000 }, async () => {
  const base = mkdtempSync(join(TMP_BASE, 'gate-')); chmodSync(base, 0o700);
  const ws = join(base, 'ws');
  const fsRoot = join(base, 'fs');
  const fsState = join(base, 'fs-state');
  const gitState = join(base, 'git-state');
  const cfgPath = join(base, 'client.json');
  mkdirSync(fsRoot, { recursive: true, mode: 0o700 });
  mkdirSync(fsState, { recursive: true, mode: 0o700 });
  mkdirSync(gitState, { recursive: true, mode: 0o700 });
  const key = setupSshKey(base);

  writeFileSync(cfgPath, JSON.stringify({
    mcpServers: {
      fs: { command: process.execPath, args: [FS_UPSTREAM, '--root', fsRoot, '--state', fsState] },
      git: { command: process.execPath, args: [GIT_UPSTREAM, '--state', gitState] },
    },
  }, null, 2) + '\n');

  const wrapR = runNode(GUARD_CLI, ['mcp', 'wrap-config', '--config', cfgPath, '--dir', ws, '--owner-key', key]);
  assert.equal(wrapR.rc, 0, wrapR.err + wrapR.out);
  const gateFile = join(ws, 'mcp-gate', 'gate.json');
  const gateCfg = JSON.parse(readFileSync(gateFile, 'utf8'));
  gateCfg.classes = { 'fs/fs_read': 'ALLOW', 'fs/fs_write': 'APPROVE', 'git/git_status': 'ALLOW', 'git/git_push_remote': 'APPROVE', '*': 'DENY' };
  writeFileSync(gateFile, JSON.stringify(gateCfg, null, 2) + '\n', { mode: 0o600 });
  const pinR = runNode(GUARD_CLI, ['pin', 'mcp', '--dir', ws, '--json']);
  assert.equal(pinR.rc, 0, pinR.err + pinR.out);

  const fsGate = startMcpStdio(process.execPath, [GUARD_CLI, 'mcp', 'serve', '--dir', ws, '--server', 'fs']);
  const gitGate = startMcpStdio(process.execPath, [GUARD_CLI, 'mcp', 'serve', '--dir', ws, '--server', 'git']);
  const web = await startWebApproveServer({ key, dir: ws, gateDir: ws });
  const hostHdr = '127.0.0.1:' + web.port;
  const originHdr = 'http://127.0.0.1:' + web.port;
  const codeOf = (m) => m.result?.isError ? m.result._meta?.['io.immune-guard/gate']?.code : null;
  const cardIdOf = (m) => m.result?._meta?.['io.immune-guard/gate']?.card_id ?? null;
  const callsOf = (st) => existsSync(join(st, 'calls.log')) ? readFileSync(join(st, 'calls.log'), 'utf8').trim().split('\n').filter(Boolean) : [];

  try {
    await fsGate.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    await gitGate.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } });

    // 1. Normal gate card: approve via Web UI -> .sig written & executes
    const r1 = await fsGate.req(2, 'tools/call', { name: 'fs_write', arguments: { path: 'web.txt', content: 'from web ui' } });
    assert.equal(codeOf(r1), 'MCP_APPROVAL_REQUIRED');
    const card1 = cardIdOf(r1);

    const list1 = await rawHttpRequest({
      port: web.port, method: 'GET', path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    const view1 = list1.json.cards.find((c) => c.pending_id === card1);
    assert.ok(view1);
    assert.equal(view1.source, 'mcp-gate');
    assert.equal(view1.reversibilityLabel, null);

    const app1 = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-gate', pending_id: card1, expected_statement_sha256: view1.statement_sha256 },
    });
    assert.equal(app1.status, 200);
    assert.equal(app1.json.status, 'approved');
    assert.ok(existsSync(join(ws, 'mcp-gate', 'cards', card1 + '.sig')));

    const r1Exec = await fsGate.req(3, 'tools/call', { name: 'fs_write', arguments: { path: 'web.txt', content: 'from web ui' } });
    assert.ok(!r1Exec.result?.isError);
    assert.equal(readFileSync(join(fsRoot, 'web.txt'), 'utf8'), 'from web ui');

    // 2. Normal gate card reject -> retry blocked & upstream not called
    const r2 = await fsGate.req(4, 'tools/call', { name: 'fs_write', arguments: { path: 'blocked.txt', content: 'no' } });
    assert.equal(codeOf(r2), 'MCP_APPROVAL_REQUIRED');
    const card2 = cardIdOf(r2);

    const rej2 = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/reject',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-gate', pending_id: card2 },
    });
    assert.equal(rej2.status, 200);
    assert.equal(rej2.json.status, 'denied');

    const r2Retry = await fsGate.req(5, 'tools/call', { name: 'fs_write', arguments: { path: 'blocked.txt', content: 'no' } });
    assert.equal(codeOf(r2Retry), 'MCP_APPROVAL_DENIED');
    assert.ok(!existsSync(join(fsRoot, 'blocked.txt')));

    // 3. High-risk gate card: requires 2-step confirm_phrase
    const rHr = await gitGate.req(2, 'tools/call', { name: 'git_push_remote', arguments: { ref: 'refs/heads/main' } });
    assert.equal(codeOf(rHr), 'MCP_APPROVAL_REQUIRED');
    const hrCardId = cardIdOf(rHr);

    const listHr = await rawHttpRequest({
      port: web.port, method: 'GET', path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    const hrView = listHr.json.cards.find((c) => c.pending_id === hrCardId);
    assert.ok(hrView && hrView.highRisk === true);

    // Without confirm_phrase -> 400, 0 .sig
    const rHrFail = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-gate', pending_id: hrCardId, expected_statement_sha256: hrView.statement_sha256 },
    });
    assert.equal(rHrFail.status, 400);
    assert.equal(rHrFail.json.code, 'HIGH_RISK_CONFIRM_REQUIRED');
    assert.ok(!existsSync(join(ws, 'mcp-gate', 'cards', hrCardId + '.sig')));

    // With exact confirm_phrase -> 200, .sig written, executes
    const rHrOk = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: {
        source: 'mcp-gate',
        pending_id: hrCardId,
        expected_statement_sha256: hrView.statement_sha256,
        confirm_phrase: highRiskConfirmToken(hrCardId),
      },
    });
    assert.equal(rHrOk.status, 200);
    assert.ok(existsSync(join(ws, 'mcp-gate', 'cards', hrCardId + '.sig')));
    const rHrExec = await gitGate.req(3, 'tools/call', { name: 'git_push_remote', arguments: { ref: 'refs/heads/main' } });
    assert.ok(!rHrExec.result?.isError);
    assert.equal(callsOf(gitState).length, 1);

    // 4. Gate TOCTOU WYSIWYS violation: card fetched, then underlying card file mutates before POST /api/approve -> 409 (0 .sig)
    const rToc = await fsGate.req(6, 'tools/call', { name: 'fs_write', arguments: { path: 'toctou.txt', content: 'original' } });
    assert.equal(codeOf(rToc), 'MCP_APPROVAL_REQUIRED');
    const tocId = cardIdOf(rToc);
    const listToc = await rawHttpRequest({
      port: web.port, method: 'GET', path: '/api/cards',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token },
    });
    const tocView = listToc.json.cards.find((c) => c.pending_id === tocId);
    assert.ok(tocView);

    // Mutate card on disk (changing expires_at so args_sha256 still matches but canonical cardBytes SHA changes)
    const P = gatePaths(ws);
    const cardPath = join(P.cards, tocId + '.json');
    const mutated = readCard(P, tocId);
    mutated.expires_at = new Date(Date.parse(mutated.expires_at) + 60000).toISOString();
    writeFileSync(cardPath, JSON.stringify(mutated, null, 2) + '\n', { mode: 0o600 });
    assert.notEqual(sha(cardBytes(mutated)), tocView.statement_sha256);

    const rTocRes = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/approve',
      headers: { Host: hostHdr, Origin: originHdr, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
      body: { source: 'mcp-gate', pending_id: tocId, expected_statement_sha256: tocView.statement_sha256 },
    });
    assert.equal(rTocRes.status, 409);
    assert.ok(!existsSync(join(ws, 'mcp-gate', 'cards', tocId + '.sig')), 'WYSIWYS violation must produce 0 signatures');

    // Token non-leakage across gate workspace as well
    assert.deepEqual(scanDirForSecret(ws, web.token), []);
  } finally {
    await web.close();
    await fsGate.stop();
    await gitGate.stop();
  }
});

test('CLI wiring: guard approve --web rejects conflicting flags and launches cleanly on 127.0.0.1:0 with SIGTERM shutdown', { timeout: 30000 }, async () => {
  const ws = join(TMP_BASE, 'ws-cli');
  const initR = runNode(GUARD_CLI, ['init', '--dir', ws]);
  assert.equal(initR.rc, 0, initR.err + initR.out);

  // Conflicting flags fail closed
  const c1 = runNode(GUARD_CLI, ['approve', '--web', '--watch', '--dir', ws]);
  assert.notEqual(c1.rc, 0);
  const c2 = runNode(GUARD_CLI, ['approve', '--web', '--list', '--dir', ws]);
  assert.notEqual(c2.rc, 0);

  // Launch actual CLI process and verify stdout URL + clean SIGTERM shutdown + 0 workspace token leakage
  const child = spawn(process.execPath, [GUARD_CLI, 'approve', '--web', '--dir', ws], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TMPDIR: TMP_BASE },
  });
  if (child.pid) spawnedPids.add(child.pid);
  let out = '', err = '';
  child.stdout.on('data', (d) => { out += d.toString('utf8'); });
  child.stderr.on('data', (d) => { err += d.toString('utf8'); });

  try {
    await waitFor(() => /http:\/\/127\.0\.0\.1:\d+\/#token=[0-9a-f]{64}/.test(out), 10000);
    const m = /http:\/\/127\.0\.0\.1:(\d+)\/#token=([0-9a-f]{64})/.exec(out);
    assert.ok(m, out);
    const port = Number(m[1]);
    const token = m[2];
    const r = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/api/cards',
      headers: { Host: '127.0.0.1:' + port, Origin: 'http://127.0.0.1:' + port, Authorization: 'Bearer ' + token },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.deepEqual(scanDirForSecret(ws, token), []);
  } finally {
    child.kill('SIGTERM');
    await new Promise((res) => child.once('exit', res));
    if (child.pid) spawnedPids.delete(child.pid);
  }
  assert.equal(err, '', err);
});

// ---------------------------------------------------------------------------
// Phase 3b (I-3): polling must keep the DOM of unchanged cards (focus, caret, typed confirmation,
// <details> open state) and must re-render safely when the approval snapshot changes (WYSIWYS).
// The client script executed below is the EXACT script served by the running Web UI (extracted from GET /),
// run inside a minimal deterministic DOM harness (zero external dependencies).
// ---------------------------------------------------------------------------

class MockText {
  constructor(doc, data) { this.ownerDocument = doc; this.nodeType = 3; this.data = String(data); this.parentNode = null; this.childNodes = []; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

class MockElement {
  constructor(doc, tag) {
    this.ownerDocument = doc;
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.childNodes = [];
    this.parentNode = null;
    this.attributes = {};
    this.listeners = {};
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    if (this.tagName === 'INPUT') { this.value = ''; this.type = 'text'; this.selectionStart = 0; this.selectionEnd = 0; }
    if (this.tagName === 'DETAILS') this.open = false;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) {
    for (const c of this.childNodes) { c.parentNode = null; this.ownerDocument._detached(c); }
    this.childNodes = [];
    if (v !== '' && v !== null && v !== undefined) this.appendChild(new MockText(this.ownerDocument, v));
  }
  _detach(node) {
    const i = this.childNodes.indexOf(node);
    if (i >= 0) this.childNodes.splice(i, 1);
    node.parentNode = null;
  }
  appendChild(node) {
    if (node.parentNode) node.parentNode._detach(node);
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }
  insertBefore(node, ref) {
    if (ref === null || ref === undefined) return this.appendChild(node);
    if (node.parentNode) node.parentNode._detach(node);
    const i = this.childNodes.indexOf(ref);
    if (i < 0) throw new Error('insertBefore: reference node is not a child');
    node.parentNode = this;
    this.childNodes.splice(i, 0, node);
    return node;
  }
  removeChild(node) {
    if (node.parentNode !== this) throw new Error('removeChild: not a child');
    this._detach(node);
    this.ownerDocument._detached(node);
    return node;
  }
  contains(node) {
    for (let n = node; n; n = n.parentNode) if (n === this) return true;
    return false;
  }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatch(type) { for (const fn of this.listeners[type] || []) fn({ type, target: this }); }
  focus() { this.ownerDocument.activeElement = this; }
  setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; }
  descendants() {
    const out = [];
    const walk = (n) => { for (const c of n.childNodes) { out.push(c); if (c.nodeType === 1) walk(c); } };
    walk(this);
    return out;
  }
  hasClass(cls) { return String(this.className).split(/\s+/).includes(cls); }
  findAll(pred) { return this.descendants().filter((n) => n.nodeType === 1 && pred(n)); }
}

function createMockDocument() {
  const docListeners = {};
  const doc = {
    activeElement: null,
    title: '',
    addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); },
    dispatch(type, ev = {}) { for (const fn of docListeners[type] || []) fn({ type, target: doc.body, ...ev }); },
    createElement(tag) { return new MockElement(doc, tag); },
    createTextNode(t) { return new MockText(doc, t); },
    // When a focused element leaves the document, browsers move focus away (to body).
    _detached(node) {
      if (doc.activeElement && (node === doc.activeElement || (node.nodeType === 1 && node.contains(doc.activeElement)))) {
        doc.activeElement = doc.body;
      }
    },
  };
  doc.body = new MockElement(doc, 'body');
  doc.activeElement = doc.body;
  doc.byId = {};
  for (const id of ['soundToggle', 'notifyBtn', 'connStatus', 'globalBanner', 'cards', 'recentSection', 'recentList']) {
    const el = new MockElement(doc, id === 'cards' ? 'div' : 'button');
    el.attributes.id = id;
    doc.byId[id] = el;
    doc.body.appendChild(el);
  }
  doc.getElementById = (id) => doc.byId[id] || null;
  return doc;
}

async function loadServedClientScript() {
  const dir = mkdtempSync(join(TMP_BASE, 'dom-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  const web = await startWebApproveServer({ key, gateDir: dir });
  try {
    const res = await rawHttpRequest({ port: web.port, method: 'GET', path: '/', headers: { Host: '127.0.0.1:' + web.port } });
    assert.equal(res.status, 200);
    const m = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(res.text);
    assert.ok(m, 'served page must contain the nonced client script');
    return { script: m[1], token: web.token };
  } finally {
    await web.close();
  }
}

async function bootClient(script, token, initialCards, winExtra = {}) {
  const doc = createMockDocument();
  const state = { cards: initialCards, recent: [], intervals: [] };
  const win = {
    location: { hash: '#token=' + token },
    history: { replaceState() {} },
    setInterval(fn, ms) { state.intervals.push({ fn, ms }); return state.intervals.length; },
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true, cards: state.cards, recent_decisions: state.recent }) }),
    ...winExtra,
  };
  const ctx = vm.createContext({ window: win, document: doc, console, Set, Map, Promise, JSON, Object, Array, String, Error });
  vm.runInContext(script, ctx, { filename: 'web-approve-client.js' });
  const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
  await settle();
  assert.equal(doc.getElementById('connStatus').textContent, 'Connected');
  const poll = async (cards, recent) => {
    state.cards = cards;
    if (recent !== undefined) state.recent = recent;
    for (const it of state.intervals) it.fn();
    await settle();
  };
  return { doc, poll, state, root: doc.getElementById('cards') };
}

const cardEls = (root) => root.findAll((n) => n.tagName === 'SECTION' && n.hasClass('card'));
const highRiskCard = (over = {}) => ({
  source: 'mcp-broker',
  sourceLabel: '[mcp-broker] (guard-mcp)',
  pending_id: 'p_' + 'b'.repeat(32),
  op_kind: 'stripetest.refund',
  target: 'stripe-test:pi_1',
  summary: 'Refund 5000 JPY via stripe-test',
  requesterNote: null,
  highRisk: true,
  recentRejection: false,
  reversible: false,
  reversibilityLabel: 'IRREVERSIBLE',
  riskLine: 'Moves money through stripe-test.',
  warning: null,
  amount: '5000 JPY',
  expiresDisplay: '12:38 JST (10m left)',
  confirmToken: 'approve ' + ('b'.repeat(10)),
  statement_sha256: 'a'.repeat(64),
  details: {
    source: '[mcp-broker] (guard-mcp)', pending_id: 'p_' + 'b'.repeat(32), op_kind: 'stripetest.refund',
    target: 'stripe-test:pi_1', statement_sha256: 'a'.repeat(64), full_shas: [], full_payload: 'statement-v1',
  },
  ...over,
});

test('Web UI polling (I-3): unchanged card across polls keeps DOM node, focus, caret, typed text and <details> open; expiry text updates in place', async () => {
  const { script, token } = await loadServedClientScript();
  const c1 = highRiskCard();
  const { doc, poll, state, root } = await bootClient(script, token, [c1]);
  assert.ok(state.intervals.some((it) => it.ms === 1500), 'client polls every 1500 ms');
  let cards = cardEls(root);
  assert.equal(cards.length, 1);
  const cardEl = cards[0];
  const input = cardEl.findAll((n) => n.hasClass('confirm-input'))[0];
  const details = cardEl.findAll((n) => n.tagName === 'DETAILS')[0];
  const meta = cardEl.findAll((n) => n.hasClass('meta-row'))[0];
  assert.ok(input && details && meta);
  assert.equal(meta.textContent, 'Expires: 12:38 JST (10m left)  ·  Amount: 5000 JPY');

  input.focus();
  input.value = 'approve 123';
  input.dispatch('input');
  input.setSelectionRange(7, 7);
  details.open = true;
  details.dispatch('toggle');
  assert.equal(doc.activeElement, input);

  // Several polls with the same snapshot (only the remaining-time text changes).
  await poll([highRiskCard({ expiresDisplay: '12:38 JST (9m left)' })]);
  await poll([highRiskCard({ expiresDisplay: '12:38 JST (9m left)' })]);
  await poll([highRiskCard({ expiresDisplay: '12:38 JST (8m left)' })]);

  cards = cardEls(root);
  assert.equal(cards.length, 1);
  assert.equal(cards[0], cardEl, 'same card DOM node must be preserved across unchanged polls');
  const input2 = cards[0].findAll((n) => n.hasClass('confirm-input'))[0];
  assert.equal(input2, input, 'same .confirm-input element');
  assert.equal(doc.activeElement, input, 'focus must stay on .confirm-input');
  assert.equal(input2.value, 'approve 123', 'typed confirmation text must be kept');
  assert.equal(input2.selectionStart, 7, 'caret start kept');
  assert.equal(input2.selectionEnd, 7, 'caret end kept');
  assert.equal(cards[0].findAll((n) => n.tagName === 'DETAILS')[0].open, true, '<details> stays open');
  assert.equal(cards[0].findAll((n) => n.hasClass('meta-row'))[0].textContent, 'Expires: 12:38 JST (8m left)  ·  Amount: 5000 JPY', 'expiry text updated in place');
  assert.equal(doc.title, '(1) ORIMUSU Broker');

  // Unchanged list going empty and back: empty state shows, removed card state is forgotten.
  await poll([]);
  assert.equal(cardEls(root).length, 0);
  assert.equal(root.findAll((n) => n.hasClass('empty')).length, 1);
});

test('Web UI polling (I-3 / WYSIWYS): changed statement_sha256 re-renders the card and clears the stale confirmation draft', async () => {
  const { script, token } = await loadServedClientScript();
  const { doc, poll, root } = await bootClient(script, token, [highRiskCard()]);
  const oldEl = cardEls(root)[0];
  const oldInput = oldEl.findAll((n) => n.hasClass('confirm-input'))[0];
  oldInput.focus();
  oldInput.value = 'approve bbbbbbbbbb';
  oldInput.dispatch('input');
  const oldDetails = oldEl.findAll((n) => n.tagName === 'DETAILS')[0];
  oldDetails.open = true;
  oldDetails.dispatch('toggle');

  const changed = highRiskCard({
    statement_sha256: 'c'.repeat(64),
    summary: 'Refund 9000 JPY via stripe-test',
    expiresDisplay: '12:38 JST (9m left)',
    details: {
      source: '[mcp-broker] (guard-mcp)', pending_id: 'p_' + 'b'.repeat(32), op_kind: 'stripetest.refund',
      target: 'stripe-test:pi_1', statement_sha256: 'c'.repeat(64), full_shas: [], full_payload: 'statement-v2',
    },
  });
  await poll([changed]);
  const newEl = cardEls(root)[0];
  assert.notEqual(newEl, oldEl, 'changed snapshot must replace the card DOM');
  assert.equal(oldEl.parentNode, null, 'old card DOM detached');
  assert.equal(newEl.findAll((n) => n.hasClass('summary'))[0].textContent, 'Refund 9000 JPY via stripe-test');
  const kvText = newEl.findAll((n) => n.hasClass('kv'))[0].textContent;
  assert.ok(kvText.includes('c'.repeat(64)), 'details show the new statement hash');
  assert.ok(!kvText.includes('a'.repeat(64)), 'details no longer show the old statement hash');
  assert.equal(newEl.findAll((n) => n.tagName === 'PRE')[0].textContent, 'statement-v2');
  const newInput = newEl.findAll((n) => n.hasClass('confirm-input'))[0];
  assert.equal(newInput.value, '', 'confirmation typed for the old snapshot must not carry over');
  assert.equal(newEl.findAll((n) => n.className === 'primary')[0].disabled, true, 'high-risk approve stays disabled until the phrase is retyped');

  // The draft is cleared, not merely hidden: an unchanged poll of the new snapshot keeps the input empty.
  await poll([changed]);
  assert.equal(cardEls(root)[0], newEl);
  assert.equal(newEl.findAll((n) => n.hasClass('confirm-input'))[0].value, '');

  // A risk-control change with the same statement hash (e.g. recent rejection makes it high risk) also re-renders.
  const normal = highRiskCard({ pending_id: 'p_' + 'd'.repeat(32), highRisk: false, confirmToken: null, statement_sha256: 'e'.repeat(64) });
  await poll([changed, normal]);
  const normalEl = cardEls(root)[1];
  assert.equal(cardEls(root)[0], newEl, 'unchanged neighbour keeps its node when another card appears');
  await poll([changed, { ...normal, highRisk: true, recentRejection: true, confirmToken: 'approve ' + 'd'.repeat(10) }]);
  assert.notEqual(cardEls(root)[1], normalEl, 'risk-control change re-renders that card');
  assert.equal(cardEls(root)[1].findAll((n) => n.hasClass('confirm-input')).length, 1);
  assert.equal(cardEls(root)[0], newEl);
});

test('Web UI client uses zero innerHTML / outerHTML / insertAdjacentHTML / document.write', () => {
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write']) {
    assert.ok(!src.includes(bad), 'src/web-approve-server.mjs must not use ' + bad);
  }
  assert.ok(src.includes('renderedCards'), 'I-3 reconciliation present');
});


// --- Phase 3c tests: notifications, lazy AudioContext, --port, 2-level <details>, <N-digit> English ---

test('Phase 3c: Desktop notification uses summary-first title/body and onclick calls window.focus() + close()', async () => {
  const { script, token } = await loadServedClientScript();
  const notifications = [];
  let focusCalls = 0;

  class MockNotification {
    static permission = 'granted';
    static async requestPermission() { return 'granted'; }
    constructor(title, opts) {
      this.title = title;
      this.body = opts?.body;
      this.onclick = null;
      this.closed = false;
      notifications.push(this);
    }
    close() { this.closed = true; }
  }

  const { doc, poll } = await bootClient(script, token, [], {
    Notification: MockNotification,
    focus() { focusCalls++; },
  });

  // Enable Desktop Alerts via button click
  doc.getElementById('notifyBtn').dispatch('click');
  assert.equal(doc.getElementById('notifyBtn').textContent, 'Desktop Alerts: Enabled');

  const normalCard = highRiskCard({
    pending_id: 'p_' + '1'.repeat(32),
    highRisk: false,
    confirmToken: null,
    summary: 'Deploy to staging · 22222222 → 33333333',
  });
  const hrCard = highRiskCard({
    pending_id: 'p_' + '2'.repeat(32),
    highRisk: true,
    summary: 'Refund 5000 JPY via stripe-test',
  });

  await poll([normalCard, hrCard]);
  assert.equal(notifications.length, 2);

  assert.equal(notifications[0].title, 'ORIMUSU Broker');
  assert.equal(notifications[0].body, 'Deploy to staging · 22222222 → 33333333');
  assert.equal(typeof notifications[0].onclick, 'function');

  assert.equal(notifications[1].title, 'HIGH RISK · ORIMUSU Broker');
  assert.equal(notifications[1].body, 'Refund 5000 JPY via stripe-test');
  assert.equal(typeof notifications[1].onclick, 'function');

  notifications[0].onclick();
  assert.equal(focusCalls, 1);
  assert.equal(notifications[0].closed, true);

  notifications[1].onclick();
  assert.equal(focusCalls, 2);
  assert.equal(notifications[1].closed, true);
});

test('Phase 3c: AudioContext lazy unlock (0 instantiations on load / Sound Off / pre-gesture poll; unlocked only on user gesture + Sound On)', async () => {
  const { script, token } = await loadServedClientScript();
  let ctxCount = 0;
  let resumeCount = 0;
  let oscStarts = 0;

  class MockAudioContext {
    constructor() {
      ctxCount++;
      this.state = 'suspended';
      this.currentTime = 0;
      this.destination = {};
    }
    resume() { resumeCount++; this.state = 'running'; return Promise.resolve(); }
    createOscillator() {
      return {
        type: 'sine',
        frequency: { setValueAtTime() {} },
        connect() {},
        start() { oscStarts++; },
        stop() {},
      };
    }
    createGain() {
      return {
        gain: { setValueAtTime() {}, exponentialRampToValueAtTime() {} },
        connect() {},
      };
    }
  }

  // Session A: Sound Off path never creates AudioContext
  const c1 = highRiskCard({ pending_id: 'p_' + '3'.repeat(32), highRisk: false, confirmToken: null });
  const a = await bootClient(script, token, [c1], { AudioContext: MockAudioContext });
  assert.equal(ctxCount, 0, 'must NOT create AudioContext on initial load or pre-gesture poll');
  assert.equal(oscStarts, 0);

  // Turn Sound OFF (soundBtn click when soundEnabled=true -> toggles to false)
  const soundBtn = a.doc.getElementById('soundToggle');
  soundBtn.dispatch('click');
  assert.equal(soundBtn.textContent, 'Sound: Off');
  assert.equal(ctxCount, 0, 'turning Sound Off must NOT create AudioContext');

  // User gestures while Sound is Off must NOT create AudioContext
  a.doc.dispatch('click');
  a.doc.dispatch('keydown');
  await a.poll([c1, highRiskCard({ pending_id: 'p_' + '4'.repeat(32), highRisk: false, confirmToken: null })]);
  assert.equal(ctxCount, 0, 'gestures and polls while Sound is Off must NOT create AudioContext');
  assert.equal(oscStarts, 0);

  // Turning Sound ON unlocks AudioContext and plays 2-tone chime
  soundBtn.dispatch('click');
  assert.equal(soundBtn.textContent, 'Sound: On');
  assert.equal(ctxCount, 1, 'AudioContext instantiated once on Sound On gesture');
  assert.equal(resumeCount, 1);
  assert.equal(oscStarts, 2, '2-tone chime played on Sound On');

  // New card arrival now plays 2-tone chime using existing AudioContext
  await a.poll([
    c1,
    highRiskCard({ pending_id: 'p_' + '4'.repeat(32), highRisk: false, confirmToken: null }),
    highRiskCard({ pending_id: 'p_' + '5'.repeat(32), highRisk: true }),
  ]);
  assert.equal(ctxCount, 1, 'reuses existing AudioContext');
  assert.equal(oscStarts, 4, 'plays 2-tone chime for new card after unlock');

  // Session B: keydown gesture when Sound is On unlocks AudioContext for subsequent new cards
  ctxCount = 0; resumeCount = 0; oscStarts = 0;
  const b = await bootClient(script, token, [], { AudioContext: MockAudioContext });
  assert.equal(ctxCount, 0, '0 instantiations on load');
  b.doc.dispatch('keydown');
  assert.equal(ctxCount, 1, 'unlocked on keydown gesture while Sound is On');
  await b.poll([highRiskCard({ pending_id: 'p_' + '6'.repeat(32), highRisk: false, confirmToken: null })]);
  assert.equal(oscStarts, 2, 'chime plays for new card after keydown unlock');
});

test('Phase 3c: --port fixed local port launch, stop/restart on same port, Host/Origin strictness, and invalid port fail-closed', async () => {
  // Unit validation of parseWebPort
  assert.equal(parseWebPort(undefined), 0);
  assert.equal(parseWebPort(0), 0);
  assert.equal(parseWebPort('0'), 0);
  assert.equal(parseWebPort(43210), 43210);
  assert.equal(parseWebPort('43210'), 43210);
  assert.equal(parseWebPort('65535'), 65535);
  for (const bad of [-1, 65536, 70000, 1.5, NaN, Infinity, '-1', '70000', 'abc', '1.5', '', '08080', '8080 ', '+8080']) {
    assert.throws(() => parseWebPort(bad), (e) => e?.code === 'GUARD_PORT_INVALID', 'reject invalid port: ' + String(bad));
  }

  // CLI invalid port rejection (fail-closed)
  const dir = mkdtempSync(join(TMP_BASE, 'port-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  for (const badArgs of [
    ['approve', '--web', '--dir', dir, '--key', key, '--port', '-1'],
    ['approve', '--web', '--dir', dir, '--key', key, '--port', '70000'],
    ['approve', '--web', '--dir', dir, '--key', key, '--port', 'abc'],
    ['approve', '--web', '--dir', dir, '--key', key, '--port', '1.5'],
    ['approve', '--web', '--dir', dir, '--key', key, '--port'],
    ['approve', '--dir', dir, '--key', key, '--port', '43210'],
  ]) {
    const r = spawnSync(process.execPath, [join(ROOT, 'bin', 'guard.mjs'), ...badArgs], { encoding: 'utf8' });
    assert.notEqual(r.status, 0, 'CLI must reject: ' + badArgs.join(' '));
  }

  // Reserve a free loopback port, then close and bind Web UI to that fixed port twice (restart test)
  const probe = createServer();
  const fixedPort = await new Promise((res, rej) => {
    probe.once('error', rej);
    probe.listen(0, '127.0.0.1', () => {
      const p = probe.address().port;
      probe.close(() => res(p));
    });
  });

  const web1 = await startWebApproveServer({ key, gateDir: dir, port: fixedPort });
  try {
    assert.equal(web1.port, fixedPort);
    assert.ok(web1.url.startsWith('http://127.0.0.1:' + fixedPort + '/#token='));

    // Strict Host & Origin checks on fixed port
    const okCards = await rawHttpRequest({
      port: fixedPort, method: 'GET', path: '/api/cards',
      headers: { Host: '127.0.0.1:' + fixedPort, Authorization: 'Bearer ' + web1.token },
    });
    assert.equal(okCards.status, 200);

    const badHost = await rawHttpRequest({
      port: fixedPort, method: 'GET', path: '/api/cards',
      headers: { Host: 'evil.local:' + fixedPort, Authorization: 'Bearer ' + web1.token },
    });
    assert.equal(badHost.status, 403);
    assert.equal(JSON.parse(badHost.text).code, 'FORBIDDEN_HOST');

    const badOrigin = await rawHttpRequest({
      port: fixedPort, method: 'POST', path: '/api/reject',
      headers: {
        Host: '127.0.0.1:' + fixedPort,
        Origin: 'http://127.0.0.1:' + (fixedPort === 65535 ? 65534 : fixedPort + 1),
        Authorization: 'Bearer ' + web1.token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ source: 'mcp-gate', pending_id: 'a'.repeat(32) }),
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(JSON.parse(badOrigin.text).code, 'FORBIDDEN_ORIGIN');
  } finally {
    await web1.close();
  }

  // Restart on the exact same fixed port -> fresh 256-bit token, old token rejected
  const web2 = await startWebApproveServer({ key, gateDir: dir, port: fixedPort });
  try {
    assert.equal(web2.port, fixedPort);
    assert.notEqual(web2.token, web1.token, 'restart must mint a fresh session token');

    const staleTok = await rawHttpRequest({
      port: fixedPort, method: 'GET', path: '/api/cards',
      headers: { Host: '127.0.0.1:' + fixedPort, Authorization: 'Bearer ' + web1.token },
    });
    assert.equal(staleTok.status, 401);

    const freshTok = await rawHttpRequest({
      port: fixedPort, method: 'GET', path: '/api/cards',
      headers: { Host: '127.0.0.1:' + fixedPort, Authorization: 'Bearer ' + web2.token },
    });
    assert.equal(freshTok.status, 200);
  } finally {
    await web2.close();
  }
});

test('Phase 3c: 2-level nested <details>, human-readable non-wrapping labels, formatted raw statement, polling preservation, and <N-digit> English', async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'det-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  const web = await startWebApproveServer({ key, gateDir: dir });
  let html;
  try {
    const res = await rawHttpRequest({ port: web.port, method: 'GET', path: '/', headers: { Host: '127.0.0.1:' + web.port } });
    assert.equal(res.status, 200);
    html = res.text;
  } finally {
    await web.close();
  }
  // CSS enforces non-wrapping left label column
  assert.ok(html.includes('.kv-label') && html.includes('white-space: nowrap'));
  assert.ok(html.includes('minmax(150px, max-content)'));

  const m = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(m);
  const rawPayload = 'IMMUNE-APPROVAL-v1\n{"op":"deploy.staging_release","artifact_sha":"' + '2'.repeat(40) + '","number_origins":[{"shown":"<40-digit>","origins":["OWN"]}]}';
  const cardV1 = highRiskCard({
    op_kind: 'deploy.staging_release',
    target: 'staging',
    summary: 'Deploy to staging · 22222222 → 33333333',
    expiresDisplay: '12:38 JST (10m left)',
    details: {
      source: '[mcp-broker] (guard-mcp)',
      pending_id: 'p_' + 'b'.repeat(32),
      op_kind: 'deploy.staging_release',
      target: 'staging',
      statement_sha256: 'a'.repeat(64),
      full_shas: [
        { label: 'artifact_sha', value: '2'.repeat(40) },
        { label: 'current_sha', value: '3'.repeat(40) },
      ],
      full_payload: rawPayload,
    },
  });

  const { doc, poll, root } = await bootClient(m[1], web.token, [cardV1]);
  const cardEl = cardEls(root)[0];
  const level1 = cardEl.findAll((n) => n.tagName === 'DETAILS' && n.hasClass('card-details'))[0];
  assert.ok(level1, 'Level-1 <details class="card-details"> exists');
  const level2 = level1.findAll((n) => n.tagName === 'DETAILS' && n.hasClass('raw-details'))[0];
  assert.ok(level2, 'Level-2 <details class="raw-details"> is nested inside Level-1 <details>');

  // Human-readable labels (never "SHA (artifact_sha)")
  const labels = level1.findAll((n) => n.hasClass('kv-label')).map((n) => n.textContent);
  assert.ok(labels.includes('Artifact SHA'), 'human-readable Artifact SHA label');
  assert.ok(labels.includes('Current SHA'), 'human-readable Current SHA label');
  assert.ok(labels.includes('Target'));
  assert.ok(labels.includes('Expires'));
  assert.ok(labels.includes('Source'));
  assert.ok(labels.includes('Pending ID'));
  assert.ok(labels.includes('Statement hash'));
  assert.ok(!labels.some((l) => l.includes('artifact_sha')), 'must not show raw snake_case SHA (artifact_sha)');

  // Level-2 summary & pretty-formatted IMMUNE-APPROVAL-v1
  const l2Sum = level2.findAll((n) => n.tagName === 'SUMMARY')[0];
  assert.equal(l2Sum.textContent, 'Technical / Raw signed statement');
  const preText = level2.findAll((n) => n.tagName === 'PRE')[0].textContent;
  assert.ok(preText.startsWith('IMMUNE-APPROVAL-v1\n{\n  "op": "deploy.staging_release"'), 'raw statement pretty-formatted');
  assert.ok(preText.includes('<40-digit>'), 'English <40-digit> placeholder present');
  assert.ok(!preText.includes('\u6570\u5b57'), 'no Japanese digit placeholder');

  // Open BOTH Level-1 and Level-2 <details> + focus input, then poll with updated expiry
  level1.open = true; level1.dispatch('toggle');
  level2.open = true; level2.dispatch('toggle');
  const input = cardEl.findAll((n) => n.hasClass('confirm-input'))[0];
  input.focus();
  input.value = 'approve bbb';
  input.dispatch('input');
  input.setSelectionRange(11, 11);

  await poll([{ ...cardV1, expiresDisplay: '12:38 JST (9m left)' }]);
  assert.equal(cardEls(root)[0], cardEl, 'unchanged card DOM preserved');
  assert.equal(level1.open, true, 'Level-1 <details> stays open across poll');
  assert.equal(level2.open, true, 'Level-2 nested <details> stays open across poll');
  assert.equal(doc.activeElement, input, 'focus stays on .confirm-input');
  assert.equal(input.value, 'approve bbb');
  // Expires inside Level-1 <details> also updates in place
  const kvValues = level1.findAll((n) => n.hasClass('kv-value')).map((n) => n.textContent);
  assert.ok(kvValues.includes('12:38 JST (9m left)'), 'Expires inside Level-1 details updated in place');

  // Source code verification: 0 Japanese digit/char/lines placeholders in src/guard.mjs and src/declass-screen.mjs
  const guardSrc = readFileSync(join(ROOT, 'src', 'guard.mjs'), 'utf8');
  const declassSrc = readFileSync(join(ROOT, 'src', 'declass-screen.mjs'), 'utf8');
  assert.ok(!guardSrc.includes('\u2039\u6570\u5b57') && !declassSrc.includes('\u2039\u6570\u5b57'), 'no Japanese digit placeholders remain');
  assert.ok(guardSrc.includes('-digit>'), 'guard.mjs uses <N-digit>');
  assert.ok(declassSrc.includes('-digit>') && declassSrc.includes('-char>') && declassSrc.includes('more lines>'), 'declass-screen.mjs uses English placeholders');
});


test('Phase 3c steering: fixed light theme, zero window.open, and bottom 1-line Recent Decisions (newest-first, zero secrets, preserves card focus)', async () => {
  // Static check on server source
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  assert.ok(!src.includes('prefers-color-scheme: dark'), 'dark media query removed');
  assert.ok(src.includes('color-scheme: light;'), 'fixed light color-scheme present');
  assert.ok(!src.includes('window.open'), 'single-tab locked: zero window.open');

  // Client DOM check for Recent Decisions + focus preservation across polls
  const { script, token } = await loadServedClientScript();
  const c1 = highRiskCard();
  const { doc, poll, root } = await bootClient(script, token, [c1]);
  const recentSection = doc.getElementById('recentSection');
  const recentList = doc.getElementById('recentList');
  assert.equal(recentSection.hidden, true, 'Recent Decisions hidden when empty');

  const input = cardEls(root)[0].findAll((n) => n.hasClass('confirm-input'))[0];
  input.focus();
  input.value = 'approve bbb';
  input.dispatch('input');

  await poll([c1], [
    { id: 2, time: '14:32', decision: 'Approved', summary: 'Deploy to staging · 22222222 → 33333333' },
    { id: 1, time: '14:28', decision: 'Rejected', summary: 'Refund 5000 JPY via stripe-test' },
  ]);

  assert.equal(recentSection.hidden, false, 'Recent Decisions visible once decisions exist');
  const items = recentList.childNodes;
  assert.equal(items.length, 2);
  assert.ok(items[0].textContent.includes('14:32') && items[0].textContent.includes('Approved') && items[0].textContent.includes('Deploy to staging'), 'newest entry on top');
  assert.ok(items[1].textContent.includes('14:28') && items[1].textContent.includes('Rejected') && items[1].textContent.includes('Refund 5000 JPY'), 'older entry below');
  assert.equal(doc.activeElement, input, 'updating Recent Decisions does not steal .confirm-input focus');
  assert.equal(input.value, 'approve bbb');

  // Live server check: approve & reject on [mcp-gate] populate recent_decisions newest-first with zero secrets/tokens/raw params
  const dir = mkdtempSync(join(TMP_BASE, 'recent-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  const gateDir = join(dir, 'ws');
  const gateP = join(gateDir, 'mcp-gate');
  mkdirSync(join(gateP, 'cards'), { recursive: true, mode: 0o700 });
  mkdirSync(join(gateP, 'denied'), { recursive: true, mode: 0o700 });
  mkdirSync(join(gateP, 'spent'), { recursive: true, mode: 0o700 });
  writeFileSync(join(gateP, 'gate.json'), JSON.stringify({
    v: 1, owner_key: key, allowed_signers: join(dir, 'allowed_signers'),
    servers: { demo: { command: process.execPath, args: [], classes: {} } },
  }), { mode: 0o600 });
  // Create two pending gate cards via real gate format
  const cid1 = '1'.repeat(32);
  const cid2 = '2'.repeat(32);
  const exp = new Date(Date.now() + 600_000).toISOString();
  const cardObj1 = {
    v: 1, kind: 'call', card_id: cid1, server: 'demo', tool: 'deploy_preview',
    args_sha256: 'a'.repeat(64), tool_def_sha256: 'b'.repeat(64),
    preview: JSON.stringify({ env: 'staging', secret_api_key: 'TOP_SECRET_SHOULD_NOT_LEAK_1' }),
    expires_at: exp,
  };
  const cardObj2 = {
    v: 1, kind: 'call', card_id: cid2, server: 'demo', tool: 'sync_docs',
    args_sha256: 'c'.repeat(64), tool_def_sha256: 'd'.repeat(64),
    preview: JSON.stringify({ path: 'README.md', secret_token: 'TOP_SECRET_SHOULD_NOT_LEAK_2' }),
    expires_at: exp,
  };
  writeFileSync(join(gateP, 'cards', cid1 + '.json'), JSON.stringify(cardObj1), { mode: 0o600 });
  writeFileSync(join(gateP, 'cards', cid2 + '.json'), JSON.stringify(cardObj2), { mode: 0o600 });

  const web = await startWebApproveServer({ key, gateDir });
  try {
    const h = { Host: '127.0.0.1:' + web.port, Origin: 'http://127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' };
    // Reject card 1 first
    const r1 = await rawHttpRequest({
      port: web.port, method: 'POST', path: '/api/reject', headers: h,
      body: JSON.stringify({ source: 'mcp-gate', pending_id: cid1 }),
    });
    assert.equal(r1.status, 200);
    // Check recent_decisions
    const list1 = await rawHttpRequest({
      port: web.port, method: 'GET', path: '/api/cards',
      headers: { Host: '127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token },
    });
    const j1 = JSON.parse(list1.text);
    assert.equal(j1.recent_decisions.length, 1);
    assert.equal(j1.recent_decisions[0].decision, 'Rejected');
    assert.match(j1.recent_decisions[0].time, /^\d{2}:\d{2}$/);
    assert.ok(j1.recent_decisions[0].summary.includes('demo/deploy_preview'));
    assert.ok(!JSON.stringify(j1.recent_decisions).includes('TOP_SECRET_SHOULD_NOT_LEAK'));
    assert.ok(!JSON.stringify(j1.recent_decisions).includes(web.token));
  } finally {
    await web.close();
  }
});

// ---------------------------------------------------------------------------
// Phase 3d: same-tab reconnect on fixed-port restart (hashchange), high-risk confirmation placeholder
// fully visible, and Recent Decisions persisted across restarts (owner-only 0600 file, fail-safe).
// ---------------------------------------------------------------------------
import { symlinkSync } from 'node:fs';

test('Phase 3d: hashchange with a new #token= adopts the token, strips the hash, clears Disconnected, and polls immediately', async () => {
  const { script } = await loadServedClientScript();
  const oldToken = 'a1'.repeat(32);
  const newToken = 'b2'.repeat(32);
  const doc = createMockDocument();
  const winListeners = {};
  const replaceCalls = [];
  const authSeen = [];
  const state = { intervals: [] };
  const location = { hash: '#token=' + oldToken, pathname: '/' };
  const win = {
    location,
    history: { replaceState(_s, _t, url) { replaceCalls.push(url); location.hash = ''; } },
    addEventListener(type, fn) { (winListeners[type] ||= []).push(fn); },
    setInterval(fn, ms) { state.intervals.push({ fn, ms }); return state.intervals.length; },
    fetch: async (_path, opts) => {
      const auth = opts && opts.headers ? opts.headers.Authorization : '';
      authSeen.push(auth);
      if (auth === 'Bearer ' + newToken) return { ok: true, status: 200, json: async () => ({ ok: true, cards: [], recent_decisions: [] }) };
      return { ok: false, status: 401, json: async () => ({ ok: false, code: 'UNAUTHORIZED' }) };
    },
  };
  const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
  vm.runInContext(script, vm.createContext({ window: win, document: doc, console, Set, Map, Promise, JSON, Object, Array, String, Error }), { filename: 'web-approve-client.js' });
  await settle();
  const conn = doc.getElementById('connStatus');
  const banner = doc.getElementById('globalBanner');
  assert.equal(conn.textContent, 'Disconnected', 'old token after restart is refused (401)');
  assert.ok(banner.textContent.includes('HTTP 401'), 'disconnected banner shows HTTP 401: ' + banner.textContent);
  assert.equal(location.hash, '', 'initial #token= stripped');
  assert.ok(Array.isArray(winListeners.hashchange) && winListeners.hashchange.length === 1, 'hashchange listener registered');

  // Paste the new launch URL into the same tab: only the fragment changes -> hashchange, no reload.
  location.hash = '#token=' + newToken;
  const before = authSeen.length;
  for (const fn of winListeners.hashchange) fn({ type: 'hashchange' });
  await settle();
  assert.equal(authSeen.length, before + 1, 'pollCards() fired immediately on hashchange');
  assert.equal(authSeen[authSeen.length - 1], 'Bearer ' + newToken, 'poll used the NEW token');
  assert.equal(location.hash, '', 'new hash stripped from URL');
  assert.equal(replaceCalls[replaceCalls.length - 1], '/', 'history.replaceState cleared the hash');
  assert.equal(conn.textContent, 'Connected');
  assert.equal(banner.hidden, true, 'disconnected banner cleared');
  assert.equal(banner.textContent, '');

  // Next interval poll keeps using the new token.
  for (const it of state.intervals) it.fn();
  await settle();
  assert.equal(authSeen[authSeen.length - 1], 'Bearer ' + newToken);

  // A hashchange without a token (e.g. '#foo') must not change anything.
  location.hash = '#foo';
  const n = authSeen.length;
  for (const fn of winListeners.hashchange) fn({ type: 'hashchange' });
  await settle();
  assert.equal(authSeen.length, n, 'hashchange without token does not poll');
  assert.equal(location.hash, '#foo', 'unrelated hash untouched');
});

test('Phase 3d: high-risk .confirm-input placeholder is concise (Type: approve ...) and the input is widened', async () => {
  const { script, token } = await loadServedClientScript();
  const c1 = highRiskCard();
  const { root } = await bootClient(script, token, [c1]);
  const input = cardEls(root)[0].findAll((n) => n.hasClass('confirm-input'))[0];
  assert.equal(input.placeholder, 'Type: ' + c1.confirmToken);
  assert.ok(input.placeholder.startsWith('Type: approve '), input.placeholder);
  assert.ok(!input.placeholder.includes('to confirm') && !input.placeholder.includes('"'), 'no clipping suffix');
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  const css = /\.confirm-input \{([\s\S]*?)\}/.exec(src);
  assert.ok(css, '.confirm-input CSS rule present');
  assert.ok(/min-width:\s*28ch/.test(css[1]), 'widened min-width: ' + css[1]);
  assert.ok(/max-width:\s*100%/.test(css[1]), 'responsive max-width');
  assert.ok(!/Type "' \+ card\.confirmToken/.test(src), 'old placeholder removed');
});

test('Phase 3d: Recent Decisions persist across server restarts (0600, newest-first, no secrets), corrupt JSON / symlink fail safe', { timeout: 120000 }, async () => {
  const base = mkdtempSync(join(TMP_BASE, 'persist-')); chmodSync(base, 0o700);
  const ws = join(base, 'ws');
  const fsRoot = join(base, 'fs');
  const fsState = join(base, 'fs-state');
  const cfgPath = join(base, 'client.json');
  mkdirSync(fsRoot, { recursive: true, mode: 0o700 });
  mkdirSync(fsState, { recursive: true, mode: 0o700 });
  const key = setupSshKey(base);
  writeFileSync(cfgPath, JSON.stringify({
    mcpServers: { fs: { command: process.execPath, args: [FS_UPSTREAM, '--root', fsRoot, '--state', fsState] } },
  }, null, 2) + '\n');
  const wrapR = runNode(GUARD_CLI, ['mcp', 'wrap-config', '--config', cfgPath, '--dir', ws, '--owner-key', key]);
  assert.equal(wrapR.rc, 0, wrapR.err + wrapR.out);
  const gateFile = join(ws, 'mcp-gate', 'gate.json');
  const gateCfg = JSON.parse(readFileSync(gateFile, 'utf8'));
  gateCfg.classes = { 'fs/fs_read': 'ALLOW', 'fs/fs_write': 'APPROVE', '*': 'DENY' };
  writeFileSync(gateFile, JSON.stringify(gateCfg, null, 2) + '\n', { mode: 0o600 });
  const pinR = runNode(GUARD_CLI, ['pin', 'mcp', '--dir', ws, '--json']);
  assert.equal(pinR.rc, 0, pinR.err + pinR.out);

  const fsGate = startMcpStdio(process.execPath, [GUARD_CLI, 'mcp', 'serve', '--dir', ws, '--server', 'fs']);
  const codeOf = (m) => m.result?.isError ? m.result._meta?.['io.immune-guard/gate']?.code : null;
  const cardIdOf = (m) => m.result?._meta?.['io.immune-guard/gate']?.card_id ?? null;
  const recentFile = join(ws, '.guard-web-recent-decisions.json');
  const getCards = (web) => rawHttpRequest({
    port: web.port, method: 'GET', path: '/api/cards',
    headers: { Host: '127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token },
  });
  const viewOf = async (web, id) => (await getCards(web)).json.cards.find((c) => c.pending_id === id);
  const post = (web, path, body) => rawHttpRequest({
    port: web.port, method: 'POST', path,
    headers: { Host: '127.0.0.1:' + web.port, Origin: 'http://127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
    body,
  });

  try {
    await fsGate.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } });

    // Server instance 1: approve one card, reject another.
    const web1 = await startWebApproveServer({ key, dir: ws, gateDir: ws });
    let firstToken;
    try {
      firstToken = web1.token;
      assert.deepEqual((await getCards(web1)).json.recent_decisions, [], 'fresh workspace has empty history');
      const a = await fsGate.req(2, 'tools/call', { name: 'fs_write', arguments: { path: 'p3d-a.txt', content: 'PERSIST_SECRET_PARAM_A' } });
      assert.equal(codeOf(a), 'MCP_APPROVAL_REQUIRED');
      const idA = cardIdOf(a);
      const vA = await viewOf(web1, idA);
      assert.ok(vA);
      const ra = await post(web1, '/api/approve', { source: 'mcp-gate', pending_id: idA, expected_statement_sha256: vA.statement_sha256 });
      assert.equal(ra.status, 200, ra.text);

      const b = await fsGate.req(3, 'tools/call', { name: 'fs_write', arguments: { path: 'p3d-b.txt', content: 'PERSIST_SECRET_PARAM_B' } });
      assert.equal(codeOf(b), 'MCP_APPROVAL_REQUIRED');
      const idB = cardIdOf(b);
      const rb = await post(web1, '/api/reject', { source: 'mcp-gate', pending_id: idB });
      assert.equal(rb.status, 200, rb.text);

      const l1 = (await getCards(web1)).json.recent_decisions;
      assert.equal(l1.length, 2);
      assert.equal(l1[0].decision, 'Rejected');
      assert.equal(l1[1].decision, 'Approved');
    } finally {
      await web1.close();
    }

    // Persistence file: regular file, 0600, only non-secret fields, no tmp leftovers.
    assert.ok(existsSync(recentFile), 'recent decisions file written in workspace');
    const st = lstatSync(recentFile);
    assert.ok(st.isFile() && !st.isSymbolicLink());
    assert.equal(st.mode & 0o777, 0o600, 'file mode 0600');
    const rawFile = readFileSync(recentFile, 'utf8');
    const parsed = JSON.parse(rawFile);
    assert.equal(parsed.v, 1);
    assert.equal(parsed.decisions.length, 2);
    for (const e of parsed.decisions) {
      assert.deepEqual(Object.keys(e).sort(), ['decision', 'summary', 'time', 'ts'], 'only non-secret fields stored');
      assert.match(e.ts, /^\d{4}-\d{2}-\d{2}T/);
      assert.match(e.time, /^\d{2}:\d{2}$/);
    }
    assert.equal(parsed.decisions[0].decision, 'Rejected');
    assert.equal(parsed.decisions[1].decision, 'Approved');
    assert.ok(!rawFile.includes(firstToken), 'no session token in file');
    assert.ok(!rawFile.includes('PERSIST_SECRET_PARAM'), 'no raw params in file');
    // Note: the deterministic 1-line summary itself names the gate target path (same text shown in the UI).
    assert.deepEqual(readdirSync(ws).filter((n) => n.startsWith('.guard-web-recent-decisions.json.tmp.')), [], 'no temp files left');

    // Server instance 2 on the same workspace: history restored newest-first.
    const web2 = await startWebApproveServer({ key, dir: ws, gateDir: ws });
    try {
      assert.notEqual(web2.token, firstToken, 'new per-launch token');
      const l2 = (await getCards(web2)).json.recent_decisions;
      assert.equal(l2.length, 2, 'history restored after restart');
      assert.equal(l2[0].decision, 'Rejected');
      assert.equal(l2[1].decision, 'Approved');
      assert.equal(l2[0].summary, parsed.decisions[0].summary);
      assert.ok(!JSON.stringify(l2).includes(web2.token) && !JSON.stringify(l2).includes(firstToken));
      // Old token still refused after restart (401 boundary intact).
      const oldTok = await rawHttpRequest({
        port: web2.port, method: 'GET', path: '/api/cards',
        headers: { Host: '127.0.0.1:' + web2.port, Authorization: 'Bearer ' + firstToken },
      });
      assert.equal(oldTok.status, 401);

      // A new decision on instance 2 is appended on top and persisted.
      const c = await fsGate.req(4, 'tools/call', { name: 'fs_write', arguments: { path: 'p3d-c.txt', content: 'c' } });
      assert.equal(codeOf(c), 'MCP_APPROVAL_REQUIRED');
      const rc = await post(web2, '/api/reject', { source: 'mcp-gate', pending_id: cardIdOf(c) });
      assert.equal(rc.status, 200, rc.text);
    } finally {
      await web2.close();
    }
    assert.equal(JSON.parse(readFileSync(recentFile, 'utf8')).decisions.length, 3);
    assert.equal(lstatSync(recentFile).mode & 0o777, 0o600);

    // Corrupt JSON: server starts, history empty, no crash; next decision rewrites a valid file.
    writeFileSync(recentFile, '{ this is not json', { mode: 0o600 });
    const web3 = await startWebApproveServer({ key, dir: ws, gateDir: ws });
    try {
      const l3 = await getCards(web3);
      assert.equal(l3.status, 200);
      assert.deepEqual(l3.json.recent_decisions, [], 'corrupt file -> empty history');
    } finally {
      await web3.close();
    }

    // Unexpected shape: ignored safely.
    writeFileSync(recentFile, JSON.stringify({ v: 99, decisions: 'nope' }), { mode: 0o600 });
    const web4 = await startWebApproveServer({ key, dir: ws, gateDir: ws });
    try {
      assert.deepEqual((await getCards(web4)).json.recent_decisions, []);
    } finally {
      await web4.close();
    }

    // Symlink: never followed on read; never replaced/written through on write.
    const outside = join(base, 'outside.json');
    const outsideBody = JSON.stringify({ v: 1, decisions: [{ ts: null, time: '01:02', decision: 'Approved', summary: 'PLANTED_VIA_SYMLINK' }] }) + '\n';
    writeFileSync(outside, outsideBody, { mode: 0o600 });
    rmSync(recentFile, { force: true });
    symlinkSync(outside, recentFile);
    const web5 = await startWebApproveServer({ key, dir: ws, gateDir: ws });
    try {
      const l5 = await getCards(web5);
      assert.equal(l5.status, 200);
      assert.deepEqual(l5.json.recent_decisions, [], 'symlinked history file is not read');
      const d = await fsGate.req(5, 'tools/call', { name: 'fs_write', arguments: { path: 'p3d-d.txt', content: 'd' } });
      assert.equal(codeOf(d), 'MCP_APPROVAL_REQUIRED');
      const rd = await post(web5, '/api/reject', { source: 'mcp-gate', pending_id: cardIdOf(d) });
      assert.equal(rd.status, 200, rd.text);
      const l5b = (await getCards(web5)).json.recent_decisions;
      assert.equal(l5b.length, 1, 'in-memory history still works');
    } finally {
      await web5.close();
    }
    assert.ok(lstatSync(recentFile).isSymbolicLink(), 'symlink left as is');
    assert.equal(readFileSync(outside, 'utf8'), outsideBody, 'symlink target untouched');
    rmSync(recentFile, { force: true });
  } finally {
    await fsGate.stop();
  }
});

// ---------------------------------------------------------------------------
// Phase 3e: OS native notifications, sessionStorage reload resilience + --open,
// --web 1-line terminal lifecycle log, and readable timezone abbreviations.
// ---------------------------------------------------------------------------
async function setupGateWorkspace(prefix) {
  const base = mkdtempSync(join(TMP_BASE, prefix + '-')); chmodSync(base, 0o700);
  const ws = join(base, 'ws');
  const fsRoot = join(base, 'fs');
  const fsState = join(base, 'fs-state');
  const cfgPath = join(base, 'client.json');
  mkdirSync(fsRoot, { recursive: true, mode: 0o700 });
  mkdirSync(fsState, { recursive: true, mode: 0o700 });
  const key = setupSshKey(base);
  writeFileSync(cfgPath, JSON.stringify({
    mcpServers: { fs: { command: process.execPath, args: [FS_UPSTREAM, '--root', fsRoot, '--state', fsState] } },
  }, null, 2) + '\n');
  const wrapR = runNode(GUARD_CLI, ['mcp', 'wrap-config', '--config', cfgPath, '--dir', ws, '--owner-key', key]);
  assert.equal(wrapR.rc, 0, wrapR.err + wrapR.out);
  const gateFile = join(ws, 'mcp-gate', 'gate.json');
  const gateCfg = JSON.parse(readFileSync(gateFile, 'utf8'));
  gateCfg.classes = { 'fs/fs_read': 'ALLOW', 'fs/fs_write': 'APPROVE', '*': 'DENY' };
  writeFileSync(gateFile, JSON.stringify(gateCfg, null, 2) + '\n', { mode: 0o600 });
  const pinR = runNode(GUARD_CLI, ['pin', 'mcp', '--dir', ws, '--json']);
  assert.equal(pinR.rc, 0, pinR.err + pinR.out);
  const fsGate = startMcpStdio(process.execPath, [GUARD_CLI, 'mcp', 'serve', '--dir', ws, '--server', 'fs']);
  await fsGate.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  const codeOf = (m) => m.result?.isError ? m.result._meta?.['io.immune-guard/gate']?.code : null;
  const cardIdOf = (m) => m.result?._meta?.['io.immune-guard/gate']?.card_id ?? null;
  const getCards = (web) => rawHttpRequest({
    port: web.port, method: 'GET', path: '/api/cards',
    headers: { Host: '127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token },
  });
  const post = (web, path, body) => rawHttpRequest({
    port: web.port, method: 'POST', path,
    headers: { Host: '127.0.0.1:' + web.port, Origin: 'http://127.0.0.1:' + web.port, Authorization: 'Bearer ' + web.token, 'Content-Type': 'application/json' },
    body,
  });
  return { base, ws, key, fsGate, codeOf, cardIdOf, getCards, post };
}

test('Phase 3e: OS native notification command builder, sanitization, disable switches, and error fallback', () => {
  // Control chars stripped, whitespace collapsed, length capped
  const dirty = 'Deploy\r\nto\tstaging\x00\x1b[31m   ' + 'x'.repeat(200);
  const clean = sanitizeNotificationText(dirty, 40);
  assert.ok(!/[\x00-\x1f\x7f]/.test(clean), 'no control characters');
  assert.ok(clean.length <= 40, 'length capped');
  assert.ok(clean.endsWith('...'));

  // macOS: strictly osascript with "on run argv" (zero interpolation of injection payloads)
  const injection = '" & do shell script "whoami" & "$(id)" `uname`\nline2';
  const macCmd = buildNativeNotifyCommand('darwin', 'HIGH RISK · ORIMUSU Broker', injection);
  assert.equal(macCmd.file, 'osascript');
  const scriptLines = macCmd.args.slice(0, macCmd.args.indexOf('--')).join(' ');
  assert.ok(scriptLines.includes('on run argv'), 'uses on run argv');
  assert.ok(!scriptLines.includes('whoami') && !scriptLines.includes('uname'), 'payload never interpolated into AppleScript source');
  assert.equal(macCmd.args[macCmd.args.indexOf('--') + 1], sanitizeNotificationText(injection, 140));
  assert.equal(macCmd.args[macCmd.args.indexOf('--') + 2], 'HIGH RISK · ORIMUSU Broker');

  // Linux: notify-send -- <title> <body>
  const linCmd = buildNativeNotifyCommand('linux', 'ORIMUSU Broker', 'Deploy to staging');
  assert.deepEqual(linCmd, { file: 'notify-send', args: ['--', 'ORIMUSU Broker', 'Deploy to staging'] });

  // Unsupported platform -> null
  assert.equal(buildNativeNotifyCommand('win32', 'ORIMUSU Broker', 'body'), null);

  // Disable switches
  assert.equal(isNativeNotifyDisabled({}), false);
  assert.equal(isNativeNotifyDisabled({ GUARD_NO_NATIVE_NOTIFY: '1' }), true);
  assert.equal(isNativeNotifyDisabled({ GUARD_NO_NATIVE_NOTIFY: 'true' }), true);
  assert.equal(isNativeNotifyDisabled({ GUARD_NO_NATIVE_NOTIFY: 'YES' }), true);
  assert.equal(isNativeNotifyDisabled({ GUARD_NO_NATIVE_NOTIFY: '0' }), false);

  const calls = [];
  const recExec = (file, args, opts, cb) => { calls.push({ file, args, opts }); if (cb) cb(null); };

  // Suppressed by disabled flag or env
  assert.equal(sendNativeNotification({ title: 'ORIMUSU Broker', body: 'a', platform: 'darwin', disabled: true, env: {}, execFileFn: recExec }).sent, false);
  assert.equal(sendNativeNotification({ title: 'ORIMUSU Broker', body: 'a', platform: 'linux', disabled: false, env: { GUARD_NO_NATIVE_NOTIFY: '1' }, execFileFn: recExec }).sent, false);
  assert.equal(calls.length, 0);

  // Fires when enabled
  const okRes = sendNativeNotification({ title: 'ORIMUSU Broker', body: 'ok', platform: 'linux', disabled: false, env: {}, execFileFn: recExec });
  assert.equal(okRes.sent, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].file, 'notify-send');

  // Synchronous throw (e.g. ENOENT) never crashes
  const throwExec = () => { const e = new Error('ENOENT'); e.code = 'ENOENT'; throw e; };
  const errRes = sendNativeNotification({ title: 'ORIMUSU Broker', body: 'ok', platform: 'linux', disabled: false, env: {}, execFileFn: throwExec });
  assert.equal(errRes.sent, false);
  assert.equal(errRes.reason, 'exec_error');
});

test('Phase 3e: server-side native notification deduplication and CLI fail-closed for --no-native-notify and --open', async () => {
  // CLI fail-closed without --web
  const rNoNotify = spawnSync(process.execPath, [GUARD_CLI, 'approve', '--no-native-notify'], { encoding: 'utf8' });
  assert.notEqual(rNoNotify.status, 0, '--no-native-notify without --web must fail closed');
  assert.match(rNoNotify.stderr, /--no-native-notify can only be used with --web/);

  const rOpen = spawnSync(process.execPath, [GUARD_CLI, 'approve', '--open'], { encoding: 'utf8' });
  assert.notEqual(rOpen.status, 0, '--open without --web must fail closed');
  assert.match(rOpen.stderr, /--open can only be used with --web/);

  // Deduplication on live [mcp-gate] pending card
  const { ws, key, fsGate, codeOf } = await setupGateWorkspace('p3e-notify');
  try {
    const calls = [];
    const recExec = (file, args, _opts, cb) => { calls.push({ file, args }); if (cb) cb(null); };
    const web = await startWebApproveServer({
      key, dir: ws, gateDir: ws,
      platform: 'linux',
      noNativeNotify: false,
      env: {},
      pollIntervalMs: 0,
      execFileFn: recExec,
    });
    try {
      const a = await fsGate.req(2, 'tools/call', { name: 'fs_write', arguments: { path: 'p3e-n.txt', content: 'SECRET_PAYLOAD_999' } });
      assert.equal(codeOf(a), 'MCP_APPROVAL_REQUIRED');

      await web.pollNow();
      await web.pollNow();
      await web.pollNow();
      assert.equal(calls.length, 1, 'same pending_id triggers native notification at most once');
      assert.equal(calls[0].file, 'notify-send');
      assert.ok(!JSON.stringify(calls[0].args).includes(web.token), 'notification never contains session token');
      assert.ok(!JSON.stringify(calls[0].args).includes('SECRET_PAYLOAD_999'), 'notification never contains raw params');
    } finally {
      await web.close();
    }

    // With noNativeNotify: true, 0 calls
    const mutedCalls = [];
    const webMuted = await startWebApproveServer({
      key, dir: ws, gateDir: ws,
      platform: 'linux',
      noNativeNotify: true,
      env: {},
      pollIntervalMs: 0,
      execFileFn: (file, args, _opts, cb) => { mutedCalls.push({ file, args }); if (cb) cb(null); },
    });
    try {
      await webMuted.pollNow();
      assert.equal(mutedCalls.length, 0, '--no-native-notify suppresses OS notifications');
    } finally {
      await webMuted.close();
    }
  } finally {
    await fsGate.stop();
  }
});

test('Phase 3e: sessionStorage reload resilience, 401 clear, hashchange overwrite, and zero forbidden storage', async () => {
  const { script } = await loadServedClientScript();
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  for (const forbidden of ['localStorage', 'document.cookie', 'window.name']) {
    assert.ok(!src.includes(forbidden), 'source must not contain ' + forbidden);
    assert.ok(!script.includes(forbidden), 'served client JS must not contain ' + forbidden);
  }

  const tok1 = 'c3'.repeat(32);
  const tok2 = 'd4'.repeat(32);
  const store = new Map();
  const sessionStorage = {
    getItem(k) { return store.has(k) ? store.get(k) : null; },
    setItem(k, v) { store.set(k, String(v)); },
    removeItem(k) { store.delete(k); },
  };
  const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };

  function bootWithStorage(initialHash, fetchFn) {
    const doc = createMockDocument();
    const winListeners = {};
    const replaceCalls = [];
    const location = { hash: initialHash, pathname: '/' };
    const win = {
      location,
      sessionStorage,
      history: { replaceState(_s, _t, url) { replaceCalls.push(url); location.hash = ''; } },
      addEventListener(type, fn) { (winListeners[type] ||= []).push(fn); },
      setInterval() { return 1; },
      fetch: fetchFn,
    };
    vm.runInContext(script, vm.createContext({ window: win, document: doc, console, Set, Map, Promise, JSON, Object, Array, String, Error }), { filename: 'web-approve-client.js' });
    return { doc, winListeners, location, replaceCalls };
  }

  // 1. Initial load with #token=tok1 -> persists to sessionStorage and strips hash
  const auth1 = [];
  const b1 = bootWithStorage('#token=' + tok1, async (_p, opts) => {
    auth1.push(opts.headers.Authorization);
    return { ok: true, status: 200, json: async () => ({ ok: true, cards: [], recent_decisions: [] }) };
  });
  await settle();
  assert.equal(b1.location.hash, '', 'hash stripped on initial load');
  assert.equal(sessionStorage.getItem('immune_guard_web_token'), tok1, 'token saved in sessionStorage');
  assert.equal(b1.doc.getElementById('connStatus').textContent, 'Connected');
  assert.equal(auth1[0], 'Bearer ' + tok1);

  // 2. Simulated reload (no hash in URL, same tab sessionStorage) -> restores token and stays Connected
  const auth2 = [];
  const b2 = bootWithStorage('', async (_p, opts) => {
    auth2.push(opts.headers.Authorization);
    return { ok: true, status: 200, json: async () => ({ ok: true, cards: [], recent_decisions: [] }) };
  });
  await settle();
  assert.equal(auth2[0], 'Bearer ' + tok1, 'reload restored token from sessionStorage');
  assert.equal(b2.doc.getElementById('connStatus').textContent, 'Connected');

  // 3. Server restarts -> old token returns 401 -> sessionStorage cleared & reconnect banner shown
  const b3 = bootWithStorage('', async (_p, opts) => {
    if (opts.headers.Authorization === 'Bearer ' + tok2) {
      return { ok: true, status: 200, json: async () => ({ ok: true, cards: [], recent_decisions: [] }) };
    }
    return { ok: false, status: 401, json: async () => ({ ok: false, code: 'UNAUTHORIZED' }) };
  });
  await settle();
  assert.equal(sessionStorage.getItem('immune_guard_web_token'), null, '401 clears stale sessionStorage token');
  assert.equal(b3.doc.getElementById('connStatus').textContent, 'Disconnected');
  assert.ok(b3.doc.getElementById('globalBanner').textContent.includes('Session expired'), '401 shows reconnect guidance');

  // 4. hashchange with new #token=tok2 -> overwrites sessionStorage, strips hash, reconnects
  b3.location.hash = '#token=' + tok2;
  for (const fn of b3.winListeners.hashchange) fn({ type: 'hashchange' });
  await settle();
  assert.equal(sessionStorage.getItem('immune_guard_web_token'), tok2, 'hashchange overwrote sessionStorage');
  assert.equal(b3.location.hash, '', 'hash stripped after hashchange');
  assert.equal(b3.doc.getElementById('connStatus').textContent, 'Connected');
});

test('Phase 3e: --open browser launcher command, error fallback, and runWebApproveServer continuity', async () => {
  const url = 'http://127.0.0.1:43210/#token=' + 'ab'.repeat(32);
  assert.deepEqual(buildBrowserOpenCommand('darwin', url), { file: 'open', args: [url] });
  assert.deepEqual(buildBrowserOpenCommand('linux', url), { file: 'xdg-open', args: [url] });
  assert.equal(buildBrowserOpenCommand('win32', url), null);
  assert.equal(buildBrowserOpenCommand('darwin', 'https://example.com/'), null, 'non-loopback URL refused');

  // openBrowserUrl catches ENOENT without throwing
  const failOpen = openBrowserUrl(url, {
    platform: 'linux',
    execFileFn: () => { const e = new Error('ENOENT'); e.code = 'ENOENT'; throw e; },
  });
  assert.equal(failOpen.opened, false);

  // runWebApproveServer with open: true continues running even when browser launch throws ENOENT
  const { ws, key, fsGate } = await setupGateWorkspace('p3e-open');
  try {
    const launched = [];
    const logs = [];
    const ac = new AbortController();
    const runP = runWebApproveServer({
      key, dir: ws, gateDir: ws,
      open: true,
      noNativeNotify: true,
      pollIntervalMs: 0,
      platform: 'linux',
      attachSignals: false,
      signal: ac.signal,
      out: (s) => logs.push(s),
      err: (s) => logs.push(s),
      execFileFn: (file, args) => {
        launched.push({ file, args });
        const e = new Error('ENOENT');
        e.code = 'ENOENT';
        throw e;
      },
    });
    // Wait briefly until launch line appears, then abort cleanly
    for (let i = 0; i < 40 && !logs.some((l) => l.includes('Open in your browser:')); i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(launched.length, 1, '--open attempted to launch browser once');
    assert.equal(launched[0].file, 'xdg-open');
    assert.match(launched[0].args[0], /^http:\/\/127\.0\.0\.1:\d+\/#token=[0-9a-f]{64}$/);
    ac.abort();
    const rc = await runP;
    assert.equal(rc, 0, 'server stayed up despite browser launch failure and exited 0 on stop');
    assert.ok(logs.some((l) => l.includes('Stopped local Web approval UI.')));
  } finally {
    await fsGate.stop();
  }
});

test('Phase 3e: --web 1-line terminal log (Pending, Approved, Rejected, Expired, EPIPE-safe, zero secrets)', async () => {
  // EPIPE-safe writer never throws
  const epipeWriter = createSafeWriter(() => { const e = new Error('EPIPE'); e.code = 'EPIPE'; throw e; });
  assert.doesNotThrow(() => epipeWriter('hello\n'));

  // Formatted log line structure
  const line = formatTerminalLogLine('Pending', 'Deploy to staging · 22222222 → 33333333', Date.parse('2026-12-20T08:45:02.000Z'), { timeZone: 'Asia/Tokyo' });
  assert.match(line, /^\[17:45:02 JST\] Pending  Deploy to staging · 22222222 → 33333333\n$/);

  const { ws, key, fsGate, codeOf, cardIdOf, getCards, post } = await setupGateWorkspace('p3e-log');
  try {
    const logs = [];
    const web = await startWebApproveServer({
      key, dir: ws, gateDir: ws,
      noNativeNotify: true,
      pollIntervalMs: 0,
      timeZone: 'Asia/Tokyo',
      onLog: (s) => logs.push(s),
    });
    try {
      // 1. Pending + Approved
      const a = await fsGate.req(2, 'tools/call', { name: 'fs_write', arguments: { path: 'p3e-log-a.txt', content: 'LOG_SECRET_A' } });
      assert.equal(codeOf(a), 'MCP_APPROVAL_REQUIRED');
      await web.pollNow();
      const cards1 = (await getCards(web)).json.cards;
      const cardA = cards1.find((c) => c.pending_id === cardIdOf(a));
      const ra = await post(web, '/api/approve', {
        source: 'mcp-gate', pending_id: cardA.pending_id, expected_statement_sha256: cardA.statement_sha256,
      });
      assert.equal(ra.status, 200);

      // 2. Pending + Rejected
      const b = await fsGate.req(3, 'tools/call', { name: 'fs_write', arguments: { path: 'p3e-log-b.txt', content: 'LOG_SECRET_B' } });
      assert.equal(codeOf(b), 'MCP_APPROVAL_REQUIRED');
      await web.pollNow();
      const rb = await post(web, '/api/reject', { source: 'mcp-gate', pending_id: cardIdOf(b) });
      assert.equal(rb.status, 200);

      // 3. Pending + Expired (card disappears from pending without server approve/reject)
      const c = await fsGate.req(4, 'tools/call', { name: 'fs_write', arguments: { path: 'p3e-log-c.txt', content: 'LOG_SECRET_C' } });
      assert.equal(codeOf(c), 'MCP_APPROVAL_REQUIRED');
      const idC = cardIdOf(c);
      await web.pollNow();
      // Remove card file to simulate expiry/disappearance
      rmSync(join(gatePaths(ws).cards, idC + '.json'), { force: true });
      await web.pollNow();

      const allLogs = logs.join('');
      assert.ok(logs.some((l) => /\] Pending\s+/.test(l)), 'Pending log emitted: ' + allLogs);
      assert.ok(logs.some((l) => /\] Approved\s+/.test(l)), 'Approved log emitted: ' + allLogs);
      assert.ok(logs.some((l) => /\] Rejected\s+/.test(l)), 'Rejected log emitted: ' + allLogs);
      assert.ok(logs.some((l) => /\] Expired\s+/.test(l)), 'Expired log emitted: ' + allLogs);
      assert.ok(logs.every((l) => l.includes('JST]')), 'readable timezone abbreviation used in logs');
      assert.ok(!allLogs.includes(web.token), 'terminal log never leaks session token');
      assert.ok(!allLogs.includes('LOG_SECRET_A') && !allLogs.includes('LOG_SECRET_B') && !allLogs.includes('LOG_SECRET_C'), 'terminal log never leaks raw params');
    } finally {
      await web.close();
    }
  } finally {
    await fsGate.stop();
  }
});

test('Phase 3e: readable timezone abbreviations (Asia/Tokyo -> JST, Asia/Seoul -> KST, UTC, DST & safe fallbacks)', () => {
  const winter = new Date('2026-12-20T03:38:00.000Z');
  const summer = new Date('2026-07-20T03:38:00.000Z');
  assert.equal(formatTimezoneAbbr(winter, 'Asia/Tokyo'), 'JST');
  assert.equal(formatTimezoneAbbr(winter, 'Asia/Seoul'), 'KST');
  assert.equal(formatTimezoneAbbr(winter, 'UTC'), 'UTC');
  assert.equal(formatTimezoneAbbr(winter, 'Etc/UTC'), 'UTC');

  // DST-accurate zones via Intl
  assert.equal(formatTimezoneAbbr(winter, 'America/New_York'), 'EST');
  assert.equal(formatTimezoneAbbr(summer, 'America/New_York'), 'EDT');

  // Unknown / international / invalid zones fall back safely without throwing
  assert.ok(typeof formatTimezoneAbbr(winter, 'Etc/GMT+5') === 'string' && formatTimezoneAbbr(winter, 'Etc/GMT+5').length > 0);
  assert.equal(formatTimezoneAbbr(winter, 'Invalid/Timezone_Does_Not_Exist'), 'UTC');

  // formatLocalExpiry uses readable JST instead of GMT+9
  const nowMs = Date.parse('2026-12-20T03:28:00.000Z');
  const jstExpiry = formatLocalExpiry('2026-12-20T03:38:00.000Z', nowMs, { timeZone: 'Asia/Tokyo' });
  assert.equal(jstExpiry, '12:38 JST (10m left)');
});

// Phase 3f: bounded notification dedup sets (notifiedKeys / resolvedKeys / browser seenIds)
test('Phase 3f: pruneNotifiedKeys keeps active keys, evicts oldest inactive keys FIFO, and respects the cap', () => {
  assert.equal(NOTIFIED_KEYS_MAX, 1000);

  // Under or at the cap: nothing is removed, inactive keys included.
  const small = new Set(['a', 'b', 'c']);
  pruneNotifiedKeys(small, new Set(['a']), 3);
  assert.deepEqual([...small], ['a', 'b', 'c']);

  // Over the cap: active keys are kept wherever they sit; oldest inactive keys go first.
  const s = new Set(['old1', 'act1', 'old2', 'old3', 'act2', 'new1']);
  pruneNotifiedKeys(s, new Set(['act1', 'act2']), 4);
  assert.deepEqual([...s], ['act1', 'old3', 'act2', 'new1'], 'oldest inactive keys old1, old2 evicted FIFO');
  assert.ok(s.has('act1') && s.has('act2'), 'active keys never evicted');

  // More active keys than the cap: all active keys kept, zero inactive keys remain.
  const big = new Set(['x1', 'a1', 'x2', 'a2', 'a3', 'x3', 'a4']);
  pruneNotifiedKeys(big, new Set(['a1', 'a2', 'a3', 'a4']), 2);
  assert.deepEqual([...big].sort(), ['a1', 'a2', 'a3', 'a4']);

  // touchNotifiedKeys moves currently active keys to the end (last-seen order).
  const u = new Set(['long', 'done1', 'done2']);
  touchNotifiedKeys(u, new Set(['long']));
  assert.deepEqual([...u], ['done1', 'done2', 'long']);
  u.add('done3');
  pruneNotifiedKeys(u, new Set(), 2);
  assert.deepEqual([...u], ['long', 'done3'], 'least recently seen inactive keys evicted first; recently seen long key kept');

  // Invalid cap falls back to the default.
  const d = new Set(Array.from({ length: 5 }, (_, i) => 'k' + i));
  pruneNotifiedKeys(d, new Set(), -1);
  assert.equal(d.size, 5);
  pruneNotifiedKeys(d, new Set(), 'bad');
  assert.equal(d.size, 5);
});

test('Phase 3f: long-running multi-cycle simulation keeps the dedup set bounded without re-notifying active cards', () => {
  const cap = 50;
  const keys = new Set();
  let notifications = 0;
  const poll = (cards) => {
    const active = new Set(cards);
    for (const k of cards) {
      if (!keys.has(k)) { keys.add(k); notifications++; }
    }
    touchNotifiedKeys(keys, active);
    pruneNotifiedKeys(keys, active, cap);
  };
  const sticky = ['sticky-1', 'sticky-2', 'sticky-3'];
  let maxSize = 0;
  // 400 cycles; each cycle brings 3 new unique requests that resolve on the next cycle, plus a transient miss.
  for (let i = 0; i < 400; i++) {
    const fresh = ['c' + i + '-a', 'c' + i + '-b', 'c' + i + '-c'];
    const prev = i > 0 ? ['c' + (i - 1) + '-a'] : [];
    poll([...sticky, ...fresh, ...prev]);
    maxSize = Math.max(maxSize, keys.size);
    // transient miss: sticky cards briefly absent from one poll, then back
    if (i % 7 === 0) { poll([]); poll(sticky); }
    maxSize = Math.max(maxSize, keys.size);
    assert.ok(keys.size <= cap, 'bounded at cycle ' + i + ': ' + keys.size);
    for (const k of sticky) assert.ok(keys.has(k), 'sticky active key retained: ' + k);
  }
  assert.equal(notifications, sticky.length + 400 * 3, 'no active or recently resolved card was re-notified');
  assert.ok(maxSize <= cap);

  // More simultaneously active cards than the cap: all active kept, no inactive left.
  const many = Array.from({ length: cap + 20 }, (_, i) => 'm' + i);
  poll(many);
  assert.equal(keys.size, many.length);
  for (const k of many) assert.ok(keys.has(k));
  const before = notifications;
  poll(many);
  assert.equal(notifications, before, 'active cards above the cap are not re-notified');
  poll([]);
  assert.equal(keys.size, cap, 'after they resolve, inactive keys are trimmed back to the cap');
});

test('Phase 3f: live --web server dedups active cards across many polls and the browser seenIds set is bounded', async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'p3f-')); chmodSync(dir, 0o700);
  const key = setupSshKey(dir);
  const sock = join(TMP_BASE, 'p3f.sock');
  const stmt = 'IMMUNE-GUARD-APPROVE-v1\n' + JSON.stringify({ op_kind: 'deploy.staging_release', preview: { text: 'staging' } });
  const expAt = new Date(Date.now() + 3600000).toISOString();
  const mk = (n) => ({ pending_id: 'p_' + n.toString(16).padStart(32, '0'), op_kind: 'deploy.staging_release', target: 'deploy:staging', expires_at: expAt, statement: stmt, statement_sha256: sha(Buffer.from(stmt)) });
  let live = [mk(1), mk(2)];
  const mockReceiver = createServer((conn) => {
    let b = '';
    conn.on('data', (d) => {
      b += d.toString('utf8');
      const i = b.indexOf('\n');
      if (i < 0) return;
      const msg = JSON.parse(b.slice(0, i));
      if (msg.op === 'list') conn.end(JSON.stringify({ ok: true, cards: live }) + '\n');
      else conn.end(JSON.stringify({ ok: false, code: 'UNKNOWN_PENDING_ID' }) + '\n');
    });
  });
  await new Promise((res) => mockReceiver.listen(sock, res));
  const calls = [];
  const logs = [];
  const web = await startWebApproveServer({
    socket: sock, key, ns: 'immune-guard-test-v1',
    platform: 'linux', noNativeNotify: false, env: {},
    pollIntervalMs: 0, notifiedKeysMax: 4,
    execFileFn: (file, args, _opts, cb) => { calls.push({ file, args }); if (cb) cb(null); },
    onLog: (line) => { logs.push(line); },
  });
  try {
    for (let i = 0; i < 5; i++) await web.pollNow();
    assert.equal(calls.length, 2, 'two initial cards notified once each');
    // 30 cycles of churn: each cycle one new card arrives and the previous new card resolves; cards 1 and 2 stay pending.
    for (let n = 10; n < 40; n++) {
      live = [mk(1), mk(2), mk(n)];
      await web.pollNow();
      await web.pollNow();
      // transient miss of the sticky cards
      live = [mk(n)];
      await web.pollNow();
      live = [mk(1), mk(2), mk(n)];
      await web.pollNow();
    }
    const pendingLogs = logs.filter((l) => l.includes('Pending'));
    assert.equal(calls.length, 2 + 30, 'each unique card notified exactly once; sticky active cards never re-notified');
    assert.equal(pendingLogs.length, 2 + 30, 'Pending terminal log emitted exactly once per unique card');
    assert.ok(!logs.join('').includes(web.token), 'terminal log never contains the session token');
  } finally {
    await web.close();
    await new Promise((res) => mockReceiver.close(res));
  }

  // Browser side: the inline seenIds pruning keeps active ids and evicts oldest inactive ids FIFO.
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  assert.ok(src.includes('while (seenIds.size > 1000)'), 'browser seenIds pruning present');
  assert.ok(!src.includes('localStorage'), 'no localStorage introduced');
  const fnLines = [
    'var seenActive = new Set();',
    "cards.forEach(function (c) { seenActive.add(c.source + ':' + c.pending_id); });",
    '// Keep seenIds in last-seen order so a transiently missed active card is not an eviction candidate.',
    'seenActive.forEach(function (id) { if (seenIds.has(id)) { seenIds.delete(id); seenIds.add(id); } });',
    'if (seenIds.size > 1000) {',
    'var seenIter = seenIds.values();',
    '    while (seenIds.size > 1000) {',
    '      var seenNext = seenIter.next();',
    '      if (seenNext.done) break;',
    '      if (!seenActive.has(seenNext.value)) seenIds.delete(seenNext.value);',
    '    }',
    '  }',
  ];
  const shipped = src.slice(src.indexOf('        var seenActive = new Set();'), src.indexOf('        renderCards(cards);'));
  const shippedBody = shipped.split('\n').map((l) => l.trim()).join('\n').trim();
  assert.equal(shippedBody, fnLines.map((l) => l.trim()).join('\n'), 'browser prune logic matches the tested copy');
  const ctx = { Set };
  vm.createContext(ctx);
  vm.runInContext('function pruneSeen(seenIds, cards) {\n' + fnLines.join('\n') + '\n}\nthis.pruneSeen = pruneSeen;', ctx);
  const seen = new Set();
  for (let i = 0; i < 1000; i++) seen.add('gate:old' + i);
  seen.add('gate:active');
  for (let i = 0; i < 10; i++) seen.add('gate:recent' + i);
  ctx.pruneSeen(seen, [{ source: 'gate', pending_id: 'active' }]);
  assert.equal(seen.size, 1000);
  assert.ok(seen.has('gate:active'), 'active browser card id retained');
  for (let i = 0; i < 11; i++) assert.ok(!seen.has('gate:old' + i), 'least recently seen inactive evicted');
  assert.ok(seen.has('gate:old11'));
  for (let i = 0; i < 10; i++) assert.ok(seen.has('gate:recent' + i));

  // Long-running tab: a long-lived active card that is transiently missed is never forgotten.
  const tab = new Set();
  let tabNotifies = 0;
  const tabPoll = (cards) => {
    cards.forEach((c) => { const id = c.source + ':' + c.pending_id; if (!tab.has(id)) { tab.add(id); tabNotifies++; } });
    ctx.pruneSeen(tab, cards);
  };
  const stickyCard = { source: 'gate', pending_id: 'sticky' };
  for (let i = 0; i < 3000; i++) {
    const fresh = { source: 'gate', pending_id: 'n' + i };
    tabPoll([stickyCard, fresh]);
    if (i % 5 === 0) tabPoll([]);
    assert.ok(tab.size <= 1000, 'browser seenIds bounded at ' + i);
  }
  tabPoll([stickyCard]);
  assert.equal(tabNotifies, 1 + 3000, 'browser never re-notifies the long-lived active card');
});

// ---- Phase 4: ORIMUSU Broker brand unification ----
test('Phase 4 brand: package name orimusu-broker, primary bin entries plus guard / guard-mcp compatibility aliases', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'orimusu-broker');
  assert.equal(pkg.bin['orimusu-broker'], './bin/guard.mjs');
  assert.equal(pkg.bin['orimusu-broker-mcp'], './bin/guard-mcp.mjs');
  assert.equal(pkg.bin.guard, './bin/guard.mjs');
  assert.equal(pkg.bin['guard-mcp'], './bin/guard-mcp.mjs');
  assert.match(pkg.description, /^ORIMUSU Broker: runtime execution control for AI agents\./);
  assert.doesNotMatch(JSON.stringify(pkg), /GROUND IMMUNE Guard|IMMUNE Guard|ground-immune-guard-broker-mcp/);
  for (const b of ['bin/guard.mjs', 'bin/guard-mcp.mjs']) assert.ok(lstatSync(join(ROOT, b)).mode & 0o111, b + ' executable');
  const help = spawnSync(process.execPath, [join(ROOT, 'bin', 'guard.mjs'), '--help'], { encoding: 'utf8' });
  assert.match(help.stdout.split('\n')[0], new RegExp("\\(ORIMUSU Broker " + pkg.version.replace(/[.]/g, "\\.") + "\\)"));
  assert.doesNotMatch(help.stdout, /IMMUNE Guard/);
});

test('Phase 4 brand: Web approval UI title, heading, browser/OS notification titles use ORIMUSU Broker', () => {
  const src = readFileSync(join(ROOT, 'src', 'web-approve-server.mjs'), 'utf8');
  assert.ok(src.includes('<title>ORIMUSU Broker</title>'));
  assert.ok(src.includes('<h1>ORIMUSU Broker</h1>'));
  assert.ok(!src.includes('ORIMUSU Broker Approvals'), 'standalone ORIMUSU Broker header/title without Approvals suffix');
  assert.ok(src.includes("'HIGH RISK \\\\u00b7 ORIMUSU Broker' : 'ORIMUSU Broker'"));
  assert.ok(src.includes("c.high_risk ? 'HIGH RISK · ORIMUSU Broker' : 'ORIMUSU Broker'"));
  assert.ok(!src.includes('IMMUNE Guard'), 'no old product name left in src/web-approve-server.mjs');
  assert.equal(buildNativeNotifyCommand('linux', 'ORIMUSU Broker', 'x').args[1], 'ORIMUSU Broker');
  assert.equal(buildNativeNotifyCommand('darwin', '', 'x').args.includes('ORIMUSU Broker'), true, 'fallback title');
  const card = readFileSync(join(ROOT, 'src', 'approval-card-format.mjs'), 'utf8');
  assert.ok(card.includes("'=== ORIMUSU Broker Approval Request ==='"));
});

test('Phase 4 brand: guard init client snippets register the server key orimusu-broker', () => {
  const cli = readFileSync(join(ROOT, 'src', 'cli', 'guard-cli.mjs'), 'utf8');
  assert.ok(cli.includes("mcpServers:{'orimusu-broker':"));
  assert.ok(cli.includes('claude mcp add orimusu-broker -- '));
  assert.ok(!cli.includes("'immune-guard':{command"));
  const mq = readFileSync(join(ROOT, 'docs', 'MCP-QUICKSTART.md'), 'utf8');
  assert.equal((mq.match(/"orimusu-broker": \{/g) || []).length, 2);
  assert.ok(!mq.includes('"immune-guard": {'));
  for (const d of ['docs/MCP-QUICKSTART.md', 'QUICKSTART.md']) {
    const txt = readFileSync(join(ROOT, d), 'utf8');
    assert.match(txt, /switch \*\*orimusu-broker\*\* to \*\*ON\*\*/, d);
    assert.ok(txt.includes('Customize → Manage') && txt.includes('Settings → Tools & MCP'), d);
  }
});

test('Phase 4 brand: internal protocol identifiers unchanged (tool table, wire header, server name)', async () => {
  const tt = await import('../src/mcp/tool-table.mjs');
  assert.equal(tt.SERVER_NAME, 'immune-guard-mcp');
  const ap = await import('../src/approval.mjs');
  assert.equal(ap.MAGIC, 'IMMUNE-APPROVAL-v1\n');
  for (const d of ['README.md', 'QUICKSTART.md', 'docs/MCP-QUICKSTART.md', 'package.json']) {
    assert.doesNotMatch(readFileSync(join(ROOT, d), 'utf8').split('[IMMUNE Guard memory notice]').join(''), /GROUND IMMUNE Guard|IMMUNE Guard|ground-immune-guard-broker-mcp/, d);
  }
  assert.ok(readFileSync(join(ROOT, 'README.md'), 'utf8').includes('## Compatibility and protocol identifiers'));
});
