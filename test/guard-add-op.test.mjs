// Tests for 1-command built-in operation onboarding: guard add --list and guard add <op> --dir <ws>
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync,
  rmSync, chmodSync, statSync, readdirSync,
} from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockStagingServer } from '../examples/ops/staging-deploy/mock-staging-server.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GUARD = join(ROOT, 'bin', 'guard.mjs');
const GUARD_MCP = join(ROOT, 'bin', 'guard-mcp.mjs');
const APPROVE_MCP = join(ROOT, 'tools', 'guard-approve-mcp.mjs');

const TMP_BASE = (() => {
  const envDir = process.env.GUARD_TEST_SOCK_DIR;
  if (envDir && existsSync(envDir)) return mkdtempSync(join(envDir, 'ga-'));
  const t = process.env.TMPDIR || join(ROOT, '.tmp-run');
  mkdirSync(t, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(t, 'ga-'));
})();
chmodSync(TMP_BASE, 0o700);

test.after(() => {
  rmSync(TMP_BASE, { recursive: true, force: true });
});

const runGuard = (args, extraEnv = {}) => spawnSync(process.execPath, [GUARD, ...args], {
  encoding: 'utf8',
  cwd: ROOT,
  env: { ...process.env, TMPDIR: TMP_BASE, ...extraEnv },
  timeout: 60000,
});

function runNodeAsync(script, args, extraEnv = {}) {
  return new Promise((resolveDone) => {
    const c = spawn(process.execPath, [script, ...args], {
      cwd: ROOT,
      env: { ...process.env, TMPDIR: TMP_BASE, ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '', err = '';
    c.stdout.on('data', (d) => { out += d.toString('utf8'); });
    c.stderr.on('data', (d) => { err += d.toString('utf8'); });
    c.on('close', (rc) => resolveDone({ rc, out, err }));
  });
}

function startMcp(cfgPath, extraEnv = {}) {
  const c = spawn(process.execPath, [GUARD_MCP, cfgPath], {
    cwd: ROOT,
    env: { ...process.env, TMPDIR: TMP_BASE, ...extraEnv },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let buf = '';
  const waiters = [];
  const lines = [];
  c.stdout.setEncoding('utf8');
  c.stdout.on('data', (ch) => {
    buf += ch;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const ln = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!ln) continue;
      let j;
      try { j = JSON.parse(ln); } catch { continue; }
      const w = waiters.shift();
      if (w) w(j); else lines.push(j);
    }
  });
  const next = (ms = 15000) => new Promise((res, rej) => {
    if (lines.length) return res(lines.shift());
    const t = setTimeout(() => rej(new Error('MCP_TIMEOUT')), ms);
    waiters.push((j) => { clearTimeout(t); res(j); });
  });
  const send = (obj) => { c.stdin.write(JSON.stringify(obj) + '\n'); };
  const req = async (id, method, params) => {
    send({ jsonrpc: '2.0', id, method, params });
    while (true) {
      const m = await next();
      if (m.id === id) return m;
    }
  };
  const stop = () => new Promise((res) => {
    try { c.stdin.end(); } catch {}
    const t = setTimeout(() => { try { c.kill('SIGKILL'); } catch {} res(); }, 3000);
    c.once('exit', () => { clearTimeout(t); res(); });
  });
  return { req, send, stop };
}

function snapshotTreeHashes(dirPath, prefix = '', out = new Map()) {
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    const rel = prefix ? prefix + '/' + entry.name : entry.name;
    if (entry.isDirectory()) {
      snapshotTreeHashes(full, rel, out);
    } else if (entry.isFile()) {
      out.set(rel, createHash('sha256').update(readFileSync(full)).digest('hex'));
    }
  }
  return out;
}

test('guard add --list prints built-in operations including deploy.staging_release (text and --json)', () => {
  const r = runGuard(['add', '--list']);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /slack\.post/);
  assert.match(r.stdout, /discord\.post/);
  assert.match(r.stdout, /github\.pr_create/);
  assert.match(r.stdout, /github\.release/);
  assert.match(r.stdout, /deploy\.staging_release/);

  const rj = runGuard(['add', '--list', '--json']);
  assert.equal(rj.status, 0, rj.stderr);
  const parsed = JSON.parse(rj.stdout);
  assert.ok(Array.isArray(parsed.operations) && parsed.operations.length >= 13);
  assert.ok(parsed.operations.some((o) => o.op_kind === 'slack.post' && o.mcp_tool === 'slack_post'));
  assert.ok(parsed.operations.some((o) => o.op_kind === 'deploy.staging_release' && o.mcp_tool === 'deploy_staging_release'));
});

test('guard add marks the loopback and example operations as practice, local only', () => {
  const practice = ['http.request', 'mail.send', 'payment.refund', 'resource.delete', 'authority.grant', 'deploy.staging_release'];
  const ops = JSON.parse(runGuard(['add', '--list', '--json']).stdout).operations;
  assert.deepEqual(ops.filter((o) => o.practice_only).map((o) => o.op_kind).sort(), [...practice].sort());
  const text = runGuard(['add', '--list']).stdout.split('\n');
  for (const o of ops) assert.equal(/Practice only/.test(text.find((l) => l.trim().startsWith(o.op_kind + ' '))), o.practice_only, o.op_kind);
  const ws = join(TMP_BASE, 'ws-pr');
  assert.equal(runGuard(['init', '--dir', ws, '--profile', 'light', '--client', 'cursor']).status, 0);
  for (const op of practice) {
    const r = runGuard(['add', op, '--dir', ws]);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.match(r.stdout, /use +Practice, local /, op);
  }
  const real = runGuard(['add', 'slack.post', '--dir', ws, '--json']);
  assert.equal(real.status, 0, real.stderr + real.stdout);
  assert.equal(JSON.parse(real.stdout).practice_only, false);
});

test('guard add <op> --dir <ws> wires delegation, guard-mcp.json pin, re-signs charter, and keeps guard doctor PASS', () => {
  const ws = join(TMP_BASE, 'ws-add');
  const initRes = runGuard(['init', '--dir', ws, '--profile', 'light', '--client', 'cursor']);
  assert.equal(initRes.status, 0, initRes.stderr + initRes.stdout);

  // Add slack.post with custom target pattern
  const addSlack = runGuard(['add', 'slack.post', '--dir', ws, '--target', 'slack:ops-*', '--json']);
  assert.equal(addSlack.status, 0, addSlack.stderr + addSlack.stdout);
  const slackOut = JSON.parse(addSlack.stdout);
  assert.equal(slackOut.ok, true);
  assert.equal(slackOut.op_kind, 'slack.post');
  assert.equal(slackOut.mcp_tool, 'slack_post');
  assert.equal(slackOut.target_pattern, 'slack:ops-*');
  assert.ok(slackOut.expose.includes('git_push_commits'));
  assert.ok(slackOut.expose.includes('slack_post'));
  assert.equal(slackOut.charter_resigned, true);
  assert.ok(existsSync(join(ws, 'broker', 'actuator-config', 'slack.post.json')));
  assert.equal(statSync(join(ws, 'broker', 'actuator-config', 'slack.post.json')).mode & 0o777, 0o600);

  // Add github.pr_create (broker direct op)
  const addPr = runGuard(['add', 'github.pr_create', '--dir', ws, '--json']);
  assert.equal(addPr.status, 0, addPr.stderr + addPr.stdout);
  const prOut = JSON.parse(addPr.stdout);
  assert.equal(prOut.op_kind, 'github.pr_create');
  assert.equal(prOut.mcp_tool, null);

  // Verify charter signature with ssh-keygen
  const verify = spawnSync('/usr/bin/ssh-keygen', [
    '-Y', 'verify',
    '-f', join(ws, 'owner', 'charter_signers'),
    '-I', 'owner@guard.local',
    '-n', 'immune-guard-task-v1',
    '-s', join(ws, 'charter', 'MANIFEST.sig'),
  ], { input: readFileSync(join(ws, 'charter', 'MANIFEST.json')) });
  assert.equal(verify.status, 0, 're-signed charter must verify cleanly');

  // Verify guard doctor passes 0 FAIL
  const doc = runGuard(['doctor', '--dir', ws, '--json']);
  assert.equal(doc.status, 0, doc.stderr + doc.stdout);
  const docJson = JSON.parse(doc.stdout);
  assert.equal(docJson.ok, true, JSON.stringify(docJson.checks.filter((c) => c.st === 'FAIL')));
});

test('guard add deploy.staging_release --dir <ws> wires manifest, passes guard doctor, and runs full async E2E via MCP', { timeout: 120000 }, async () => {
  const ws = join(TMP_BASE, 'ws-dep');
  const initRes = runGuard(['init', '--dir', ws, '--profile', 'light', '--client', 'cursor']);
  assert.equal(initRes.status, 0, initRes.stderr + initRes.stdout);

  const addDep = runGuard(['add', 'deploy.staging_release', '--dir', ws, '--target', 'deploy:staging', '--json']);
  assert.equal(addDep.status, 0, addDep.stderr + addDep.stdout);
  const depOut = JSON.parse(addDep.stdout);
  assert.equal(depOut.ok, true);
  assert.equal(depOut.op_kind, 'deploy.staging_release');
  assert.equal(depOut.mcp_tool, 'deploy_staging_release');
  assert.equal(depOut.target_pattern, 'deploy:staging');
  assert.ok(depOut.expose.includes('deploy_staging_release'));
  assert.ok(depOut.actuator_manifest && existsSync(depOut.actuator_manifest));
  assert.ok(existsSync(join(ws, 'broker', 'external-actuators', 'staging-deploy.mjs')));
  assert.ok(existsSync(join(ws, 'broker', 'actuator-config', 'deploy.staging_release.json')));

  const doc = runGuard(['doctor', '--dir', ws, '--json']);
  assert.equal(doc.status, 0, doc.stderr + doc.stdout);
  const docJson = JSON.parse(doc.stdout);
  assert.equal(docJson.ok, true, JSON.stringify(docJson.checks.filter((c) => c.st === 'FAIL')));

  // Start mock staging server and run full async E2E using GUARD_STAGING_DEPLOY_URL / GUARD_STAGING_DEPLOY_TOKEN
  const SHA_INIT = '1111111111111111111111111111111111111111';
  const SHA_NEXT = '2222222222222222222222222222222222222222';
  const stgToken = 'stg_add_e2e_' + randomBytes(8).toString('hex');
  const mock = createMockStagingServer({
    expectedToken: stgToken,
    environments: { staging: { active_artifact_sha: SHA_INIT } },
    pollsToRunning: 1,
    pollsToTerminal: 2,
  });
  const { origin } = await mock.start();
  let mcp = null;
  let brokerStarted = false;

  try {
    const upEnv = {
      GUARD_STAGING_DEPLOY_URL: origin,
      GUARD_STAGING_DEPLOY_TOKEN: stgToken,
    };
    const upRes = runGuard(['up', '--dir', ws], upEnv);
    assert.equal(upRes.status, 0, upRes.stderr + upRes.stdout);
    brokerStarted = true;

    mcp = startMcp(join(ws, 'mcp', 'guard-mcp.json'));
    const init = await mcp.req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    assert.ok(init.result, JSON.stringify(init));
    mcp.send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });

    const listRes = await mcp.req(2, 'tools/list', {});
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('deploy_staging_release'), JSON.stringify(toolNames));

    const callRes = await mcp.req(3, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: {
        env: 'staging',
        artifact_sha: SHA_NEXT,
        expected_current_sha: SHA_INIT,
        note: 'Onboarded via guard add deploy.staging_release',
      },
    });
    const sc0 = callRes.result.structuredContent;
    assert.equal(sc0.status, 'pending_approval', JSON.stringify(sc0));
    assert.ok(sc0.pending_id);

    // Owner approves -> immediate started (PENDING) without sync timeout
    const ap = await runNodeAsync(APPROVE_MCP, [
      'approve',
      '--socket', join(ws, 'run', 'approve.sock'),
      '--pending-id', sc0.pending_id,
      '--key', join(ws, 'owner', 'owner_ed25519'),
      '--confirm', 'deploy:staging',
    ]);
    assert.equal(ap.rc, 0, ap.out + ' ' + ap.err);
    assert.match(ap.out.trim(), /^started\nStarted \(attempt [0-9a-f]{12}\): read-back pending\.$/);

    // Poll guard_status -> running -> succeeded (MATCH / E3)
    const st1 = (await mcp.req(4, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc0.pending_id } })).result.structuredContent;
    assert.equal(st1.status, 'running', JSON.stringify(st1));
    assert.equal(st1.verification, 'PENDING');

    const st2 = (await mcp.req(5, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc0.pending_id } })).result.structuredContent;
    assert.equal(st2.status, 'succeeded', JSON.stringify(st2));
    assert.equal(st2.verification, 'MATCH');
    assert.equal(st2.evidence_tier, 'E3');
    assert.equal(st2.observed_artifact_sha, SHA_NEXT);
  } finally {
    if (mcp) await mcp.stop();
    if (brokerStarted) runGuard(['down', '--dir', ws]);
    await mock.stop();
  }
});

test('guard add rolls back all workspace files atomically if a mid-way failure occurs (charter sign failure)', () => {
  const ws = join(TMP_BASE, 'ws-rb');
  const initRes = runGuard(['init', '--dir', ws, '--profile', 'light', '--client', 'cursor']);
  assert.equal(initRes.status, 0, initRes.stderr + initRes.stdout);

  const before = snapshotTreeHashes(ws);

  // Create a 0600 regular file with invalid SSH key contents so checkKeyStrict passes,
  // steps 0-4 write files, and step 5 (guard-charter.mjs sign) fails mid-way.
  const badKey = join(TMP_BASE, 'corrupt_key_0600');
  writeFileSync(badKey, 'not-a-valid-openssh-private-key\n', { mode: 0o600 });
  chmodSync(badKey, 0o600);

  const failed = runGuard(['add', 'deploy.staging_release', '--dir', ws, '--key', badKey]);
  assert.notEqual(failed.status, 0, 'guard add must fail when charter signing fails');
  assert.match(failed.stderr, /GUARD_CHARTER_SIGN_FAILED/);

  // Every pre-existing file must be restored byte-for-byte and zero partial files/dirs left behind.
  const after = snapshotTreeHashes(ws);
  assert.deepEqual([...after.keys()].sort(), [...before.keys()].sort(), 'no partial files may remain after rollback');
  for (const [rel, shaBefore] of before.entries()) {
    assert.equal(after.get(rel), shaBefore, 'file ' + rel + ' must be restored byte-for-byte after rollback');
  }
  assert.equal(existsSync(join(ws, 'broker', 'external-actuators')), false, 'newly created external-actuators dir must be removed on rollback');
  assert.equal(existsSync(join(ws, 'broker', 'actuator-config', 'deploy.staging_release.json')), false, 'starter config must be removed on rollback');

  // Workspace must still pass guard doctor cleanly
  const doc = runGuard(['doctor', '--dir', ws, '--json']);
  assert.equal(doc.status, 0, doc.stderr + doc.stdout);
  assert.equal(JSON.parse(doc.stdout).ok, true);
});

test('guard add fails closed on unknown op, wrong target namespace, and open owner key permissions', () => {
  const ws = join(TMP_BASE, 'ws-bad');
  const initRes = runGuard(['init', '--dir', ws, '--profile', 'light']);
  assert.equal(initRes.status, 0, initRes.stderr + initRes.stdout);

  const badOp = runGuard(['add', 'not.a_real_op', '--dir', ws]);
  assert.notEqual(badOp.status, 0);
  assert.match(badOp.stderr, /GUARD_UNKNOWN_OP/);

  const badTarget = runGuard(['add', 'slack.post', '--dir', ws, '--target', 'discord:general']);
  assert.notEqual(badTarget.status, 0);
  assert.match(badTarget.stderr, /GUARD_TARGET_BAD/);

  const badDeployTarget = runGuard(['add', 'deploy.staging_release', '--dir', ws, '--target', 'slack:ops']);
  assert.notEqual(badDeployTarget.status, 0);
  assert.match(badDeployTarget.stderr, /GUARD_TARGET_BAD/);

  const keyPath = join(ws, 'owner', 'owner_ed25519');
  chmodSync(keyPath, 0o644);
  try {
    const badMode = runGuard(['add', 'discord.post', '--dir', ws]);
    assert.notEqual(badMode.status, 0);
    assert.match(badMode.stderr, /GUARD_KEY_BAD_MODE/);
  } finally {
    chmodSync(keyPath, 0o600);
  }
});
