// Interactive approval watch mode tests:
//   - Live E2E (real guard init workspace + Broker + guard-mcp + approve.sock + real SSH keys):
//       1) normal-risk op: y approves & executes; s shows full statement; q exits cleanly
//       2) n rejects -> durable OWNER_DENIED / do_not_retry block on guard_status & retry
//   - Live E2E high-risk op (real Broker + guard-mcp + mock Stripe + stripetest.refund):
//       3) bare "y" is REFUSED (card stays pending); explicit "approve <short-id>" approves & executes
//   - Deterministic receiver test:
//       4) expired pending card is handled cleanly without crashing or hanging
//   - Real CLI subprocess security checks:
//       5) piped stdin ("echo y | ...") fails closed with GUARD_TTY_REQUIRED on both
//          `bin/guard.mjs approve` and `tools/guard-approve-mcp.mjs watch`; card stays pending
//       6) bypass flags (--yes, --allow-non-tty, --force) are rejected (exit 2)
//       7) open owner key permissions (0644) fail closed with GUARD_KEY_BAD_MODE
//       8) platform checks: win32 fails closed with GUARD_UNSUPPORTED_OS; darwin accepted
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync, rmSync, cpSync, existsSync,
} from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { PassThrough } from 'node:stream';
import { createServer } from 'node:net';
import { createMockStripeServer } from '../examples/ops/stripe-test-refund/mock-stripe-server.mjs';
import { delegationSha } from '../src/delegation.mjs';
import { cardStatement } from './helpers/card-statement.mjs';
import { helperSpec, socketPathMax } from '../src/platform.mjs';
import {
  runWatchLoop,
  highRiskConfirmToken,
  validateOwnerKey,
  parseArgs as parseApproveArgs,
  whatForWatch,
} from '../tools/guard-approve-mcp.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GUARD_CLI = join(ROOT, 'bin', 'guard.mjs');
const GUARD_MCP = join(ROOT, 'bin', 'guard-mcp.mjs');
const APPROVE_MCP = join(ROOT, 'tools', 'guard-approve-mcp.mjs');
const CHARTER_CLI = join(ROOT, 'tools', 'guard-charter.mjs');
const BROKER_BIN = join(ROOT, 'tools', 'guard-broker.mjs');
const STRIPE_OP_DIR = join(ROOT, 'examples', 'ops', 'stripe-test-refund');

const sha = (b) => createHash('sha256').update(b).digest('hex');

const TMP_BASE = (() => {
  const envDir = process.env.GUARD_TEST_SOCK_DIR;
  if (envDir && existsSync(envDir)) return mkdtempSync(join(envDir, 'w-'));
  const t = process.env.TMPDIR || join(ROOT, '.tmp-run');
  mkdirSync(t, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(t, 'w-'));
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
  const r = spawnSync('/usr/bin/git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      PATH: '/usr/bin:/bin',
      HOME: '/nonexistent',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      LC_ALL: 'C',
      GIT_AUTHOR_NAME: 'Watch Test',
      GIT_AUTHOR_EMAIL: 'watch@guard.invalid',
      GIT_COMMITTER_NAME: 'Watch Test',
      GIT_COMMITTER_EMAIL: 'watch@guard.invalid',
    },
  });
  assert.equal(r.status, 0, 'git ' + args.join(' ') + ': ' + r.stderr);
  return (r.stdout ?? '').trim();
};

const waitFor = async (fn, ms = 15000, step = 40) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, step));
  }
  throw new Error('timeout waiting for condition');
};

function startMcpClient(mcpCfgPath, extraEnv = {}) {
  const child = spawn(process.execPath, [GUARD_MCP, mcpCfgPath], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, TMPDIR: TMP_BASE, ...extraEnv },
  });
  spawnedPids.add(child.pid);
  let buf = '', stderr = '';
  const waiters = new Map();
  child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
  child.stdout.on('data', (d) => {
    buf += d.toString('utf8');
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && waiters.has(msg.id)) {
        const w = waiters.get(msg.id); waiters.delete(msg.id); w(msg);
      }
    }
  });
  const exited = new Promise((res) => child.once('exit', (code, sig) => {
    spawnedPids.delete(child.pid);
    for (const [, w] of waiters) w({ __exited: true, code, sig, stderr });
    waiters.clear();
    res({ code, sig });
  }));
  const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  const req = (id, method, params) => new Promise((resolveReq, rejectReq) => {
    const timer = setTimeout(() => rejectReq(new Error('MCP timeout id=' + id + ' stderr=' + stderr)), 25000);
    waiters.set(id, (m) => {
      clearTimeout(timer);
      if (m && m.__exited) rejectReq(new Error('MCP exited ' + m.code + ' stderr=' + m.stderr));
      else resolveReq(m);
    });
    send({ jsonrpc: '2.0', id, method, params });
  });
  const init = async () => {
    const r = await req(1, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'watch-e2e', version: '1.0' },
    });
    assert.ok(r.result && r.result.serverInfo, 'initialize ok');
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return r;
  };
  const stop = async () => {
    try { child.stdin.end(); } catch {}
    try { child.kill('SIGTERM'); } catch {}
    return exited;
  };
  return { child, exited, send, req, init, stop, stderr: () => stderr };
}

function setupKeys(dir) {
  const sshDir = join(dir, 'ssh'); mkdirSync(sshDir, { mode: 0o700 });
  const ownerKey = join(sshDir, 'owner_ed25519');
  const kr = spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'watch-owner', '-f', ownerKey], { encoding: 'utf8' });
  assert.equal(kr.status, 0, kr.stderr);
  chmodSync(ownerKey, 0o600);
  const pub = readFileSync(ownerKey + '.pub', 'utf8').trim().split(' ').slice(0, 2).join(' ');
  const fpOut = spawnSync('/usr/bin/ssh-keygen', ['-lf', ownerKey + '.pub', '-E', 'sha256'], { encoding: 'utf8' });
  assert.equal(fpOut.status, 0);
  const fingerprint = fpOut.stdout.trim().split(/\s+/)[1];
  const from = '20200101', to = '20350101';
  const allowedSigners = join(sshDir, 'allowed_signers');
  const ownerSigners = join(sshDir, 'owner_signers');
  const clearPrincipal = 'owner-' + randomBytes(16).toString('hex') + '@deploy.invalid';
  const clearSigners = join(sshDir, 'clear_signers');
  const clearProfile = join(sshDir, 'clear_profile');
  const krl = join(sshDir, 'krl');
  writeFileSync(allowedSigners, 'test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="' + from + '",valid-before="' + to + '" ' + pub + '\n', { mode: 0o600 });
  writeFileSync(ownerSigners, 'owner@orimusu namespaces="immune-guard-grant-v1,immune-guard-grant-v2",valid-after="' + from + '",valid-before="' + to + '" ' + pub + '\n', { mode: 0o600 });
  writeFileSync(clearSigners, clearPrincipal + ' namespaces="immune-guard-mcp-clear-v1" ' + pub + '\n', { mode: 0o600 });
  writeFileSync(clearProfile, 'profile v1\nprincipal ' + clearPrincipal + '\npin ' + fingerprint + '\n', { mode: 0o600 });
  const krlR = spawnSync('/usr/bin/ssh-keygen', ['-q', '-k', '-f', krl], { encoding: 'utf8' });
  assert.equal(krlR.status, 0, krlR.stderr); chmodSync(krl, 0o600);
  return { sshDir, ownerKey, fingerprint, allowedSigners, ownerSigners, clearPrincipal, clearSigners, clearProfile, krl };
}

function buildBrokerHelpers(dir) {
  const hdir = join(dir, 'hlp'); mkdirSync(hdir, { mode: 0o700 });
  const spec = helperSpec(hdir);
  const c1 = spawnSync('cc', [...spec.libFlags, join(ROOT, 'src', 'set-nondumpable.c'), '-o', spec.libPath], { encoding: 'utf8' });
  assert.equal(c1.status, 0, c1.stderr);
  const c2 = spawnSync('cc', [...spec.pcFlags, '-Wall', '-Wextra', join(ROOT, 'src', 'broker-peercred.c'), '-o', spec.pcPath], { encoding: 'utf8' });
  assert.equal(c2.status, 0, c2.stderr);
  return { so: spec.libPath, pc: spec.pcPath };
}

async function startBroker(bdir, sock, ready, H) {
  const child = spawn(process.execPath, [BROKER_BIN, '--socket', sock, '--serve-guard', '--preload', H.so, '--peercred-helper', H.pc, '--ready-file', ready], {
    cwd: bdir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: TMP_BASE },
  });
  spawnedPids.add(child.pid);
  let err = '';
  child.stderr.on('data', (d) => { err += d.toString('utf8'); });
  const exited = new Promise((res) => child.once('exit', (code, sig) => {
    spawnedPids.delete(child.pid);
    res({ code, sig });
  }));
  await waitFor(() => {
    if (child.exitCode !== null) throw new Error('Broker exited early: ' + child.exitCode + ' ' + err);
    return existsSync(ready);
  }, 15000);
  const stop = async () => { try { child.kill('SIGTERM'); } catch {} return exited; };
  return { child, stop, stderr: () => err };
}

test('Interactive watch E2E (normal op): s show, y approve -> executes, n reject -> OWNER_DENIED/do_not_retry, non-TTY fail-closed, q clean exit', { timeout: 120000 }, async () => {
  const ws = join(TMP_BASE, 'ws');
  const initR = runNode(GUARD_CLI, ['init', '--dir', ws, '--client', 'cursor']);
  assert.equal(initR.rc, 0, initR.err + initR.out);

  const upR = runNode(GUARD_CLI, ['up', '--dir', ws]);
  assert.equal(upR.rc, 0, upR.err + upR.out);

  const mcpCfgPath = join(ws, 'mcp', 'guard-mcp.json');
  const approveSock = join(ws, 'run', 'approve.sock');
  const ownerKey = join(ws, 'owner', 'owner_ed25519');
  const bareRepo = join(ws, 'sandbox', 'remote.git');
  const workRepo = join(TMP_BASE, 'work');
  runGit(TMP_BASE, ['clone', '-q', bareRepo, workRepo]);

  // Create two local commits in work repo for approve vs reject tests
  writeFileSync(join(workRepo, 'watch-ok.txt'), 'watch approve ok\n');
  runGit(workRepo, ['add', 'watch-ok.txt']);
  runGit(workRepo, ['commit', '-m', 'watch approve commit']);
  const bundleApprove = join(TMP_BASE, 'approve.bundle');
  runGit(workRepo, ['bundle', 'create', bundleApprove, 'HEAD']);
  const commitApprove = runGit(workRepo, ['rev-parse', 'HEAD']);

  let mcp = null;
  try {
    mcp = startMcpClient(mcpCfgPath);
    await mcp.init();
    await waitFor(() => existsSync(approveSock), 10000);

    // 1. Trigger a normal-risk git_push_commits card
    const bundleApproveB64 = readFileSync(bundleApprove).toString('base64');
    const c1 = await mcp.req(2, 'tools/call', {
      name: 'git_push_commits',
      arguments: {
        ref: 'refs/heads/main',
        new_sha: commitApprove,
        bundle: bundleApproveB64,
      },
    });
    const sc1 = c1.result.structuredContent;
    assert.equal(sc1.status, 'pending_approval', JSON.stringify(sc1));
    assert.match(sc1.pending_id, /^p_[0-9a-f]{32}$/);

    // 2. Non-TTY fail-closed check (real CLI subprocesses with piped "y\n")
    //    BOTH `bin/guard.mjs approve` and `tools/guard-approve-mcp.mjs watch` MUST refuse with GUARD_TTY_REQUIRED!
    const pipedGuard = runNode(GUARD_CLI, ['approve', '--dir', ws], { input: 'y\n' });
    assert.notEqual(pipedGuard.rc, 0, 'guard approve piped stdin must fail closed');
    assert.match(pipedGuard.err, /GUARD_TTY_REQUIRED/, pipedGuard.err);

    const pipedWatch = runNode(APPROVE_MCP, ['watch', '--socket', approveSock, '--key', ownerKey], { input: 'y\n' });
    assert.notEqual(pipedWatch.rc, 0, 'guard-approve-mcp watch piped stdin must fail closed');
    assert.match(pipedWatch.err, /GUARD_TTY_REQUIRED/, pipedWatch.err);

    // Verify bypass flags (--yes, --allow-non-tty, --force) are strictly rejected
    for (const badFlag of ['--yes', '--allow-non-tty', '--force']) {
      const r1 = runNode(GUARD_CLI, ['approve', '--dir', ws, badFlag], { input: 'y\n' });
      assert.equal(r1.rc, 2, 'guard approve must reject ' + badFlag);
      const r2 = runNode(APPROVE_MCP, ['watch', '--dir', ws, badFlag], { input: 'y\n' });
      assert.equal(r2.rc, 2, 'guard-approve-mcp watch must reject ' + badFlag);
    }

    // Confirm pending card was NOT approved by any of the piped attempts
    const stStillPending = (await mcp.req(3, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc1.pending_id } })).result.structuredContent;
    assert.equal(stStillPending.status, 'pending_approval', 'card must still be pending after non-TTY attempts');

    // 3. Run watch loop with injectable TTY stream: 's' (show full statement), then 'y' (approve), then wait for 2nd card and 'n' (reject), then 'q' (quit)
    const stdin = new PassThrough();
    let outBuf = '', errBuf = '';
    const watchPromise = runWatchLoop({
      socket: approveSock,
      key: ownerKey,
      dir: ws,
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 80,
      attachSignals: false,
    });

    // Wait for first card prompt
    await waitFor(() => outBuf.includes('=== ORIMUSU Broker Approval Request ===') && outBuf.includes('[y] approve'), 10000);
    // Press 's' to inspect full statement
    stdin.write('s\n');
    await waitFor(() => outBuf.includes('--- Details & Full Statement ---') && outBuf.includes(sc1.pending_id) && outBuf.includes('[mcp-broker]') && outBuf.includes('--- End Statement ---'), 10000);
    // Press 'y' to approve with real owner SSH key
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('executed\n'), 15000);

    // Verify git push actually executed on the bare repo
    const stAfterApprove = (await mcp.req(4, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc1.pending_id } })).result.structuredContent;
    assert.equal(stAfterApprove.status, 'executed', JSON.stringify(stAfterApprove));
    assert.equal(runGit(bareRepo, ['rev-parse', 'refs/heads/main']), commitApprove, 'bare repo tip advanced to approved commit');

    // 4. Create a second commit & request, then press 'n' in watch loop -> durable OWNER_DENIED / do_not_retry
    writeFileSync(join(workRepo, 'watch-deny.txt'), 'watch deny test\n');
    runGit(workRepo, ['add', 'watch-deny.txt']);
    runGit(workRepo, ['commit', '-m', 'watch deny commit']);
    const bundleDeny = join(TMP_BASE, 'deny.bundle');
    runGit(workRepo, ['bundle', 'create', bundleDeny, 'HEAD']);
    const commitDeny = runGit(workRepo, ['rev-parse', 'HEAD']);
    const bundleDenyB64 = readFileSync(bundleDeny).toString('base64');

    const c2 = await mcp.req(5, 'tools/call', {
      name: 'git_push_commits',
      arguments: {
        ref: 'refs/heads/main',
        new_sha: commitDeny,
        bundle: bundleDenyB64,
      },
    });
    const sc2 = c2.result.structuredContent;
    assert.equal(sc2.status, 'pending_approval', JSON.stringify(sc2));

    await waitFor(() => (outBuf.match(/=== ORIMUSU Broker Approval Request ===/g) || []).length >= 2, 10000);
    stdin.write('n\n');
    await waitFor(() => outBuf.includes('withdrawn: human rejection recorded'), 10000);

    // Verify guard_status reports REJECTED + human_rejected + do_not_retry
    const stDenied = (await mcp.req(6, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc2.pending_id } })).result.structuredContent;
    assert.equal(stDenied.decision, 'REJECTED', JSON.stringify(stDenied));
    assert.equal(stDenied.human_rejected, true);
    assert.equal(stDenied.do_not_retry, true);

    // Verify identical retry is blocked fail-closed
    const retry = (await mcp.req(7, 'tools/call', {
      name: 'git_push_commits',
      arguments: {
        ref: 'refs/heads/main',
        new_sha: commitDeny,
        bundle: bundleDenyB64,
      },
    })).result.structuredContent;
    assert.equal(retry.decision, 'REJECTED', JSON.stringify(retry));
    assert.equal(retry.human_rejected, true);
    assert.equal(retry.do_not_retry, true);
    assert.match(String(retry.code || ''), /REJECTED_RETRY_BLOCKED|DENIED_CONTENT_RESUBMITTED|OWNER_DENIED/);

    // Verify bare repo tip did NOT advance to denied commit
    assert.equal(runGit(bareRepo, ['rev-parse', 'refs/heads/main']), commitApprove);

    // 5. Press 'q' to quit cleanly
    stdin.write('q\n');
    const rc = await watchPromise;
    assert.equal(rc, 0, 'watch loop exited cleanly on q; stderr=' + errBuf);
    assert.match(outBuf, /Exiting approval watch/);
  } finally {
    if (mcp) await mcp.stop();
    runNode(GUARD_CLI, ['down', '--dir', ws]);
  }
});

test('Interactive watch E2E (HIGH RISK op): bare "y" is REFUSED; explicit "approve <short-id>" approves & executes', { timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'hr-')); chmodSync(dir, 0o700);
  const keys = setupKeys(dir);
  const H = buildBrokerHelpers(dir);
  const uid = process.getuid();

  const stripeKey = 'rk_test_watch_hr_canary_0123456789';
  const stripeKeyFile = join(dir, 'stripe.key');
  writeFileSync(stripeKeyFile, stripeKey + '\n', { mode: 0o600 });
  const mockStripe = createMockStripeServer({
    expectedApiKey: stripeKey,
    paymentIntents: { pi_watch_hr1: { amount: 5000, currency: 'jpy' } },
  });
  const { origin: stripeOrigin } = await mockStripe.start();

  let broker = null, mcp = null;
  try {
    const opDir = join(dir, 'op'); mkdirSync(opDir, { mode: 0o700 });
    cpSync(join(STRIPE_OP_DIR, 'stripe-test-refund.mjs'), join(opDir, 'stripe-test-refund.mjs'));
    cpSync(join(STRIPE_OP_DIR, 'actuators.json'), join(opDir, 'actuators.json'));
    chmodSync(join(opDir, 'stripe-test-refund.mjs'), 0o600);
    chmodSync(join(opDir, 'actuators.json'), 0o600);
    const manPath = join(opDir, 'actuators.json');

    const bdir = join(dir, 'brk'); mkdirSync(bdir, { mode: 0o700 });
    const brokerSock = join(TMP_BASE, 'hb.sock');
    const approveSock = join(TMP_BASE, 'ha.sock');
    assert.ok(Buffer.byteLength(brokerSock) <= socketPathMax());
    assert.ok(Buffer.byteLength(approveSock) <= socketPathMax());
    const bReady = join(bdir, 'b.ready');
    const hmacKey = join(bdir, 'ev.key');
    writeFileSync(hmacKey, randomBytes(32), { mode: 0o600 });

    const exp = new Date(Date.now() + 3600000).toISOString();
    const delPre = { v: 1, delegator: 'owner:local', agent: 'agent:hr', op_kind: 'stripetest.refund', target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_watch_*' }, conditions: [], expires_at: exp, approval: 'pre' };
    const delPath = join(bdir, 'delegations.json');
    writeFileSync(delPath, JSON.stringify([delPre]), { mode: 0o600 });
    const delPreSha = delegationSha(delPre);

    writeFileSync(join(bdir, 'guard-broker.json'), JSON.stringify({
      evidence_key_path: hmacKey,
      allowed_uids: [uid],
      delegations_path: delPath,
      agents: { 'agent:hr': [uid] },
      actuators: { 'stripetest.refund': { api_base: stripeOrigin, key_file: stripeKeyFile, http_timeout_ms: 5000, max_list_pages: 3 } },
      actuator_manifest: manPath,
      approval: { mode: 'test', allowed_signers: keys.allowedSigners, krl: keys.krl, sig_dir: keys.sshDir },
      grants: { owner_signers: keys.ownerSigners, krl: keys.krl, principal: 'owner@orimusu', sig_dir: keys.sshDir },
      prepare_rate: { window_ms: 60000, max: 60 },
    }), { mode: 0o600 });

    broker = await startBroker(bdir, brokerSock, bReady, H);

    const charterDir = join(dir, 'charter');
    assert.equal(runNode(CHARTER_CLI, [
      'init', '--dir', charterDir, '--id', 'hr', '--profile', 'light',
      '--broker-socket', brokerSock, '--agent', 'agent:hr',
      '--delegation', 'stripetest.refund=' + delPreSha,
      '--tools', 'stripe_test_refund', '--expires-at', exp, '--purpose', 'watch high-risk E2E',
    ]).rc, 0);
    assert.equal(runNode(CHARTER_CLI, ['sign', '--dir', charterDir, '--key', keys.ownerKey, '--local']).rc, 0);

    const mcpDir = join(dir, 'mcp'); mkdirSync(mcpDir, { mode: 0o700 });
    const storeDir = join(mcpDir, 'st'); mkdirSync(storeDir, { mode: 0o700 });
    const rcvDir = join(mcpDir, 'rcv'); mkdirSync(rcvDir, { mode: 0o700 });
    const expose = ['stripe_test_refund'];
    const pin = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['tool-list', '--manifest', manPath, ...expose]).out.trim();
    const s4Pin = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['s4-tree', ROOT, '--owner-uid', String(uid)]).out.trim();
    const mcpCfgPath = join(mcpDir, 'guard-mcp.json');
    writeFileSync(mcpCfgPath, JSON.stringify({
      version: 1,
      profile: 'light',
      expose,
      tool_table_pin: pin,
      actuator_manifest: manPath,
      guard_host_uids: [],
      guard_uid_enabled: false,
      block_store_path: join(storeDir, 'block.jsonl'),
      nonce_store_path: join(storeDir, 'nonce.jsonl'),
      owner_clear: {
        namespace: 'immune-guard-mcp-clear-v1',
        principal: keys.clearPrincipal,
        allowed_signers: keys.clearSigners,
        profile: keys.clearProfile,
        krl: keys.krl,
      },
      lock_path: join(mcpDir, 'shell.lock'),
      approval_receiver: { socket_path: approveSock, journal_path: join(rcvDir, 'rcv.jsonl') },
      guard_wiring: {
        s4_dir: ROOT,
        s4_src_sha256: s4Pin,
        host_module: join(ROOT, 'src', 'mcp', 'prod-host.mjs'),
        host_options: {
          profile: 'light',
          signer_mode: 'local',
          broker_socket: brokerSock,
          agent: 'agent:hr',
          delegations: { 'stripetest.refund': delPreSha },
          charter_dir: charterDir,
          charter_id: 'hr',
          signer: { allowed_signers: keys.allowedSigners, krl: keys.krl, sig_dir: keys.sshDir },
          labels: join(ROOT, 'config', 'labels.default.json'),
        },
      },
    }), { mode: 0o600 });

    mcp = startMcpClient(mcpCfgPath);
    await mcp.init();
    await waitFor(() => existsSync(approveSock), 10000);

    const callR = await mcp.req(2, 'tools/call', {
      name: 'stripe_test_refund',
      arguments: {
        pi_id: 'pi_watch_hr1',
        refund_minor: 500,
        currency_code: 'JPY',
        reason: 'requested_by_customer',
      },
    });
    const sc = callR.result.structuredContent;
    assert.equal(sc.status, 'pending_approval', JSON.stringify(sc));

    const stdin = new PassThrough();
    let outBuf = '', errBuf = '';
    const watchPromise = runWatchLoop({
      socket: approveSock,
      key: keys.ownerKey,
      ns: 'immune-guard-test-v1',
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 80,
      attachSignals: false,
    });

    const token = highRiskConfirmToken(sc.pending_id);
    await waitFor(() => outBuf.includes('[HIGH RISK · IRREVERSIBLE]') && outBuf.includes(token), 10000);

    // 1. Bare "y" MUST be refused and card MUST remain pending!
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('Refused: bare "y" cannot approve a HIGH RISK operation'), 10000);
    const stMid = (await mcp.req(3, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc.pending_id } })).result.structuredContent;
    assert.equal(stMid.status, 'pending_approval', 'bare y must NOT approve high-risk op');

    // 2. Explicit confirmation token approves and executes!
    stdin.write(token + '\n');
    await waitFor(() => outBuf.includes('executed\n'), 15000);
    const stDone = (await mcp.req(4, 'tools/call', { name: 'guard_status', arguments: { pending_id: sc.pending_id } })).result.structuredContent;
    assert.equal(stDone.status, 'executed', JSON.stringify(stDone));

    stdin.write('q\n');
    const rc = await watchPromise;
    assert.equal(rc, 0, errBuf);
  } finally {
    if (mcp) await mcp.stop();
    if (broker) await broker.stop();
    await mockStripe.stop();
  }
});

test('Interactive watch: expired pending request is handled safely without crashing and returns to waiting', { timeout: 30000 }, async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'exp-')); chmodSync(dir, 0o700);
  const keys = setupKeys(dir);
  const sock = join(TMP_BASE, 'exp.sock');
  const stmt = cardStatement('git.push_commits', 'git-commits:refs/heads/main', 'short ttl');
  const stmtSha = sha(Buffer.from(stmt));
  const pid = 'p_' + 'a'.repeat(32);
  let expAt = new Date(Date.now() + 250).toISOString();

  const srv = createServer((c) => {
    let b = '';
    c.on('data', (d) => {
      b += d.toString('utf8');
      const i = b.indexOf('\n');
      if (i < 0) return;
      const msg = JSON.parse(b.slice(0, i));
      if (msg.op === 'list') {
        const cards = Date.now() < Date.parse(expAt)
          ? [{ pending_id: pid, op_kind: 'git.push_commits', target: 'git-commits:refs/heads/main', expires_at: expAt, statement_sha256: stmtSha, statement: stmt }]
          : [];
        c.end(JSON.stringify({ ok: true, cards }) + '\n');
      } else {
        c.end(JSON.stringify({ ok: false, code: 'UNKNOWN_PENDING_ID' }) + '\n');
      }
    });
  });
  await new Promise((res) => srv.listen(sock, res));
  try {
    const stdin = new PassThrough();
    let outBuf = '', errBuf = '';
    const watchPromise = runWatchLoop({
      socket: sock,
      key: keys.ownerKey,
      ns: 'immune-guard-test-v1',
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 60,
      attachSignals: false,
    });
    await waitFor(() => outBuf.includes('=== ORIMUSU Broker Approval Request ==='), 5000);
    await waitFor(() => outBuf.includes('[expired]'), 5000);
    stdin.write('q\n');
    const rc = await watchPromise;
    assert.equal(rc, 0, errBuf);
  } finally {
    await new Promise((res) => srv.close(res));
  }
});

test('Interactive watch security & platform checks: GUARD_KEY_BAD_MODE, GUARD_UNSUPPORTED_OS (win32), darwin accepted, parseArgs', async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'sec-')); chmodSync(dir, 0o700);
  const badKey = join(dir, 'open_key');
  writeFileSync(badKey, 'dummy\n', { mode: 0o644 });
  chmodSync(badKey, 0o644);
  const kv = validateOwnerKey(badKey);
  assert.equal(kv.ok, false);
  assert.equal(kv.code, 'GUARD_KEY_BAD_MODE');

  let err1 = '';
  const rcBadMode = await runWatchLoop({
    socket: join(TMP_BASE, 'none.sock'),
    key: badKey,
    stdin: new PassThrough(),
    out: () => {},
    err: (s) => { err1 += s; },
    isTTY: true,
    attachSignals: false,
  });
  assert.equal(rcBadMode, 2);
  assert.match(err1, /GUARD_KEY_BAD_MODE/);

  // win32 fails closed with GUARD_UNSUPPORTED_OS
  let errWin = '';
  const rcWin = await runWatchLoop({
    socket: join(TMP_BASE, 'none.sock'),
    key: badKey,
    stdin: new PassThrough(),
    out: () => {},
    err: (s) => { errWin += s; },
    isTTY: true,
    platform: 'win32',
    attachSignals: false,
  });
  assert.equal(rcWin, 2);
  assert.match(errWin, /GUARD_UNSUPPORTED_OS/);

  // darwin is accepted (reaches TTY check, not GUARD_UNSUPPORTED_OS)
  let errMac = '';
  const rcMac = await runWatchLoop({
    socket: join(TMP_BASE, 'none.sock'),
    key: badKey,
    stdin: new PassThrough(),
    out: () => {},
    err: (s) => { errMac += s; },
    isTTY: false,
    platform: 'darwin',
    attachSignals: false,
  });
  assert.equal(rcMac, 2);
  assert.match(errMac, /GUARD_TTY_REQUIRED/);

  // parseArgs accepts watch --dir and rejects unknown bypass flags
  const parsed = parseApproveArgs(['watch', '--dir', dir]);
  assert.equal(parsed.cmd, 'watch');
  assert.equal(parsed.socket, join(resolve(dir), 'run', 'approve.sock'));
  assert.throws(() => parseApproveArgs(['watch', '--dir', dir, '--yes']), /unknown option/);
  assert.throws(() => parseApproveArgs(['watch', '--dir', dir, '--allow-non-tty']), /unknown option/);
});

test('Approval card What happens (mcp-broker): long values end with "... (press s for full)" within the 160-char limit; short values get no suffix', { timeout: 30000 }, async () => {
  const dir = mkdtempSync(join(TMP_BASE, 'wh-')); chmodSync(dir, 0o700);
  const keys = setupKeys(dir);
  const HINT = '... (press s for full)';
  const longNote = 'deploy ' + JSON.stringify({ environment: 'staging', artifact_sha: 'a'.repeat(40), release: 'r'.repeat(120), note: 'long json arguments' });
  const shortNote = 'short ttl deploy to staging';
  assert.ok(longNote.length > 160);
  const cases = [
    { pid: 'p_' + 'b'.repeat(32), note: longNote, long: true },
    { pid: 'p_' + 'c'.repeat(32), note: shortNote, long: false },
  ];
  for (const c of cases) {
    const sock = join(TMP_BASE, 'wh-' + c.pid.slice(2, 3) + '.sock');
    const stmt = cardStatement('git.push_commits', 'git-commits:refs/heads/main', 'payload: ' + c.note);
    const stmtSha = sha(Buffer.from(stmt));
    const expAt = new Date(Date.now() + 600000).toISOString();
    const srv = createServer((conn) => {
      let b = '';
      conn.on('data', (d) => {
        b += d.toString('utf8');
        const i = b.indexOf('\n');
        if (i < 0) return;
        const msg = JSON.parse(b.slice(0, i));
        if (msg.op === 'list') {
          conn.end(JSON.stringify({ ok: true, cards: [{ pending_id: c.pid, op_kind: 'git.push_commits', target: 'git-commits:refs/heads/main', expires_at: expAt, statement_sha256: stmtSha, statement: stmt }] }) + '\n');
        } else {
          conn.end(JSON.stringify({ ok: false, code: 'UNKNOWN_PENDING_ID' }) + '\n');
        }
      });
    });
    await new Promise((res) => srv.listen(sock, res));
    try {
      const stdin = new PassThrough();
      let outBuf = '', errBuf = '';
      const watchPromise = runWatchLoop({
        socket: sock, key: keys.ownerKey, ns: 'immune-guard-test-v1', stdin,
        out: (s) => { outBuf += s; }, err: (s) => { errBuf += s; },
        isTTY: true, pollMs: 60, attachSignals: false,
      });
      await waitFor(() => outBuf.includes('[s] show full statement') || outBuf.includes('[s] show'), 5000);
      stdin.write('q\n');
      assert.equal(await watchPromise, 0, errBuf);
      assert.ok(outBuf.includes('  Summary      : '), outBuf);
      const line = outBuf.split('\n').find((l) => l.startsWith('  What happens : '));
      assert.ok(line, outBuf);
      const value = line.slice('  What happens : '.length);
      assert.ok(value.length <= 160, 'What happens value must fit the 160-char display limit, got ' + value.length);
      if (c.long) {
        assert.ok(value.endsWith(HINT), 'long What happens must end with the hint: ' + value);
        assert.ok(('payload: ' + longNote).startsWith(value.slice(0, value.length - HINT.length)), 'kept prefix must be the start of the full value');
      } else {
        assert.equal(value, 'payload: ' + shortNote);
        assert.ok(!outBuf.includes(HINT), 'short What happens must not get the suffix');
      }
    } finally {
      await new Promise((res) => srv.close(res));
    }
  }
  // Pure formatter checks: exactly at the limit -> unchanged; one over -> hint, total within limit.
  const exact = 'x'.repeat(160);
  assert.equal(whatForWatch(exact, exact), exact);
  const over = 'y'.repeat(161);
  const t = whatForWatch(over, over.slice(0, 160));
  assert.ok(t.endsWith(HINT) && t.length <= 160);
});
