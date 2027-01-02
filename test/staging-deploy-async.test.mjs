// Phase 2 E2E + Unit Test: Async / Long-Running Staging Deploy Job Lifecycle + Independent Artifact SHA Read-Back Verification
// Tests real tools/guard-broker.mjs + real bin/guard-mcp.mjs + real tools/guard-approve-mcp.mjs + examples/ops/staging-deploy/
// 100% offline, zero external network, zero real keys, zero /tmp usage.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, readFileSync, rmSync, chmodSync, existsSync, unlinkSync, cpSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHmac } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { delegationSha } from '../src/delegation.mjs';
import { buildStatement } from '../src/approval.mjs';
import { statementBindField } from '../src/actuate-prepare.mjs';
import { createActuatorEngine } from '../src/actuate.mjs';
import { buildGrantStatement } from '../src/grant.mjs';
import { loadActuators } from '../src/actuators/load.mjs';
import { REGISTRY } from '../src/actuators/index.mjs';
import { computeListSha256 } from '../src/mcp/tool-table.mjs';
import { loadMcpManifestTools } from '../src/mcp/manifest-tools.mjs';
import { helperSpec } from '../src/platform.mjs';
import { createMockStagingServer } from '../examples/ops/staging-deploy/mock-staging-server.mjs';
import { sockDir } from './helpers/sock-dir.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BROKER = join(ROOT, 'tools', 'guard-broker.mjs');
const GUARD_MCP = join(ROOT, 'bin', 'guard-mcp.mjs');
const APPROVE_MCP = join(ROOT, 'tools', 'guard-approve-mcp.mjs');
const CHARTER_CLI = join(ROOT, 'tools', 'guard-charter.mjs');
const LABELS_FILE = join(ROOT, 'config', 'labels.default.json');
const DEPLOY_OP_DIR = join(ROOT, 'examples', 'ops', 'staging-deploy');

const BASE = sockDir('sd-', 24);
const spawnedPids = new Set();
test.after(() => {
  for (const pid of spawnedPids) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  rmSync(BASE, { recursive: true, force: true });
});

const runNode = (script, args, extraEnv = {}) => {
  const r = spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    env: { PATH: '/usr/bin:/bin', TMPDIR: process.env.TMPDIR ?? BASE, ...extraEnv },
    timeout: 30000,
  });
  return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
};

const runNodeAsync = (script, args, extraEnv = {}) => new Promise((resolve) => {
  const c = spawn(process.execPath, [script, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: process.env.TMPDIR ?? BASE, ...extraEnv },
  });
  let out = '', err = '';
  c.stdout.on('data', (d) => { out += d.toString('utf8'); });
  c.stderr.on('data', (d) => { err += d.toString('utf8'); });
  c.once('exit', (rc) => resolve({ rc, out, err }));
});

function setupKeys(dir) {
  const sshDir = join(dir, 'ssh'); mkdirSync(sshDir, { mode: 0o700 });
  const ownerKey = join(sshDir, 'owner_ed25519');
  const kr = spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'p2-owner', '-f', ownerKey], { encoding: 'utf8' });
  assert.equal(kr.status, 0, kr.stderr);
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
  const hs = helperSpec(dir);
  assert.equal(spawnSync('cc', [...hs.libFlags, '-o', hs.libPath, join(ROOT, 'src', 'set-nondumpable.c')], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync('cc', [...hs.pcFlags, '-o', hs.pcPath, join(ROOT, 'src', 'broker-peercred.c')], { encoding: 'utf8' }).status, 0);
  return { so: hs.libPath, pc: hs.pcPath };
}

async function startBroker(bdir, bSock, bReady, H) {
  if (existsSync(bReady)) try { unlinkSync(bReady); } catch {}
  const child = spawn(process.execPath, [BROKER, '--socket', bSock, '--serve-guard', '--preload', H.so, '--peercred-helper', H.pc, '--ready-file', bReady], {
    cwd: bdir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: process.env.TMPDIR ?? BASE },
  });
  spawnedPids.add(child.pid);
  let err = '';
  child.stderr.on('data', (d) => { err += d.toString('utf8'); });
  const exited = new Promise((res) => child.once('exit', (code, sig) => { spawnedPids.delete(child.pid); res({ code, sig }); }));
  const deadline = Date.now() + 10000;
  while (!existsSync(bReady)) {
    if (child.exitCode !== null) throw new Error('Broker exited early: ' + child.exitCode + ' ' + err);
    if (Date.now() > deadline) throw new Error('Broker ready timeout: ' + err);
    await new Promise((r) => setTimeout(r, 25));
  }
  return {
    child,
    stop: async () => { try { child.kill('SIGTERM'); } catch {} await exited; },
    stderr: () => err,
  };
}

function createMcpClient(cfgPath) {
  const child = spawn(process.execPath, [GUARD_MCP, cfgPath], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { PATH: '/usr/bin:/bin', TMPDIR: process.env.TMPDIR ?? BASE },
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
      if (msg.id !== undefined && waiters.has(msg.id)) { const w = waiters.get(msg.id); waiters.delete(msg.id); w(msg); }
    }
  });
  const exited = new Promise((res) => child.once('exit', (code, sig) => {
    spawnedPids.delete(child.pid);
    for (const [, w] of waiters) w({ __exited: true, code, sig, stderr });
    waiters.clear();
    res({ code, sig });
  }));
  const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
  const req = (id, method, params) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('MCP timeout id=' + id + ' stderr=' + stderr)), 25000);
    waiters.set(id, (m) => { clearTimeout(timer); if (m && m.__exited) reject(new Error('MCP exited ' + m.code + ' stderr=' + m.stderr)); else resolve(m); });
    send({ jsonrpc: '2.0', id, method, params });
  });
  const init = async () => {
    const r = await req(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'p2-async-e2e', version: '1.0' } });
    assert.ok(r.result && r.result.serverInfo, 'initialize ok');
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return r;
  };
  const stop = async () => { try { child.stdin.end(); } catch {} try { child.kill('SIGTERM'); } catch {} return exited; };
  return { child, exited, send, req, init, stop, stderr: () => stderr };
}

const parseSc = (reply) => {
  assert.ok(reply && reply.result && reply.result.structuredContent, 'structuredContent present: ' + JSON.stringify(reply));
  return reply.result.structuredContent;
};

const SHA_INITIAL = '1111111111111111111111111111111111111111';
const SHA_REL_V2  = '2222222222222222222222222222222222222222';
const SHA_REL_V3  = '3333333333333333333333333333333333333333';
const SHA_ROGUE   = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
const SHA_REL_V4  = '4444444444444444444444444444444444444444';
const SHA_REL_V5  = '5555555555555555555555555555555555555555';
const SHA_REL_V6  = '6666666666666666666666666666666666666666';

test('Phase 2 E2E: async staging deploy lifecycle (started -> running -> succeeded MATCH, MISMATCH fail-closed, failed/timed_out, and human deny)', { timeout: 180000 }, async () => {
  const work = join(BASE, 'e2e');
  mkdirSync(work, { mode: 0o700 });
  const bdir = join(work, 'b');
  const mdir = join(work, 'm');
  const opDir = join(work, 'ops');
  const sigDir = join(work, 'sig');
  mkdirSync(bdir, { mode: 0o700 });
  mkdirSync(mdir, { mode: 0o700 });
  mkdirSync(opDir, { mode: 0o700 });
  mkdirSync(sigDir, { mode: 0o700 });

  const K = setupKeys(work);
  const H = buildBrokerHelpers(work);

  cpSync(join(DEPLOY_OP_DIR, 'actuators.json'), join(opDir, 'actuators.json'));
  cpSync(join(DEPLOY_OP_DIR, 'staging-deploy.mjs'), join(opDir, 'staging-deploy.mjs'));
  chmodSync(join(opDir, 'actuators.json'), 0o600);
  chmodSync(join(opDir, 'staging-deploy.mjs'), 0o600);
  const manifestPath = join(opDir, 'actuators.json');

  const token = 'stg_e2e_token_' + randomBytes(8).toString('hex');
  const tokenFile = join(bdir, 'staging.token');
  writeFileSync(tokenFile, token + '\n', { mode: 0o600 });

  const mock = createMockStagingServer({
    expectedToken: token,
    environments: {
      staging: { active_artifact_sha: SHA_INITIAL, deployment_id: 'dep_init' },
    },
    pollsToRunning: 1,
    pollsToTerminal: 2,
  });
  const { origin } = await mock.start();
  let broker = null, mcp = null;
  try {
  const bSock = join(BASE, 'b.s');
  const bReady = join(bdir, 'ready.json');
  const aSock = join(BASE, 'a.s');
  const uid = process.getuid();

  const exp = new Date(Date.now() + 3600000).toISOString();
  const delRec = {
    v: 1,
    delegator: 'owner:local',
    agent: 'agent:p2',
    op_kind: 'deploy.staging_release',
    target: { kind: 'deploy_env', id_pattern: 'deploy:staging' },
    conditions: [],
    expires_at: exp,
    approval: 'card',
  };
  const delSha = delegationSha(delRec);
  const delFile = join(bdir, 'delegations.json');
  writeFileSync(delFile, JSON.stringify([delRec], null, 2) + '\n', { mode: 0o600 });

  const evKeyFile = join(bdir, 'evidence.key');
  writeFileSync(evKeyFile, randomBytes(32), { mode: 0o600 });

  const brokerCfg = {
    evidence_key_path: evKeyFile,
    allowed_uids: [uid],
    delegations_path: delFile,
    agents: { 'agent:p2': [uid] },
    actuator_manifest: manifestPath,
    approval: {
      mode: 'test',
      allowed_signers: K.allowedSigners,
      krl: K.krl,
      sig_dir: sigDir,
    },
    grants: { owner_signers: K.ownerSigners, krl: K.krl, principal: 'owner@orimusu', sig_dir: sigDir },
    prepare_rate: { window_ms: 60000, max: 60 },
    actuators: {
      'deploy.staging_release': {
        api_base: origin,
        token_file: tokenFile,
        http_timeout_ms: 5000,
      },
    },
  };
  writeFileSync(join(bdir, 'guard-broker.json'), JSON.stringify(brokerCfg, null, 2) + '\n', { mode: 0o600 });

  broker = await startBroker(bdir, bSock, bReady, H);

  // Build charter & MCP config
  const charterDir = join(work, 'charter');
  const cInit = runNode(CHARTER_CLI, [
    'init', '--dir', charterDir, '--id', 'p2-async', '--profile', 'light',
    '--broker-socket', bSock, '--agent', 'agent:p2',
    '--delegation', 'deploy.staging_release=' + delSha,
    '--tools', 'deploy_staging_release', '--expires-at', exp, '--purpose', 'p2 async staging deploy E2E',
  ]);
  assert.equal(cInit.rc, 0, 'charter init failed: ' + cInit.err + cInit.out);
  const cSign = runNode(CHARTER_CLI, ['sign', '--dir', charterDir, '--key', K.ownerKey, '--local']);
  assert.equal(cSign.rc, 0, 'charter sign failed: ' + cSign.err + cSign.out);

  const expose = ['deploy_staging_release'];
  const pinRes = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['tool-list', '--manifest', manifestPath, ...expose]);
  assert.equal(pinRes.rc, 0, 'mcp-pin tool-list failed: ' + pinRes.err);
  const toolPin = pinRes.out.trim();
  const pinS4 = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['s4-tree', ROOT, '--owner-uid', String(uid)]);
  assert.equal(pinS4.rc, 0, 'mcp-pin s4-tree failed: ' + pinS4.err);
  const s4Pin = pinS4.out.trim();

  const storeDir = join(mdir, 'st'); mkdirSync(storeDir, { mode: 0o700 });
  const recvDir = join(mdir, 'rcv'); mkdirSync(recvDir, { mode: 0o700 });

  const mcpCfgPath = join(mdir, 'guard-mcp.json');
  const mcpCfg = {
    version: 1,
    profile: 'light',
    expose,
    actuator_manifest: manifestPath,
    tool_table_pin: toolPin,
    guard_host_uids: [],
    guard_uid_enabled: false,
    block_store_path: join(storeDir, 'block.jsonl'),
    nonce_store_path: join(storeDir, 'nonce.jsonl'),
    owner_clear: {
      namespace: 'immune-guard-mcp-clear-v1',
      principal: K.clearPrincipal,
      allowed_signers: K.clearSigners,
      profile: K.clearProfile,
      krl: K.krl,
    },
    lock_path: join(mdir, 'shell.lock'),
    guard_wiring: {
      s4_dir: ROOT,
      s4_src_sha256: s4Pin,
      host_module: join(ROOT, 'src', 'mcp', 'prod-host.mjs'),
      host_options: {
        profile: 'light',
        signer_mode: 'local',
        broker_socket: bSock,
        agent: 'agent:p2',
        delegations: { 'deploy.staging_release': delSha },
        charter_dir: charterDir,
        charter_id: 'p2-async',
        labels: LABELS_FILE,
        signer: {
          allowed_signers: K.allowedSigners,
          krl: K.krl,
          sig_dir: sigDir,
        },
      },
    },
    approval_receiver: {
      socket_path: aSock,
      journal_path: join(recvDir, 'rcv.jsonl'),
    },
  };
  writeFileSync(mcpCfgPath, JSON.stringify(mcpCfg, null, 2) + '\n', { mode: 0o600 });

  mcp = createMcpClient(mcpCfgPath);
    await mcp.init();
    let rpcId = 10;

    // ------------------------------------------------------------------
    // Scenario 1: Happy Path (async start -> running -> succeeded MATCH)
    // ------------------------------------------------------------------
    const call1 = await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: {
        env: 'staging',
        artifact_sha: SHA_REL_V2,
        expected_current_sha: SHA_INITIAL,
        note: 'Release v2 to staging',
      },
    });
    const sc1 = parseSc(call1);
    assert.equal(sc1.status, 'pending_approval', JSON.stringify(sc1));
    const pid1 = sc1.pending_id;

    // Approve via real guard-approve-mcp -> returns started immediately (no sync timeout)
    const ap1 = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', aSock, '--pending-id', pid1, '--key', K.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'deploy:staging',
    ]);
    assert.equal(ap1.rc, 0, 'approve1 failed: ' + ap1.out + ' ' + ap1.err);
    assert.match(ap1.out.trim(), /^started\nStarted \(attempt [0-9a-f]{12}\): read-back pending\.$/, ap1.out);

    // Poll 1: guard_status -> running (verification PENDING)
    const st1a = parseSc(await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid1 } }));
    assert.equal(st1a.status, 'running', JSON.stringify(st1a));
    assert.ok(typeof st1a.job_id === 'string' && st1a.job_id.startsWith('dep_'), JSON.stringify(st1a));
    assert.equal(st1a.job_status, 'running');
    assert.equal(st1a.verification, 'PENDING');

    // Poll 2: guard_status -> succeeded + independent read-back MATCH (E3)
    const st1bReply = await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid1 } });
    const st1b = parseSc(st1bReply);
    assert.equal(st1bReply.result.isError, false);
    assert.equal(st1b.status, 'succeeded', JSON.stringify(st1b));
    assert.equal(st1b.job_id, st1a.job_id);
    assert.equal(st1b.job_status, 'succeeded');
    assert.equal(st1b.verification, 'MATCH');
    assert.equal(st1b.evidence_tier, 'E3');
    assert.equal(st1b.expected_env, 'staging');
    assert.equal(st1b.observed_env, 'staging');
    assert.equal(st1b.expected_artifact_sha, SHA_REL_V2);
    assert.equal(st1b.observed_artifact_sha, SHA_REL_V2);
    assert.equal(mock.getCurrent('staging').active_artifact_sha, SHA_REL_V2);

    // ------------------------------------------------------------------
    // Scenario 2: Artifact SHA Mismatch (fail-closed MISMATCH)
    // ------------------------------------------------------------------
    mock.setFaultMode('mismatch', { mismatch_sha: SHA_ROGUE });
    const call2 = await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: {
        env: 'staging',
        artifact_sha: SHA_REL_V3,
        expected_current_sha: SHA_REL_V2,
        note: 'Release v3 with concurrent deploy race',
      },
    });
    const sc2 = parseSc(call2);
    assert.equal(sc2.status, 'pending_approval', JSON.stringify(sc2));
    const pid2 = sc2.pending_id;

    const ap2 = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', aSock, '--pending-id', pid2, '--key', K.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'deploy:staging',
    ]);
    assert.equal(ap2.rc, 0, 'approve2 failed: ' + ap2.out + ' ' + ap2.err);
    assert.match(ap2.out.trim(), /^started\nStarted \(attempt [0-9a-f]{12}\): read-back pending\.$/);

    // Poll 1 -> running
    const st2a = parseSc(await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid2 } }));
    assert.equal(st2a.status, 'running', JSON.stringify(st2a));

    // Poll 2 -> FAIL-CLOSED MISMATCH (isError: true, ARTIFACT_SHA_MISMATCH)
    const st2bReply = await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid2 } });
    const st2b = parseSc(st2bReply);
    assert.equal(st2bReply.result.isError, true, 'mismatch must be isError:true');
    assert.equal(st2b.status, 'mismatch', JSON.stringify(st2b));
    assert.equal(st2b.code, 'ARTIFACT_SHA_MISMATCH', JSON.stringify(st2b));
    assert.equal(st2b.verification, 'MISMATCH');
    assert.equal(st2b.expected_env, 'staging');
    assert.equal(st2b.observed_env, 'staging');
    assert.equal(st2b.expected_artifact_sha, SHA_REL_V3);
    assert.equal(st2b.observed_artifact_sha, SHA_ROGUE);

    // ------------------------------------------------------------------
    // Scenario 3a: Job Failure (failed)
    // ------------------------------------------------------------------
    mock.setFaultMode('failed');
    const call3 = await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: {
        env: 'staging',
        artifact_sha: SHA_REL_V4,
        expected_current_sha: SHA_ROGUE,
        note: 'Release v4 expected to fail',
      },
    });
    const pid3 = parseSc(call3).pending_id;
    const ap3 = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', aSock, '--pending-id', pid3, '--key', K.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'deploy:staging',
    ]);
    assert.equal(ap3.rc, 0, ap3.err);
    assert.match(ap3.out.trim(), /^started\nStarted \(attempt [0-9a-f]{12}\): read-back pending\.$/);

    const st3a = parseSc(await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid3 } }));
    assert.equal(st3a.status, 'running');
    const st3bReply = await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid3 } });
    const st3b = parseSc(st3bReply);
    assert.equal(st3bReply.result.isError, true);
    assert.equal(st3b.status, 'failed', JSON.stringify(st3b));
    assert.equal(st3b.code, 'JOB_FAILED');
    assert.equal(st3b.job_status, 'failed');
    assert.equal(st3b.verification, 'FAILED');

    // ------------------------------------------------------------------
    // Scenario 3b: Job Timeout (timed_out)
    // ------------------------------------------------------------------
    mock.setFaultMode('timed_out');
    const call4 = await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: {
        env: 'staging',
        artifact_sha: SHA_REL_V5,
        expected_current_sha: SHA_ROGUE,
        note: 'Release v5 expected to time out',
      },
    });
    const pid4 = parseSc(call4).pending_id;
    const ap4 = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', aSock, '--pending-id', pid4, '--key', K.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'deploy:staging',
    ]);
    assert.equal(ap4.rc, 0, ap4.err);
    assert.match(ap4.out.trim(), /^started\nStarted \(attempt [0-9a-f]{12}\): read-back pending\.$/);

    const st4a = parseSc(await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid4 } }));
    assert.equal(st4a.status, 'running');
    const st4bReply = await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid4 } });
    const st4b = parseSc(st4bReply);
    assert.equal(st4bReply.result.isError, true);
    assert.equal(st4b.status, 'failed', JSON.stringify(st4b));
    assert.equal(st4b.code, 'JOB_TIMED_OUT');
    assert.equal(st4b.job_status, 'timed_out');
    assert.equal(st4b.verification, 'FAILED');

    // ------------------------------------------------------------------
    // Scenario 4: Human Deny -> 0 jobs started + durable retry block
    // ------------------------------------------------------------------
    mock.setFaultMode('match');
    const jobsBeforeDeny = mock.getJobs().length;
    const denyArgs = {
      env: 'staging',
      artifact_sha: SHA_REL_V6,
      expected_current_sha: SHA_ROGUE,
      note: 'Release v6 to be denied by owner',
    };
    const call5 = await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: denyArgs,
    });
    const pid5 = parseSc(call5).pending_id;
    const dn = await runNodeAsync(APPROVE_MCP, ['deny', '--socket', aSock, '--pending-id', pid5]);
    assert.equal(dn.rc, 0, dn.out + ' ' + dn.err);
    assert.equal(mock.getJobs().length, jobsBeforeDeny, 'human deny must start 0 jobs');

    const st5 = parseSc(await mcp.req(++rpcId, 'tools/call', { name: 'guard_status', arguments: { pending_id: pid5 } }));
    assert.equal(st5.status, 'refused');
    assert.equal(st5.code, 'OWNER_DENIED');
    assert.equal(st5.decision, 'REJECTED');
    assert.equal(st5.human_rejected, true);
    assert.equal(st5.do_not_retry, true);

    // Retry of identical denied operation -> blocked fail-closed, still 0 jobs started
    const retry5 = parseSc(await mcp.req(++rpcId, 'tools/call', {
      name: 'deploy_staging_release',
      arguments: denyArgs,
    }));
    assert.equal(retry5.status, 'refused');
    assert.equal(retry5.code, 'REJECTED_RETRY_BLOCKED');
    assert.equal(retry5.human_rejected, true);
    assert.equal(retry5.do_not_retry, true);
    assert.equal(mock.getJobs().length, jobsBeforeDeny, 'blocked retry must start 0 jobs');

    // Verify Broker journal records MATCH, MISMATCH (ARTIFACT_SHA_MISMATCH), and FAILED
    const journalLines = readFileSync(join(bdir, 'actuator-journal.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    assert.ok(journalLines.some((l) => l.type === 'verify' && l.result === 'MATCH' && l.observed_artifact_sha === SHA_REL_V2));
    assert.ok(journalLines.some((l) => l.type === 'verify' && l.result === 'MISMATCH' && l.mismatch_code === 'ARTIFACT_SHA_MISMATCH' && l.expected_artifact_sha === SHA_REL_V3 && l.observed_artifact_sha === SHA_ROGUE));
    assert.ok(journalLines.some((l) => l.type === 'verify' && l.result === 'FAILED' && l.error_code === 'JOB_FAILED'));
    assert.ok(journalLines.some((l) => l.type === 'verify' && l.result === 'FAILED' && l.error_code === 'JOB_TIMED_OUT'));
  } finally {
    if (mcp) await mcp.stop();
    if (broker) await broker.stop();
    await mock.stop();
  }
});

test('Phase 2 Unit: idempotent duplicate request_id never starts a second async deploy job + manifest execution_mode validation', async () => {
  const work = join(BASE, 'unit');
  mkdirSync(work, { mode: 0o700 });
  const opDir = join(work, 'ops');
  mkdirSync(opDir, { mode: 0o700 });
  cpSync(join(DEPLOY_OP_DIR, 'actuators.json'), join(opDir, 'actuators.json'));
  cpSync(join(DEPLOY_OP_DIR, 'staging-deploy.mjs'), join(opDir, 'staging-deploy.mjs'));
  chmodSync(join(opDir, 'actuators.json'), 0o600);
  chmodSync(join(opDir, 'staging-deploy.mjs'), 0o600);

  const token = 'stg_unit_token_' + randomBytes(8).toString('hex');
  const tokenFile = join(work, 'staging.token');
  writeFileSync(tokenFile, token + '\n', { mode: 0o600 });

  const mock = createMockStagingServer({
    expectedToken: token,
    environments: { staging: { active_artifact_sha: SHA_INITIAL } },
    pollsToRunning: 1,
    pollsToTerminal: 2,
  });
  const { origin } = await mock.start();

  try {
    const actuators = await loadActuators(REGISTRY, { manifestPath: join(opDir, 'actuators.json') });
    const delRec = {
      v: 1,
      delegator: 'owner:local',
      agent: 'agent:u',
      op_kind: 'deploy.staging_release',
      target: { kind: 'deploy_env', id_pattern: 'deploy:staging' },
      conditions: [],
      expires_at: new Date(Date.now() + 3600000).toISOString(),
      approval: 'card',
    };
    const delSha = delegationSha(delRec);
    const key = randomBytes(32);
    const hmac = (raw, dom) => createHmac('sha256', key).update(dom + '\0' + raw).digest('hex');

    const eng = createActuatorEngine({
      actuators,
      ctxFor: () => ({ config: { api_base: origin, token_file: tokenFile, http_timeout_ms: 5000 } }),
      journalFile: join(work, 'j.jsonl'),
      hmac,
      delegations: { get: (s) => (s === delSha ? delRec : null) },
      agents: new Map([['agent:u', new Set([1000])]]),
      verifier: async () => true,
      approvalMode: 'test',
    });

    const reqId = randomBytes(16).toString('hex');
    const args = {
      env: 'staging',
      artifact_sha: SHA_REL_V2,
      expected_current_sha: SHA_INITIAL,
      note: 'Idempotency test',
    };
    const prep = await eng.prepare({ op: 'actuate_prepare', request_id: reqId, agent: 'agent:u', op_kind: 'deploy.staging_release', delegation_sha: delSha, args }, { uid: 1000 });
    assert.equal(prep.verdict, 'PREPARED', JSON.stringify(prep));
    const bf = statementBindField(prep, { request_id: reqId, op_kind: 'deploy.staging_release', target_id: prep.target_id });
    const stmt = buildStatement({
      kind: 'approve', guard: 'g', epoch: 1, op: 'deploy_staging_release', nonce: randomBytes(16).toString('hex'), fp: 'f',
      labels: { c: 'public', i: 'high' }, recipient: { id: prep.target_id }, purpose: { text: 'p' }, reasons: ['BROKER_OPERATION'],
      issued_at: new Date(Date.now() - 1000).toISOString(), expires_at: new Date(Date.now() + 60000).toISOString(), policy: 'p', env: 'E-C',
      preview: { files: [], text: prep.content },
      bind_sha256: bf.bind_sha256 ?? prep.bind_sha256, ...(bf.preview_sha256 ? { preview_sha256: bf.preview_sha256 } : {}), op_kind: 'deploy.staging_release',
    }).bytes.toString('utf8');
    const req = { op: 'actuate', request_id: reqId, agent: 'agent:u', op_kind: 'deploy.staging_release', delegation_sha: delSha, args, proof: { statement: stmt, sig: '-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n' } };

    const r1 = await eng.request(req, { uid: 1000 });
    assert.equal(r1.verdict, 'ADMITTED', JSON.stringify(r1));
    assert.equal(r1.outcome, 'PENDING', JSON.stringify(r1));
    assert.ok(r1.record_ref && r1.record_ref.startsWith('dep_'));
    assert.equal(mock.getJobs().length, 1);

    // Duplicate submission with same request_id returns same job_id without starting a second job
    const r2 = await eng.request(req, { uid: 1000 });
    assert.equal(r2.verdict, 'ADMITTED', JSON.stringify(r2));
    assert.equal(r2.outcome, 'PENDING', JSON.stringify(r2));
    assert.equal(r2.duplicate, true);
    assert.equal(r2.record_ref, r1.record_ref);
    assert.equal(mock.getJobs().length, 1, 'duplicate request_id must not start a second deploy job');

    // Cross-agent actuate_status is rejected fail-closed
    await assert.rejects(
      () => eng.status({ request_id: reqId, agent: 'other-agent', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 2000 }),
    );

    // Authorized actuate_status polls running -> succeeded MATCH
    const s1 = await eng.status({ request_id: reqId, agent: 'agent:u', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    assert.equal(s1.job_status, 'running');
    assert.equal(s1.verification, 'PENDING');
    const s2 = await eng.status({ request_id: reqId, agent: 'agent:u', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    assert.equal(s2.job_status, 'succeeded');
    assert.equal(s2.verification, 'MATCH');
    assert.equal(s2.evidence_tier, 'E3');

    // Manifest validation: invalid execution_mode fails closed
    const badDir = join(work, 'bad-mode');
    mkdirSync(badDir, { mode: 0o700 });
    cpSync(join(DEPLOY_OP_DIR, 'staging-deploy.mjs'), join(badDir, 'staging-deploy.mjs'));
    chmodSync(join(badDir, 'staging-deploy.mjs'), 0o600);
    const badManifest = join(badDir, 'actuators.json');
    writeFileSync(badManifest, JSON.stringify({
      v: 2,
      operations: {
        'deploy.staging_release': {
          module: 'staging-deploy.mjs',
          risk_class: 'state_change',
          reversible: true,
          execution_mode: 'bogus',
          precondition_mode: 'broker_recheck',
          max_evidence_tier: 'E3',
        },
      },
    }), { mode: 0o600 });
    await assert.rejects(
      () => loadActuators(REGISTRY, { manifestPath: badManifest }),
      (e) => e && e.code === 'ACTUATOR_MANIFEST_EXECUTION_MODE_BAD',
    );

    // Manifest validation: sync manifest vs async adapter meta fails closed
    const mismatchManifest = join(badDir, 'actuators-sync.json');
    writeFileSync(mismatchManifest, JSON.stringify({
      v: 2,
      operations: {
        'deploy.staging_release': {
          module: 'staging-deploy.mjs',
          risk_class: 'state_change',
          reversible: true,
          execution_mode: 'sync',
          precondition_mode: 'broker_recheck',
          max_evidence_tier: 'E3',
        },
      },
    }), { mode: 0o600 });
    await assert.rejects(
      () => loadActuators(REGISTRY, { manifestPath: mismatchManifest }),
      (e) => e && e.code === 'EXECUTION_MODE_MISMATCH',
    );
  } finally {
    await mock.stop();
  }
});

test('Phase 2b staging-deploy.mjs + mock-staging-server: timed_out & unconfirmed failed stay unresolved (side_effect_free:false); failed_not_executed verifies live read-back (side_effect_free:true)', { timeout: 60000 }, async () => {
  const work = join(BASE, 'grant-v1-staging');
  mkdirSync(work, { mode: 0o700 });
  const opDir = join(work, 'ops');
  mkdirSync(opDir, { mode: 0o700 });
  cpSync(join(DEPLOY_OP_DIR, 'actuators.json'), join(opDir, 'actuators.json'));
  cpSync(join(DEPLOY_OP_DIR, 'staging-deploy.mjs'), join(opDir, 'staging-deploy.mjs'));
  chmodSync(join(opDir, 'actuators.json'), 0o600);
  chmodSync(join(opDir, 'staging-deploy.mjs'), 0o600);

  const token = 'stg_grant_token_' + randomBytes(8).toString('hex');
  const tokenFile = join(work, 'staging.token');
  writeFileSync(tokenFile, token + '\n', { mode: 0o600 });

  const mock = createMockStagingServer({
    expectedToken: token,
    environments: { staging: { active_artifact_sha: SHA_INITIAL } },
    pollsToRunning: 1,
    pollsToTerminal: 2,
  });
  const { origin } = await mock.start();

  try {
    const actuators = await loadActuators(REGISTRY, { manifestPath: join(opDir, 'actuators.json') });
    const delRec = {
      v: 1, delegator: 'owner:local', agent: 'agent:g', op_kind: 'deploy.staging_release',
      target: { kind: 'deploy_env', id_pattern: 'deploy:staging' },
      conditions: [], expires_at: new Date(Date.now() + 3600000).toISOString(), approval: 'card',
    };
    const delSha = delegationSha(delRec);
    const key = randomBytes(32);
    const hmac = (raw, dom) => createHmac('sha256', key).update(dom + '\0' + raw).digest('hex');
    const jFile = join(work, 'j.jsonl');

    const eng = createActuatorEngine({
      actuators,
      ctxFor: () => ({ config: { api_base: origin, token_file: tokenFile, http_timeout_ms: 5000 } }),
      journalFile: jFile,
      hmac,
      delegations: { get: (s) => (s === delSha ? delRec : null) },
      agents: new Map([['agent:g', new Set([1000])]]),
      verifier: async () => true,
      grantVerifier: async () => true,
      approvalMode: 'test',
    });

    const registerGrant = async (maxUses = 1) => {
      const grant_id = randomBytes(16).toString('hex');
      const g = {
        v: 1, grant_id, agent: 'agent:g', op_kind: 'deploy.staging_release',
        target_kind: 'deploy_env', target_pattern: 'deploy:staging', max_uses: maxUses,
        issued_at: new Date(Date.now() - 1000).toISOString(),
        expires_at: new Date(Date.now() + 3600000).toISOString(),
        issuer_fingerprint: 'SHA256:' + 'A'.repeat(43),
      };
      const statement = buildGrantStatement(g).toString('utf8');
      const reg = await eng.grantAdd({ statement, sig: '-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n' });
      assert.equal(reg.registered, true);
      return grant_id;
    };

    const callWithGrant = (grant_id, artifact_sha, expected_current_sha, note) => {
      const request_id = randomBytes(16).toString('hex');
      return eng.request({
        op: 'actuate', request_id, agent: 'agent:g', op_kind: 'deploy.staging_release',
        delegation_sha: delSha, grant_id,
        args: { env: 'staging', artifact_sha, expected_current_sha, note },
      }, { uid: 1000 }).then((r) => ({ request_id, r }));
    };

    // 1. timed_out -> unresolved, side_effect_free: false, Grant max_uses:1 exhausted on retry
    const gTimeout = await registerGrant(1);
    mock.setFaultMode('timed_out');
    const t1 = await callWithGrant(gTimeout, SHA_REL_V2, SHA_INITIAL, 'Timeout grant test');
    assert.equal(t1.r.outcome, 'PENDING');
    await eng.status({ request_id: t1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    const ts2 = await eng.status({ request_id: t1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    assert.equal(ts2.job_status, 'timed_out');
    assert.equal(ts2.verification, 'FAILED');
    assert.equal(ts2.code, 'JOB_TIMED_OUT');
    assert.equal(ts2.resolved, undefined);
    const tRetry = await callWithGrant(gTimeout, SHA_REL_V3, SHA_INITIAL, 'Retry after timeout');
    assert.equal(tRetry.r.verdict, 'DENIED');
    assert.equal(tRetry.r.reason, 'GRANT_BUDGET_EXHAUSTED');

    // 2. Unconfirmed mid-deploy failed -> unresolved, side_effect_free: false, Grant max_uses:1 exhausted on retry
    const gFailed = await registerGrant(1);
    mock.setFaultMode('failed');
    const f1 = await callWithGrant(gFailed, SHA_REL_V3, SHA_INITIAL, 'Mid-deploy failure');
    assert.equal(f1.r.outcome, 'PENDING');
    await eng.status({ request_id: f1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    const fs2 = await eng.status({ request_id: f1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    assert.equal(fs2.job_status, 'failed');
    assert.equal(fs2.verification, 'FAILED');
    assert.equal(fs2.code, 'JOB_FAILED');
    assert.equal(fs2.resolved, undefined);
    const fRetry = await callWithGrant(gFailed, SHA_REL_V4, SHA_INITIAL, 'Retry after unconfirmed fail');
    assert.equal(fRetry.r.verdict, 'DENIED');
    assert.equal(fRetry.r.reason, 'GRANT_BUDGET_EXHAUSTED');

    // 3. failed_not_executed -> adapter independently reads back live env -> side_effect_free: true, resolved: 'failed'
    const gPreStart = await registerGrant(1);
    mock.setFaultMode('failed_not_executed');
    const p1 = await callWithGrant(gPreStart, SHA_REL_V4, SHA_INITIAL, 'Pre-start rejected job');
    assert.equal(p1.r.outcome, 'PENDING');
    await eng.status({ request_id: p1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    const ps2 = await eng.status({ request_id: p1.request_id, agent: 'agent:g', op_kind: 'deploy.staging_release', delegation_sha: delSha }, { uid: 1000 });
    assert.equal(ps2.job_status, 'failed');
    assert.equal(ps2.verification, 'FAILED');
    assert.equal(ps2.code, 'JOB_REJECTED_PRE_START');
    assert.equal(ps2.resolved, 'failed');

    const lines = readFileSync(jFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.some((l) => l.type === 'verify' && l.attempt_id === t1.request_id && l.side_effect_free === false), true);
    assert.equal(lines.some((l) => l.type === 'verify' && l.attempt_id === f1.request_id && l.side_effect_free === false), true);
    assert.equal(lines.some((l) => l.type === 'verify' && l.attempt_id === p1.request_id && l.side_effect_free === true), true);
  } finally {
    await mock.stop();
  }
});

test('Phase 2b Grant v2 (v:2 max_uses:1 + amount budget): retain reservation on timed_out & unconfirmed failed; release only on verified side_effect_free failure; commit on MATCH', async () => {
  const work = join(BASE, 'grant-v2-amount');
  mkdirSync(work, { mode: 0o700 });
  let phase = 'timed_out';
  const asyncBudgetActuator = {
    meta: Object.freeze({
      op_kind: 'deploy.budgeted_async',
      tool: 'deploy_budgeted_async',
      args: Object.freeze(['env', 'units', 'note']),
      target_kind: 'deploy_env',
      target_ns: Object.freeze(['deploy:']),
      reversible: true,
      widens_authority: false,
      risk_class: 'state_change',
      execution_mode: 'async',
      precondition_mode: 'none',
      reconcile: Object.freeze({ lookup: 'attempt_key' }),
      exit: 'EXIT-SEND-PARTNER',
      control: Object.freeze(['APPROVAL']),
    }),
    ownerSpec: Object.freeze({
      risk_class: 'state_change',
      reversible: true,
      execution_mode: 'async',
      precondition_mode: 'none',
      precondition_required: false,
      max_evidence_tier: 'E3',
      settle_delay_s: 0,
      pending_max_s: 3600,
      reservation_review_after_s: 3600,
      reconcile: Object.freeze({ lookup: 'attempt_key' }),
      budget_source: Object.freeze({ amount_field: 'units', unit_const: 'DEPLOYS', exponent: 0 }),
      target_charset: 'ascii',
    }),
    resolveTarget(req) {
      const { env, units, note } = req.args;
      const content = JSON.stringify({ env, units, note });
      return {
        ok: true,
        plan: {
          target_kind: 'deploy_env',
          target_id: 'deploy:' + env,
          body: { content, content_type: 'application/json' },
          body_digest: createHmac('sha256', 'k').update(content).digest('hex'),
          bind: { env, units, note },
          expected_claims: { env, units },
          lookup_key: req.request_id,
          facts: { env, units },
          payload: { env, units, note },
        },
      };
    },
    async execute(plan, requestId) {
      return { outcome: 'PENDING', record_ref: 'job_' + requestId.slice(0, 8), claims: plan.expected_claims, code: 'JOB_STARTED', detail: { job_status: 'started' } };
    },
    async verify() {
      if (phase === 'timed_out') {
        return { reachable: true, found: true, failed: true, job_status: 'timed_out', error_code: 'JOB_TIMED_OUT', side_effect_free: false, not_executed: false, observed: {}, evidence_tier: 'E3', attempt_id_matched: true };
      }
      if (phase === 'failed_unconfirmed') {
        return { reachable: true, found: true, failed: true, job_status: 'failed', error_code: 'JOB_FAILED', side_effect_free: false, not_executed: false, observed: {}, evidence_tier: 'E3', attempt_id_matched: true };
      }
      if (phase === 'failed_not_executed') {
        return { reachable: true, found: true, failed: true, job_status: 'failed', error_code: 'JOB_REJECTED_PRE_START', side_effect_free: true, not_executed: true, lookup_complete: true, observed: {}, evidence_tier: 'E3', attempt_id_matched: true };
      }
      return { reachable: true, found: true, pending: false, job_status: 'succeeded', observed: { env: 'staging', units: 1 }, evidence_tier: 'E3', attempt_id_matched: true, lookup_complete: true };
    },
  };

  const delRec = {
    v: 1, delegator: 'owner:local', agent: 'agent:g2', op_kind: 'deploy.budgeted_async',
    target: { kind: 'deploy_env', id_pattern: 'deploy:staging' },
    conditions: [], expires_at: new Date(Date.now() + 3600000).toISOString(), approval: 'card',
  };
  const delSha = delegationSha(delRec);
  const key = randomBytes(32);
  const hmac = (raw, dom) => createHmac('sha256', key).update(dom + '\0' + raw).digest('hex');
  const jFile = join(work, 'j2.jsonl');
  const eng = createActuatorEngine({
    actuators: new Map([['deploy.budgeted_async', asyncBudgetActuator]]),
    ctxFor: () => ({ config: {} }),
    journalFile: jFile,
    hmac,
    delegations: { get: (s) => (s === delSha ? delRec : null) },
    agents: new Map([['agent:g2', new Set([1000])]]),
    verifier: async () => true,
    grantVerifier: async () => true,
    approvalMode: 'test',
  });

  const regV2 = async () => {
    const grant_id = randomBytes(16).toString('hex');
    const g = {
      v: 2, grant_id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async',
      target_kind: 'deploy_env', target_pattern: 'deploy:staging', max_uses: 1,
      budget: { metric: 'amount', unit: 'DEPLOYS', max_total: 1, max_per_op: 1 },
      issued_at: new Date(Date.now() - 1000).toISOString(),
      expires_at: new Date(Date.now() + 3600000).toISOString(),
      issuer_fingerprint: 'SHA256:' + 'B'.repeat(43),
    };
    const statement = buildGrantStatement(g).toString('utf8');
    const r = await eng.grantAdd({ statement, sig: '-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n' });
    assert.equal(r.registered, true);
    return grant_id;
  };

  // 1. Grant v2 timed_out -> reservation retained -> retry with SAME Grant v2 DENIED (GRANT_BUDGET_EXHAUSTED)
  phase = 'timed_out';
  const g1 = await regV2();
  const r1Id = randomBytes(16).toString('hex');
  const r1 = await eng.request({ op: 'actuate', request_id: r1Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g1, args: { env: 'staging', units: 1, note: 'case1-timeout' } }, { uid: 1000 });
  assert.equal(r1.outcome, 'PENDING', JSON.stringify(r1));
  const s1 = await eng.status({ request_id: r1Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha }, { uid: 1000 });
  assert.equal(s1.job_status, 'timed_out');
  assert.equal(s1.verification, 'FAILED');
  assert.equal(s1.resolved, undefined);
  const retry1 = await eng.request({ op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g1, args: { env: 'staging', units: 1, note: 'case1-retry' } }, { uid: 1000 });
  assert.equal(retry1.verdict, 'DENIED');
  assert.equal(retry1.reason, 'GRANT_BUDGET_EXHAUSTED');

  // 2. Grant v2 unconfirmed failed -> reservation retained -> retry with SAME Grant v2 DENIED (GRANT_BUDGET_EXHAUSTED)
  phase = 'failed_unconfirmed';
  const g2 = await regV2();
  const r2Id = randomBytes(16).toString('hex');
  const r2 = await eng.request({ op: 'actuate', request_id: r2Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g2, args: { env: 'staging', units: 1, note: 'case2-fail' } }, { uid: 1000 });
  assert.equal(r2.outcome, 'PENDING', JSON.stringify(r2));
  const s2 = await eng.status({ request_id: r2Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha }, { uid: 1000 });
  assert.equal(s2.job_status, 'failed');
  assert.equal(s2.verification, 'FAILED');
  assert.equal(s2.resolved, undefined);
  const retry2 = await eng.request({ op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g2, args: { env: 'staging', units: 1, note: 'case2-retry' } }, { uid: 1000 });
  assert.equal(retry2.verdict, 'DENIED');
  assert.equal(retry2.reason, 'GRANT_BUDGET_EXHAUSTED');

  // 3. Grant v2 independently verified side_effect_free failed -> reservation released -> retry succeeds & commits -> 3rd call DENIED
  phase = 'failed_not_executed';
  const g3 = await regV2();
  const r3Id = randomBytes(16).toString('hex');
  const r3 = await eng.request({ op: 'actuate', request_id: r3Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g3, args: { env: 'staging', units: 1, note: 'case3-prestart-fail' } }, { uid: 1000 });
  assert.equal(r3.outcome, 'PENDING', JSON.stringify(r3));
  const s3 = await eng.status({ request_id: r3Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha }, { uid: 1000 });
  assert.equal(s3.verification, 'FAILED');
  assert.equal(s3.resolved, 'failed');

  phase = 'match';
  const r3bId = randomBytes(16).toString('hex');
  const r3b = await eng.request({ op: 'actuate', request_id: r3bId, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g3, args: { env: 'staging', units: 1, note: 'case3-retry-match' } }, { uid: 1000 });
  assert.equal(r3b.verdict, 'ADMITTED', JSON.stringify(r3b));
  assert.equal(r3b.outcome, 'PENDING');
  const s3b = await eng.status({ request_id: r3bId, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha }, { uid: 1000 });
  assert.equal(s3b.verification, 'MATCH');
  assert.equal(s3b.evidence_tier, 'E3');

  const r3c = await eng.request({ op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g3, args: { env: 'staging', units: 1, note: 'case3-after-commit' } }, { uid: 1000 });
  assert.equal(r3c.verdict, 'DENIED');
  assert.equal(r3c.reason, 'GRANT_BUDGET_EXHAUSTED');

  // 4. Normal succeeded MATCH on fresh max_uses:1 Grant v2 -> committed & exhausted on 2nd call
  const g4 = await regV2();
  const r4Id = randomBytes(16).toString('hex');
  const r4 = await eng.request({ op: 'actuate', request_id: r4Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g4, args: { env: 'staging', units: 1, note: 'case4-normal-match' } }, { uid: 1000 });
  assert.equal(r4.outcome, 'PENDING');
  const s4 = await eng.status({ request_id: r4Id, agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha }, { uid: 1000 });
  assert.equal(s4.verification, 'MATCH');
  const r4b = await eng.request({ op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:g2', op_kind: 'deploy.budgeted_async', delegation_sha: delSha, grant_id: g4, args: { env: 'staging', units: 1, note: 'case4-second-call' } }, { uid: 1000 });
  assert.equal(r4b.verdict, 'DENIED');
  assert.equal(r4b.reason, 'GRANT_BUDGET_EXHAUSTED');

  // Verify journal records for Grant v2 reservation retention, release, and commit
  const lines = readFileSync(jFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.some((l) => l.type === 'grant-release' && l.attempt_id === r1Id), false, 'no grant-release on timed_out');
  assert.equal(lines.some((l) => l.type === 'grant-release' && l.attempt_id === r2Id), false, 'no grant-release on unconfirmed failed');
  assert.equal(lines.some((l) => l.type === 'grant-release' && l.attempt_id === r3Id), true, 'grant-release on verified side_effect_free failure');
  assert.equal(lines.some((l) => l.type === 'grant-commit' && l.attempt_id === r3bId), true, 'grant-commit on retry MATCH');
  assert.equal(lines.some((l) => l.type === 'grant-commit' && l.attempt_id === r4Id), true, 'grant-commit on normal MATCH');
});
