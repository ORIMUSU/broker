// 0.4.0-rc1 Live MCP E2E: Real bin/guard-mcp.mjs + Real tools/guard-broker.mjs + Real tools/guard-approve-mcp.mjs
// + Common Spec v2 external op (stripetest.refund) + Grant v2 (D2=B) + Polished Approval Card UX
// + Two-Layer Post-Rejection Retry Prevention (same request_id, same approval_id, same (op, target, args) before & after restart).
// 100% offline, zero external network, zero real keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, chmodSync, existsSync, unlinkSync, cpSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { delegationSha } from '../src/delegation.mjs';
import { createActuatorEngine } from '../src/actuate.mjs';
import { loadActuators } from '../src/actuators/load.mjs';
import { REGISTRY } from '../src/actuators/index.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../src/grant.mjs';
import { sshSign, brokerAsk } from '../src/cli/guard-approve-cli.mjs';
import { computeListSha256, SERVER_VERSION } from '../src/mcp/tool-table.mjs';
import { loadMcpManifestTools } from '../src/mcp/manifest-tools.mjs';
import { createMockStripeServer } from '../examples/ops/stripe-test-refund/mock-stripe-server.mjs';
import { sockDir } from './helpers/sock-dir.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BROKER = join(ROOT, 'tools', 'guard-broker.mjs');
const GUARD_MCP = join(ROOT, 'bin', 'guard-mcp.mjs');
const APPROVE_MCP = join(ROOT, 'tools', 'guard-approve-mcp.mjs');
const CHARTER_CLI = join(ROOT, 'tools', 'guard-charter.mjs');
const LABELS_FILE = join(ROOT, 'config', 'labels.default.json');
const STRIPE_OP_DIR = join(ROOT, 'examples', 'ops', 'stripe-test-refund');

const BASE = sockDir('r-', 24);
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
  const kr = spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'rc1-owner', '-f', ownerKey], { encoding: 'utf8' });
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
  const so = join(dir, 'libset-nondumpable.so');
  const pc = join(dir, 'broker-peercred');
  assert.equal(spawnSync('cc', ['-shared', '-fPIC', '-o', so, join(ROOT, 'src', 'set-nondumpable.c')], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync('cc', ['-O2', '-o', pc, join(ROOT, 'src', 'broker-peercred.c')], { encoding: 'utf8' }).status, 0);
  return { so, pc };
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
    const r = await req(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'rc1-live-e2e', version: '1.0' } });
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

test('0.4.0-rc1 Real MCP E2E: Grant v2, polished approval card UX, and two-layer post-rejection retry block (before & after restart)', { timeout: 180000 }, async () => {
  const dir = mkdtempSync(join(BASE, 'e2e-')); chmodSync(dir, 0o700);
  const keys = setupKeys(dir);
  const H = buildBrokerHelpers(dir);
  const uid = process.getuid();

  const stripeKey = 'rk_test_rc1_e2e_canary_key_0123456789';
  const stripeKeyFile = join(dir, 'stripe.key');
  writeFileSync(stripeKeyFile, stripeKey + '\n', { mode: 0o600 });
  const mockStripe = createMockStripeServer({
    expectedApiKey: stripeKey,
    paymentIntents: {
      pi_rc1_grant: { amount: 5000, currency: 'jpy' },
      pi_rc1_approve: { amount: 5000, currency: 'jpy' },
      pi_rc1_reject: { amount: 5000, currency: 'jpy' },
      pi_rc1_direct: { amount: 5000, currency: 'jpy' },
    },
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
    const brokerSock = join(BASE, 'b.sock');
    const approveSock = join(BASE, 'a.sock');
    const bReady = join(bdir, 'b.ready');
    const hmacKey = join(bdir, 'ev.key');
    writeFileSync(hmacKey, randomBytes(32), { mode: 0o600 });

    const exp = new Date(Date.now() + 3600000).toISOString();
    const delPre = { v: 1, delegator: 'owner:local', agent: 'agent:rc1', op_kind: 'stripetest.refund', target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_rc1_*' }, conditions: [], expires_at: exp, approval: 'pre' };
    const delCard = { ...delPre, approval: 'card' };
    const delPath = join(bdir, 'delegations.json');
    writeFileSync(delPath, JSON.stringify([delPre, delCard]), { mode: 0o600 });
    const delPreSha = delegationSha(delPre);
    const delCardSha = delegationSha(delCard);

    writeFileSync(join(bdir, 'guard-broker.json'), JSON.stringify({
      evidence_key_path: hmacKey,
      allowed_uids: [uid],
      delegations_path: delPath,
      agents: { 'agent:rc1': [uid] },
      actuators: { 'stripetest.refund': { api_base: stripeOrigin, key_file: stripeKeyFile, http_timeout_ms: 5000, max_list_pages: 3 } },
      actuator_manifest: manPath,
      approval: { mode: 'test', allowed_signers: keys.allowedSigners, krl: keys.krl, sig_dir: keys.sshDir },
      grants: { owner_signers: keys.ownerSigners, krl: keys.krl, principal: 'owner@orimusu', sig_dir: keys.sshDir },
      prepare_rate: { window_ms: 60000, max: 60 },
    }), { mode: 0o600 });

    broker = await startBroker(bdir, brokerSock, bReady, H);

    // Owner-signed charter (light profile, local signer)
    const charterDir = join(dir, 'charter');
    const cInit = runNode(CHARTER_CLI, [
      'init', '--dir', charterDir, '--id', 'rc1', '--profile', 'light',
      '--broker-socket', brokerSock, '--agent', 'agent:rc1',
      '--delegation', 'stripetest.refund=' + delPreSha,
      '--tools', 'stripe_test_refund', '--expires-at', exp, '--purpose', 'rc1 live MCP E2E',
    ]);
    assert.equal(cInit.rc, 0, cInit.err + cInit.out);
    const cSign = runNode(CHARTER_CLI, ['sign', '--dir', charterDir, '--key', keys.ownerKey, '--local']);
    assert.equal(cSign.rc, 0, cSign.err + cSign.out);

    // MCP shell config + tool_table_pin
    const mcpDir = join(dir, 'mcp'); mkdirSync(mcpDir, { mode: 0o700 });
    const storeDir = join(mcpDir, 'st'); mkdirSync(storeDir, { mode: 0o700 });
    const rcvDir = join(mcpDir, 'rcv'); mkdirSync(rcvDir, { mode: 0o700 });
    const expose = ['stripe_test_refund'];
    const pinRes = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['tool-list', '--manifest', manPath, ...expose]);
    assert.equal(pinRes.rc, 0, pinRes.err);
    const pin = pinRes.out.trim();
    const pinS4 = runNode(join(ROOT, 'tools', 'mcp-pin.mjs'), ['s4-tree', ROOT, '--owner-uid', String(uid)]);
    assert.equal(pinS4.rc, 0, pinS4.err);
    const s4Pin = pinS4.out.trim();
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
      approval_receiver: {
        socket_path: approveSock,
        journal_path: join(rcvDir, 'rcv.jsonl'),
      },
      guard_wiring: {
        s4_dir: ROOT,
        s4_src_sha256: s4Pin,
        host_module: join(ROOT, 'src', 'mcp', 'prod-host.mjs'),
        host_options: {
          profile: 'light',
          signer_mode: 'local',
          broker_socket: brokerSock,
          agent: 'agent:rc1',
          delegations: { 'stripetest.refund': delPreSha },
          charter_dir: charterDir,
          charter_id: 'rc1',
          signer: { allowed_signers: keys.allowedSigners, krl: keys.krl, sig_dir: keys.sshDir },
          labels: LABELS_FILE,
        },
      },
    }, null, 2), { mode: 0o600 });

    mcp = createMcpClient(mcpCfgPath);

    // 1. Real MCP stdio JSON-RPC initialize & tools/list
    const initRes = await mcp.init();
    assert.equal(initRes.result.serverInfo.version, SERVER_VERSION);
    assert.equal(SERVER_VERSION, '0.4.0-rc1');
    assert.match(initRes.result.instructions, /human_rejected: true/i);
    assert.match(initRes.result.instructions, /do_not_retry: true/i);

    const listRes = await mcp.req(2, 'tools/list', {});
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('stripe_test_refund'));
    assert.ok(toolNames.includes('guard_status'));

    // 2. Owner-signed Grant v2 (D2=B) execution + over-cap fail-closed
    const grantId = randomBytes(16).toString('hex');
    const grant = {
      v: 2,
      grant_id: grantId,
      agent: 'agent:rc1',
      op_kind: 'stripetest.refund',
      target_kind: 'stripe_test_pi',
      target_pattern: 'stripe-test:pi_rc1_grant',
      max_uses: 3,
      allow_high_risk: true,
      budget: { metric: 'amount', unit: 'JPY', max_total: 1000, max_per_op: 500, per_window: { window_s: 3600, max_amount: 1000 } },
      issued_at: new Date(Date.now() - 1000).toISOString(),
      expires_at: new Date(Date.now() + 1800000).toISOString(),
      issuer_fingerprint: keys.fingerprint,
    };
    const grantStmt = buildGrantStatement(grant).toString('utf8');
    const grantSig = sshSign(keys.ownerKey, GRANT_V2_NS, Buffer.from(grantStmt, 'utf8'));
    assert.ok(grantSig, 'signed grant v2');
    const addG = await brokerAsk(brokerSock, { op: 'actuate_grant_add', statement: grantStmt, sig: grantSig });
    assert.equal(addG.ok, true, JSON.stringify(addG));

    const gOk = parseSc(await mcp.req(3, 'tools/call', {
      name: 'stripe_test_refund',
      arguments: { pi_id: 'pi_rc1_grant', refund_minor: 300, currency_code: 'JPY', reason: 'requested_by_customer', grant_id: grantId },
    }));
    assert.equal(gOk.status, 'executed', JSON.stringify(gOk));
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_grant').length, 1);

    const gOver = parseSc(await mcp.req(4, 'tools/call', {
      name: 'stripe_test_refund',
      arguments: { pi_id: 'pi_rc1_grant', refund_minor: 900, currency_code: 'JPY', reason: 'requested_by_customer', grant_id: grantId },
    }));
    assert.equal(gOver.status, 'refused', JSON.stringify(gOver));
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_grant').length, 1);

    // 3. Polished Human Approval Card UX + Human Approval
    const appCall = parseSc(await mcp.req(5, 'tools/call', {
      name: 'stripe_test_refund',
      arguments: { pi_id: 'pi_rc1_approve', refund_minor: 200, currency_code: 'JPY', reason: 'requested_by_customer' },
    }));
    assert.equal(appCall.status, 'pending_approval', JSON.stringify(appCall));
    const cardText = await runNodeAsync(APPROVE_MCP, ['list', '--socket', approveSock]);
    assert.equal(cardText.rc, 0, cardText.err);
    assert.match(cardText.out, /=== ORIMUSU Broker Approval Request ===/);
    assert.match(cardText.out, /Action\s+:\s+stripetest\.refund\s+\[HIGH RISK · IRREVERSIBLE\]/);
    assert.match(cardText.out, /Target\s+:\s+stripe-test:pi_rc1_approve/);
    assert.match(cardText.out, /Amount\/Scope\s+:\s+200 JPY/);
    assert.match(cardText.out, /What happens\s+:/);
    assert.match(cardText.out, /Risk & Impact:\s+External financial side effect on stripe-test:pi_rc1_approve \(200 JPY\)/);
    assert.match(cardText.out, /Expires\s+:\s+\d{2}:\d{2} \S+ \(\d+[mh]( \d+m)? left\)/);
    assert.match(cardText.out, /To APPROVE\s+:\s+node tools\/guard-approve-mcp\.mjs approve/);
    assert.match(cardText.out, /To REJECT\s+:\s+node tools\/guard-approve-mcp\.mjs deny/);

    const appDo = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', approveSock, '--pending-id', appCall.pending_id,
      '--key', keys.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'stripe-test:pi_rc1_approve',
    ]);
    assert.equal(appDo.rc, 0, appDo.err);
    assert.match(appDo.out, /^executed\nExecuted \(attempt [0-9a-f]{12}\): read-back MATCH\.\n$/);
    const stApp = parseSc(await mcp.req(6, 'tools/call', { name: 'guard_status', arguments: { pending_id: appCall.pending_id } }));
    assert.equal(stApp.status, 'executed');
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_approve').length, 1);

    // 4. Human Rejection + Two-Layer Post-Rejection Retry Prevention (Before Restart)
    const rejArgs = { pi_id: 'pi_rc1_reject', refund_minor: 400, currency_code: 'JPY', reason: 'duplicate' };
    const rejCall = parseSc(await mcp.req(7, 'tools/call', { name: 'stripe_test_refund', arguments: rejArgs }));
    assert.equal(rejCall.status, 'pending_approval', JSON.stringify(rejCall));

    const denyDo = await runNodeAsync(APPROVE_MCP, ['deny', '--socket', approveSock, '--pending-id', rejCall.pending_id]);
    assert.equal(denyDo.rc, 0, denyDo.err);
    assert.equal(denyDo.out, 'withdrawn: human rejection recorded; identical retries are now blocked\n');

    const stRej = parseSc(await mcp.req(8, 'tools/call', { name: 'guard_status', arguments: { pending_id: rejCall.pending_id } }));
    assert.equal(stRej.status, 'refused', JSON.stringify(stRej));
    assert.equal(stRej.code, 'OWNER_DENIED');
    assert.equal(stRej.decision, 'REJECTED');
    assert.equal(stRej.human_rejected, true);
    assert.equal(stRej.do_not_retry, true);
    assert.match(stRej.message, /Do NOT retry/i);
    assert.match(stRej.message, /Stop immediately/i);

    // (a) Retry with same approval_id / pending_id -> blocked fail-closed
    const replayApprove = await runNodeAsync(APPROVE_MCP, [
      'approve', '--socket', approveSock, '--pending-id', rejCall.pending_id,
      '--key', keys.ownerKey, '--ns', 'immune-guard-test-v1', '--confirm', 'stripe-test:pi_rc1_reject',
    ]);
    assert.equal(replayApprove.rc, 1);

    // (b) Retry with brand-new MCP tools/call and identical (tool, target, args) -> blocked fail-closed!
    const retryBeforeRestart = parseSc(await mcp.req(9, 'tools/call', { name: 'stripe_test_refund', arguments: rejArgs }));
    assert.equal(retryBeforeRestart.status, 'refused', JSON.stringify(retryBeforeRestart));
    assert.equal(retryBeforeRestart.code, 'REJECTED_RETRY_BLOCKED');
    assert.equal(retryBeforeRestart.decision, 'REJECTED');
    assert.equal(retryBeforeRestart.human_rejected, true);
    assert.equal(retryBeforeRestart.do_not_retry, true);
    assert.match(retryBeforeRestart.message, /previously rejected/i);
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_reject').length, 0);

    // (b2) L5 bonus: rephrased args on same (op, target) does NOT execute silently; new approval card carries recent-rejection warning
    const rephrasedArgs = { pi_id: 'pi_rc1_reject', refund_minor: 400, currency_code: 'JPY', reason: 'requested_by_customer' };
    const rephrasedCall = parseSc(await mcp.req(91, 'tools/call', { name: 'stripe_test_refund', arguments: rephrasedArgs }));
    assert.equal(rephrasedCall.status, 'pending_approval', JSON.stringify(rephrasedCall));
    const rephrasedList = await runNodeAsync(APPROVE_MCP, ['list', '--socket', approveSock]);
    assert.equal(rephrasedList.rc, 0, rephrasedList.err);
    assert.match(rephrasedList.out, /Warning\s+:\s+A similar request on this target was recently rejected/);
    const denyRephrased = await runNodeAsync(APPROVE_MCP, ['deny', '--socket', approveSock, '--pending-id', rephrasedCall.pending_id]);
    assert.equal(denyRephrased.rc, 0, denyRephrased.err);
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_reject').length, 0);

    // 5. FULL RESTART (guard-mcp down -> guard-broker down -> guard-broker up -> guard-mcp up)
    await mcp.stop();
    await broker.stop();

    broker = await startBroker(bdir, brokerSock, bReady, H);
    mcp = createMcpClient(mcpCfgPath);
    await mcp.init();

    // (c0) L4: guard_status for previously rejected pending_id AFTER full restart -> still REJECTED / human_rejected / do_not_retry!
    const stRejAfterRestart = parseSc(await mcp.req(92, 'tools/call', { name: 'guard_status', arguments: { pending_id: rejCall.pending_id } }));
    assert.equal(stRejAfterRestart.status, 'refused', JSON.stringify(stRejAfterRestart));
    assert.equal(stRejAfterRestart.code, 'OWNER_DENIED');
    assert.equal(stRejAfterRestart.decision, 'REJECTED');
    assert.equal(stRejAfterRestart.human_rejected, true);
    assert.equal(stRejAfterRestart.do_not_retry, true);

    // (c) MCP retry of identical (tool, target, args) AFTER full restart -> STILL blocked fail-closed!
    const retryAfterRestart = parseSc(await mcp.req(10, 'tools/call', { name: 'stripe_test_refund', arguments: rejArgs }));
    assert.equal(retryAfterRestart.status, 'refused', JSON.stringify(retryAfterRestart));
    assert.equal(retryAfterRestart.code, 'REJECTED_RETRY_BLOCKED');
    assert.equal(retryAfterRestart.decision, 'REJECTED');
    assert.equal(retryAfterRestart.human_rejected, true);
    assert.equal(retryAfterRestart.do_not_retry, true);
    assert.equal(mockStripe.getRefunds().filter((r) => r.payment_intent === 'pi_rc1_reject').length, 0);
  } finally {
    if (mcp) await mcp.stop();
    if (broker) await broker.stop();
    await mockStripe.stop();
  }
});

test('0.4.0-rc1 Direct Broker journal rejection: same request_id and new request_id with identical (op, target, args) blocked before & after Broker restart', { timeout: 60000 }, async () => {
  const dir = mkdtempSync(join(BASE, 'dir-')); chmodSync(dir, 0o700);
  const stripeKey = 'rk_test_rc1_direct_canary_0123456789';
  const stripeKeyFile = join(dir, 'stripe.key');
  writeFileSync(stripeKeyFile, stripeKey + '\n', { mode: 0o600 });
  const mockStripe = createMockStripeServer({
    expectedApiKey: stripeKey,
    paymentIntents: { pi_rc1_direct: { amount: 5000, currency: 'jpy' } },
  });
  const { origin: stripeOrigin } = await mockStripe.start();
  try {
    const opDir = join(dir, 'op'); mkdirSync(opDir, { mode: 0o700 });
    cpSync(join(STRIPE_OP_DIR, 'stripe-test-refund.mjs'), join(opDir, 'stripe-test-refund.mjs'));
    cpSync(join(STRIPE_OP_DIR, 'actuators.json'), join(opDir, 'actuators.json'));
    chmodSync(join(opDir, 'stripe-test-refund.mjs'), 0o600);
    chmodSync(join(opDir, 'actuators.json'), 0o600);
    const manPath = join(opDir, 'actuators.json');
    const acts = await loadActuators(REGISTRY, { manifestPath: manPath });
    const exp = new Date(Date.now() + 3600000).toISOString();
    const delCard = { v: 1, delegator: 'owner:local', agent: 'agent:rc1', op_kind: 'stripetest.refund', target: { kind: 'stripe_test_pi', id_pattern: 'stripe-test:pi_rc1_*' }, conditions: [], expires_at: exp, approval: 'pre' };
    const delCardSha = delegationSha(delCard);
    const delLookup = { get: (k) => (k === delCardSha ? delCard : null), snapshot: () => ({ sha256: delCardSha, records: [[delCardSha, delCard]] }) };
    const { createHmac } = await import('node:crypto');
    const hKey = randomBytes(32);
    const hmac = (raw, dom) => createHmac('sha256', hKey).update(dom + '\0' + raw).digest('hex');
    const journalFile = join(dir, 'actuator-journal.jsonl');
    const openEngine = () => createActuatorEngine({
      journalFile,
      hmac,
      delegations: delLookup,
      agents: new Map([['agent:rc1', new Set([process.getuid()])]]),
      actuators: acts,
      ctxFor: () => ({ config: { api_base: stripeOrigin, key_file: stripeKeyFile, http_timeout_ms: 5000, max_list_pages: 3 } }),
      verifier: async () => false,
      approvalMode: 'test',
      selfUid: 4242,
      guardUidEnabled: true,
      guardHostUids: [2000],
    });

    const peer = { uid: 2000 };
    const directArgs = { pi_id: 'pi_rc1_direct', refund_minor: 250, currency_code: 'JPY', reason: 'duplicate' };
    const rid1 = randomBytes(16).toString('hex');

    let eng = openEngine();
    const brCard = await eng.request({ request_id: rid1, agent: 'agent:rc1', op_kind: 'stripetest.refund', delegation_sha: delCardSha, args: directArgs }, peer);
    assert.equal(brCard.reason, 'CARD_PENDING', JSON.stringify(brCard));
    const brRej = eng.reject({ request_id: rid1 });
    assert.equal(brRej.rejected, true);

    // Before restart: same request_id + new request_id with same (op, target, args)
    const brRetrySameRid = await eng.request({ request_id: rid1, agent: 'agent:rc1', op_kind: 'stripetest.refund', delegation_sha: delCardSha, args: directArgs }, peer);
    assert.equal(brRetrySameRid.verdict, 'DENIED');
    assert.equal(brRetrySameRid.outcome, 'NOT_EXECUTED');
    assert.ok(brRetrySameRid.reasons.includes('APPROVAL_REJECTED'));

    const brRetryNewRid = await eng.request({ request_id: randomBytes(16).toString('hex'), agent: 'agent:rc1', op_kind: 'stripetest.refund', delegation_sha: delCardSha, args: directArgs }, peer);
    assert.equal(brRetryNewRid.verdict, 'DENIED');
    assert.equal(brRetryNewRid.outcome, 'NOT_EXECUTED');
    assert.ok(brRetryNewRid.reasons.includes('DENIED_CONTENT_RESUBMITTED'));

    // Restart Broker engine (replay from actuator-journal.jsonl)
    eng = openEngine();
    const brAfterSameRid = await eng.request({ request_id: rid1, agent: 'agent:rc1', op_kind: 'stripetest.refund', delegation_sha: delCardSha, args: directArgs }, peer);
    assert.equal(brAfterSameRid.verdict, 'DENIED');
    assert.equal(brAfterSameRid.outcome, 'NOT_EXECUTED');
    assert.ok(brAfterSameRid.reasons.includes('APPROVAL_REJECTED'));

    const brAfterNewRid = await eng.request({ request_id: randomBytes(16).toString('hex'), agent: 'agent:rc1', op_kind: 'stripetest.refund', delegation_sha: delCardSha, args: directArgs }, peer);
    assert.equal(brAfterNewRid.verdict, 'DENIED');
    assert.equal(brAfterNewRid.outcome, 'NOT_EXECUTED');
    assert.ok(brAfterNewRid.reasons.includes('DENIED_CONTENT_RESUBMITTED'));
    assert.equal(mockStripe.getRefunds().length, 0);
  } finally {
    await mockStripe.stop();
  }
});
