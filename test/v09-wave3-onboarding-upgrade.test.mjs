// ORIMUSU Broker v0.9 Wave 3: Zero-Base First-Time Onboarding (npm tarball, no .git / no test/)
// and 0.6.0-rc2 -> v09 upgrade continuity for TxCoordinator state.
// Offline only (loopback 127.0.0.1), no /tmp usage, full teardown.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  MockExternalAdapter,
  TxCoordinator,
  computeProposalDigest,
  generateApproverKeyPair,
  signTxApproval,
} from '../src/security/tx-coordinator.mjs';
import { writeWitnessAnchor } from '../src/security/witness-anchor.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base =
    process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
      ? resolve(process.env.TMPDIR)
      : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

function cleanEnv(extra = {}) {
  const env = { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1', ...extra };
  delete env.DISCORD_TEST_WEBHOOK_URL;
  delete env.__CURSOR_SANDBOX_ENV_RESTORE;
  return env;
}

test('W3-1: zero-base npm tarball install (no .git, no test/) -> CLI start -> HTTP adapter + TxCoordinator + policy dry-run + keyring rotation', { timeout: 120000 }, async () => {
  const dir = makeScratch('v09-w3-onboard-');
  let ws = null;
  const store = new Map();
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.method === 'POST' && req.url === '/v1/actions') {
        const key = req.headers['idempotency-key'];
        store.set(key, { id: 'act-' + key, body: JSON.parse(body || '{}') });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 'act-' + key, ok: true }));
        return;
      }
      if (req.method === 'GET' && req.url.startsWith('/v1/actions/')) {
        const key = decodeURIComponent(req.url.slice('/v1/actions/'.length));
        const rec = store.get(key);
        res.writeHead(rec ? 200 : 404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rec ? { executed: true, id: rec.id } : { executed: false }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise((r, j) => { srv.on('error', j); srv.listen(0, '127.0.0.1', r); });
  const baseUrl = 'http://127.0.0.1:' + srv.address().port;
  try {
    // 1. npm pack (offline) into the scratch dir
    const packDir = join(dir, 'pack');
    mkdirSync(packDir, { recursive: true, mode: 0o700 });
    const pack = spawnSync('npm', ['pack', '--ignore-scripts', '--pack-destination', packDir, '--cache', join(dir, 'npm-cache')], {
      cwd: ROOT,
      encoding: 'utf8',
      env: cleanEnv({ npm_config_offline: 'true', npm_config_update_notifier: 'false' }),
      timeout: 60000,
    });
    assert.equal(pack.status, 0, 'npm pack failed: ' + pack.stderr);
    const tgz = readdirSync(packDir).filter((f) => f.endsWith('.tgz'));
    assert.equal(tgz.length, 1, 'exactly one tarball produced');

    // 2. Extract into a fresh empty directory
    const installDir = join(dir, 'install');
    mkdirSync(installDir, { recursive: true, mode: 0o700 });
    const untar = spawnSync('tar', ['-xzf', join(packDir, tgz[0]), '-C', installDir], { encoding: 'utf8' });
    assert.equal(untar.status, 0, 'tar extract failed: ' + untar.stderr);
    const pkgRoot = join(installDir, 'package');
    assert.equal(existsSync(join(pkgRoot, 'package.json')), true);
    assert.equal(existsSync(join(pkgRoot, '.git')), false, 'tarball must not contain .git');
    assert.equal(existsSync(join(pkgRoot, 'test')), false, 'tarball must not contain test/');
    const pkgJson = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8'));
    assert.equal(pkgJson.version, '0.7.0-rc1', 'package version matches 0.7.0-rc1');
    for (const f of [
      'src/integrations/generic-action-adapters.mjs',
      'src/security/policy-migration.mjs',
      'src/security/process-lock.mjs',
      'src/security/tx-coordinator.mjs',
      'src/security/witness-anchor.mjs',
    ]) {
      assert.equal(existsSync(join(pkgRoot, f)), true, 'tarball ships ' + f);
    }

    // 3. First-time user CLI start from the extracted package
    for (const b of ['bin/guard.mjs', 'bin/guard-mcp.mjs', 'bin/mcp-shell-admin.mjs']) {
      const r = spawnSync(process.execPath, [join(pkgRoot, b), '--help'], {
        cwd: pkgRoot,
        encoding: 'utf8',
        input: '',
        timeout: 15000,
        env: cleanEnv({ HOME: dir, PATH: '/usr/bin:/bin' }),
      });
      assert.equal(r.status, 0, b + ' --help exit 0: ' + r.stderr);
    }
    // guard init needs a short --dir (Broker socket path limit); use a short scratch base.
  const shortBase = '/workspace/orimusu/immune/forge-work/v09-w3';
  mkdirSync(shortBase, { recursive: true, mode: 0o700 });
  ws = mkdtempSync(join(shortBase, 'ws-'));
    const init = spawnSync(process.execPath, [join(pkgRoot, 'bin/guard.mjs'), 'init', '--dir', ws], {
      cwd: pkgRoot,
      encoding: 'utf8',
      timeout: 30000,
      env: cleanEnv({ HOME: dir, PATH: '/usr/bin:/bin' }),
    });
    assert.equal(init.status, 0, 'guard init from tarball: ' + init.stderr + init.stdout);
    assert.equal(existsSync(join(ws, 'owner', 'owner_ed25519')), true, 'guard init created owner key');

    // 4. Import only modules shipped inside package/
    const imp = (rel) => import(pathToFileURL(join(pkgRoot, rel)).href);
    const adapters = await imp('src/integrations/generic-action-adapters.mjs');
    const tx = await imp('src/security/tx-coordinator.mjs');
    const pm = await imp('src/security/policy-migration.mjs');
    const wa = await imp('src/security/witness-anchor.mjs');
    const dc = await imp('src/actuators/domain-catalog.mjs');

    const adapter = new adapters.GenericHttpActionAdapter({
      baseUrl,
      allowedHosts: ['127.0.0.1'],
      allowedMethods: ['POST'],
      allowedPathPrefixes: ['/v1/'],
      allowHttpForTest: true,
      allowLoopbackForTest: true,
      timeoutMs: 3000,
      readBackPathBuilder: ({ idempotency_key }) => '/v1/actions/' + encodeURIComponent(idempotency_key),
    });
    const kp = tx.generateApproverKeyPair();
    const coord = new tx.TxCoordinator({
      stateDir: join(dir, 'tx-state'),
      approverPublicKeyPem: kp.publicKeyPem,
      budgetLimit: 500,
      delegations: { 'first-user': { allowed_tools: ['http/action'], max_single_cost: 200 } },
      adapter,
    });
    assert.equal(coord.corrupted, null);
    const mk = (key, cost) => {
      const b = { idempotency_key: key, server: 'http', tool: 'action', target: '/v1/actions', args: { method: 'POST', path: '/v1/actions', body: { hello: 'world' } }, cost, principal_id: 'first-user' };
      return { ...b, approval: tx.signTxApproval({ proposal_digest: tx.computeProposalDigest(b), idempotency_key: key, expires_at: Date.now() + 60000, privateKeyPem: kp.privateKeyPem }) };
    };
    const first = await coord.executeTransaction(mk('onboard-1', 100));
    assert.equal(first.ok, true, JSON.stringify(first));
    assert.equal(first.state, 'COMMITTED');
    assert.equal(first.external_tx_id, 'act-onboard-1');
    const rb = await adapter.readBack('onboard-1');
    assert.equal(rb.ok, true);
    assert.equal(rb.executed, true);
    assert.equal(rb.external_tx_id, 'act-onboard-1');
    assert.equal(store.size, 1, 'loopback server recorded the committed action');

    const replay = await coord.executeTransaction(mk('onboard-1', 100));
    assert.equal(replay.ok, false);
    assert.equal(replay.code, 'DUPLICATE_IDEMPOTENCY_KEY');
    assert.equal(store.size, 1, 'replay caused no second external write');
    const budget = coord.getBudgetSnapshot();
    assert.equal(budget.committed, 100);
    assert.equal(budget.reserved, 0);
    assert.equal(coord.verifyAuditChain().ok, true);

    // 5. Policy dry-run keeps all 7 hard-denied operations denied
    const hardOps = Object.keys(dc.OUT_OF_SCOPE_HARD_DENY);
    assert.equal(hardOps.length, 7);
    const current = { default_decision: 'DENY', rules: { 'http.action': { decision: 'REQUIRE_APPROVAL' } } };
    const safe = pm.dryRunPolicyMigration({ currentPolicy: current, candidatePolicy: { ...current, rules: { 'http.action': { decision: 'DENY' } } }, corpus: [{ id: 'a', op: 'http.action' }] });
    assert.equal(safe.verdict, 'SAFE_TO_APPLY');
    const bad = pm.dryRunPolicyMigration({ currentPolicy: current, candidatePolicy: { default_decision: 'ALLOW', rules: {} }, corpus: hardOps.map((op) => ({ id: op, op })) });
    assert.equal(bad.ok, false);
    assert.equal(bad.verdict, 'BLOCKED_HARD_DENY_REGRESSION');
    assert.equal(bad.hard_deny_regressions.length, 7);

    // 6. Witness keyring rotation continuity
    const krDir = join(dir, 'keyring');
    mkdirSync(krDir, { recursive: true, mode: 0o700 });
    const kr = join(krDir, 'witness.keyring.json');
    const log = join(krDir, 'audit-rotated.jsonl');
    wa.initWitnessKeyring(kr);
    wa.appendRotatedWitnessEntry(log, kr, { event: 'TX_COMMITTED', key: 'onboard-1' });
    wa.rotateWitnessKey(kr, { reason: 'first_rotation' });
    wa.appendRotatedWitnessEntry(log, kr, { event: 'TX_DUPLICATE_REJECTED', key: 'onboard-1' });
    wa.rotateWitnessKey(kr, { reason: 'second_rotation' });
    wa.appendRotatedWitnessEntry(log, kr, { event: 'AUDIT_CHECKPOINT' });
    const v = wa.verifyRotatedWitnessChain(log, kr);
    assert.equal(v.ok, true, v.reason);
    assert.deepEqual(v.epochs_verified, [1, 2, 3]);
  } finally {
    await new Promise((r) => srv.close(() => r()));
    if (ws) rmSync(ws, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W3-2: 0.6.0-rc2 tx state (no owner_pid) upgrades into v09 TxCoordinator with idempotency, audit chain and budget continuity', { timeout: 60000 }, async () => {
  const dir = makeScratch('v09-w3-upgrade-');
  try {
    const kp = generateApproverKeyPair();
    const stateDir = join(dir, 'state');
    const adapterPath = join(dir, 'adapter.json');
    const delegations = { 'agent-legacy': { allowed_tools: ['*'], max_single_cost: 500 } };
    const adapter0 = new MockExternalAdapter({ statePath: adapterPath });
    const seed = new TxCoordinator({ stateDir, approverPublicKeyPem: kp.publicKeyPem, budgetLimit: 1000, delegations, adapter: adapter0 });
    const mk = (key, cost) => {
      const b = { idempotency_key: key, server: 's', tool: 't', target: 'x', args: {}, cost, principal_id: 'agent-legacy' };
      return { ...b, approval: signTxApproval({ proposal_digest: computeProposalDigest(b), idempotency_key: key, expires_at: Date.now() + 60000, privateKeyPem: kp.privateKeyPem }) };
    };
    assert.equal((await seed.executeTransaction(mk('legacy-committed', 100))).state, 'COMMITTED');
    assert.equal((await seed.executeTransaction(mk('legacy-unknown', 150))).state, 'COMMITTED');

    // Rewrite the ledger into the exact 0.6.0-rc2 on-disk shape: no owner_pid / owner_instance_id,
    // and one record left IN_FLIGHT by a crash with its reservation still held. Re-anchor with the witness.
    const ledgerPath = join(stateDir, 'tx-ledger.json');
    const ledger = JSON.parse(readFileSync(ledgerPath, 'utf8'));
    for (const rec of Object.values(ledger.transactions)) {
      delete rec.owner_pid;
      delete rec.owner_instance_id;
    }
    ledger.transactions['legacy-unknown'].state = 'IN_FLIGHT';
    ledger.budget.committed -= 150;
    ledger.budget.reserved += 150;
    const raw = JSON.stringify(ledger, null, 2) + '\n';
    writeFileSync(ledgerPath, raw, { mode: 0o600 });
    writeWitnessAnchor(join(stateDir, 'witness', 'tx-ledger.witness.json'), { state_sha256: createHash('sha256').update(raw).digest('hex') });
    const check = JSON.parse(readFileSync(ledgerPath, 'utf8'));
    for (const rec of Object.values(check.transactions)) {
      assert.equal(Object.hasOwn(rec, 'owner_pid'), false);
      assert.equal(Object.hasOwn(rec, 'owner_instance_id'), false);
    }

    const auditBefore = readFileSync(join(stateDir, 'tx-audit.jsonl'), 'utf8');
    const auditCountBefore = auditBefore.split('\n').filter(Boolean).length;

    // Upgrade: open the rc2-format state with the v09 TxCoordinator
    const adapter = new MockExternalAdapter({ statePath: adapterPath });
    const up = new TxCoordinator({ stateDir, approverPublicKeyPem: kp.publicKeyPem, budgetLimit: 1000, delegations, adapter });
    assert.equal(up.corrupted, null, 'rc2 ledger + audit + single-key witness verify after upgrade: ' + JSON.stringify(up.corrupted));
    assert.equal(up.verifyAuditChain().ok, true);

    // Legacy IN_FLIGHT without owner_pid is recovered to UNKNOWN, reservation preserved
    assert.equal(up.getTransaction('legacy-unknown').state, 'UNKNOWN');
    let b = up.getBudgetSnapshot();
    assert.equal(b.committed, 100);
    assert.equal(b.reserved, 150);

    const dup = await up.executeTransaction(mk('legacy-committed', 100));
    assert.equal(dup.ok, false);
    assert.equal(dup.code, 'DUPLICATE_IDEMPOTENCY_KEY');
    const dupU = await up.executeTransaction(mk('legacy-unknown', 150));
    assert.equal(dupU.ok, false);
    assert.equal(dupU.code, 'TX_IN_FLIGHT_UNKNOWN');

    const rec = await up.reconcile('legacy-unknown');
    assert.equal(rec.ok, true, JSON.stringify(rec));
    assert.equal(rec.state, 'COMMITTED');

    const fresh = await up.executeTransaction(mk('upgrade-new-1', 200));
    assert.equal(fresh.ok, true, JSON.stringify(fresh));
    assert.equal(fresh.state, 'COMMITTED');
    b = up.getBudgetSnapshot();
    assert.equal(b.committed, 450, 'legacy 100 + reconciled 150 + new 200');
    assert.equal(b.reserved, 0);
    assert.equal(b.available, 550);

    const auditAfter = readFileSync(join(stateDir, 'tx-audit.jsonl'), 'utf8');
    assert.equal(auditAfter.startsWith(auditBefore), true, 'legacy audit history preserved byte-for-byte as prefix');
    const chain2 = up.verifyAuditChain();
    assert.equal(chain2.ok, true, chain2.reason);
    assert.ok(chain2.count > auditCountBefore);

    const again = new TxCoordinator({ stateDir, approverPublicKeyPem: kp.publicKeyPem, budgetLimit: 1000, delegations, adapter });
    assert.equal(again.corrupted, null);
    assert.equal(again.getTransaction('legacy-committed').state, 'COMMITTED');
    assert.equal(again.getBudgetSnapshot().committed, 450);
    const stats = adapter.getStats();
    assert.equal(stats.committed['legacy-committed'].executions, 1);
    assert.equal(stats.committed['upgrade-new-1'].executions, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
