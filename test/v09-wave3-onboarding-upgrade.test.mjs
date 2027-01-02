// ORIMUSU Broker v0.9 Wave 3: Zero-Base First-Time Onboarding (npm tarball, no .git / no test/)
// Offline only, no /tmp usage, full teardown.
import test from 'node:test';
import assert from 'node:assert/strict';
import { sockDir } from './helpers/sock-dir.mjs';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

test('W3-1: zero-base npm tarball install (no .git, no test/) -> CLI start -> workspace idempotency and budget + policy checks + keyring rotation', { timeout: 120000 }, async () => {
  const dir = makeScratch('v09-w3-onboard-');
  let ws = null;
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
    assert.equal(pkgJson.version, '0.8.0-rc1', 'package version matches 0.8.0-rc1');
    for (const f of [
      'src/actuators/mcp-call.mjs',
      'examples/ops/webhook-send/actuators.json',
      'src/security/policy-migration.mjs',
      'src/security/process-lock.mjs',
      'src/actuate.mjs',
      'src/mcp/gate-usage.mjs',
      'src/security/witness-anchor.mjs',
    ]) {
      assert.equal(existsSync(join(pkgRoot, f)), true, 'tarball ships ' + f);
    }
    for (const f of [
      'src/security/distributed-store.mjs',
      'src/security/distributed-coordinator.mjs',
      'src/integrations',
      'tools/load-test-stageC.mjs',
      'src/denial-store-client.mjs',
      'src/webhook-sink.mjs',
      'src/security/tx-coordinator.mjs',
      'tools/live-e2e-harness.mjs',
    ]) assert.equal(existsSync(join(pkgRoot, f)), false, 'tarball does not ship ' + f);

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
    ws = sockDir('w3-', 20);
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
    const gate = await imp('src/mcp/generic-gate.mjs');
    const usage = await imp('src/mcp/gate-usage.mjs');
    const pm = await imp('src/security/policy-migration.mjs');
    const wa = await imp('src/security/witness-anchor.mjs');
    const dc = await imp('src/actuators/domain-catalog.mjs');

    const wsDir = join(dir, 'usage-ws');
    const P = gate.gatePaths(wsDir);
    mkdirSync(P.g, { recursive: true, mode: 0o700 });
    const claim = () => gate.claimIdempotency(P, 'ab'.repeat(32), 'http', 'action', 'cd'.repeat(32), 'onboard-1');
    assert.equal(claim(), null);
    assert.equal(claim().code, 'IDEMPOTENCY_KEY_USED');
    const spend = () => { const u = usage.openUsage(wsDir, { principal: 'owner' }, P.g); return u.budget.checkAndRecord({ principal: u.principal, scope: 'http/action', amount: 100, maxCumulative: 150 }); };
    assert.equal(spend().blocked, false);
    assert.equal(spend().code, 'BUDGET_CUMULATIVE_EXCEEDED');

    // 5. The packaged policy checks keep all 7 hard-denied operations denied
    const hardOps = Object.keys(dc.OUT_OF_SCOPE_HARD_DENY);
    assert.equal(hardOps.length, 7);
    const pv = await imp('src/security/policy-verifier.mjs');
    const current = { classes: { '*': 'DENY', 'http/action': 'APPROVE' } };
    assert.deepEqual(pm.diffPolicy(current, { classes: { '*': 'DENY', 'http/action': 'DENY' } }).map((c) => c.loosened), [false]);
    assert.equal(pv.verifyPolicy({ classes: { '*': 'ALLOW' } }).ok, false);
    for (const op of hardOps) {
      const p = { classes: { '*': 'DENY', 'http/action': 'ALLOW' }, arg_rules: { 'http/action': { op_kind: op, rules: [{ id: 'all', action: 'ALLOW', when: { n: { gte: 0 } } }] } } };
      assert.equal(pm.explainCall(p, 'http/action', { n: 1 }).decision, 'DENY', op);
    }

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
    if (ws) rmSync(ws, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});
