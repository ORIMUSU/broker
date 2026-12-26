import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runLiveE2eHarness, validateLivePreflight } from '../tools/live-e2e-harness.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('Local mock mode passes 100% for all 4 adapters (GitHub, Slack, Stripe, S3) with 0 network calls', async () => {
  const res = await runLiveE2eHarness({ mode: 'local' });
  assert.equal(res.ok, true, JSON.stringify(res, null, 2));
  assert.equal(res.mode, 'local');
  assert.equal(res.network_calls, 0);
  assert.equal(res.adapters_tested, 4);
  assert.equal(res.passed, 4);
  assert.equal(res.failed, 0);
  for (const r of res.results) {
    assert.equal(r.ok, true, r.adapter + ' failed: ' + JSON.stringify(r.checks));
    assert.equal(r.network_calls, 0);
    assert.equal(r.checks.allow_committed, true);
    assert.equal(r.checks.policy_denied, true);
    assert.equal(r.checks.dlp_blocked, true);
    assert.equal(r.checks.timeout_preserved_unknown, true);
    assert.equal(r.checks.restart_reconcile_committed, true);
    assert.equal(r.checks.zero_double_execution, true);
    assert.equal(r.checks.audit_chain_valid, true);
  }
});

test('Live mode fails closed without --confirm-live-testbed', async () => {
  const res = await runLiveE2eHarness({ mode: 'live', confirmLiveTestbed: false, env: {} });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'LIVE_MODE_NOT_CONFIRMED');
});

test('Live mode fails closed when required testbed env vars are missing', () => {
  const pre = validateLivePreflight({ confirmLiveTestbed: true, env: {} });
  assert.equal(pre.ok, false);
  assert.equal(pre.code, 'LIVE_ENV_MISSING');
  assert.equal(pre.missing.length, 4);
});

test('Live mode hard-rejects production Stripe sk_live_ key', () => {
  const pre = validateLivePreflight({
    confirmLiveTestbed: true,
    adapters: ['stripe'],
    env: { STRIPE_TEST_REFUND_API_KEY: 'sk_live_synthetic_forbidden_test_key' },
  });
  assert.equal(pre.ok, false);
  assert.equal(pre.code, 'LIVE_PRODUCTION_KEY_REJECTED');
});

test('CLI default mode runs offline local mock and exits 0', () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'live-e2e-harness.mjs'), '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr + '\n' + r.stdout);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.mode, 'local');
  assert.equal(parsed.network_calls, 0);
});

test('[L-B1-1] CLI fails closed on invalid --mode values and unknown flags (never falls back to local)', () => {
  for (const badArgs of [
    ['--mode', 'LIVE'],
    ['--mode', 'invalid'],
    ['--mode'],
    ['--unknown-flag'],
  ]) {
    const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'live-e2e-harness.mjs'), ...badArgs], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    assert.notEqual(r.status, 0, 'expected non-zero exit for args: ' + JSON.stringify(badArgs));
  }
});

test('[L-B1-1] Programmatic runLiveE2eHarness fails closed on invalid mode', async () => {
  const res = await runLiveE2eHarness({ mode: 'LIVE' });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'INVALID_MODE');
});
