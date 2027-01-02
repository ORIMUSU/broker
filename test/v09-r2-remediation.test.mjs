// ORIMUSU Broker v0.9 R2 Remediation Regression Suite
// Covers R2 remediation findings (H-V09-2, M-V09-3) and a BRO-ONBOARD CLI check.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { explainCall } from '../src/security/policy-migration.mjs';
import { verifyPolicy, assertPolicy } from '../src/security/policy-verifier.mjs';
import { gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import { initWitnessKeyring, rotateWitnessKey, verifyWitnessKeyringChain, appendRotatedWitnessEntry } from '../src/security/witness-anchor.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SCRATCH_BASE = process.env.TMPDIR || join(ROOT, '.tmp-run');

function mkScratch(prefix) {
  mkdirSync(SCRATCH_BASE, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(SCRATCH_BASE, prefix));
}

test('[H-V09-2] hard-denied operations bound by op_kind or grant are refused and reported', () => {
  const bind = (b) => { const p = gatePolicy(); Object.assign(p.arg_rules[TOOL], b); return p; };
  for (const b of [{ op_kind: 'payment.transfer' }, { grant: { op_kind: 'iam.privilege_escalate', target_kind: 'customer', target_path: 'customer' } }]) {
    const p = bind(b);
    const v = verifyPolicy(p);
    assert.equal(v.ok, true);
    assert.ok(v.warnings.some((w) => w.code === 'HARD_DENY_OPERATION'));
    assert.equal(explainCall(p, TOOL, { amount: 1 }).decision, 'DENY');
  }
  for (const op of ['Payment.Transfer', 'payment.*', 'payment.transfer ']) {
    assert.throws(() => assertPolicy(bind({ op_kind: op })), (e) => e.code === 'MCP_ARG_POLICY_BAD', op);
  }
});
test('[M-V09-3] verifyWitnessKeyringChain rejects active_epoch/active_key_id downgrade to retired key', () => {
  const dir = mkScratch('kr-');
  try {
    const krPath = join(dir, 'witness.keyring.json');
    const logPath = join(dir, 'audit.jsonl');
    initWitnessKeyring(krPath);
    rotateWitnessKey(krPath, { reason: 'r1' });
    assert.equal(verifyWitnessKeyringChain(krPath).ok, true);

    // Tamper active_epoch back to 1 / key_v1
    const raw = JSON.parse(readFileSync(krPath, 'utf8'));
    raw.active_epoch = 1;
    raw.active_key_id = 'key_v1';
    writeFileSync(krPath, JSON.stringify(raw, null, 2) + '\n', { mode: 0o600 });

    const chk = verifyWitnessKeyringChain(krPath);
    assert.equal(chk.ok, false);
    assert.equal(chk.code, 'KEYRING_CORRUPT');
    assert.throws(
      () => appendRotatedWitnessEntry(logPath, krPath, { event: 'SHOULD_FAIL' }),
      (err) => err && err.code === 'KEYRING_CORRUPT',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[OB-M2] http-serve reports HTTP_EXECUTOR_NOT_FOUND instead of GUARD_INTERNAL_ERROR for missing --executor', () => {
  const dir = mkScratch('http-err-');
  try {
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'bin/guard.mjs'), 'http-serve', '--dir', dir, '--executor', join(dir, 'does-not-exist.mjs')],
      { encoding: 'utf8', timeout: 10000 },
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr + r.stdout, /HTTP_EXECUTOR_NOT_FOUND/);
    assert.doesNotMatch(r.stderr + r.stdout, /GUARD_INTERNAL_ERROR/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
