// ORIMUSU Broker v0.9 Wave 2: Policy Migration,
// and Key-Rotation Audit Continuity Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { diffPolicy, takeSnapshot, loadSnapshot, rollbackPolicy } from '../src/security/policy-migration.mjs';
import { gateWs, gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import {
  appendRotatedWitnessEntry,
  defaultRotationLogPath,
  initWitnessKeyring,
  rotateWitnessKey,
  verifyRotatedWitnessChain,
} from '../src/security/witness-anchor.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeScratch(prefix) {
  const base =
    process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
      ? resolve(process.env.TMPDIR)
      : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(base, prefix));
}

test('W2-3: policy diffs mark loosening and snapshots restore', () => {
  const current = gatePolicy();
  const tighter = gatePolicy({ [TOOL]: 'APPROVE' });
  assert.deepEqual(diffPolicy(current, tighter).map((c) => [c.at, c.loosened]), [['classes.' + TOOL, false]]);
  assert.deepEqual(diffPolicy(tighter, current).map((c) => c.loosened), [true]);
  const noDeny = gatePolicy();
  noDeny.arg_rules[TOOL].rules.shift();
  assert.ok(diffPolicy(current, noDeny).some((c) => c.at === 'arg_rules.' + TOOL + '.too-big' && c.loosened));
  const budget = (n) => { const p = gatePolicy(); p.arg_rules[TOOL].cumulative_budget = { max_cumulative: n }; return p; };
  assert.equal(diffPolicy(budget(100), budget(900))[0].loosened, true);

  const dir = makeScratch('w2-policy-');
  try {
    const g = gateWs(dir, current);
    const s = takeSnapshot(g.P, { label: 'before-migration' });
    assert.deepEqual(loadSnapshot(g.P, s.id).policy.classes, current.classes);
    g.put(noDeny);
    rollbackPolicy(g.P, s.id);
    assert.deepEqual(g.get(), current);
    const snap = JSON.parse(readFileSync(g.snap(s.id), 'utf8'));
    snap.policy.classes[TOOL] = 'ALLOW';
    writeFileSync(g.snap(s.id), JSON.stringify(snap));
    assert.throws(() => rollbackPolicy(g.P, s.id), (e) => e.code === 'POLICY_SNAPSHOT_TAMPERED');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('W2-4: Key-rotation-spanning witness/audit chain continuity (key_v1 -> key_v2 -> key_v3) + unlinked swap & tamper detection', () => {
  const dir = makeScratch('v09-w2-rot-');
  try {
    const keyringPath = join(dir, 'witness.keyring.json');
    const logPath = join(dir, 'audit-rotated.jsonl');

    const initRes = initWitnessKeyring(keyringPath);
    assert.equal(initRes.active_key_id, 'key_v1');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-1' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-2' });

    const r2 = rotateWitnessKey(keyringPath, { reason: 'monthly_rotation' });
    assert.equal(r2.active_key_id, 'key_v2');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-3' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-4' });

    const r3 = rotateWitnessKey(keyringPath, { reason: 'incident_rotation' });
    assert.equal(r3.active_key_id, 'key_v3');
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-5' });
    appendRotatedWitnessEntry(logPath, keyringPath, { event: 'TX_COMMITTED', tx: 'tx-6' });

    // Full cross-epoch verification passes
    const vOk = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vOk.ok, true, 'all 3 epochs verify continuously: ' + vOk.reason);
    assert.equal(vOk.count, 6);
    assert.deepEqual(vOk.epochs_verified, [1, 2, 3]);

    // Attack 1: Historical epoch-1 entry tampering -> Fail-Closed ROTATED_CHAIN_TAMPERED
    const origLog = readFileSync(logPath, 'utf8');
    const tamperedLines = origLog.trim().split('\n');
    const e1 = JSON.parse(tamperedLines[0]);
    e1.payload.tx = 'tx-1-TAMPERED';
    tamperedLines[0] = JSON.stringify(e1);
    writeFileSync(logPath, tamperedLines.join('\n') + '\n', { mode: 0o600 });
    const vTamper = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vTamper.ok, false);
    assert.equal(vTamper.code, 'ROTATED_CHAIN_TAMPERED');
    // Restore original log
    writeFileSync(logPath, origLog, { mode: 0o600 });

    // Attack 2: Unlinked key swap (attacker replaces key_v3 without valid key_v2 predecessor HMAC) -> UNLINKED_KEY_ROTATION
    const krObj = JSON.parse(readFileSync(keyringPath, 'utf8'));
    const rotPath = defaultRotationLogPath(keyringPath);
    const rotLines = readFileSync(rotPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    // Forged key_v3 with forged prev_key_hmac
    krObj.keys[2].key_hex = 'a'.repeat(64);
    rotLines[2].prev_key_hmac = 'b'.repeat(64);
    writeFileSync(keyringPath, JSON.stringify(krObj, null, 2) + '\n', { mode: 0o600 });
    writeFileSync(rotPath, rotLines.map((l) => JSON.stringify(l)).join('\n') + '\n', { mode: 0o600 });

    const vSwap = verifyRotatedWitnessChain(logPath, keyringPath);
    assert.equal(vSwap.ok, false);
    assert.equal(vSwap.code, 'UNLINKED_KEY_ROTATION');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
