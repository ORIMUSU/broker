import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';

import {
  exportEvidenceBundle,
  verifyEvidenceBundle,
} from '../src/security/evidence-bundle.mjs';
import {
  verifyTenantDirNoEscape,
  verifyWorkspaceDirNoEscape,
} from '../src/security/tenant-isolation.mjs';
import {
  detectPolicyDrift,
  rollbackPolicyBundle,
  snapshotPolicyBundle,
} from '../src/security/policy-migration.mjs';
import {
  BackpressureController,
  BackpressureGuard,
} from '../src/security/backpressure.mjs';
import {
  appendRotatedWitnessEntry,
  initWitnessKeyring,
  rotateWitnessKey,
} from '../src/security/witness-anchor.mjs';

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

function withTempWorkspace(prefix, fn) {
  const createdLocalTmp = !process.env.TMPDIR && !existsSync(join(process.cwd(), '.tmp-run'));
  const base = process.env.TMPDIR || join(process.cwd(), '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(base, prefix));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (createdLocalTmp) {
      try {
        if (readdirSync(base).length === 0) rmdirSync(base);
      } catch {}
    }
  }
}

function rehashManifest(bundleDir, mutateFn = null) {
  const manifestPath = join(bundleDir, 'bundle-manifest.json');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const { manifest_sha256: _oldHash, bundle_signature_b64: _sig, bundle_signer_public_key_pem: _pub, ...body } = manifest;
  if (mutateFn) mutateFn(body);
  for (const [relPath] of Object.entries(body.files || {})) {
    const p = resolve(bundleDir, relPath);
    if (existsSync(p)) {
      const buf = readFileSync(p);
      body.files[relPath] = { sha256: sha256Hex(buf), bytes: buf.length };
    }
  }
  const updated = { ...body, manifest_sha256: sha256Hex(canonicalJson(body)) };
  writeFileSync(manifestPath, JSON.stringify(updated, null, 2) + '\n');
}

describe('v0.9 Wave 4 R2 Remediation (GUARD-V1 6 findings)', () => {
  it('[H-V09-W4-1] verifyEvidenceBundle & exportEvidenceBundle reject symlinks and manifest path traversal', () => {
    withTempWorkspace('w4r2-h1-', (root) => {
      const stateDir = join(root, 'state');
      const bundleDir = join(root, 'bundle');
      const outsideDir = join(root, 'outside');
      mkdirSync(stateDir, { recursive: true, mode: 0o700 });
      mkdirSync(outsideDir, { recursive: true, mode: 0o700 });

      writeFileSync(join(stateDir, 'receipts.jsonl'), JSON.stringify({ tx_id: 'tx-1', ok: true }) + '\n');
      exportEvidenceBundle({ stateDir, outputDir: bundleDir });
      assert.equal(verifyEvidenceBundle({ bundleDir }).ok, true);

      // 1a. Manifest path escape via ../outside/secret.txt
      const outsideSecret = join(root, 'secret-outside.txt');
      writeFileSync(outsideSecret, ['sk', 'live', 'LEAKED_OUTSIDE_SECRET_99999999'].join('_') + '\n');
      const bundleTraversal = join(root, 'bundle-traversal');
      exportEvidenceBundle({ stateDir, outputDir: bundleTraversal });
      rehashManifest(bundleTraversal, (body) => {
        body.files['../secret-outside.txt'] = { sha256: '', bytes: 0 };
      });
      const rTraversal = verifyEvidenceBundle({ bundleDir: bundleTraversal });
      assert.equal(rTraversal.ok, false);
      assert.equal(rTraversal.code, 'BUNDLE_PATH_ESCAPE');

      // 1b. Symlink file inside bundleDir
      const benignOutside = join(outsideDir, 'benign.json');
      writeFileSync(benignOutside, JSON.stringify({ active_policy_sha256: null }) + '\n');
      const bundleSymFile = join(root, 'bundle-symfile');
      exportEvidenceBundle({ stateDir, outputDir: bundleSymFile });
      rmSync(join(bundleSymFile, 'policy-meta.json'));
      symlinkSync(benignOutside, join(bundleSymFile, 'policy-meta.json'));
      rehashManifest(bundleSymFile);
      const rSymFile = verifyEvidenceBundle({ bundleDir: bundleSymFile });
      assert.equal(rSymFile.ok, false);
      assert.equal(rSymFile.code, 'BUNDLE_PATH_ESCAPE');

      // 1c. Symlink directory inside bundleDir
      const bundleSymDir = join(root, 'bundle-symdir');
      exportEvidenceBundle({ stateDir, outputDir: bundleSymDir });
      symlinkSync(outsideDir, join(bundleSymDir, 'escaped-dir'));
      const rSymDir = verifyEvidenceBundle({ bundleDir: bundleSymDir });
      assert.equal(rSymDir.ok, false);
      assert.equal(rSymDir.code, 'BUNDLE_PATH_ESCAPE');

      // 1d. exportEvidenceBundle rejects symlinked source file inside stateDir
      const symStateDir = join(root, 'sym-state');
      mkdirSync(symStateDir, { recursive: true, mode: 0o700 });
      symlinkSync(benignOutside, join(symStateDir, 'receipts.jsonl'));
      assert.throws(
        () => exportEvidenceBundle({ stateDir: symStateDir, outputDir: join(root, 'sym-out') }),
        (err) => err && err.code === 'BUNDLE_PATH_ESCAPE',
      );
    });
  });

  it('[H-V09-W4-2] verifyTenantDirNoEscape & verifyWorkspaceDirNoEscape reject symlinked intermediate directories', () => {
    withTempWorkspace('w4r2-h2-', (root) => {
      const outside = join(root, 'outside-target');
      mkdirSync(outside, { recursive: true, mode: 0o700 });

      // 2a. <base>/tenants is a symlink to outside
      const base1 = join(root, 'base1');
      mkdirSync(base1, { recursive: true, mode: 0o700 });
      symlinkSync(outside, join(base1, 'tenants'));
      assert.throws(
        () => verifyTenantDirNoEscape(base1, 'tenant-a'),
        (err) => err && err.code === 'TENANT_PATH_ESCAPE',
      );

      // 2b. <base>/tenants/<id> is a symlink to outside
      const base2 = join(root, 'base2');
      mkdirSync(join(base2, 'tenants'), { recursive: true, mode: 0o700 });
      symlinkSync(outside, join(base2, 'tenants', 'tenant-a'));
      assert.throws(
        () => verifyTenantDirNoEscape(base2, 'tenant-a'),
        (err) => err && err.code === 'TENANT_PATH_ESCAPE',
      );

      // 2c. <base>/tenants/<id>/workspaces is a symlink to outside
      const base3 = join(root, 'base3');
      mkdirSync(join(base3, 'tenants', 'tenant-a'), { recursive: true, mode: 0o700 });
      symlinkSync(outside, join(base3, 'tenants', 'tenant-a', 'workspaces'));
      assert.throws(
        () => verifyWorkspaceDirNoEscape(base3, 'tenant-a', 'ws-1'),
        (err) => err && err.code === 'TENANT_PATH_ESCAPE',
      );

      // 2d. <base>/tenants/<id>/workspaces/<ws> is a symlink to outside
      const base4 = join(root, 'base4');
      mkdirSync(join(base4, 'tenants', 'tenant-a', 'workspaces'), { recursive: true, mode: 0o700 });
      symlinkSync(outside, join(base4, 'tenants', 'tenant-a', 'workspaces', 'ws-1'));
      assert.throws(
        () => verifyWorkspaceDirNoEscape(base4, 'tenant-a', 'ws-1'),
        (err) => err && err.code === 'TENANT_PATH_ESCAPE',
      );

      // 2e. Legitimate path succeeds
      const baseOk = join(root, 'base-ok');
      const wsDir = verifyWorkspaceDirNoEscape(baseOk, 'tenant-a', 'ws-1');
      assert.equal(wsDir.endsWith(join('tenants', 'tenant-a', 'workspaces', 'ws-1')), true);
    });
  });

  it('[M-V09-W4-1] detectPolicyDrift & rollbackPolicyBundle reject snapshot file-swap replay and index digest mismatch', () => {
    withTempWorkspace('w4r2-m1-', (root) => {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519');
      const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

      const stateDir = join(root, 'pol-state');
      const pol1 = { default_decision: 'DENY', rules: { 'deploy.run': { decision: 'ALLOW' } } };
      const pol2 = { default_decision: 'DENY', rules: { 'deploy.run': { decision: 'DENY' } } };

      const s1 = snapshotPolicyBundle({ stateDir, policy: pol1, version: '1.0.0', privateKeyPem });
      const s2 = snapshotPolicyBundle({ stateDir, policy: pol2, version: '2.0.0', privateKeyPem });

      // Sanity: IN_SYNC before tampering
      const okDrift = detectPolicyDrift({ stateDir, publicKeyPem });
      assert.equal(okDrift.ok, true);
      assert.equal(okDrift.status, 'IN_SYNC');

      // Attack 1: Replace s2.json with validly-signed s1.json AND revert active-policy.json to pol1
      const s1Path = join(stateDir, 'snapshots', `${s1.snapshot_id}.json`);
      const s2Path = join(stateDir, 'snapshots', `${s2.snapshot_id}.json`);
      const s2Backup = readFileSync(s2Path, 'utf8');
      copyFileSync(s1Path, s2Path);
      writeFileSync(join(stateDir, 'active-policy.json'), canonicalJson(pol1) + '\n');

      const swappedDrift = detectPolicyDrift({ stateDir, publicKeyPem });
      assert.equal(swappedDrift.ok, false);
      assert.equal(swappedDrift.status, 'SNAPSHOT_TAMPERED');
      assert.equal(swappedDrift.code, 'SNAPSHOT_TAMPERED');

      assert.throws(
        () => rollbackPolicyBundle({ stateDir, snapshotId: s2.snapshot_id, publicKeyPem }),
        (err) => err && err.code === 'SNAPSHOT_TAMPERED',
      );

      // Attack 2: Restore s2.json, tamper index.json snapshot_sha256 for s2
      writeFileSync(s2Path, s2Backup);
      const idxPath = join(stateDir, 'snapshots', 'index.json');
      const idx = JSON.parse(readFileSync(idxPath, 'utf8'));
      const entry = idx.snapshots.find((x) => x.snapshot_id === s2.snapshot_id);
      entry.snapshot_sha256 = 'f'.repeat(64);
      writeFileSync(idxPath, JSON.stringify(idx, null, 2) + '\n');

      const idxDrift = detectPolicyDrift({ stateDir, publicKeyPem });
      assert.equal(idxDrift.ok, false);
      assert.equal(idxDrift.code, 'SNAPSHOT_TAMPERED');

      assert.throws(
        () => rollbackPolicyBundle({ stateDir, snapshotId: s2.snapshot_id, publicKeyPem }),
        (err) => err && err.code === 'SNAPSHOT_TAMPERED',
      );
    });
  });

  it('[M-V09-W4-2] verifyEvidenceBundle enforces entry_hash, epoch bound, and key_id for stripped HMAC keyrings and flags integrity_only', () => {
    withTempWorkspace('w4r2-m2-', (root) => {
      const stateDir = join(root, 'hmac-state');
      const witnessDir = join(stateDir, 'witness');
      mkdirSync(witnessDir, { recursive: true, mode: 0o700 });

      const keyringPath = join(witnessDir, 'keyring.json');
      const witnessPath = join(witnessDir, 'witness-chain.jsonl');
      initWitnessKeyring(keyringPath);
      appendRotatedWitnessEntry(witnessPath, keyringPath, { event: 'tx_committed', amount: 100 });
      rotateWitnessKey(keyringPath, { reason: 'test_rotation' });
      appendRotatedWitnessEntry(witnessPath, keyringPath, { event: 'tx_committed', amount: 200 });

      // Normal stripped HMAC bundle verifies integrity_only with explicit unverified HMAC flag
      const bundleOk = join(root, 'bundle-ok');
      exportEvidenceBundle({ stateDir, outputDir: bundleOk });
      const resOk = verifyEvidenceBundle({ bundleDir: bundleOk });
      assert.equal(resOk.ok, true);
      assert.equal(resOk.keyring_alg, 'hmac-sha256');
      assert.equal(resOk.integrity_only, true);
      assert.equal(resOk.hmac_signature_verified, false);
      assert.equal(resOk.cryptographic_signature_verified, false);
      assert.match(resOk.verification_note, /Ed25519/);

      // Attack 1: Forged payload without updating entry_hash (manifest rehashed)
      const bundleTamperPayload = join(root, 'bundle-tamper-payload');
      exportEvidenceBundle({ stateDir, outputDir: bundleTamperPayload });
      const wPath1 = join(bundleTamperPayload, 'witness-chain.jsonl');
      const wLines1 = readFileSync(wPath1, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      wLines1[0].payload = { event: 'FORGED_EVENT', amount: 9999999 };
      writeFileSync(wPath1, wLines1.map((e) => JSON.stringify(e)).join('\n') + '\n');
      rehashManifest(bundleTamperPayload);
      const resTamperPayload = verifyEvidenceBundle({ bundleDir: bundleTamperPayload });
      assert.equal(resTamperPayload.ok, false);
      assert.equal(resTamperPayload.code, 'WITNESS_CHAIN_TAMPERED');

      // Attack 2: Out-of-range epoch (epoch > rotLines.length) with recomputed entry_hash
      const bundleBadEpoch = join(root, 'bundle-bad-epoch');
      exportEvidenceBundle({ stateDir, outputDir: bundleBadEpoch });
      const wPath2 = join(bundleBadEpoch, 'witness-chain.jsonl');
      const wLines2 = readFileSync(wPath2, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      wLines2[1].epoch = 99;
      wLines2[1].key_id = 'key_v99';
      {
        const { entry_hash: _eh, entry_hmac: _hm, ...b } = wLines2[1];
        wLines2[1].entry_hash = sha256Hex(canonicalJson(b));
      }
      writeFileSync(wPath2, wLines2.map((e) => JSON.stringify(e)).join('\n') + '\n');
      rehashManifest(bundleBadEpoch);
      const resBadEpoch = verifyEvidenceBundle({ bundleDir: bundleBadEpoch });
      assert.equal(resBadEpoch.ok, false);
      assert.equal(resBadEpoch.code, 'WITNESS_CHAIN_TAMPERED');

      // Attack 3: key_id mismatch (epoch=2, key_id='key_v1') with recomputed entry_hash
      const bundleBadKeyId = join(root, 'bundle-bad-keyid');
      exportEvidenceBundle({ stateDir, outputDir: bundleBadKeyId });
      const wPath3 = join(bundleBadKeyId, 'witness-chain.jsonl');
      const wLines3 = readFileSync(wPath3, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      wLines3[1].key_id = 'key_v1';
      {
        const { entry_hash: _eh, entry_hmac: _hm, ...b } = wLines3[1];
        wLines3[1].entry_hash = sha256Hex(canonicalJson(b));
      }
      writeFileSync(wPath3, wLines3.map((e) => JSON.stringify(e)).join('\n') + '\n');
      rehashManifest(bundleBadKeyId);
      const resBadKeyId = verifyEvidenceBundle({ bundleDir: bundleBadKeyId });
      assert.equal(resBadKeyId.ok, false);
      assert.equal(resBadKeyId.code, 'WITNESS_CHAIN_TAMPERED');
    });
  });

  it('[M-V09-W4-3] BackpressureGuard & BackpressureController reject NaN, Infinity, out-of-range, and non-numeric configs with INVALID_CONFIG', () => {
    const badGuardConfigs = [
      { maxConcurrent: NaN },
      { maxConcurrent: Infinity },
      { maxConcurrent: -Infinity },
      { maxConcurrent: 0 },
      { maxConcurrent: -1 },
      { maxConcurrent: 1.5 },
      { maxConcurrent: 'abc' },
      { maxConcurrent: null },
      { maxQueueDepth: NaN },
      { maxQueueDepth: Infinity },
      { maxQueueDepth: -1 },
      { maxQueueDepth: '10' },
      { rateLimitMax: NaN },
      { rateLimitMax: Infinity },
      { rateLimitMax: 0 },
      { rateLimitMax: -5 },
      { rateLimitMax: 'abc' },
      { rateLimitWindowMs: NaN },
      { rateLimitWindowMs: Infinity },
      { rateLimitWindowMs: 0 },
      { rateLimitWindowMs: -100 },
      { rateLimitWindowMs: 'abc' },
      { nowFn: 'not-a-fn' },
    ];
    for (const cfg of badGuardConfigs) {
      assert.throws(
        () => new BackpressureGuard(cfg),
        (err) => err && err.code === 'INVALID_CONFIG',
        `Expected INVALID_CONFIG for BackpressureGuard(${JSON.stringify(cfg)})`,
      );
    }

    const badControllerConfigs = [
      { maxConcurrent: NaN },
      { maxConcurrent: 0 },
      { maxQueueDepth: -1 },
      { perTenantRatePerSec: NaN },
      { perTenantRatePerSec: Infinity },
      { perTenantRatePerSec: 0 },
      { perTenantBurst: NaN },
      { perTenantBurst: 0 },
      { maxConcurrent: 'abc' },
    ];
    for (const cfg of badControllerConfigs) {
      assert.throws(
        () => new BackpressureController(cfg),
        (err) => err && err.code === 'INVALID_CONFIG',
        `Expected INVALID_CONFIG for BackpressureController(${JSON.stringify(cfg)})`,
      );
    }

    // Valid config works and enforces concurrency cap
    const guard = new BackpressureGuard({
      maxConcurrent: 1,
      maxQueueDepth: 0,
      rateLimitMax: 5,
      rateLimitWindowMs: 1000,
    });
    const release = guard.admitSync('scope-a');
    assert.equal(typeof release, 'function');
    assert.throws(
      () => guard.admitSync('scope-a'),
      (err) => err && err.code === 'BACKPRESSURE_QUEUE_FULL',
    );
    release();
  });

  it('[L-V09-W4-1] camelCase sensitive keys and raw JWT strings are redacted on export and rejected on verify if leaked', () => {
    withTempWorkspace('w4r2-l1-', (root) => {
      const sampleJwt =
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

      const stateDir = join(root, 'jwt-state');
      const bundleDir = join(root, 'jwt-bundle');
      mkdirSync(stateDir, { recursive: true, mode: 0o700 });

      writeFileSync(
        join(stateDir, 'receipts.jsonl'),
        JSON.stringify({
          tx_id: 'tx-jwt-1',
          accessToken: sampleJwt,
          refreshToken: 'refresh-secret-value-123456',
          apiKey: 'my-plain-api-key-987654',
          privateKey: 'raw-private-key-material',
          clientSecret: 'client-secret-abcdef',
          authHeader: 'CustomSecretHeaderVal',
          public_key_pem: 'PUBLIC-NON-SECRET-MARKER',
          note: `saw jwt ${sampleJwt} in logs`,
        }) + '\n',
      );

      exportEvidenceBundle({ stateDir, outputDir: bundleDir });
      const exportedReceipts = readFileSync(join(bundleDir, 'receipts.jsonl'), 'utf8');
      assert.equal(exportedReceipts.includes(sampleJwt), false);
      assert.equal(exportedReceipts.includes('refresh-secret-value-123456'), false);
      assert.equal(exportedReceipts.includes('my-plain-api-key-987654'), false);
      assert.equal(exportedReceipts.includes('raw-private-key-material'), false);
      assert.equal(exportedReceipts.includes('client-secret-abcdef'), false);
      assert.equal(exportedReceipts.includes('CustomSecretHeaderVal'), false);
      // Non-sensitive public_key_pem must remain intact
      assert.equal(exportedReceipts.includes('PUBLIC-NON-SECRET-MARKER'), true);

      const parsed = JSON.parse(exportedReceipts.trim());
      assert.equal(parsed.accessToken, '[REDACTED]');
      assert.equal(parsed.refreshToken, '[REDACTED]');
      assert.equal(parsed.apiKey, '[REDACTED]');
      assert.equal(parsed.privateKey, '[REDACTED]');
      assert.equal(parsed.clientSecret, '[REDACTED]');
      assert.equal(parsed.authHeader, '[REDACTED]');
      assert.equal(parsed.note, 'saw jwt [REDACTED] in logs');

      assert.equal(verifyEvidenceBundle({ bundleDir }).ok, true);

      // Inject raw JWT directly into bundle receipts.jsonl + rehash manifest -> verify must reject with EVIDENCE_SECRET_LEAK_DETECTED
      writeFileSync(
        join(bundleDir, 'receipts.jsonl'),
        JSON.stringify({ tx_id: 'tx-leak', rawField: sampleJwt }) + '\n',
      );
      rehashManifest(bundleDir);
      const leakRes = verifyEvidenceBundle({ bundleDir });
      assert.equal(leakRes.ok, false);
      assert.equal(leakRes.code, 'EVIDENCE_SECRET_LEAK_DETECTED');
    });
  });
});
