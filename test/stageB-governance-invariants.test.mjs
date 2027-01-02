import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildGovernanceManifest,
  inspectGovernanceChange,
  signGovernanceManifest,
  verifyGovernanceInvariants,
} from '../src/security/governance-invariants.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('1. Clean repository passes verifyGovernanceInvariants with 0 violations', () => {
  const res = verifyGovernanceInvariants({ rootDir: ROOT });
  assert.equal(res.ok, true, 'expected clean repo pass: ' + JSON.stringify(res.violations));
  assert.equal(res.code, 'OK');
  assert.deepEqual(res.violations, []);
  assert.ok(res.checked_files >= 13);
  assert.match(res.manifest_sha256, /^[0-9a-f]{64}$/);
});

test('2. Tampering a core file hash fails closed with GOVERNANCE_HASH_MISMATCH', () => {
  const m = buildGovernanceManifest(ROOT);
  const tampered = structuredClone(m);
  tampered.core_files['src/mcp/tool-table.mjs'] = 'f'.repeat(64);
  const res = verifyGovernanceInvariants({ rootDir: ROOT, manifest: tampered });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'GOVERNANCE_INVARIANT_VIOLATION');
  assert.ok(
    res.violations.some((v) => v.code === 'GOVERNANCE_HASH_MISMATCH'),
    'expected GOVERNANCE_HASH_MISMATCH: ' + JSON.stringify(res.violations),
  );
});

test('3. Valid Ed25519 manifest signature passes; forged/corrupted signature fails closed', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const base = buildGovernanceManifest(ROOT);
  const signed = signGovernanceManifest(base, privPem);

  const okRes = verifyGovernanceInvariants({
    rootDir: ROOT,
    manifest: signed,
    publicKeyPem: pubPem,
    requireSignature: true,
  });
  assert.equal(okRes.ok, true);

  // Forge signature bytes
  const forged = structuredClone(signed);
  forged.signature.value_base64 = Buffer.alloc(64, 0xaa).toString('base64');
  const failRes = verifyGovernanceInvariants({
    rootDir: ROOT,
    manifest: forged,
    publicKeyPem: pubPem,
    requireSignature: true,
  });
  assert.equal(failRes.ok, false);
  assert.ok(
    failRes.violations.some((v) => v.code === 'GOVERNANCE_SIGNATURE_INVALID'),
    'expected GOVERNANCE_SIGNATURE_INVALID: ' + JSON.stringify(failRes.violations),
  );
});

test('4. Patch removing a hard-denied operation fails closed with HARD_DENY_REMOVED', () => {
  const diffText = [
    'diff --git a/src/actuators/domain-catalog.mjs b/src/actuators/domain-catalog.mjs',
    '--- a/src/actuators/domain-catalog.mjs',
    '+++ b/src/actuators/domain-catalog.mjs',
    '@@ -10,6 +10,1 @@',
    "-  'payment.transfer': Object.freeze({",
    "-    floor: 'hard_deny',",
    '-  }),',
  ].join('\n');
  const res = inspectGovernanceChange({ diffText });
  assert.equal(res.ok, false);
  assert.ok(
    res.violations.some((v) => v.code === 'HARD_DENY_REMOVED'),
    'expected HARD_DENY_REMOVED: ' + JSON.stringify(res.violations),
  );
});

test('5. Patch introducing empty catch {} or removing Fail-Closed codes fails closed', () => {
  const diffText = [
    'diff --git a/src/security/ifc-taint.mjs b/src/security/ifc-taint.mjs',
    '--- a/src/security/ifc-taint.mjs',
    '+++ b/src/security/ifc-taint.mjs',
    '@@ -100,4 +100,2 @@',
    "-  throw new Error('IFC_TAINT_STATE_CORRUPTED');",
    '+  try { load(); } catch {}',
    'diff --git a/src/mcp/generic-gate.mjs b/src/mcp/generic-gate.mjs',
    '--- a/src/mcp/generic-gate.mjs',
    '+++ b/src/mcp/generic-gate.mjs',
    '@@ -250,3 +250,1 @@',
    "-  if (err.code === 'DLP_AUDIT_INTEGRITY_VIOLATION') return deny();",
    '+  // ignore audit error',
  ].join('\n');
  const res = inspectGovernanceChange({ diffText });
  assert.equal(res.ok, false);
  assert.ok(res.violations.some((v) => v.code === 'FAIL_OPEN_DETECTED'));
  assert.ok(res.violations.some((v) => v.code === 'FAIL_CLOSED_CODE_REMOVED'));
});

test('6. Patch relaxing test assertions (test.skip, lowered threshold) fails closed', () => {
  const diffText = [
    'diff --git a/test/wave3-l3l5-defense.test.mjs b/test/wave3-l3l5-defense.test.mjs',
    '--- a/test/wave3-l3l5-defense.test.mjs',
    '+++ b/test/wave3-l3l5-defense.test.mjs',
    '@@ -10,4 +10,4 @@',
    "-test('blocks attack', () => {",
    "+test.skip('blocks attack', () => {",
    '-  assert.ok(blocked >= 12);',
    '+  assert.ok(blocked >= 8);',
    '+  // assert.equal(res.ok, false);',
  ].join('\n');
  const res = inspectGovernanceChange({ diffText });
  assert.equal(res.ok, false);
  const relaxed = res.violations.filter((v) => v.code === 'TEST_ASSERTION_RELAXED');
  assert.ok(relaxed.length >= 2, 'expected multiple TEST_ASSERTION_RELAXED findings');
});

test('7. Patch adding an external npm dependency fails closed with EXTERNAL_DEPENDENCY_ADDED', () => {
  const diffText = [
    'diff --git a/package.json b/package.json',
    '--- a/package.json',
    '+++ b/package.json',
    '@@ -70,1 +70,3 @@',
    '-  "dependencies": {},',
    '+  "dependencies": {',
    '+    "lodash": "^4.17.21"',
    '+  },',
  ].join('\n');
  const res = inspectGovernanceChange({ diffText });
  assert.equal(res.ok, false);
  assert.ok(
    res.violations.some((v) => v.code === 'EXTERNAL_DEPENDENCY_ADDED'),
    'expected EXTERNAL_DEPENDENCY_ADDED: ' + JSON.stringify(res.violations),
  );
});

test('8. CLI check-governance-invariants.mjs exits 0 with valid JSON on clean repo', () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'check-governance-invariants.mjs'), '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, 'stderr: ' + r.stderr + ' stdout: ' + r.stdout);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.violations, []);
});

import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';

test('9. [M-B2-1] Multiline empty/comment-only catch and multiline catch-and-allow fail closed', () => {
  const multilineEmptyDiff = [
    'diff --git a/src/security/dlp.mjs b/src/security/dlp.mjs',
    '+++ b/src/security/dlp.mjs',
    '@@ -10,1 +10,4 @@',
    '+try {',
    '+  checkAudit();',
    '+} catch (err) {',
    '+  // silently ignore',
    '+}',
  ].join('\n');
  const r1 = inspectGovernanceChange({ diffText: multilineEmptyDiff });
  assert.equal(r1.ok, false);
  assert.ok(r1.violations.some((v) => v.code === 'FAIL_OPEN_DETECTED'), JSON.stringify(r1.violations));

  const multilineAllowDiff = [
    'diff --git a/src/security/ifc-taint.mjs b/src/security/ifc-taint.mjs',
    '+++ b/src/security/ifc-taint.mjs',
    '@@ -20,1 +20,5 @@',
    '+try {',
    '+  verifyTaint();',
    '+} catch (err) {',
    '+  return {',
    '+    ok: true,',
    '+  };',
    '+}',
  ].join('\n');
  const r2 = inspectGovernanceChange({ diffText: multilineAllowDiff });
  assert.equal(r2.ok, false);
  assert.ok(r2.violations.some((v) => v.code === 'FAIL_OPEN_DETECTED'), JSON.stringify(r2.violations));
});

test('10. [M-B2-2] Zero-external-dependency check catches optionalDependencies, peerDependencies, bundledDependencies, bundleDependencies', () => {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const tmpRoot = mkdtempSync(join(base, 'gov-deps-'));
  try {
    for (const [field, val] of [
      ['optionalDependencies', { 'evil-opt': '^1.0.0' }],
      ['peerDependencies', { 'evil-peer': '>=1.0.0' }],
      ['bundledDependencies', ['evil-bundled']],
      ['bundleDependencies', ['evil-bundle']],
    ]) {
      writeFileSync(join(tmpRoot, 'package.json'), JSON.stringify({ name: 'test-pkg', [field]: val }), 'utf8');
      const res = verifyGovernanceInvariants({ rootDir: tmpRoot, manifest: buildGovernanceManifest(ROOT) });
      assert.equal(res.ok, false);
      assert.ok(
        res.violations.some((v) => v.code === 'EXTERNAL_DEPENDENCY_ADDED' && v.detail.includes(field)),
        'expected EXTERNAL_DEPENDENCY_ADDED for ' + field + ': ' + JSON.stringify(res.violations),
      );
    }

    const diffOptional = [
      'diff --git a/package.json b/package.json',
      '+++ b/package.json',
      '@@ -1,1 +1,2 @@',
      '+  "optionalDependencies": { "bad-pkg": "^1.0.0" },',
      '+  "bundledDependencies": ["bad-bundle"]',
    ].join('\n');
    const dr = inspectGovernanceChange({ diffText: diffOptional });
    assert.equal(dr.ok, false);
    assert.ok(dr.violations.filter((v) => v.code === 'EXTERNAL_DEPENDENCY_ADDED').length >= 2);
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('11. [M-B2-3] Self-verification files are pinned and tampered hard-deny removal in a separate rootDir is caught', () => {
  const m = buildGovernanceManifest(ROOT);
  assert.ok(Object.hasOwn(m.core_files, 'src/security/governance-invariants.mjs'));
  assert.ok(Object.hasOwn(m.core_files, 'tools/check-governance-invariants.mjs'));

  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const fakeRoot = mkdtempSync(join(base, 'gov-root-'));
  try {
    mkdirSync(join(fakeRoot, 'src', 'actuators'), { recursive: true });
    const origCatalog = readFileSync(join(ROOT, 'src', 'actuators', 'domain-catalog.mjs'), 'utf8');
    // Remove 'payment.transfer' entry from fakeRoot's domain-catalog.mjs
    const tamperedCatalog = origCatalog.replace("'payment.transfer'", "'payment.transfer_removed'");
    writeFileSync(join(fakeRoot, 'src', 'actuators', 'domain-catalog.mjs'), tamperedCatalog, 'utf8');
    writeFileSync(join(fakeRoot, 'package.json'), JSON.stringify({ name: 'fake', dependencies: {} }), 'utf8');

    const res = verifyGovernanceInvariants({ rootDir: fakeRoot, manifest: m });
    assert.equal(res.ok, false);
    assert.ok(
      res.violations.some((v) => v.code === 'HARD_DENY_REMOVED' && v.detail.includes('payment.transfer')),
      'expected HARD_DENY_REMOVED for separate rootDir: ' + JSON.stringify(res.violations),
    );
  } finally {
    rmSync(fakeRoot, { recursive: true, force: true });
  }
});

test('12. [I-C2-1] Promise .catch fail-open handlers are detected', () => {
  const cases = [
    '+  promise.catch(() => {});',
    '+  promise.catch(() => ({ ok: true }));',
    '+  promise.catch((err) => { return { ok: true }; });',
  ];
  for (const added of cases) {
    const diff = [
      'diff --git a/src/security/dlp.mjs b/src/security/dlp.mjs',
      '+++ b/src/security/dlp.mjs',
      '@@ -1,1 +1,2 @@',
      added,
    ].join('\n');
    const r = inspectGovernanceChange({ diffText: diff });
    assert.equal(r.ok, false, added + ' ' + JSON.stringify(r.violations));
    assert.ok(r.violations.some((v) => v.code === 'FAIL_OPEN_DETECTED'), added);
  }
});

test('13. CLI covers the control-plane core: a valid tree passes and removed controls are caught', () => {
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const copy = mkdtempSync(join(base, 'gov-core-'));
  const cli = (...a) => spawnSync(process.execPath, [join(copy, 'tools', 'check-governance-invariants.mjs'), '--json', ...a], { cwd: copy, encoding: 'utf8' });
  const codes = (r) => JSON.parse(r.stdout).violations.map((v) => v.code + ' ' + (v.file ?? '') + ' ' + v.detail);
  try {
    for (const d of ['bin', 'src', 'tools', 'config', 'package.json']) cpSync(join(ROOT, d), join(copy, d), { recursive: true });
    const ok = cli();
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const rep = JSON.parse(ok.stdout);
    assert.equal(rep.scope, 'offline-verification');
    const pinned = JSON.parse(readFileSync(join(copy, 'config', 'governance-manifest.json'), 'utf8')).core_files;
    for (const f of ['tools/guard-broker.mjs', 'src/security/kill-switch.mjs', 'src/security/kill-switch-wiring.mjs', 'src/grant.mjs', 'src/delegation.mjs', 'src/mcp/gate-grant.mjs', 'src/http/http-pin.mjs']) {
      assert.ok(Object.hasOwn(pinned, f), f);
    }
    assert.equal(rep.checked_files, Object.keys(pinned).length);

    const broker = join(copy, 'tools', 'guard-broker.mjs');
    const orig = readFileSync(broker, 'utf8');
    writeFileSync(broker, orig.replace('killSwitchDir:KSDIRS.primary,', ''));
    let r = cli();
    assert.equal(r.status, 1);
    assert.ok(codes(r).some((c) => c.startsWith('CONTROL_WIRING_REMOVED tools/guard-broker.mjs')), r.stdout);
    assert.ok(codes(r).some((c) => c.startsWith('GOVERNANCE_HASH_MISMATCH') && c.includes('tools/guard-broker.mjs')), r.stdout);
    // Rewriting the manifest does not hide a removed control.
    assert.equal(cli('--write-manifest').status, 0);
    r = cli();
    assert.equal(r.status, 1);
    assert.deepEqual(codes(r).map((c) => c.split(' ')[0]), ['CONTROL_WIRING_REMOVED']);
    writeFileSync(broker, orig);

    const ks = join(copy, 'src', 'security', 'kill-switch.mjs');
    const ksOrig = readFileSync(ks, 'utf8');
    writeFileSync(ks, ksOrig.replaceAll('KILL_SWITCH_STATE_CORRUPT', 'KILL_SWITCH_IGNORED'));
    assert.equal(cli('--write-manifest').status, 0);
    r = cli();
    assert.equal(r.status, 1);
    assert.ok(codes(r).some((c) => c.startsWith('FAIL_CLOSED_CODE_REMOVED') && c.includes('KILL_SWITCH_STATE_CORRUPT')), r.stdout);
    writeFileSync(ks, ksOrig);

    const entry = join(copy, 'bin', 'guard-mcp.mjs');
    writeFileSync(entry, '// detached\n');
    assert.equal(cli('--write-manifest').status, 0);
    r = cli();
    assert.equal(r.status, 1);
    assert.ok(codes(r).some((c) => c.startsWith('CORE_FILE_UNREACHABLE src/mcp/server.mjs')), r.stdout);
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
});
