import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateCycloneDxSbom,
  generateSlsaProvenance,
  verifyReproducibleTarball,
} from '../tools/generate-supply-chain.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('C-5.1 CycloneDX 1.5 SBOM verifies 0 external runtime dependencies', () => {
  const res = generateCycloneDxSbom(ROOT);
  assert.equal(res.sbom.bomFormat, 'CycloneDX');
  assert.equal(res.sbom.specVersion, '1.5');
  assert.equal(res.external_runtime_dependencies, 0);
  assert.deepEqual(res.sbom.components, []);
  assert.match(res.sbom_sha256, /^[0-9a-f]{64}$/);
});

test('C-5.2 SLSA v1.0 Provenance chains git commit, tree, SHA256SUMS, and governance manifest', () => {
  const res = generateSlsaProvenance(ROOT);
  assert.equal(res.provenance._type, 'https://in-toto.io/Statement/v1');
  assert.equal(res.provenance.predicateType, 'https://slsa.dev/provenance/v1');
  const deps = res.provenance.predicate.buildDefinition.resolvedDependencies;
  assert.ok(deps.some((d) => d.uri.startsWith('git+https://github.com/ORIMUSU/broker.git@')));
  assert.ok(deps.some((d) => d.uri === 'file://SHA256SUMS'));
  assert.ok(deps.some((d) => d.uri === 'file://config/governance-manifest.json'));
  assert.match(res.provenance_sha256, /^[0-9a-f]{64}$/);
});

test('C-5.3 Reproducible tarball builds twice with bit-for-bit identical SHA-256', () => {
  const repro = verifyReproducibleTarball({ rootDir: ROOT });
  assert.equal(repro.ok, true);
  assert.equal(repro.bit_identical, true);
  assert.equal(repro.build1_sha256, repro.build2_sha256);
  assert.match(repro.build1_sha256, /^[0-9a-f]{64}$/);
  assert.ok(repro.file_count > 100);
});

test('C-5.4 [M-C5-1] Non-git unpacked tree generates supply-chain artifacts and bit-identical tarballs', async () => {
  const { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmdirSync, rmSync } = await import('node:fs');
  const { join } = await import('node:path');
  const base = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const dest = mkdtempSync(join(base, 'nongit-'));
  try {
    // [M-RC2-1] Never copy ROOT into a subdirectory of itself: copy each top-level entry individually.
    mkdirSync(dest, { recursive: true, mode: 0o700 });
    for (const entry of readdirSync(ROOT)) {
      if (entry === '.git' || entry === '.tmp-run' || entry === 'node_modules' || entry.startsWith('.tmp-')) continue;
      cpSync(join(ROOT, entry), join(dest, entry), { recursive: true });
    }
    assert.equal(existsSync(join(dest, '.git')), false);
    const sbom = generateCycloneDxSbom(dest);
    assert.equal(sbom.external_runtime_dependencies, 0);
    const prov = generateSlsaProvenance(dest);
    assert.equal(prov.provenance.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit, 'untracked-archive');
    const repro = verifyReproducibleTarball({ rootDir: dest, scratchBase: base });
    assert.equal(repro.ok, true);
    assert.equal(repro.bit_identical, true);
    const gitRepro = verifyReproducibleTarball({ rootDir: ROOT, scratchBase: base });
    assert.equal(repro.build1_sha256, gitRepro.build1_sha256);
    assert.equal(repro.file_count, gitRepro.file_count);
  } finally {
    rmSync(dest, { recursive: true, force: true });
    const tmpRun = join(ROOT, '.tmp-run');
    if (base === tmpRun && existsSync(tmpRun) && readdirSync(tmpRun).length === 0) rmdirSync(tmpRun);
  }
});
