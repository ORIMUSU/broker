import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateRepositorySbom } from '../tools/generate-supply-chain.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const text = (p) => readFileSync(join(ROOT, p), 'utf8');
const json = (p) => JSON.parse(text(p));
const pkg = json('package.json');

test('sbom.json describes this package and matches its generator', () => {
  const sbom = json('sbom.json');
  assert.deepEqual(sbom, generateRepositorySbom(ROOT), 'run node tools/generate-supply-chain.mjs --write-repository-sbom');
  assert.equal(sbom.metadata.component.name, pkg.name);
  assert.equal(sbom.metadata.component.version, pkg.version);
  for (const c of sbom.components) if (c.type === 'file') assert.ok(existsSync(join(ROOT, c.name)), c.name);
  assert.doesNotMatch(text('sbom.json'), /esbuild|sha256sums-digest/);
  assert.doesNotMatch(text('THIRD-PARTY-NOTICES.txt'), /esbuild|sbom\.json/);
});

test('release-manifest.json describes this package and keeps the earlier tarball digests', () => {
  const m = json('release-manifest.json');
  assert.equal(m.package, pkg.name);
  assert.equal(m.packageVersion, pkg.version);
  assert.equal(m.license, pkg.license);
  assert.equal(m.latestRecordedRelease, m.releases.at(-1).version);
  for (const r of m.releases) {
    assert.equal(r.releaseTag, 'v' + r.version);
    assert.match(r.sourceCommit, /^[0-9a-f]{40}$/);
    assert.match(r.gitTree, /^[0-9a-f]{40}$/);
    assert.match(r.sha256sumsDigest, /^[0-9a-f]{64}$/);
  }
  for (const p of [m.distribution.packageTarball.buildScript, m.distribution.sourceArchive.buildScript, m.integrity.repositoryChecksums, m.integrity.packageChecksums, m.integrity.governanceManifest, m.integrity.repositorySbom, m.integrity.releaseSupplyChainTool]) assert.ok(existsSync(join(ROOT, p)), p);
  const old = m.historical.guardCliPackage;
  assert.ok(existsSync(join(ROOT, old.sbom)));
  assert.deepEqual(old.releases.map((r) => r.version), ['0.1.0-preview.1', '0.1.0-preview.2', '0.1.0-preview.3', '0.1.0-preview.4']);
  for (const r of old.releases) assert.match(r.artifactSha256, /^[0-9a-f]{64}$/);
});
