#!/usr/bin/env node
// ORIMUSU Broker Stage C-5: Supply-Chain Traceability (CycloneDX 1.5 SBOM, SLSA v1.0 Provenance, Reproducible Tarball Verifier)
// Zero external dependencies. Deterministic outputs with fixed SOURCE_DATE_EPOCH, uid=0/gid=0, sorted entries, gzip -n.
// Usage: node tools/generate-supply-chain.mjs [--out-dir <dir>] [--verify-repro] [--conformance-sha <hex>] [--json]
//        node tools/generate-supply-chain.mjs --write-repository-sbom
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../src/security/governance-invariants.mjs';

const HERE = resolve(dirname(fileURLToPath(import.meta.url)));
const ROOT = resolve(HERE, '..');
const DEFAULT_SOURCE_DATE_EPOCH = '1766707200'; // 2025-12-26T00:00:00Z deterministic build epoch

function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256File(absPath) {
  return sha256Buf(readFileSync(absPath));
}

function isGitCheckout(rootDir) {
  return existsSync(join(rootDir, '.git'));
}

function gitOutput(rootDir, args) {
  // Do not let git walk up into a parent repository when this tree is an unpacked archive.
  if (!isGitCheckout(rootDir)) return null;
  const r = spawnSync('git', args, { cwd: rootDir, encoding: 'utf8' });
  if (r.status !== 0) return null;
  return (r.stdout || '').trim();
}

export function generateCycloneDxSbom(rootDir = ROOT) {
  const root = resolve(rootDir);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const runtimeDeps = Object.entries(pkg.dependencies || {});
  const devDeps = Object.entries(pkg.devDependencies || {});
  const shaSumsPath = join(root, 'SHA256SUMS');
  const shaSumsDigest = existsSync(shaSumsPath) ? sha256File(shaSumsPath) : null;

  const components = runtimeDeps.map(([name, version]) => ({
    type: 'library',
    name,
    version: String(version),
    purl: `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(String(version))}`,
  }));

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:00000000-0000-4000-8000-${(shaSumsDigest || '0'.repeat(12)).slice(0, 12)}`,
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': `pkg:npm/${pkg.name}@${pkg.version}`,
        name: pkg.name,
        version: pkg.version,
        licenses: [{ license: { id: pkg.license || 'Apache-2.0' } }],
        purl: `pkg:npm/${pkg.name}@${pkg.version}`,
        externalReferences: [
          ...(pkg.repository?.url ? [{ type: 'vcs', url: pkg.repository.url }] : []),
          ...(pkg.homepage ? [{ type: 'website', url: pkg.homepage }] : []),
        ],
      },
      properties: [
        { name: 'orimusu:runtime-dependencies-count', value: String(runtimeDeps.length) },
        { name: 'orimusu:dev-dependencies-count', value: String(devDeps.length) },
        { name: 'orimusu:node-engine', value: String(pkg.engines?.node || '>=22.15.0') },
        ...(shaSumsDigest ? [{ name: 'orimusu:sha256sums-digest', value: shaSumsDigest }] : []),
      ],
    },
    components,
    dependencies: [
      {
        ref: `pkg:npm/${pkg.name}@${pkg.version}`,
        dependsOn: components.map((c) => c.purl),
      },
    ],
  };

  return {
    sbom,
    external_runtime_dependencies: runtimeDeps.length,
    sbom_sha256: sha256Buf(Buffer.from(JSON.stringify(sbom, null, 2) + '\n', 'utf8')),
  };
}

/**
 * The inventory stored as sbom.json in the repository. It names no checksum digest, because SHA256SUMS covers this file.
 * The release SBOM bound to SHA256SUMS is generateCycloneDxSbom().
 */
export function generateRepositorySbom(rootDir = ROOT) {
  const root = resolve(rootDir);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const runtimeDeps = Object.entries(pkg.dependencies || {});
  const devDeps = Object.entries(pkg.devDependencies || {});
  const ref = 'pkg:npm/' + pkg.name + '@' + pkg.version;
  const npm = (scope) => ([name, version]) => ({
    type: 'library',
    'bom-ref': 'pkg:npm/' + name + '@' + version,
    name,
    version: String(version),
    scope,
    purl: 'pkg:npm/' + name + '@' + version,
  });
  const prop = (name, value) => ({ name: 'orimusu:' + name, value: String(value) });
  const own = (path, type, description) => ({
    type,
    'bom-ref': 'file:' + path,
    name: path,
    description,
    licenses: [{ license: { id: pkg.license } }],
  });
  const host = (name, scope, description) => ({
    type: 'application',
    'bom-ref': 'host:' + name,
    name,
    scope,
    description,
    properties: [prop('bundled', false)],
  });
  const components = [
    ...runtimeDeps.map(npm('required')),
    ...devDeps.map(npm('excluded')),
    own('src/broker-peercred.c', 'file', 'C source of the peer credential helper, compiled by guard init'),
    own('src/set-nondumpable.c', 'file', 'C source of the library that disables core dumps, compiled by guard init'),
    own('src/actuators/git-credential-fd.sh', 'file', 'Shell credential helper for git.push over HTTPS'),
    own('sdk/python/orimusu_broker.py', 'file', 'Python 3 client using only the standard library'),
    own('tools/immune-approve.py', 'file', 'Python 3 signer-side approval tool using only the standard library'),
    {
      type: 'file',
      'bom-ref': 'file:CODE_OF_CONDUCT.md',
      name: 'CODE_OF_CONDUCT.md',
      description: 'Adapted from the Contributor Covenant, version 2.1',
      licenses: [{ license: { id: 'CC-BY-4.0' } }],
      externalReferences: [{ type: 'website', url: 'https://www.contributor-covenant.org/version/2/1/code_of_conduct.html' }],
    },
    host('node', 'required', 'Node.js ' + pkg.engines.node),
    host('git', 'required', 'git'),
    host('ssh-keygen', 'required', 'OpenSSH ssh-keygen at /usr/bin/ssh-keygen'),
    host('cc', 'required', 'C compiler used by guard init for the native helpers'),
    host('python3', 'optional', 'Python 3 for the Python client, tools/immune-approve.py and the --ssh loopback demo'),
    host('bwrap', 'optional', 'bubblewrap at /usr/bin/bwrap for the opt-in agent sandbox on Linux'),
  ];
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': ref,
        name: pkg.name,
        version: pkg.version,
        licenses: [{ license: { id: pkg.license } }],
        purl: ref,
        externalReferences: [
          ...(pkg.repository?.url ? [{ type: 'vcs', url: pkg.repository.url }] : []),
          ...(pkg.homepage ? [{ type: 'website', url: pkg.homepage }] : []),
        ],
      },
      properties: [
        prop('runtime-dependencies-count', runtimeDeps.length),
        prop('dev-dependencies-count', devDeps.length),
        prop('node-engine', pkg.engines.node),
        prop('os', pkg.os.join(',')),
        prop('build-step', 'none; guard init compiles the native helpers on the host'),
        prop('third-party-notices', 'THIRD-PARTY-NOTICES.txt'),
        prop('checksums', 'SHA256SUMS for the repository, SHA256SUMS.dist for the package'),
        prop('container-image', 'deploy/docker/Dockerfile builds from node:22-bookworm-slim; no image is distributed'),
      ],
    },
    components,
    dependencies: [{ ref, dependsOn: components.filter((c) => c.scope !== 'excluded').map((c) => c['bom-ref']) }],
  };
}

export function generateSlsaProvenance(
  rootDir = ROOT,
  {
    sourceDateEpoch = DEFAULT_SOURCE_DATE_EPOCH,
    conformanceReportSha256 = null,
    tarballSha256 = null,
    tarballName = null,
  } = {},
) {
  const root = resolve(rootDir);
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const commitSha = gitOutput(root, ['rev-parse', 'HEAD']) || 'untracked-archive';
  const treeSha = gitOutput(root, ['rev-parse', 'HEAD^{tree}']) || 'unavailable';
  const shaSumsPath = join(root, 'SHA256SUMS');
  const shaSumsSha256 = existsSync(shaSumsPath) ? sha256File(shaSumsPath) : null;
  const govManifestPath = join(root, 'config', 'governance-manifest.json');
  const govManifestSha256 = existsSync(govManifestPath) ? sha256File(govManifestPath) : null;

  const subjects = [
    {
      name: `${pkg.name}@${pkg.version}`,
      digest: {
        ...(tarballSha256 ? { sha256: tarballSha256 } : { gitTree: treeSha }),
      },
    },
  ];
  if (tarballName && tarballSha256) {
    subjects[0].name = tarballName;
  }

  const resolvedDependencies = [
    {
      uri: `git+https://github.com/ORIMUSU/broker.git@${commitSha}`,
      digest: { gitCommit: commitSha, gitTree: treeSha },
    },
  ];
  if (shaSumsSha256) {
    resolvedDependencies.push({
      uri: 'file://SHA256SUMS',
      digest: { sha256: shaSumsSha256 },
    });
  }
  if (govManifestSha256) {
    resolvedDependencies.push({
      uri: 'file://config/governance-manifest.json',
      digest: { sha256: govManifestSha256 },
    });
  }
  if (conformanceReportSha256) {
    resolvedDependencies.push({
      uri: 'urn:orimusu:conformance-report:v1',
      digest: { sha256: conformanceReportSha256 },
    });
  }

  const provenance = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: subjects,
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: {
        buildType: 'https://orimusu.com/broker/reproducible-build/v1',
        externalParameters: {
          packageName: pkg.name,
          packageVersion: pkg.version,
          sourceDateEpoch: String(sourceDateEpoch),
          externalRuntimeDependencies: Object.keys(pkg.dependencies || {}).length,
        },
        internalParameters: {
          tarSort: 'name',
          tarOwner: '0',
          tarGroup: '0',
          gzipNoTimestamp: true,
        },
        resolvedDependencies,
      },
      runDetails: {
        builder: {
          id: 'https://orimusu.com/broker/builders/local-reproducible-v1',
        },
        metadata: {
          invocationId: `repro-${commitSha.slice(0, 12)}-${sourceDateEpoch}`,
          reproducible: true,
        },
      },
    },
  };

  return {
    provenance,
    provenance_sha256: sha256Buf(Buffer.from(JSON.stringify(provenance, null, 2) + '\n', 'utf8')),
  };
}

/**
 * List publishable repository files (tracked by git or walked) deterministically sorted with LC_ALL=C.
 */
const WALK_SKIP_DIRS = new Set(['.git', 'node_modules', 'guard-local', 'shadow', 'blocking', 'guard-try', '.build', '__pycache__']);

function walkPublishableFiles(rootDir, rel = '') {
  const out = [];
  const dir = rel ? join(rootDir, rel) : rootDir;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const r = rel ? rel + '/' + e.name : e.name;
    if (e.isDirectory()) {
      if (WALK_SKIP_DIRS.has(e.name) || e.name.startsWith('.guard-') || e.name.startsWith('.tmp-') || e.name.startsWith('sc-')) continue;
      out.push(...walkPublishableFiles(rootDir, r));
    } else if (e.isFile() && !e.name.endsWith('.tgz') && e.name !== '.DS_Store' && e.name !== 'package-lock.json') {
      out.push(r);
    }
  }
  return out;
}

function listPublishableFiles(rootDir) {
  if (isGitCheckout(rootDir)) {
    const g = spawnSync('git', ['ls-files', '-z'], { cwd: rootDir, encoding: 'utf8' });
    if (g.status !== 0) {
      throw new Error('git ls-files failed: ' + (g.stderr || ''));
    }
    return g.stdout
      .split('\0')
      .filter((f) => f && existsSync(join(rootDir, f)) && statSync(join(rootDir, f)).isFile())
      .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  }

  // Non-git archive: deterministic filesystem walk. Prefer SHA256SUMS membership when present
  // so the publishable set matches the tracked files even if scratch files appear later.
  let files = walkPublishableFiles(rootDir);
  const sumsPath = join(rootDir, 'SHA256SUMS');
  if (existsSync(sumsPath)) {
    const listed = new Set(
      readFileSync(sumsPath, 'utf8')
        .split('\n')
        .map((line) => {
          const m = /^[0-9a-f]{64} {2}(.+)$/.exec(line);
          return m ? m[1] : null;
        })
        .filter(Boolean),
    );
    listed.add('SHA256SUMS');
    files = files.filter((f) => listed.has(f));
  }
  return files.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function buildDeterministicTarGz(rootDir, fileList, outTarGzPath, sourceDateEpoch) {
  const listBuf = fileList.join('\0') + '\0';
  const tarRes = spawnSync(
    'tar',
    [
      '--sort=name',
      '--mtime=@' + String(sourceDateEpoch),
      '--owner=0',
      '--group=0',
      '--numeric-owner',
      '--format=gnu',
      '--null',
      '-T',
      '-',
      '-cf',
      '-',
    ],
    {
      cwd: rootDir,
      input: listBuf,
      maxBuffer: 64 * 1024 * 1024,
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', TZ: 'UTC' },
    },
  );
  if (tarRes.status !== 0) {
    throw new Error('tar failed: ' + (tarRes.stderr?.toString('utf8') || ''));
  }

  const gzRes = spawnSync('gzip', ['-n', '-9', '-c'], {
    input: tarRes.stdout,
    maxBuffer: 64 * 1024 * 1024,
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', TZ: 'UTC' },
  });
  if (gzRes.status !== 0) {
    throw new Error('gzip failed: ' + (gzRes.stderr?.toString('utf8') || ''));
  }
  writeFileSync(outTarGzPath, gzRes.stdout);
  return {
    path: outTarGzPath,
    bytes: gzRes.stdout.length,
    sha256: sha256Buf(gzRes.stdout),
  };
}

/**
 * Packs the repository twice into isolated scratch dirs with fixed SOURCE_DATE_EPOCH,
 * normalized uid=0/gid=0, sorted entries, and gzip -n, asserting bit-for-bit identical SHA-256.
 */
export function verifyReproducibleTarball({
  rootDir = ROOT,
  scratchBase = null,
  sourceDateEpoch = DEFAULT_SOURCE_DATE_EPOCH,
} = {}) {
  const root = resolve(rootDir);
  const base = scratchBase
    ? resolve(scratchBase)
    : (process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp') ? resolve(process.env.TMPDIR) : join(root, '.tmp-run'));
  mkdirSync(base, { recursive: true, mode: 0o700 });
  const workDir = mkdtempSync(join(base, 'repro-'));

  try {
    const files = listPublishableFiles(root);
    const build1 = buildDeterministicTarGz(root, files, join(workDir, 'build1.tar.gz'), sourceDateEpoch);
    const build2 = buildDeterministicTarGz(root, files, join(workDir, 'build2.tar.gz'), sourceDateEpoch);
    const bitIdentical = build1.sha256 === build2.sha256 && build1.bytes === build2.bytes;
    return {
      ok: bitIdentical,
      bit_identical: bitIdentical,
      file_count: files.length,
      source_date_epoch: String(sourceDateEpoch),
      build1_sha256: build1.sha256,
      build2_sha256: build2.sha256,
      bytes: build1.bytes,
    };
  } finally {
    try { rmSync(workDir, { recursive: true, force: true }); } catch {}
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--write-repository-sbom') {
    writeFileSync(join(ROOT, 'sbom.json'), JSON.stringify(generateRepositorySbom(ROOT), null, 2) + '\n', 'utf8');
    process.stdout.write('wrote sbom.json\n');
    process.exit(0);
  }
  let outDir = null;
  let verifyRepro = false;
  let conformanceSha = null;
  let asJson = false;
  let sourceDateEpoch = process.env.SOURCE_DATE_EPOCH || DEFAULT_SOURCE_DATE_EPOCH;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--out-dir') outDir = resolve(args[++i] || '');
    else if (a === '--verify-repro') verifyRepro = true;
    else if (a === '--conformance-sha') conformanceSha = args[++i] || null;
    else if (a === '--source-date-epoch') sourceDateEpoch = args[++i] || DEFAULT_SOURCE_DATE_EPOCH;
    else if (a === '--json') asJson = true;
  }

  const sbomRes = generateCycloneDxSbom(ROOT);
  const reproRes = verifyRepro ? verifyReproducibleTarball({ rootDir: ROOT, sourceDateEpoch }) : null;
  const provRes = generateSlsaProvenance(ROOT, {
    sourceDateEpoch,
    conformanceReportSha256: conformanceSha,
    tarballSha256: reproRes?.build1_sha256 || null,
    tarballName: reproRes ? 'orimusu-broker-reproducible.tar.gz' : null,
  });

  if (outDir) {
    mkdirSync(outDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(outDir, 'sbom.cdx.json'), JSON.stringify(sbomRes.sbom, null, 2) + '\n', 'utf8');
    writeFileSync(join(outDir, 'provenance.slsa.json'), JSON.stringify(provRes.provenance, null, 2) + '\n', 'utf8');
  }

  const summary = {
    ok: sbomRes.external_runtime_dependencies === 0 && (!reproRes || reproRes.ok),
    sbom_format: 'CycloneDX 1.5',
    external_runtime_dependencies: sbomRes.external_runtime_dependencies,
    sbom_sha256: sbomRes.sbom_sha256,
    provenance_format: 'SLSA v1.0',
    provenance_sha256: provRes.provenance_sha256,
    reproducible_tarball: reproRes,
    out_dir: outDir,
  };

  if (asJson) {
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
  } else {
    process.stdout.write('=== ORIMUSU Broker Supply-Chain Traceability ===\n');
    process.stdout.write('CycloneDX 1.5 SBOM SHA-256 : ' + summary.sbom_sha256 + ' (external runtime deps: ' + summary.external_runtime_dependencies + ')\n');
    process.stdout.write('SLSA v1.0 Provenance SHA-256: ' + summary.provenance_sha256 + '\n');
    if (reproRes) {
      process.stdout.write('Reproducible Tarball        : ' + (reproRes.bit_identical ? 'BIT-IDENTICAL' : 'MISMATCH') + ' (' + reproRes.file_count + ' files, ' + reproRes.bytes + ' bytes, sha256=' + reproRes.build1_sha256 + ')\n');
    }
    process.stdout.write('VERDICT: ' + (summary.ok ? 'PASS' : 'FAIL') + '\n');
  }

  process.exit(summary.ok ? 0 : 1);
}
