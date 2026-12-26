import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { canonicalJson } from '../src/security/governance-invariants.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('Single-command offline Conformance Kit produces deterministic CONFORMANT report and valid SHA-256 digest', () => {
  const scratchBase = process.env.TMPDIR && !process.env.TMPDIR.startsWith('/tmp')
    ? resolve(process.env.TMPDIR)
    : join(ROOT, '.tmp-run');
  mkdirSync(scratchBase, { recursive: true, mode: 0o700 });
  const outFile = join(scratchBase, 'conformance-test-' + process.pid + '.json');

  try {
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'tools', 'conformance-kit.mjs'), '--json', '--out', outFile],
      {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 240_000,
        maxBuffer: 8 * 1024 * 1024,
      },
    );
    assert.equal(r.status, 0, 'conformance-kit failed: ' + r.stderr + '\n' + r.stdout);
    assert.ok(existsSync(outFile), 'expected --out report file to exist');

    const stdoutParsed = JSON.parse(r.stdout);
    const fileParsed = JSON.parse(readFileSync(outFile, 'utf8'));
    assert.deepEqual(stdoutParsed, fileParsed, 'stdout JSON and --out file must match identically');

    assert.equal(stdoutParsed.report.schema_version, 'orimusu-broker-conformance-v1');
    assert.equal(stdoutParsed.report.offline_only, true);
    assert.equal(stdoutParsed.report.external_dependencies, 0);
    assert.equal(stdoutParsed.report.verdict, 'CONFORMANT');
    assert.equal(stdoutParsed.report.summary.total_suites, 7);
    assert.equal(stdoutParsed.report.summary.failed_suites, 0);

    // Independently verify SHA-256 digest over canonicalJson(report)
    const recomputed = createHash('sha256')
      .update(canonicalJson(stdoutParsed.report))
      .digest('hex');
    assert.equal(stdoutParsed.report_sha256, recomputed, 'report_sha256 must match canonical JSON SHA-256');
  } finally {
    try {
      rmSync(outFile, { force: true });
    } catch {}
  }
});
