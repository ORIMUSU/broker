// Wave 6 R2: CLI --help / --version responses for the five package.json bin helper commands.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

function run(rel, args) {
  return spawnSync(process.execPath, [join(ROOT, rel), ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, GUARD_NO_NATIVE_NOTIFY: '1' },
  });
}

const helpTargets = [
  'tools/guard-webhook-owner.mjs',
  'tools/guard-anchor.mjs',
  'tools/guard-anchor-witness.mjs',
  'tools/guard-charter.mjs',
  'tools/guard-broker.mjs',
];

test('W6-R2 CLI: --help and -h exit 0 with a short usage line for all five bin helpers', () => {
  for (const rel of helpTargets) {
    for (const flag of ['--help', '-h']) {
      const r = run(rel, [flag]);
      assert.equal(r.status, 0, rel + ' ' + flag + ' exit ' + r.status + ' stderr=' + r.stderr);
      assert.match(r.stdout, /Usage:/, rel + ' ' + flag + ' prints usage');
      assert.equal(r.stderr.includes('ERR_PARSE_ARGS'), false, rel + ' ' + flag + ' has no stack trace');
    }
  }
});

test('W6-R2 CLI: guard-broker --version / -v / -V print package.json version and exit 0', () => {
  for (const flag of ['--version', '-v', '-V']) {
    const r = run('tools/guard-broker.mjs', [flag]);
    assert.equal(r.status, 0, 'guard-broker ' + flag + ' exit ' + r.status + ' stderr=' + r.stderr);
    assert.equal(r.stdout.trim(), VERSION);
    assert.equal((r.stderr || '').includes('ERR_PARSE_ARGS'), false);
  }
});
