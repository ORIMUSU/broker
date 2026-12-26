import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DARWIN_SUN_PATH_BYTES,
  LINUX_SUN_PATH_BYTES,
  checkPlatformCompat,
  checkSocketPathLength,
  checkStrictFailClosedOnNonLinux,
} from '../tools/check-platform-compat.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('checkPlatformCompat passes on current repository with 0 CRLF and valid executable modes', () => {
  const res = checkPlatformCompat({ rootDir: ROOT });
  assert.equal(res.ok, true, JSON.stringify(res, null, 2));
  assert.equal(res.code, 'OK');
  assert.deepEqual(res.line_endings.crlf_files, []);
  assert.deepEqual(res.path_portability.unsafe_findings, []);
  assert.deepEqual(res.executable_modes.non_executable, []);
});

test('macOS 104B (103 usable) vs Linux 108B (107 usable) Unix socket path limit detection', () => {
  assert.equal(DARWIN_SUN_PATH_BYTES, 104);
  assert.equal(LINUX_SUN_PATH_BYTES, 108);

  const path103 = '/' + 'a'.repeat(102); // 103 bytes
  const path104 = '/' + 'a'.repeat(103); // 104 bytes: too long on macOS, valid on Linux
  const path108 = '/' + 'a'.repeat(107); // 108 bytes: too long on both

  assert.equal(checkSocketPathLength(path103, 'darwin').ok, true);
  assert.equal(checkSocketPathLength(path104, 'darwin').ok, false);
  assert.equal(checkSocketPathLength(path104, 'darwin').code, 'SOCKET_PATH_TOO_LONG');

  assert.equal(checkSocketPathLength(path104, 'linux').ok, true);
  assert.equal(checkSocketPathLength(path108, 'linux').ok, false);
  assert.equal(checkSocketPathLength(path108, 'linux').code, 'SOCKET_PATH_TOO_LONG');
});

test('Non-Linux strict profile and missing bwrap fail closed without silent fallback', () => {
  const res = checkStrictFailClosedOnNonLinux();
  assert.equal(res.ok, true, JSON.stringify(res.checks));
  assert.equal(res.checks.darwin_strict_rejected, true);
  assert.equal(res.checks.win32_strict_rejected, true);
  assert.equal(res.checks.win32_os_rejected, true);
  assert.equal(res.checks.wsl2_drvfs_rejected, true);
  assert.equal(res.checks.missing_bwrap_fail_closed, true);
});

test('CLI check-platform-compat.mjs exits 0 with valid JSON', () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'check-platform-compat.mjs'), '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr + '\n' + r.stdout);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.ok, true);
});
