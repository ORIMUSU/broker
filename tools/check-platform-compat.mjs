#!/usr/bin/env node
// ORIMUSU Broker Stage B-3: Cross-Platform Compatibility Checker (Linux / macOS / Windows WSL2)
// Inspects Unix socket path length limits (macOS 104B vs Linux 108B), path separator portability,
// strict bwrap fail-closed behavior on non-Linux OS, POSIX file mode hygiene, and LF line endings.
// Zero external dependencies.
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SOCKET_PATH_MAX_DARWIN,
  SOCKET_PATH_MAX_LINUX,
  checkProfilePlatform,
  checkSupportedOs,
  checkWslDrvFs,
  socketPathMax,
} from '../src/platform.mjs';
import { probeBwrap } from '../src/security/strict-sandbox.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const DARWIN_SUN_PATH_BYTES = 104; // 103 usable bytes + NUL
export const LINUX_SUN_PATH_BYTES = 108;  // 107 usable bytes + NUL

/**
 * Validate a Unix domain socket path against platform sun_path limits.
 * macOS sockaddr_un.sun_path is 104 bytes (103 usable + NUL);
 * Linux sockaddr_un.sun_path is 108 bytes (107 usable + NUL).
 */
export function checkSocketPathLength(sockPath, platform = process.platform) {
  const byteLen = Buffer.byteLength(String(sockPath || ''), 'utf8');
  const maxUsable = socketPathMax(platform);
  const totalLimit = platform === 'darwin' ? DARWIN_SUN_PATH_BYTES : LINUX_SUN_PATH_BYTES;
  const ok = byteLen > 0 && byteLen <= maxUsable;
  return {
    ok,
    code: ok ? 'OK' : 'SOCKET_PATH_TOO_LONG',
    platform,
    byte_length: byteLen,
    max_usable_bytes: maxUsable,
    sun_path_total_bytes: totalLimit,
  };
}

/**
 * Verify that strict profile and bwrap isolation fail closed on non-Linux OSes
 * (macOS darwin, native Windows win32) or Linux/WSL2 hosts without bwrap.
 */
export function checkStrictFailClosedOnNonLinux({
  bwrapPath = '/nonexistent/orimusu-bwrap-probe',
} = {}) {
  const darwinStrict = checkProfilePlatform('strict', 'darwin');
  const win32Strict = checkProfilePlatform('strict', 'win32');
  const win32Os = checkSupportedOs('win32');
  const wslDrvFs = checkWslDrvFs('/mnt/c/Users/dev/guard-ws', {
    platform: 'linux',
    procVersion: 'Linux version 6.6.0-microsoft-standard-WSL2',
  });
  const missingBwrap = probeBwrap({ bwrapPath });

  const checks = {
    darwin_strict_rejected: darwinStrict.ok === false && darwinStrict.code === 'GUARD_STRICT_LINUX_ONLY',
    win32_strict_rejected: win32Strict.ok === false && win32Strict.code === 'GUARD_UNSUPPORTED_OS',
    win32_os_rejected: win32Os.ok === false && win32Os.code === 'GUARD_UNSUPPORTED_OS',
    wsl2_drvfs_rejected: wslDrvFs.ok === false && wslDrvFs.code === 'GUARD_WSL_DRVFS',
    missing_bwrap_fail_closed: missingBwrap.ok === false && missingBwrap.code === 'STRICT_SANDBOX_UNAVAILABLE',
  };
  return {
    ok: Object.values(checks).every(Boolean),
    checks,
  };
}

const SKIP_DIRS = new Set(['.git', 'node_modules', '.tmp-run', '.build', '__pycache__']);
const TEXT_EXTS = new Set(['.mjs', '.js', '.ts', '.json', '.md', '.sh', '.yml', '.yaml', '.txt', '.c']);

function walkFiles(dir, rootDir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(ent.name)) continue;
    const abs = join(dir, ent.name);
    if (ent.isDirectory()) {
      walkFiles(abs, rootDir, out);
    } else if (ent.isFile()) {
      out.push({ abs, rel: relative(rootDir, abs).replace(/\\/g, '/') });
    }
  }
  return out;
}

const INTENTIONAL_POSIX_FILES = new Set([
  'src/security/strict-sandbox.mjs',
  'src/deploy/strict-preflight.mjs',
  'src/platform.mjs',
  'src/actuators/git-credential-fd.sh',
  'tools/conformance-kit.mjs',
  'tools/check-platform-compat.mjs',
]);

export function checkPlatformCompat({
  rootDir = ROOT,
  socketPath = null,
  platform = process.platform,
} = {}) {
  const root = resolve(rootDir);
  const sampleSock = socketPath || join(root, 'broker.sock');
  const sockLinux = checkSocketPathLength(sampleSock, 'linux');
  const sockDarwin = checkSocketPathLength(sampleSock, 'darwin');
  const strictNonLinux = checkStrictFailClosedOnNonLinux();

  // Scan tracked source/tool/doc trees for CRLF line endings & unsafe hardcoded /tmp/ usage
  const scanDirs = ['bin', 'src', 'tools', 'docs'];
  const crlfFiles = [];
  const unsafePathFindings = [];
  let scannedTextFiles = 0;

  for (const sub of scanDirs) {
    const absSub = join(root, sub);
    let files = [];
    try {
      files = walkFiles(absSub, root);
    } catch {
      continue;
    }
    for (const f of files) {
      const extMatch = /\.[a-z0-9]+$/i.exec(f.rel);
      const ext = extMatch ? extMatch[0].toLowerCase() : '';
      if (!TEXT_EXTS.has(ext)) continue;
      scannedTextFiles += 1;
      const content = readFileSync(f.abs, 'utf8');
      if (content.includes('\r\n')) {
        crlfFiles.push(f.rel);
      }
      // Flag unsafe hardcoded Windows backslash drive paths in src/ or tools/
      if ((sub === 'src' || sub === 'tools') && !INTENTIONAL_POSIX_FILES.has(f.rel)) {
        if (/['"][A-Za-z]:\\/.test(content)) {
          unsafePathFindings.push({ file: f.rel, issue: 'hardcoded Windows drive path' });
        }
      }
    }
  }

  // Check executable bits on bin/* and CLI entrypoints in tools/
  const requiredExec = [
    'bin/guard.mjs',
    'bin/guard-mcp.mjs',
    'bin/mcp-shell-admin.mjs',
    'tools/guard-approve-mcp.mjs',
    'tools/run-matrix.mjs',
    'tools/bench-stageA.mjs',
    'tools/conformance-kit.mjs',
    'tools/check-governance-invariants.mjs',
    'tools/live-e2e-harness.mjs',
    'tools/check-platform-compat.mjs',
    'packaging/build-rc-pack.sh',
  ];
  const nonExecutable = [];
  for (const relPath of requiredExec) {
    try {
      const st = lstatSync(join(root, relPath));
      if ((st.mode & 0o111) === 0) {
        nonExecutable.push(relPath);
      }
    } catch {
      nonExecutable.push(relPath + ' (missing)');
    }
  }

  const ok =
    strictNonLinux.ok &&
    crlfFiles.length === 0 &&
    unsafePathFindings.length === 0 &&
    nonExecutable.length === 0;

  return {
    ok,
    code: ok ? 'OK' : 'PLATFORM_COMPAT_VIOLATION',
    host_platform: platform,
    socket_limits: {
      linux_max_usable_bytes: SOCKET_PATH_MAX_LINUX,
      linux_sun_path_bytes: LINUX_SUN_PATH_BYTES,
      darwin_max_usable_bytes: SOCKET_PATH_MAX_DARWIN,
      darwin_sun_path_bytes: DARWIN_SUN_PATH_BYTES,
      sample_path: sampleSock,
      sample_linux: sockLinux,
      sample_darwin: sockDarwin,
    },
    strict_non_linux_fail_closed: strictNonLinux,
    line_endings: {
      scanned_text_files: scannedTextFiles,
      crlf_files: crlfFiles,
    },
    path_portability: {
      unsafe_findings: unsafePathFindings,
    },
    executable_modes: {
      checked: requiredExec.length,
      non_executable: nonExecutable,
    },
  };
}

// CLI entrypoint
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let asJson = false;
  let socketPath = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') asJson = true;
    else if (args[i] === '--socket-path') socketPath = args[++i] || null;
    else if (args[i] === '-h' || args[i] === '--help') {
      process.stdout.write('Usage: node tools/check-platform-compat.mjs [--socket-path <path>] [--json]\n');
      process.exit(0);
    }
  }
  const report = checkPlatformCompat({ rootDir: ROOT, socketPath });
  if (asJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write('=== ORIMUSU Broker Cross-Platform Compatibility Check ===\n');
    process.stdout.write('Host platform           : ' + report.host_platform + '\n');
    process.stdout.write('Socket limits           : Linux ' + report.socket_limits.linux_sun_path_bytes + 'B (' + report.socket_limits.linux_max_usable_bytes + ' usable), macOS ' + report.socket_limits.darwin_sun_path_bytes + 'B (' + report.socket_limits.darwin_max_usable_bytes + ' usable)\n');
    process.stdout.write('Strict non-Linux closed : ' + (report.strict_non_linux_fail_closed.ok ? 'PASS' : 'FAIL') + '\n');
    process.stdout.write('LF line endings         : ' + report.line_endings.scanned_text_files + ' files scanned, ' + report.line_endings.crlf_files.length + ' CRLF\n');
    process.stdout.write('Executable modes        : ' + report.executable_modes.checked + ' checked, ' + report.executable_modes.non_executable.length + ' missing +x\n');
    process.stdout.write('VERDICT: ' + (report.ok ? 'PASS' : 'FAIL') + '\n');
  }
  process.exit(report.ok ? 0 : 1);
}
