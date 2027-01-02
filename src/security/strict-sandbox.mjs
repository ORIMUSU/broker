// ORIMUSU Broker Stage A-1: Linux namespace isolation runner for an agent process (bwrap).
// Opt-in: the strict profile isolates the Broker with a separate OS user; `guard agent-sandbox` runs this on top of it.
// Provides unprivileged mount + PID + IPC + user (+ optional network) namespace isolation
// so the broker's private state (secrets, signing keys, audit logs, witness anchors,
// IFC taint & budget state) is physically invisible to the governed agent process.
// Zero external dependencies (Node.js built-ins only). Fails closed if bwrap is unavailable.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';

export const DEFAULT_BWRAP_PATH = '/usr/bin/bwrap';

const below = (rel) => rel !== '' && rel !== '..' && !rel.startsWith('../') && !isAbsolute(rel);

function pathsOverlap(a, b) {
  const ra = resolve(a);
  const rb = resolve(b);
  return ra === rb || below(relative(ra, rb)) || below(relative(rb, ra));
}

// The real location, also for a path that does not exist (yet) or cannot be opened by this user.
function realOrAbs(p) {
  const abs = resolve(p);
  try { return realpathSync(abs); } catch {}
  const up = dirname(abs);
  return up === abs ? abs : join(realOrAbs(up), basename(abs));
}

/**
 * Probe whether bubblewrap (bwrap) is present and executable.
 * Fails closed if missing or non-functional.
 */
export function probeBwrap({ bwrapPath = DEFAULT_BWRAP_PATH } = {}) {
  if (typeof bwrapPath !== 'string' || !bwrapPath || bwrapPath.includes('\0')) {
    return { ok: false, code: 'STRICT_SANDBOX_UNAVAILABLE', reason: 'invalid bwrapPath' };
  }
  if (!existsSync(bwrapPath)) {
    return { ok: false, code: 'STRICT_SANDBOX_UNAVAILABLE', reason: 'bwrap binary not found: ' + bwrapPath };
  }
  const r = spawnSync(bwrapPath, ['--version'], { encoding: 'utf8', timeout: 5000 });
  if (r.error || r.status !== 0) {
    return {
      ok: false,
      code: 'STRICT_SANDBOX_UNAVAILABLE',
      reason: 'bwrap --version failed: ' + (r.error ? r.error.message : (r.stderr || '').trim()),
    };
  }
  return {
    ok: true,
    bwrapPath,
    version: (r.stdout || '').trim(),
  };
}

/**
 * Check that bwrap can actually create the namespaces an agent sandbox uses. Unlike probeBwrap, this
 * catches hosts where the binary is present but unprivileged user namespaces are turned off.
 */
export function probeStrictSandbox() {
  const p = probeBwrap();
  if (!p.ok) return p;
  const t = existsSync('/bin/true') ? '/bin/true' : '/usr/bin/true';
  const r = spawnSync(p.bwrapPath, ['--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-net', '--die-with-parent', '--new-session',
    '--ro-bind', '/usr', '/usr', ...['/lib', '/lib64', '/bin'].flatMap((d) => (existsSync(d) ? ['--ro-bind', realpathSync(d), d] : [])), '--proc', '/proc', '--dev', '/dev', '--', t],
    { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin' } });
  if (r.error || r.status !== 0) {
    const why = r.error ? r.error.message : (String(r.stderr || '').trim().split('\n')[0] || 'exit ' + r.status);
    return { ok: false, code: 'STRICT_SANDBOX_UNAVAILABLE', reason: 'bwrap cannot create an unprivileged namespace: ' + why.slice(0, 160) };
  }
  return p;
}

/**
 * Build hardened bwrap command-line arguments for strict agent isolation.
 * Guarantees that brokerStateDir (if supplied) never overlaps agentWorkDir, socketDir,
 * or any extraRoBinds.
 */
export function buildStrictBwrapArgs({
  agentWorkDir,
  socketDir = null,
  brokerStateDir = null,
  mountWorkAt = '/work',
  mountSocketAt = '/run/broker',
  allowLoopbackNet = false,
  allowNetwork = false,
  socketName = null,
  protectedPaths = [],
  extraRoBinds = [],
  env = {},
  command,
  args = [],
} = {}) {
  if (typeof agentWorkDir !== 'string' || !isAbsolute(agentWorkDir) || agentWorkDir.includes('\0')) {
    return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'agentWorkDir must be an absolute path' };
  }
  if (!existsSync(agentWorkDir)) {
    return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'agentWorkDir does not exist' };
  }
  if (typeof command !== 'string' || !command || command.includes('\0')) {
    return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'command is required' };
  }
  if (socketDir !== null) {
    if (typeof socketDir !== 'string' || !isAbsolute(socketDir) || socketDir.includes('\0') || !existsSync(socketDir)) {
      return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'socketDir must be an existing absolute path' };
    }
  }

  const realAgentWork = realpathSync(agentWorkDir);
  const realSocketDir = socketDir ? realpathSync(socketDir) : null;

  if (brokerStateDir) {
    const absBroker = existsSync(brokerStateDir) ? realpathSync(brokerStateDir) : resolve(brokerStateDir);
    if (pathsOverlap(absBroker, realAgentWork)) {
      return { ok: false, code: 'STRICT_SANDBOX_OVERLAP_DENIED', reason: 'brokerStateDir overlaps agentWorkDir' };
    }
    if (realSocketDir && pathsOverlap(absBroker, realSocketDir)) {
      return { ok: false, code: 'STRICT_SANDBOX_OVERLAP_DENIED', reason: 'brokerStateDir overlaps socketDir' };
    }
    for (const bind of extraRoBinds) {
      const src = typeof bind === 'string' ? bind : bind.src;
      if (src) {
        // [M-A1-1] Resolve symlinks before the overlap check, exactly as the mount step does
        // (realpathSync), so a symlink pointing at or inside brokerStateDir cannot bypass it.
        let realSrc;
        try {
          realSrc = existsSync(src) ? realpathSync(src) : resolve(src);
        } catch (err) {
          return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'extraRoBinds source cannot be resolved: ' + (err && err.code ? err.code : 'ERR') };
        }
        if (pathsOverlap(absBroker, realSrc) || pathsOverlap(absBroker, resolve(src))) {
          return { ok: false, code: 'STRICT_SANDBOX_OVERLAP_DENIED', reason: 'brokerStateDir overlaps extraRoBinds' };
        }
      }
    }
  }

  const bwArgs = [
    '--unshare-user',
    '--unshare-pid',
    '--unshare-ipc',
    '--die-with-parent',
    '--new-session',
  ];

  if (!allowLoopbackNet && !allowNetwork) {
    bwArgs.push('--unshare-net');
  }

  // Minimal read-only system mounts required to execute Node.js inside the mount namespace.
  const sysRoDirs = ['/usr', '/lib', '/lib64', '/bin'];
  for (const p of sysRoDirs) {
    if (existsSync(p)) {
      const st = lstatSync(p);
      if (st.isSymbolicLink()) {
        // On usrmerge systems (/bin -> usr/bin, /lib -> usr/lib), recreate symlink cleanly.
        bwArgs.push('--ro-bind', realpathSync(p), p);
      } else {
        bwArgs.push('--ro-bind', p, p);
      }
    }
  }

  const etcRoItems = [
    '/etc/ld.so.cache',
    '/etc/ld.so.conf',
    '/etc/ld.so.conf.d',
    '/etc/ssl',
    '/etc/passwd',
    '/etc/group',
    '/etc/hosts',
  ];
  for (const p of etcRoItems) {
    if (existsSync(p)) {
      bwArgs.push('--ro-bind', p, p);
    }
  }

  // If Node.js binary resides outside /usr and /bin (e.g. nvm/fnm/custom prefix), ro-bind its prefix.
  const nodeRealDir = dirname(realpathSync(process.execPath));
  if (!nodeRealDir.startsWith('/usr/') && nodeRealDir !== '/usr' && !nodeRealDir.startsWith('/bin/') && nodeRealDir !== '/bin') {
    const nodePrefix = dirname(nodeRealDir);
    if (existsSync(nodePrefix)) {
      bwArgs.push('--ro-bind', nodePrefix, nodePrefix);
    }
  }

  if (allowNetwork) for (const p of ['/etc/resolv.conf', '/etc/nsswitch.conf', '/etc/ca-certificates']) if (existsSync(p)) bwArgs.push('--ro-bind', realpathSync(p), p);

  // Paths that none of the mounts above or below may reveal, including the system directories and the Node.js prefix.
  if (protectedPaths.length) {
    const mounts = [realAgentWork];
    for (let i = 0; i < bwArgs.length; i++) if (bwArgs[i] === '--ro-bind') mounts.push(bwArgs[i + 1]);
    for (const bind of extraRoBinds) {
      const src = typeof bind === 'string' ? bind : bind.src;
      if (typeof src !== 'string' || !isAbsolute(src) || !existsSync(src)) return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'extraRoBinds path does not exist' };
      mounts.push(realpathSync(src));
    }
    if (realSocketDir && socketName === null) mounts.push(realSocketDir);
    for (const p of protectedPaths) {
      if (typeof p !== 'string' || !isAbsolute(p)) return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'protectedPaths entries must be absolute paths' };
      const real = realOrAbs(p), abs = resolve(p);
      if (mounts.some((m) => pathsOverlap(realOrAbs(m), real) || pathsOverlap(m, abs))) return { ok: false, code: 'STRICT_SANDBOX_OVERLAP_DENIED', reason: 'a sandbox mount overlaps a protected path' };
    }
    for (const bind of extraRoBinds) {
      const dst = typeof bind === 'string' ? bind : (bind.dst || bind.src);
      if ([mountWorkAt, mountSocketAt].some((x) => pathsOverlap(x, dst))) return { ok: false, code: 'STRICT_SANDBOX_OVERLAP_DENIED', reason: 'an extraRoBinds path covers another sandbox mount' };
    }
  }
  if (socketName !== null) {
    let st = null;
    try { if (realSocketDir && typeof socketName === 'string' && basename(socketName) === socketName && socketName !== '..') st = lstatSync(join(realSocketDir, socketName)); } catch {}
    if (!st || !st.isSocket()) return { ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'socketName must name a socket in socketDir' };
  }

  bwArgs.push('--proc', '/proc');
  bwArgs.push('--dev', '/dev');
  bwArgs.push('--tmpfs', '/tmp');

  // Expose ONLY the agent workspace and (optionally) the dedicated Broker socket directory.
  bwArgs.push('--bind', realAgentWork, mountWorkAt);
  if (realSocketDir && socketName !== null) {
    // Only this one socket is visible; everything else in its host directory stays out.
    bwArgs.push('--tmpfs', mountSocketAt, '--ro-bind', join(realSocketDir, socketName), join(mountSocketAt, socketName), '--remount-ro', mountSocketAt);
  } else if (realSocketDir) {
    // [H-A1-1] Read-only mount: the agent can connect() to the Broker socket but cannot
    // unlink/replace it or create files in the socket directory (EROFS).
    bwArgs.push('--ro-bind', realSocketDir, mountSocketAt);
  }

  for (const bind of extraRoBinds) {
    const src = typeof bind === 'string' ? bind : bind.src;
    const dst = typeof bind === 'string' ? bind : (bind.dst || bind.src);
    if (src && existsSync(src)) {
      bwArgs.push('--ro-bind', realpathSync(src), dst);
    }
  }

  bwArgs.push('--chdir', mountWorkAt);
  bwArgs.push('--clearenv');

  const safeEnv = {
    PATH: '/usr/local/bin:/usr/bin:/bin:' + nodeRealDir,
    HOME: mountWorkAt,
    TMPDIR: '/tmp',
    NODE_NO_WARNINGS: '1',
    ...env,
  };
  for (const [k, v] of Object.entries(safeEnv)) {
    if (typeof k === 'string' && typeof v === 'string' && !k.includes('\0') && !v.includes('\0')) {
      bwArgs.push('--setenv', k, v);
    }
  }

  bwArgs.push('--', command, ...args);
  return { ok: true, bwArgs };
}

/**
 * Spawn a command strictly inside a bwrap namespace sandbox.
 * Fails closed if bwrap is unavailable or misconfigured — never downgrades to unisolated execution.
 */
export function runInStrictSandbox({
  bwrapPath = DEFAULT_BWRAP_PATH,
  timeoutMs = 30000,
  input = null,
  ...opts
} = {}) {
  const probe = probeBwrap({ bwrapPath });
  if (!probe.ok) {
    return Promise.resolve({
      ok: false,
      isolated: false,
      code: probe.code,
      reason: probe.reason,
      exitCode: null,
      signal: null,
      stdout: '',
      stderr: '',
      durationMs: 0,
    });
  }

  const built = buildStrictBwrapArgs(opts);
  if (!built.ok) {
    return Promise.resolve({
      ok: false,
      isolated: false,
      code: built.code,
      reason: built.reason,
      exitCode: null,
      signal: null,
      stdout: '',
      stderr: '',
      durationMs: 0,
    });
  }

  return new Promise((resolvePromise) => {
    const t0 = performance.now();
    const child = spawn(probe.bwrapPath, built.bwArgs, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;
    let timedOut = false;

    const timer = timeoutMs > 0 ? setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGKILL'); } catch {}
    }, timeoutMs) : null;

    child.stdout.on('data', (chunk) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk) => stderrChunks.push(chunk));

    if (input !== null && input !== undefined) {
      child.stdin.end(input);
    } else {
      child.stdin.end();
    }

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolvePromise({
        ok: false,
        isolated: false,
        code: 'STRICT_SANDBOX_SPAWN_FAILED',
        reason: err.message,
        exitCode: null,
        signal: null,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        durationMs: performance.now() - t0,
        bwrapVersion: probe.version,
      });
    });

    child.on('close', (exitCode, signal) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolvePromise({
        ok: !timedOut && exitCode === 0,
        isolated: true,
        code: timedOut ? 'STRICT_SANDBOX_TIMEOUT' : (exitCode === 0 ? 'OK' : 'STRICT_SANDBOX_NONZERO_EXIT'),
        exitCode,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        durationMs: performance.now() - t0,
        bwrapVersion: probe.version,
      });
    });
  });
}

export { createUnixSocketHttpBridge } from '../http/http-channel.mjs';

/**
 * Run a long-lived agent command in the sandbox with the caller's stdio. Resolves with its exit status.
 * Fails closed (never runs unisolated) when bwrap cannot create the sandbox.
 */
export function runAgentInStrictSandbox({ protectedPaths, ...opts } = {}) {
  const probe = probeStrictSandbox();
  if (!probe.ok) return Promise.resolve({ ok: false, code: probe.code, reason: probe.reason });
  if (!Array.isArray(protectedPaths) || protectedPaths.length === 0) return Promise.resolve({ ok: false, code: 'STRICT_SANDBOX_CONFIG_INVALID', reason: 'protectedPaths is required' });
  const built = buildStrictBwrapArgs({ ...opts, protectedPaths });
  if (!built.ok) return Promise.resolve(built);
  return new Promise((done) => {
    const child = spawn(probe.bwrapPath, built.bwArgs, { stdio: 'inherit', env: { PATH: '/usr/bin:/bin' } });
    const sigs = ['SIGINT', 'SIGTERM', 'SIGHUP'];
    const fwd = (s) => { try { child.kill(s); } catch {} };
    for (const s of sigs) process.on(s, fwd);
    const end = (r) => { for (const s of sigs) process.off(s, fwd); done(r); };
    child.on('error', (e) => end({ ok: false, code: 'STRICT_SANDBOX_SPAWN_FAILED', reason: e.message }));
    child.on('exit', (code, signal) => end({ ok: true, code, signal }));
  });
}
