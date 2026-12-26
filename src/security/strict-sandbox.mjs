// ORIMUSU Broker Stage A-1: Real Linux 'strict' Namespace Isolation Runner (bwrap)
// Provides unprivileged mount + PID + IPC + user (+ optional network) namespace isolation
// so the broker's private state (secrets, signing keys, audit logs, witness anchors,
// IFC taint & budget state) is physically invisible to the governed agent process.
// Zero external dependencies (Node.js built-ins only). Fails closed if bwrap is unavailable.
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, lstatSync, realpathSync, unlinkSync } from 'node:fs';
import { createServer as createNetServer, connect as netConnect } from 'node:net';
import { dirname, isAbsolute, relative, resolve } from 'node:path';

export const DEFAULT_BWRAP_PATH = '/usr/bin/bwrap';

function pathsOverlap(a, b) {
  const ra = resolve(a);
  const rb = resolve(b);
  const relAB = relative(ra, rb);
  const relBA = relative(rb, ra);
  return (
    ra === rb ||
    (relAB !== '' && !relAB.startsWith('..') && !isAbsolute(relAB)) ||
    (relBA !== '' && !relBA.startsWith('..') && !isAbsolute(relBA))
  );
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

  if (!allowLoopbackNet) {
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

  bwArgs.push('--proc', '/proc');
  bwArgs.push('--dev', '/dev');
  bwArgs.push('--tmpfs', '/tmp');

  // Expose ONLY the agent workspace and (optionally) the dedicated Broker socket directory.
  bwArgs.push('--bind', realAgentWork, mountWorkAt);
  if (realSocketDir) {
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

/**
 * Create a Unix-domain socket bridge that forwards streams to a loopback Broker HTTP port.
 * Allows a --unshare-net sandboxed agent to communicate ONLY through a mounted Unix socket.
 */
export function createUnixSocketHttpBridge({ socketPath, targetHost = '127.0.0.1', targetPort }) {
  if (existsSync(socketPath)) {
    try { unlinkSync(socketPath); } catch {}
  }
  const activeSockets = new Set();
  const server = createNetServer((clientSock) => {
    activeSockets.add(clientSock);
    const upstream = netConnect({ host: targetHost, port: targetPort });
    activeSockets.add(upstream);

    clientSock.pipe(upstream);
    upstream.pipe(clientSock);

    const cleanup = () => {
      activeSockets.delete(clientSock);
      activeSockets.delete(upstream);
      clientSock.destroy();
      upstream.destroy();
    };
    clientSock.on('error', cleanup);
    upstream.on('error', cleanup);
    clientSock.on('close', () => { activeSockets.delete(clientSock); upstream.end(); });
    upstream.on('close', () => { activeSockets.delete(upstream); clientSock.end(); });
  });

  return {
    start() {
      return new Promise((resolveStart, rejectStart) => {
        server.once('error', rejectStart);
        server.listen(socketPath, () => {
          server.off('error', rejectStart);
          try { chmodSync(socketPath, 0o660); } catch {}
          resolveStart({ socketPath });
        });
      });
    },
    stop() {
      return new Promise((resolveStop) => {
        for (const s of activeSockets) {
          try { s.destroy(); } catch {}
        }
        activeSockets.clear();
        server.close(() => {
          try { if (existsSync(socketPath)) unlinkSync(socketPath); } catch {}
          resolveStop();
        });
      });
    },
  };
}
