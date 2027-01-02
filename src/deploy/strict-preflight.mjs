// ORIMUSU Broker — Strict Profile Fail-Closed Preflight Auditor & Dry-Run Renderer (Phase 6B)
// Zero external dependencies (Node.js built-ins only). Unprivileged, host-non-destructive.
import {
  existsSync,
  lstatSync,
  realpathSync,
  readFileSync,
  openSync,
  closeSync,
  mkdirSync,
  writeFileSync,
  chmodSync,
  constants as fsConstants,
} from 'node:fs';
import { resolve, relative, dirname, join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

const KNOWN_SECRET_ENV_EXACT = new Set([
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'SLACK_BOT_TOKEN',
  'SLACK_SIGNING_SECRET',
  'STRIPE_API_KEY',
  'STRIPE_SECRET_KEY',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
  'DISCORD_WEBHOOK_URL',
  'DISCORD_TEST_WEBHOOK_URL',
  'ORIMUSU_BEARER_TOKEN',
  'ORIMUSU_HMAC_KEY',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'XAI_API_KEY',
]);

const SECRET_ENV_SUFFIXES = [
  '_SECRET',
  '_TOKEN',
  '_API_KEY',
  '_PRIVATE_KEY',
  '_PASSWORD',
  '_PASSWD',
  '_CREDENTIAL',
  '_CREDENTIALS',
  '_WEBHOOK_URL',
  '_HMAC_KEY',
];

const SAFE_PATH_SUFFIXES = ['_FILE', '_PATH', '_DIR'];

const VALID_SSH_KEY_TYPES = new Set([
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
]);

export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  const h = host.trim().toLowerCase();
  return LOOPBACK_HOSTS.has(h);
}

export function hasPrototypePollution(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasPrototypePollution(item, seen)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasPrototypePollution(value[key], seen)) return true;
  }
  return false;
}

export function parseJsonFailClosed(rawText, label = 'config') {
  // Reject raw prototype-pollution keys before JSON.parse drops __proto__ into prototype chain
  if (/"(?:__proto__|constructor|prototype)"\s*:/.test(rawText)) {
    const err = new Error(`${label} contains forbidden prototype-pollution key`);
    err.code = 'STRICT_PROTOTYPE_POLLUTION';
    throw err;
  }
  const parsed = JSON.parse(rawText);
  if (hasPrototypePollution(parsed)) {
    const err = new Error(`${label} contains forbidden prototype-pollution key`);
    err.code = 'STRICT_PROTOTYPE_POLLUTION';
    throw err;
  }
  return parsed;
}

export function isSecretEnvKey(key) {
  if (typeof key !== 'string' || !key) return false;
  const upper = key.trim().toUpperCase();
  if (SAFE_PATH_SUFFIXES.some((s) => upper.endsWith(s))) return false;
  if (KNOWN_SECRET_ENV_EXACT.has(upper)) return true;
  return SECRET_ENV_SUFFIXES.some((s) => upper.endsWith(s));
}

function isInsideRoot(targetReal, rootReal) {
  const rel = relative(rootReal, targetReal);
  return rel === '' || (!rel.startsWith('..') && !rel.startsWith(sep) && rel !== '..');
}

function checkNoSymlinkPath(targetPath, rootDir, findings, label) {
  const absTarget = resolve(targetPath);
  if (!existsSync(absTarget)) {
    return { exists: false, escaped: false, lstat: null };
  }
  let lst;
  try {
    lst = lstatSync(absTarget);
  } catch (e) {
    findings.push({
      code: 'STRICT_PATH_STAT_ERROR',
      severity: 'error',
      path: targetPath,
      message: `${label}: unable to stat path (${e.code || e.message})`,
    });
    return { exists: false, escaped: true, lstat: null };
  }

  if (lst.isSymbolicLink()) {
    findings.push({
      code: 'STRICT_SYMLINK_ESCAPE',
      severity: 'error',
      path: targetPath,
      message: `${label}: symbolic links are forbidden on strict security paths`,
    });
    return { exists: true, escaped: true, lstat: lst };
  }

  if (rootDir) {
    const absRoot = resolve(rootDir);
    if (existsSync(absRoot)) {
      const rootReal = realpathSync(absRoot);
      // Walk intermediate components below rootDir to catch symlinked parent directories
      const rel = relative(absRoot, absTarget);
      if (!rel.startsWith('..') && rel !== '') {
        const parts = rel.split(sep).filter(Boolean);
        let cur = absRoot;
        for (const part of parts) {
          cur = join(cur, part);
          const partStat = lstatSync(cur);
          if (partStat.isSymbolicLink()) {
            findings.push({
              code: 'STRICT_SYMLINK_ESCAPE',
              severity: 'error',
              path: targetPath,
              message: `${label}: path traverses a symbolic link component (${part})`,
            });
            return { exists: true, escaped: true, lstat: lst };
          }
        }
      }
      const targetReal = realpathSync(absTarget);
      if (!isInsideRoot(targetReal, rootReal)) {
        findings.push({
          code: 'STRICT_SYMLINK_ESCAPE',
          severity: 'error',
          path: targetPath,
          message: `${label}: resolved path escapes allowed strict root`,
        });
        return { exists: true, escaped: true, lstat: lst };
      }
    }
  }

  return { exists: true, escaped: false, lstat: lst };
}

function checkStrictDir(dirPath, rootDir, findings, label) {
  const sym = checkNoSymlinkPath(dirPath, rootDir, findings, label);
  if (sym.escaped) return;
  if (!sym.exists) {
    findings.push({
      code: 'STRICT_DIR_MISSING',
      severity: 'error',
      path: dirPath,
      message: `${label}: directory does not exist`,
    });
    return;
  }
  if (!sym.lstat.isDirectory()) {
    findings.push({
      code: 'STRICT_NOT_A_DIRECTORY',
      severity: 'error',
      path: dirPath,
      message: `${label}: expected a directory`,
    });
    return;
  }
  const mode = sym.lstat.mode & 0o777;
  if ((mode & 0o077) !== 0) {
    findings.push({
      code: 'STRICT_DIR_PERMS_TOO_OPEN',
      severity: 'error',
      path: dirPath,
      message: `${label}: directory mode 0${mode.toString(8)} is too permissive (require 0700 or stricter, zero group/other bits)`,
    });
  }
}

function checkStrictSecretFile(filePath, allowedBaseDir, findings, label, opts = {}) {
  const sym = checkNoSymlinkPath(filePath, allowedBaseDir, findings, label);
  if (sym.escaped) return null;
  if (!sym.exists) {
    findings.push({
      code: opts.missingCode || 'STRICT_SECRET_MISSING',
      severity: 'error',
      path: filePath,
      message: `${label}: required file does not exist`,
    });
    return null;
  }
  if (!sym.lstat.isFile()) {
    findings.push({
      code: 'STRICT_SECRET_NOT_FILE',
      severity: 'error',
      path: filePath,
      message: `${label}: expected a regular file`,
    });
    return null;
  }

  // Open with O_NOFOLLOW as defense-in-depth against symlink races
  let fd;
  try {
    const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0);
    fd = openSync(filePath, flags);
  } catch (e) {
    findings.push({
      code: e.code === 'ELOOP' ? 'STRICT_SYMLINK_ESCAPE' : 'STRICT_SECRET_UNREADABLE',
      severity: 'error',
      path: filePath,
      message: `${label}: failed to open with O_NOFOLLOW (${e.code || e.message})`,
    });
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }

  const mode = sym.lstat.mode & 0o777;
  if ((mode & (opts.publicKeyList ? 0o022 : 0o077)) !== 0 || (mode & 0o111) !== 0) {
    findings.push({
      code: 'STRICT_SECRET_PERMS_TOO_OPEN',
      severity: 'error',
      path: filePath,
      message: `${label}: file mode 0${mode.toString(8)} is too permissive (require 0400 or 0600, zero group/other/exec bits)`,
    });
  }

  if (sym.lstat.size === 0) {
    findings.push({
      code: opts.emptyCode || 'STRICT_SECRET_EMPTY',
      severity: 'error',
      path: filePath,
      message: `${label}: file is empty`,
    });
    return '';
  }

  return opts.readText ? readFileSync(filePath, 'utf8') : null;
}

function validateAllowedSignersContent(text, filePath, findings) {
  const lines = String(text || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));

  if (lines.length === 0) {
    findings.push({
      code: 'STRICT_ALLOWED_SIGNERS_EMPTY',
      severity: 'error',
      path: filePath,
      message: 'allowed_signers contains no active signer entries',
    });
    return 0;
  }

  let validCount = 0;
  for (const line of lines) {
    const tokens = line.split(/\s+/);
    const hasKeyType = tokens.some((t) => VALID_SSH_KEY_TYPES.has(t));
    if (tokens.length >= 3 && hasKeyType) {
      validCount++;
    }
  }

  if (validCount === 0) {
    findings.push({
      code: 'STRICT_ALLOWED_SIGNERS_INVALID',
      severity: 'error',
      path: filePath,
      message: 'allowed_signers has no valid OpenSSH signer lines (expected "<principal> <key-type> <base64-key>")',
    });
  }
  return validCount;
}

/**
 * Fail-closed strict deployment preflight checker.
 * @param {object} config
 * @returns {{ ok: boolean, findings: Array<{code:string,severity:string,path:string,message:string}>, checked: object }}
 */
export function checkStrictDeployment(config) {
  const findings = [];
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return {
      ok: false,
      findings: [{ code: 'STRICT_INVALID_CONFIG', severity: 'error', path: '', message: 'Strict deployment config must be a JSON object' }],
      checked: {},
    };
  }
  if (hasPrototypePollution(config)) {
    return {
      ok: false,
      findings: [{ code: 'STRICT_PROTOTYPE_POLLUTION', severity: 'error', path: '', message: 'Config contains forbidden prototype-pollution keys' }],
      checked: {},
    };
  }

  // 1. UID separation & non-root enforcement
  const brokerUid = config.brokerUid;
  const agentUid = config.agentUid;
  if (!Number.isInteger(brokerUid) || brokerUid < 0) {
    findings.push({ code: 'STRICT_INVALID_UID', severity: 'error', path: 'brokerUid', message: 'brokerUid must be a non-negative integer' });
  } else if (brokerUid === 0) {
    findings.push({ code: 'STRICT_ROOT_UID_FORBIDDEN', severity: 'error', path: 'brokerUid', message: 'brokerUid must not be root (UID 0)' });
  }

  if (!Number.isInteger(agentUid) || agentUid < 0) {
    findings.push({ code: 'STRICT_INVALID_UID', severity: 'error', path: 'agentUid', message: 'agentUid must be a non-negative integer' });
  } else if (agentUid === 0) {
    findings.push({ code: 'STRICT_ROOT_UID_FORBIDDEN', severity: 'error', path: 'agentUid', message: 'agentUid must not be root (UID 0)' });
  }

  if (Number.isInteger(brokerUid) && Number.isInteger(agentUid) && brokerUid > 0 && brokerUid === agentUid) {
    findings.push({
      code: 'STRICT_UID_COLLISION',
      severity: 'error',
      path: 'brokerUid,agentUid',
      message: `brokerUid (${brokerUid}) and agentUid (${agentUid}) must be distinct OS users in strict mode`,
    });
  }

  const rootDir = typeof config.rootDir === 'string' && config.rootDir.trim() ? resolve(config.rootDir) : null;

  // 2. State & credentials directories
  if (typeof config.stateDir !== 'string' || !config.stateDir.trim()) {
    findings.push({ code: 'STRICT_DIR_MISSING', severity: 'error', path: 'stateDir', message: 'stateDir is required' });
  } else {
    checkStrictDir(config.stateDir, rootDir, findings, 'stateDir');
  }

  const credDir = typeof config.credentialsDir === 'string' && config.credentialsDir.trim() ? config.credentialsDir : null;
  if (!credDir) {
    findings.push({ code: 'STRICT_DIR_MISSING', severity: 'error', path: 'credentialsDir', message: 'credentialsDir is required' });
  } else {
    checkStrictDir(credDir, rootDir, findings, 'credentialsDir');
  }

  // 3. Secret files (mode 0400/0600, O_NOFOLLOW, contained inside credentialsDir/rootDir)
  const secretFiles = Array.isArray(config.secretFiles) ? config.secretFiles : [];
  for (const sf of secretFiles) {
    if (typeof sf !== 'string' || !sf.trim()) {
      findings.push({ code: 'STRICT_SECRET_MISSING', severity: 'error', path: String(sf), message: 'secretFiles entry must be a non-empty path' });
      continue;
    }
    checkStrictSecretFile(sf, credDir || rootDir, findings, 'secretFile');
  }

  // 4. allowed_signers (required, non-symlink, strict perms, valid OpenSSH signer line)
  let signerCount = 0;
  if (typeof config.allowedSignersPath !== 'string' || !config.allowedSignersPath.trim()) {
    findings.push({
      code: 'STRICT_ALLOWED_SIGNERS_MISSING',
      severity: 'error',
      path: 'allowedSignersPath',
      message: 'allowedSignersPath is required in strict mode',
    });
  } else {
    // The signer list guard pin http writes holds public keys and sits in the private mcp-gate directory of the state.
    const gateDir = typeof config.stateDir === 'string' && config.stateDir.trim() ? join(resolve(config.stateDir), 'mcp-gate') : null;
    const own = !!gateDir && resolve(config.allowedSignersPath) === join(gateDir, 'owner_signers');
    if (own) checkStrictDir(gateDir, resolve(config.stateDir), findings, 'mcp-gate');
    const text = checkStrictSecretFile(config.allowedSignersPath, rootDir || dirname(resolve(config.allowedSignersPath)), findings, 'allowed_signers', {
      publicKeyList: own,
      missingCode: 'STRICT_ALLOWED_SIGNERS_MISSING',
      emptyCode: 'STRICT_ALLOWED_SIGNERS_EMPTY',
      readText: true,
    });
    if (typeof text === 'string' && text.length > 0) {
      signerCount = validateAllowedSignersContent(text, config.allowedSignersPath, findings);
    }
  }

  // 5. Remote approval TLS / trusted-proxy HTTPS invariant
  if (config.remoteApproval && typeof config.remoteApproval === 'object') {
    const ra = config.remoteApproval;
    const enabled = ra.enabled !== false;
    const host = typeof ra.host === 'string' ? ra.host.trim() : '';
    if (enabled && host && !isLoopbackHost(host)) {
      const hasNativeTls = typeof ra.tlsCert === 'string' && ra.tlsCert.trim().length > 0
        && typeof ra.tlsKey === 'string' && ra.tlsKey.trim().length > 0;
      const hasTrustedProxy = ra.trustProxyHttps === true
        && Array.isArray(ra.trustedProxies)
        && ra.trustedProxies.filter((p) => typeof p === 'string' && p.trim().length > 0).length > 0;

      if (!hasNativeTls && !hasTrustedProxy) {
        findings.push({
          code: 'STRICT_REMOTE_PLAINTEXT_FORBIDDEN',
          severity: 'error',
          path: 'remoteApproval.host',
          message: `Non-loopback remote approval host (${host}) requires native TLS (tlsCert + tlsKey) or explicit trustProxyHttps with non-empty trustedProxies`,
        });
      } else if (hasNativeTls) {
        checkStrictSecretFile(ra.tlsKey, credDir || rootDir, findings, 'remoteApproval.tlsKey');
        if (!existsSync(resolve(ra.tlsCert))) {
          findings.push({
            code: 'STRICT_TLS_CERT_MISSING',
            severity: 'error',
            path: ra.tlsCert,
            message: 'remoteApproval.tlsCert does not exist',
          });
        }
      }
    }
  }

  // The executor and the channel the kits use, when given.
  if (config.executorPath !== undefined) {
    const p = typeof config.executorPath === 'string' && config.executorPath.trim() ? config.executorPath : null;
    const x = p ? checkNoSymlinkPath(p, rootDir, findings, 'executorPath') : { exists: false };
    if (!x.escaped && (!x.exists || !x.lstat.isFile())) findings.push({ code: 'STRICT_EXECUTOR_MISSING', severity: 'error', path: String(config.executorPath), message: 'executorPath must name an existing executor module' });
    else if (!x.escaped && (x.lstat.mode & 0o022)) findings.push({ code: 'STRICT_EXECUTOR_WRITABLE', severity: 'error', path: p, message: 'executorPath is writable by group or others' });
  }
  if (config.channelDir !== undefined) {
    const p = typeof config.channelDir === 'string' && config.channelDir.trim() ? config.channelDir : null;
    const x = p ? checkNoSymlinkPath(p, rootDir, findings, 'channelDir') : { exists: false };
    if (!x.escaped) {
      const m = x.exists ? x.lstat.mode & 0o777 : 0;
      if (!x.exists || !x.lstat.isDirectory() || (m & 0o027) || (m & 0o050) !== 0o050) findings.push({ code: 'STRICT_CHANNEL_BAD', severity: 'error', path: String(config.channelDir), message: 'channelDir must be a directory shared read-only with its group (0750 or 2750)' });
    }
  }

  // 6. Environment variable raw secret leak detection
  let envKeysChecked = 0;
  if (config.env && typeof config.env === 'object' && !Array.isArray(config.env)) {
    for (const [k, v] of Object.entries(config.env)) {
      envKeysChecked++;
      if (isSecretEnvKey(k) && v !== undefined && v !== null && String(v).trim().length > 0) {
        findings.push({
          code: 'STRICT_ENV_SECRET_LEAK',
          severity: 'error',
          path: `env.${k}`,
          message: `Secret environment variable "${k}" must not be passed in plaintext env; use 0400 LoadCredential / Docker secrets instead`,
        });
      }
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    checked: {
      brokerUid,
      agentUid,
      secretFilesCount: secretFiles.length,
      signerCount,
      envKeysChecked,
    },
  };
}

function sanitizeToken(val, fallback, pattern, label) {
  const s = val === undefined || val === null ? fallback : String(val).trim();
  if (!pattern.test(s)) {
    const err = new Error(`Invalid ${label}: ${s}`);
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }
  return s;
}

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'deploy');
const kit = (rel) => readFileSync(join(KIT, rel), 'utf8');
const badParam = (m) => Object.assign(new Error(m), { code: 'STRICT_BAD_PARAM' });

export function renderSystemdTemplates(opts = {}) {
  const executor = sanitizeToken(opts.executor, '/opt/orimusu-executor/executor.mjs', /^\/[A-Za-z0-9._/-]+$/, 'executor');
  const brokerUser = sanitizeToken(opts.brokerUser, 'orimusu-broker', /^[a-z_][a-z0-9_-]{0,31}$/, 'brokerUser');
  const installDir = sanitizeToken(opts.installDir, '/opt/orimusu-broker', /^\/[A-Za-z0-9._/-]+$/, 'installDir');
  const stateDir = sanitizeToken(opts.stateDir, '/var/lib/orimusu-broker', /^\/[A-Za-z0-9._/-]+$/, 'stateDir');
  const credDir = sanitizeToken(opts.credDir, '/etc/orimusu-broker/credentials', /^\/[A-Za-z0-9._/-]+$/, 'credDir');
  const runtimeDir = sanitizeToken(opts.runtimeDir, '/run/orimusu-broker', /^\/[A-Za-z0-9._/-]+$/, 'runtimeDir');
  const port = Number(opts.port ?? 41880);
  const remoteHost = sanitizeToken(opts.remoteHost, '0.0.0.0', /^[A-Za-z0-9.:-]+$/, 'remoteHost');
  const remotePort = Number(opts.remotePort ?? 8443);
  const allowedHosts = sanitizeToken(opts.allowedHosts, 'approve.example.internal', /^[A-Za-z0-9.,:-]+$/, 'allowedHosts');

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    const err = new Error('port must be an integer 1..65535');
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }
  if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
    const err = new Error('remotePort must be an integer 1..65535');
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }

  const map = {
    '/opt/orimusu-broker': installDir, '/var/lib/orimusu-broker': stateDir, '/etc/orimusu-broker/credentials': credDir,
    '/run/orimusu-broker': runtimeDir, '/run/orimusu-broker-remote': runtimeDir + '-remote', '/opt/orimusu-executor/executor.mjs': executor,
    'orimusu-broker': brokerUser, '41880': String(port), '0.0.0.0': remoteHost, '8443': String(remotePort), 'approve.example.internal': allowedHosts,
  };
  const re = /\/opt\/orimusu-broker|\/var\/lib\/orimusu-broker|\/etc\/orimusu-broker\/credentials|\/run\/orimusu-broker-remote|\/run\/orimusu-broker|\/opt\/orimusu-executor\/executor\.mjs|(?<=^RuntimeDirectory=)orimusu-broker-remote|(?<=^StateDirectory=)orimusu-broker|(?<=^(?:User|Group)=)orimusu-broker|(?<=^[gud] (?:\S+ \d+ )?)orimusu-broker|(?<=orimusu-broker )orimusu-broker(?= -$)|(?<=root )orimusu-broker(?= -$)|(?<=--port )41880|(?<=--host )0\.0\.0\.0|(?<=--port )8443|(?<=--allowed-hosts )approve\.example\.internal/gm;
  const sub = (t) => t.replace(re, (m, off) => {
    if (t.slice(off - 17, off) === 'RuntimeDirectory=') return (runtimeDir + '-remote').replace(/^\/run\//, '');
    if (t.slice(off - 15, off) === 'StateDirectory=') return stateDir.replace(/^\/var\/lib\//, '');
    return map[m];
  });
  const render = (name) => {
    let t = sub(kit('systemd/' + name));
    // StateDirectory and RuntimeDirectory only name directories under /var/lib and /run.
    if (!stateDir.startsWith('/var/lib/') || dirname(stateDir) !== '/var/lib') t = t.replace(/^StateDirectory(Mode)?=.*\n/gm, '');
    if (dirname(runtimeDir) !== '/run') {
      t = t.replace(/^RuntimeDirectory(Mode)?=.*\n/gm, '');
      if (name.endsWith('.tmpfiles.conf')) t += 'd ' + runtimeDir + '-remote 0700 ' + brokerUser + ' ' + brokerUser + ' -\n';
    }
    return t;
  };
  return [
    { relPath: 'orimusu-broker.service', targetPath: '/etc/systemd/system/orimusu-broker.service', mode: 0o644 },
    { relPath: 'orimusu-broker-remote-approve.service', targetPath: '/etc/systemd/system/orimusu-broker-remote-approve.service', mode: 0o644 },
    { relPath: 'orimusu-broker.sysusers.conf', targetPath: '/etc/sysusers.d/orimusu-broker.conf', mode: 0o644 },
    { relPath: 'orimusu-broker.tmpfiles.conf', targetPath: '/etc/tmpfiles.d/orimusu-broker.conf', mode: 0o644 },
  ].map((i) => ({ ...i, content: render(i.relPath) }));
}

export function renderDockerTemplates(opts = {}) {
  const brokerUid = Number(opts.brokerUid ?? 10001);
  const agentUid = Number(opts.agentUid ?? 10002);
  const port = Number(opts.port ?? 41880);

  if (!Number.isInteger(brokerUid) || brokerUid <= 0) {
    const err = new Error('brokerUid must be a positive non-root integer');
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }
  if (!Number.isInteger(agentUid) || agentUid <= 0) {
    const err = new Error('agentUid must be a positive non-root integer');
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }
  if (brokerUid === agentUid) {
    const err = new Error('brokerUid and agentUid must be distinct');
    err.code = 'STRICT_UID_COLLISION';
    throw err;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    const err = new Error('port must be an integer 1..65535');
    err.code = 'STRICT_BAD_PARAM';
    throw err;
  }

  const clientGid = Number(opts.clientGid ?? 10003);
  // A rendered compose file lives elsewhere, so it names the repository and its own Dockerfile by absolute path.
  const out = opts.outDir ? resolve(opts.outDir) : null;
  if (out && !/^[A-Za-z0-9._/-]+$/.test(out + KIT)) throw badParam('render and install paths may hold only letters, digits, ., _, - and /');
  if (!Number.isInteger(clientGid) || clientGid <= 0 || clientGid === brokerUid || clientGid === agentUid) throw badParam('clientGid must be a positive integer distinct from brokerUid and agentUid');
  const ids = { 10001: brokerUid, 10002: agentUid, 10003: clientGid };
  const compose = kit('docker/docker-compose.strict.yml')
    .replace(/\b1000[123]\b/g, (m) => String(ids[m]))
    .replace('"--port", "41880"', '"--port", "' + port + '"')
    .replace(/context: \.\.\/\.\./g, () => 'context: ' + (out ? dirname(KIT) : '../..'))
    .replace(/dockerfile: deploy\/docker\/Dockerfile/g, () => 'dockerfile: ' + (out ? join(out, 'Dockerfile') : 'deploy/docker/Dockerfile'));
  const dockerfile = kit('docker/Dockerfile')
    .replace(/\b(10001|10003)\b/g, (m) => String(ids[m]))
    .replace('"--port", "41880"', '"--port", "' + port + '"');
  return [
    { relPath: 'docker-compose.strict.yml', targetPath: './deploy/docker/docker-compose.strict.yml', mode: 0o644, content: compose },
    { relPath: 'Dockerfile', targetPath: './deploy/docker/Dockerfile', mode: 0o644, content: dockerfile },
    { relPath: 'Dockerfile.dockerignore', targetPath: './deploy/docker/Dockerfile.dockerignore', mode: 0o644, content: kit('docker/Dockerfile.dockerignore') },
    { relPath: '.env.example', targetPath: './deploy/docker/.env.example', mode: 0o644, content: kit('docker/.env.example') },
  ];
}

export function writeRenderedFiles(renderDir, items, privateSubdirs = []) {
  const absOut = resolve(renderDir);
  mkdirSync(absOut, { recursive: true, mode: 0o750 });
  const rootReal = realpathSync(absOut);
  const written = [];

  for (const sub of privateSubdirs) {
    const destDir = resolve(absOut, sub);
    if (!isInsideRoot(destDir, rootReal)) {
      const err = new Error(`Refusing to create directory outside render target: ${sub}`);
      err.code = 'STRICT_SYMLINK_ESCAPE';
      throw err;
    }
    mkdirSync(destDir, { recursive: true, mode: 0o700 });
    chmodSync(destDir, 0o700);
  }

  for (const item of items) {
    const dest = resolve(absOut, item.relPath);
    if (!isInsideRoot(dest, rootReal)) {
      const err = new Error(`Refusing to write outside render target: ${item.relPath}`);
      err.code = 'STRICT_SYMLINK_ESCAPE';
      throw err;
    }
    mkdirSync(dirname(dest), { recursive: true, mode: 0o750 });
    writeFileSync(dest, item.content, { encoding: 'utf8', mode: item.mode ?? 0o644 });
    chmodSync(dest, item.mode ?? 0o644);
    written.push({ path: dest, relPath: item.relPath, targetPath: item.targetPath, mode: '0' + (item.mode ?? 0o644).toString(8) });
  }
  return written;
}
