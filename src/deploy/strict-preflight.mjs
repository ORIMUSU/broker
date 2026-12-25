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
  if ((mode & 0o077) !== 0 || (mode & 0o111) !== 0) {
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
    const text = checkStrictSecretFile(config.allowedSignersPath, rootDir || dirname(resolve(config.allowedSignersPath)), findings, 'allowed_signers', {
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

export function renderSystemdTemplates(opts = {}) {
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

  const brokerUnit = `[Unit]
Description=ORIMUSU Broker (strict profile local daemon)
Documentation=https://github.com/ORIMUSU/broker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${brokerUser}
Group=${brokerUser}
WorkingDirectory=${stateDir}
StateDirectory=orimusu-broker
StateDirectoryMode=0700
RuntimeDirectory=orimusu-broker
RuntimeDirectoryMode=0750

LoadCredential=allowed_signers:${credDir}/allowed_signers
LoadCredential=hmac_key:${credDir}/hmac_key
LoadCredential=service_credentials:${credDir}/service_credentials.json

Environment=NODE_ENV=production
Environment=GUARD_NO_NATIVE_NOTIFY=1

ExecStart=/usr/bin/node ${installDir}/bin/guard.mjs http-serve --dir ${stateDir} --host 127.0.0.1 --port ${port} --token-file ${runtimeDir}/http-token
Restart=on-failure
RestartSec=5s

UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET
# Node.js V8 JIT requires W+X mappings unless --jitless is passed to node.
MemoryDenyWriteExecute=no
ReadWritePaths=${stateDir} ${runtimeDir}

[Install]
WantedBy=multi-user.target
`;

  const remoteUnit = `[Unit]
Description=ORIMUSU Broker Remote Approval Server (HTTPS/mTLS, sshsig-only)
Documentation=https://github.com/ORIMUSU/broker
After=network-online.target orimusu-broker.service
Wants=network-online.target

[Service]
Type=simple
User=${brokerUser}
Group=${brokerUser}
WorkingDirectory=${stateDir}
StateDirectory=orimusu-broker
StateDirectoryMode=0700
RuntimeDirectory=orimusu-broker
RuntimeDirectoryMode=0750

LoadCredential=tls_cert:${credDir}/tls-cert.pem
LoadCredential=tls_key:${credDir}/tls-key.pem
LoadCredential=tls_ca:${credDir}/tls-ca.pem
LoadCredential=allowed_signers:${credDir}/allowed_signers
LoadCredential=slack_signing_secret:${credDir}/slack_signing_secret

Environment=NODE_ENV=production
Environment=GUARD_NO_NATIVE_NOTIFY=1

ExecStart=/usr/bin/node ${installDir}/bin/guard.mjs remote-approve --dir ${stateDir} --host ${remoteHost} --port ${remotePort} --tls-cert %d/tls_cert --tls-key %d/tls_key --tls-ca %d/tls_ca --allowed-signers %d/allowed_signers --allowed-hosts ${allowedHosts} --token-file ${runtimeDir}/remote-token --slack-signing-secret-file %d/slack_signing_secret
Restart=on-failure
RestartSec=5s

UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
# Node.js V8 JIT requires W+X mappings unless --jitless is passed to node.
MemoryDenyWriteExecute=no
ReadWritePaths=${stateDir} ${runtimeDir}

[Install]
WantedBy=multi-user.target
`;

  const sysusers = `# ORIMUSU Broker dedicated system user and group (strict profile)
g ${brokerUser} -
u ${brokerUser} - "ORIMUSU Broker service user" ${stateDir} /usr/sbin/nologin
`;

  const tmpfiles = `# ORIMUSU Broker strict profile directory permissions
d ${stateDir} 0700 ${brokerUser} ${brokerUser} -
d /etc/orimusu-broker 0750 root ${brokerUser} -
d ${credDir} 0700 ${brokerUser} ${brokerUser} -
d ${runtimeDir} 0750 ${brokerUser} ${brokerUser} -
`;

  return [
    { relPath: 'orimusu-broker.service', targetPath: '/etc/systemd/system/orimusu-broker.service', mode: 0o644, content: brokerUnit },
    { relPath: 'orimusu-broker-remote-approve.service', targetPath: '/etc/systemd/system/orimusu-broker-remote-approve.service', mode: 0o644, content: remoteUnit },
    { relPath: 'orimusu-broker.sysusers.conf', targetPath: '/etc/sysusers.d/orimusu-broker.conf', mode: 0o644, content: sysusers },
    { relPath: 'orimusu-broker.tmpfiles.conf', targetPath: '/etc/tmpfiles.d/orimusu-broker.conf', mode: 0o644, content: tmpfiles },
  ];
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

  const compose = `# Rendered ORIMUSU Broker Strict Docker Compose
services:
  broker:
    build:
      context: ../..
      dockerfile: deploy/docker/Dockerfile
    user: "${brokerUid}:${brokerUid}"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m
    environment:
      NODE_ENV: production
      GUARD_NO_NATIVE_NOTIFY: "1"
      ORIMUSU_BROKER_DIR: /var/lib/orimusu-broker
      ORIMUSU_SECRETS_DIR: /run/secrets
      ORIMUSU_RUNTIME_DIR: /run/orimusu-broker
      ORIMUSU_BROKER_PORT: "${port}"
    secrets:
      - source: broker_hmac_key
        target: /run/secrets/broker_hmac_key
        uid: "${brokerUid}"
        gid: "${brokerUid}"
        mode: 0400
      - source: allowed_signers
        target: /run/secrets/allowed_signers
        uid: "${brokerUid}"
        gid: "${brokerUid}"
        mode: 0400
      - source: service_credentials
        target: /run/secrets/service_credentials
        uid: "${brokerUid}"
        gid: "${brokerUid}"
        mode: 0400
    volumes:
      - broker_state:/var/lib/orimusu-broker
      - broker_runtime:/run/orimusu-broker
    networks:
      - broker_internal
    restart: unless-stopped

  agent:
    image: \${AGENT_IMAGE:-node:22-bookworm-slim}
    user: "${agentUid}:${agentUid}"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m
    environment:
      NODE_ENV: production
      ORIMUSU_RUNTIME_DIR: /run/orimusu-broker
    volumes:
      - broker_runtime:/run/orimusu-broker:ro
    depends_on:
      - broker
    networks:
      - broker_internal
    command: ["node", "-e", "setInterval(() => {}, 60000)"]

secrets:
  broker_hmac_key:
    file: ./secrets/broker_hmac_key
  allowed_signers:
    file: ./secrets/allowed_signers
  service_credentials:
    file: ./secrets/service_credentials.json

volumes:
  broker_state:
  broker_runtime:

networks:
  broker_internal:
    internal: true
`;

  const envExample = `# Rendered non-secret configuration (never put tokens or keys here)
AGENT_IMAGE=node:22-bookworm-slim
ORIMUSU_BROKER_PORT=${port}
`;

  return [
    { relPath: 'docker-compose.strict.yml', targetPath: './deploy/docker/docker-compose.strict.yml', mode: 0o644, content: compose },
    { relPath: '.env.example', targetPath: './deploy/docker/.env.example', mode: 0o644, content: envExample },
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
