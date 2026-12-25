import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, symlinkSync, rmSync, statSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { checkStrictDeployment, parseJsonFailClosed } from '../../src/deploy/strict-preflight.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const GUARD_BIN = join(ROOT, 'bin', 'guard.mjs');
const SCRATCH_BASE = process.env.TMPDIR || join(ROOT, '.tmp-run');

function makeTempRoot(prefix) {
  mkdirSync(SCRATCH_BASE, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(SCRATCH_BASE, prefix));
}

function buildValidFixture(baseDir) {
  const stateDir = join(baseDir, 'state');
  const credDir = join(baseDir, 'credentials');
  mkdirSync(stateDir, { mode: 0o700 });
  chmodSync(stateDir, 0o700);
  mkdirSync(credDir, { mode: 0o700 });
  chmodSync(credDir, 0o700);

  const hmacKey = join(credDir, 'hmac_key');
  const svcCreds = join(credDir, 'service_credentials.json');
  const signers = join(credDir, 'allowed_signers');
  const tlsCert = join(credDir, 'tls-cert.pem');
  const tlsKey = join(credDir, 'tls-key.pem');

  writeFileSync(hmacKey, 'test-hmac-key-placeholder-32bytes', { mode: 0o400 });
  chmodSync(hmacKey, 0o400);
  writeFileSync(svcCreds, '{"service":"placeholder"}', { mode: 0o600 });
  chmodSync(svcCreds, 0o600);
  writeFileSync(signers, 'approver@example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly1234567890\n', { mode: 0o400 });
  chmodSync(signers, 0o400);
  writeFileSync(tlsCert, '-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n', { mode: 0o644 });
  chmodSync(tlsCert, 0o644);
  writeFileSync(tlsKey, '-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----\n', { mode: 0o400 });
  chmodSync(tlsKey, 0o400);

  return {
    rootDir: baseDir,
    brokerUid: 10001,
    agentUid: 10002,
    stateDir,
    credentialsDir: credDir,
    secretFiles: [hmacKey, svcCreds],
    allowedSignersPath: signers,
    remoteApproval: {
      enabled: true,
      host: '0.0.0.0',
      tlsCert,
      tlsKey,
    },
    env: {
      NODE_ENV: 'production',
      ORIMUSU_SECRETS_DIR: credDir,
    },
  };
}

test('strict preflight PASSES on valid separated-UID 0700/0400/TLS layout (API and CLI)', () => {
  const dir = makeTempRoot('strict-ok-');
  try {
    const cfg = buildValidFixture(dir);
    const res = checkStrictDeployment(cfg);
    assert.equal(res.ok, true, 'expected PASS, got: ' + JSON.stringify(res.findings));
    assert.equal(res.findings.length, 0);
    assert.equal(res.checked.signerCount, 1);

    const cfgPath = join(dir, 'strict.json');
    writeFileSync(cfgPath, JSON.stringify(cfg), { mode: 0o600 });
    const cli = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'check-strict', '--config', cfgPath, '--json'], { encoding: 'utf8' });
    assert.equal(cli.status, 0, 'CLI exit 0: ' + cli.stderr + cli.stdout);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('strict preflight FAILS CLOSED on 0644 secret file and 0755 credentials dir', () => {
  const dir = makeTempRoot('strict-perms-');
  try {
    const cfg = buildValidFixture(dir);
    chmodSync(cfg.secretFiles[0], 0o644);
    chmodSync(cfg.credentialsDir, 0o755);

    const res = checkStrictDeployment(cfg);
    assert.equal(res.ok, false);
    const codes = res.findings.map((f) => f.code);
    assert.ok(codes.includes('STRICT_SECRET_PERMS_TOO_OPEN'), 'must reject 0644 secret: ' + codes);
    assert.ok(codes.includes('STRICT_DIR_PERMS_TOO_OPEN'), 'must reject 0755 dir: ' + codes);

    const cfgPath = join(dir, 'strict.json');
    writeFileSync(cfgPath, JSON.stringify(cfg));
    const cli = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'check-strict', '--config', cfgPath, '--json'], { encoding: 'utf8' });
    assert.equal(cli.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('strict preflight FAILS CLOSED on UID collision and root UID 0', () => {
  const dir = makeTempRoot('strict-uid-');
  try {
    const cfg = buildValidFixture(dir);

    const col = checkStrictDeployment({ ...cfg, brokerUid: 10001, agentUid: 10001 });
    assert.equal(col.ok, false);
    assert.ok(col.findings.some((f) => f.code === 'STRICT_UID_COLLISION'));

    const rootB = checkStrictDeployment({ ...cfg, brokerUid: 0, agentUid: 10002 });
    assert.equal(rootB.ok, false);
    assert.ok(rootB.findings.some((f) => f.code === 'STRICT_ROOT_UID_FORBIDDEN'));

    const rootA = checkStrictDeployment({ ...cfg, brokerUid: 10001, agentUid: 0 });
    assert.equal(rootA.ok, false);
    assert.ok(rootA.findings.some((f) => f.code === 'STRICT_ROOT_UID_FORBIDDEN'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('strict preflight FAILS CLOSED on symlink escape in secret file or credentials dir', () => {
  const dir = makeTempRoot('strict-sym-');
  const outside = makeTempRoot('strict-outside-');
  try {
    const cfg = buildValidFixture(dir);
    const outsideSecret = join(outside, 'escaped_secret');
    writeFileSync(outsideSecret, 'escaped', { mode: 0o400 });
    chmodSync(outsideSecret, 0o400);

    const linkSecret = join(cfg.credentialsDir, 'linked_secret');
    symlinkSync(outsideSecret, linkSecret);
    const resFile = checkStrictDeployment({ ...cfg, secretFiles: [...cfg.secretFiles, linkSecret] });
    assert.equal(resFile.ok, false);
    assert.ok(resFile.findings.some((f) => f.code === 'STRICT_SYMLINK_ESCAPE'), 'must reject symlink secret file');

    const linkCredDir = join(dir, 'cred-link');
    symlinkSync(outside, linkCredDir);
    const resDir = checkStrictDeployment({ ...cfg, credentialsDir: linkCredDir });
    assert.equal(resDir.ok, false);
    assert.ok(resDir.findings.some((f) => f.code === 'STRICT_SYMLINK_ESCAPE'), 'must reject symlink credentialsDir');
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('strict preflight FAILS CLOSED on missing, empty, or malformed allowed_signers', () => {
  const dir = makeTempRoot('strict-signers-');
  try {
    const cfg = buildValidFixture(dir);

    const missing = checkStrictDeployment({ ...cfg, allowedSignersPath: join(cfg.credentialsDir, 'does-not-exist') });
    assert.equal(missing.ok, false);
    assert.ok(missing.findings.some((f) => f.code === 'STRICT_ALLOWED_SIGNERS_MISSING'));

    const emptyPath = join(cfg.credentialsDir, 'empty_signers');
    writeFileSync(emptyPath, '', { mode: 0o400 });
    chmodSync(emptyPath, 0o400);
    const empty = checkStrictDeployment({ ...cfg, allowedSignersPath: emptyPath });
    assert.equal(empty.ok, false);
    assert.ok(empty.findings.some((f) => f.code === 'STRICT_ALLOWED_SIGNERS_EMPTY'));

    const badPath = join(cfg.credentialsDir, 'bad_signers');
    writeFileSync(badPath, 'not-a-valid-ssh-key-line\n', { mode: 0o400 });
    chmodSync(badPath, 0o400);
    const bad = checkStrictDeployment({ ...cfg, allowedSignersPath: badPath });
    assert.equal(bad.ok, false);
    assert.ok(bad.findings.some((f) => f.code === 'STRICT_ALLOWED_SIGNERS_INVALID'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('strict preflight FAILS CLOSED on plaintext non-loopback remote approval and env secret leaks without echoing secrets', () => {
  const dir = makeTempRoot('strict-net-env-');
  try {
    const cfg = buildValidFixture(dir);

    const plainRemote = checkStrictDeployment({
      ...cfg,
      remoteApproval: { enabled: true, host: '0.0.0.0' },
    });
    assert.equal(plainRemote.ok, false);
    assert.ok(plainRemote.findings.some((f) => f.code === 'STRICT_REMOTE_PLAINTEXT_FORBIDDEN'));

    const sentinel = 'ULTRA_SECRET_SENTINEL_VALUE_DO_NOT_ECHO_999';
    const leaked = checkStrictDeployment({
      ...cfg,
      env: { GITHUB_TOKEN: sentinel, SLACK_BOT_TOKEN: sentinel },
    });
    assert.equal(leaked.ok, false);
    assert.equal(leaked.findings.filter((f) => f.code === 'STRICT_ENV_SECRET_LEAK').length, 2);
    assert.equal(JSON.stringify(leaked).includes(sentinel), false, 'must never echo secret values in findings');

    // Prototype pollution rejection on raw JSON
    assert.throws(
      () => parseJsonFailClosed('{"__proto__":{"polluted":true},"brokerUid":10001}'),
      (e) => e && e.code === 'STRICT_PROTOTYPE_POLLUTION',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('guard deploy init-systemd and init-docker work unprivileged in --dry-run and --render modes', () => {
  const dir = makeTempRoot('strict-render-');
  try {
    const drySys = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'init-systemd', '--dry-run', '--json'], { encoding: 'utf8' });
    assert.equal(drySys.status, 0, drySys.stderr);
    const drySysJson = JSON.parse(drySys.stdout);
    assert.equal(drySysJson.ok, true);
    assert.equal(drySysJson.mode, 'dry-run');
    assert.equal(drySysJson.host_modified, false);
    assert.equal(drySysJson.sudo_used, false);
    assert.equal(drySysJson.files.length, 4);

    const outSys = join(dir, 'systemd-out');
    const renSys = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'init-systemd', '--render', outSys, '--allowed-hosts', 'approve.team.internal', '--json'], { encoding: 'utf8' });
    assert.equal(renSys.status, 0, renSys.stderr);
    assert.equal(existsSync(join(outSys, 'orimusu-broker.service')), true);
    assert.equal(existsSync(join(outSys, 'orimusu-broker-remote-approve.service')), true);
    assert.equal(statSync(join(outSys, 'credentials')).mode & 0o777, 0o700);
    assert.equal(statSync(join(outSys, 'state')).mode & 0o777, 0o700);

    const outDock = join(dir, 'docker-out');
    const renDock = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'init-docker', '--render', outDock, '--broker-uid', '10001', '--agent-uid', '10002', '--json'], { encoding: 'utf8' });
    assert.equal(renDock.status, 0, renDock.stderr);
    assert.equal(existsSync(join(outDock, 'docker-compose.strict.yml')), true);
    assert.equal(statSync(join(outDock, 'secrets')).mode & 0o777, 0o700);

    // Reject colliding UIDs on init-docker
    const badDock = spawnSync(process.execPath, [GUARD_BIN, 'deploy', 'init-docker', '--dry-run', '--broker-uid', '10001', '--agent-uid', '10001'], { encoding: 'utf8' });
    assert.notEqual(badDock.status, 0, 'init-docker must reject identical broker/agent UIDs');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
