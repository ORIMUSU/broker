import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { isSecretEnvKey } from '../../src/deploy/strict-preflight.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SYSTEMD_DIR = join(ROOT, 'deploy', 'systemd');

function parseSystemdUnit(text, name) {
  const sections = Object.create(null);
  let cur = null;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith(';')) continue;
    const sec = /^\[([A-Za-z][A-Za-z0-9-]+)\]$/.exec(raw);
    if (sec) {
      cur = sec[1];
      if (!sections[cur]) sections[cur] = [];
      continue;
    }
    assert.ok(cur, `${name}:${i + 1} directive outside section: ${raw}`);
    const eq = raw.indexOf('=');
    assert.ok(eq > 0, `${name}:${i + 1} invalid directive syntax: ${raw}`);
    const key = raw.slice(0, eq).trim();
    const val = raw.slice(eq + 1).trim();
    assert.match(key, /^[A-Za-z][A-Za-z0-9_-]*$/, `${name}:${i + 1} invalid key: ${key}`);
    sections[cur].push([key, val]);
  }
  return sections;
}

function getValues(entries, key) {
  return entries.filter(([k]) => k === key).map(([, v]) => v);
}

for (const unitName of ['orimusu-broker.service', 'orimusu-broker-remote-approve.service']) {
  test(`systemd unit ${unitName} passes strict directive parser and hardening invariants`, () => {
    const text = readFileSync(join(SYSTEMD_DIR, unitName), 'utf8');
    const sections = parseSystemdUnit(text, unitName);

    assert.ok(sections.Unit && sections.Unit.length > 0, 'must have [Unit]');
    assert.ok(sections.Service && sections.Service.length > 0, 'must have [Service]');
    assert.ok(sections.Install && sections.Install.length > 0, 'must have [Install]');

    const svc = sections.Service;
    const requiredExact = [
      ['User', 'orimusu-broker'],
      ['Group', 'orimusu-broker'],
      ['UMask', '0077'],
      ['NoNewPrivileges', 'yes'],
      ['CapabilityBoundingSet', ''],
      ['AmbientCapabilities', ''],
      ['ProtectSystem', 'strict'],
      ['ProtectHome', 'yes'],
      ['PrivateTmp', 'yes'],
      ['PrivateDevices', 'yes'],
      ['ProtectKernelTunables', 'yes'],
      ['ProtectKernelModules', 'yes'],
      ['ProtectControlGroups', 'yes'],
      ['LockPersonality', 'yes'],
      ['RestrictNamespaces', 'yes'],
      ['RestrictRealtime', 'yes'],
      ['RestrictSUIDSGID', 'yes'],
      ['MemoryDenyWriteExecute', 'no'],
    ];

    for (const [k, expected] of requiredExact) {
      const vals = getValues(svc, k);
      assert.ok(vals.includes(expected), `${unitName}: expected ${k}=${expected}, got ${JSON.stringify(vals)}`);
    }

    const af = getValues(svc, 'RestrictAddressFamilies');
    assert.ok(af.length === 1 && af[0].includes('AF_UNIX') && af[0].includes('AF_INET'), 'minimal RestrictAddressFamilies required');

    const creds = getValues(svc, 'LoadCredential');
    if (unitName.includes('remote')) assert.ok(creds.length >= 3, unitName + ': must manage credentials via LoadCredential=');
    else {
      assert.deepEqual(getValues(svc, 'ReadOnlyPaths'), ['/etc/orimusu-broker/credentials']);
      assert.match(getValues(svc, 'ExecStart')[0], /--channel-dir \/run\/orimusu-broker --executor \S+ --credentials-dir \/etc\/orimusu-broker\/credentials$/);
    }

    const envs = getValues(svc, 'Environment');
    for (const envLine of envs) {
      const eq = envLine.indexOf('=');
      if (eq > 0) {
        const k = envLine.slice(0, eq).trim();
        assert.equal(isSecretEnvKey(k), false, `${unitName}: Environment= must not carry secret ${k}`);
      }
    }
  });
}

test('sysusers.conf and tmpfiles.conf define non-login orimusu-broker user and 0700 state/credentials dirs', () => {
  const sysusers = readFileSync(join(SYSTEMD_DIR, 'orimusu-broker.sysusers.conf'), 'utf8');
  const tmpfiles = readFileSync(join(SYSTEMD_DIR, 'orimusu-broker.tmpfiles.conf'), 'utf8');

  assert.match(sysusers, /^g\s+orimusu-broker\s+-$/m);
  assert.match(sysusers, /^u\s+orimusu-broker\s+-\s+"[^"]+"\s+\/var\/lib\/orimusu-broker\s+\/usr\/sbin\/nologin$/m);

  assert.match(tmpfiles, /^d\s+\/var\/lib\/orimusu-broker\s+0700\s+orimusu-broker\s+orimusu-broker\s+-$/m);
  assert.match(tmpfiles, /^d\s+\/etc\/orimusu-broker\/credentials\s+0700\s+orimusu-broker\s+orimusu-broker\s+-$/m);
});

test('systemd-analyze verify check (runs if available; records unprivileged /run/systemd restriction honestly)', () => {
  const bin = '/usr/bin/systemd-analyze';
  if (!existsSync(bin)) {
    return;
  }
  const r = spawnSync(
    bin,
    ['verify', '--man=no', '--generators=no', join(SYSTEMD_DIR, 'orimusu-broker.service'), join(SYSTEMD_DIR, 'orimusu-broker-remote-approve.service')],
    { encoding: 'utf8' },
  );
  const out = (r.stdout || '') + (r.stderr || '');
  if (r.status !== 0 && /Failed to create directory '\/run\/systemd\/'/.test(out)) {
    // Expected in unprivileged non-systemd container sandboxes without root
    assert.match(out, /Permission denied/);
    return;
  }
  assert.doesNotMatch(out, /Unknown key name|Failed to parse|Syntax error/i, 'systemd-analyze must report zero syntax errors: ' + out);
});
