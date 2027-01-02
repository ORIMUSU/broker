import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isSecretEnvKey } from '../../src/deploy/strict-preflight.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DOCKER_DIR = join(ROOT, 'deploy', 'docker');

function extractServiceBlock(yamlText, serviceName) {
  const lines = yamlText.split(/\r?\n/);
  const startRe = new RegExp('^  ' + serviceName + ':\\s*$');
  const start = lines.findIndex((l) => startRe.test(l));
  assert.ok(start >= 0, 'service block must exist: ' + serviceName);
  const block = [];
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i];
    if (/^[a-zA-Z0-9_-]+:/.test(line) || /^  [a-zA-Z0-9_-]+:/.test(line)) break;
    block.push(line);
  }
  return block.join('\n');
}

test('Dockerfile enforces non-root dedicated UID, openssh-client, selective COPY, and non-secret HEALTHCHECK', () => {
  const df = readFileSync(join(DOCKER_DIR, 'Dockerfile'), 'utf8');
  const di = readFileSync(join(DOCKER_DIR, 'Dockerfile.dockerignore'), 'utf8');
  for (const [, src] of df.matchAll(/^COPY\s+(?:--\S+\s+)*(\S+)/gm)) assert.ok(existsSync(join(ROOT, src)), 'Dockerfile copies an existing path: ' + src);

  assert.match(df, /^USER\s+10001:10001$/m, 'Dockerfile must switch to fixed non-root UID:GID 10001:10001');
  assert.doesNotMatch(df, /^USER\s+(root|0)(:0)?$/m, 'Dockerfile must never end as root');
  assert.match(df, /openssh-client/, 'Dockerfile must install openssh-client for ssh-keygen -Y verify');
  assert.match(df, /useradd\s+-u\s+10001\s+-g\s+10001/, 'Dockerfile must create fixed UID/GID 10001 user');
  assert.doesNotMatch(df, /^COPY\s+(?:--[^\s]+\s+)*\.\s+/m, 'Dockerfile must not use broad COPY . .');
  assert.match(df, /^HEALTHCHECK\s+/m, 'Dockerfile must declare HEALTHCHECK');
  const dfNoComments = df.split(/\r?\n/).filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(dfNoComments, /Authorization:|Bearer\s+|API_KEY|SECRET/i, 'Dockerfile must not bake secrets or tokens');

  for (const pat of ['.env', '*.pem', '*.key', 'allowed_signers', 'secrets/']) {
    assert.ok(di.includes(pat), '.dockerignore must exclude ' + pat);
  }
});

test('docker-compose.strict.yml enforces read_only, cap_drop ALL, no-new-privileges, UID separation, and zero agent secrets', () => {
  const yml = readFileSync(join(DOCKER_DIR, 'docker-compose.strict.yml'), 'utf8');
  const broker = extractServiceBlock(yml, 'broker');
  const agent = extractServiceBlock(yml, 'agent');

  for (const [name, blk] of [['broker', broker], ['agent', agent]]) {
    assert.match(blk, /^\s+read_only:\s*true$/m, name + ' must set read_only: true');
    assert.match(blk, /^\s+cap_drop:\s*\n\s+-\s+ALL$/m, name + ' must drop ALL capabilities');
    assert.match(blk, /no-new-privileges:true/, name + ' must set no-new-privileges:true');
    assert.match(blk, /tmpfs:[\s\S]*noexec,nosuid,nodev/, name + ' must mount restricted tmpfs');
  }

  const brokerUidMatch = broker.match(/^\s+user:\s*"?(\d+):(\d+)"?$/m);
  const agentUidMatch = agent.match(/^\s+user:\s*"?(\d+):(\d+)"?$/m);
  assert.ok(brokerUidMatch, 'broker must declare numeric non-root user');
  assert.ok(agentUidMatch, 'agent must declare numeric non-root user');
  const brokerUid = Number(brokerUidMatch[1]);
  const agentUid = Number(agentUidMatch[1]);
  assert.ok(brokerUid > 0, 'broker UID must be non-root');
  assert.ok(agentUid > 0, 'agent UID must be non-root');
  assert.notEqual(brokerUid, agentUid, 'broker and agent must use distinct UIDs');

  assert.match(broker, /- \.\/secrets:\/run\/credentials:ro/, 'broker mounts its credentials read-only');
  assert.match(broker, /- \.\/executor:\/opt\/orimusu-executor:ro/, 'broker mounts its executor read-only');
  const cmd = (blk) => JSON.parse(blk.match(/^\s+command: (\[.*\])$/m)[1]);
  const df = JSON.parse(readFileSync(join(DOCKER_DIR, 'Dockerfile'), 'utf8').match(/^CMD (\[.*\])$/m)[1]);
  assert.deepEqual(cmd(broker), df);
  const channel = extractServiceBlock(yml, 'channel');
  assert.deepEqual(cmd(channel).slice(0, 3), ['http-relay', '--channel-dir', '/run/orimusu-broker']);
  assert.match(channel, /network_mode: "service:agent"/);
  for (const blk of [broker, agent, channel]) assert.match(blk, /group_add:\n\s+- "10003"/);
  assert.doesNotMatch(channel, /broker_state|credentials|executor/);

  // Agent MUST have zero secrets and zero access to broker_state (strip comments first)
  const agentNoComments = agent.split(/\r?\n/).filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(agentNoComments, /^\s+secrets:/m, 'agent must have zero secrets declarations');
  assert.doesNotMatch(agentNoComments, /broker_state/, 'agent must never mount broker_state');
  assert.doesNotMatch(agentNoComments, /\/run\/credentials|secrets|executor/, 'agent must never mount credentials or the executor');
  assert.doesNotMatch(agentNoComments, /allowed_signers|hmac_key|service_credentials/, 'agent must not reference broker secrets');
});

test('deploy/docker/.env.example contains placeholders only and zero secret env keys', () => {
  const envText = readFileSync(join(DOCKER_DIR, '.env.example'), 'utf8');
  const lines = envText.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  assert.ok(lines.length > 0, '.env.example should contain non-secret example variables');
  for (const line of lines) {
    const eq = line.indexOf('=');
    assert.ok(eq > 0, 'valid KEY=VALUE line: ' + line);
    const key = line.slice(0, eq).trim();
    assert.equal(isSecretEnvKey(key), false, '.env.example must not define secret env key: ' + key);
  }
});
