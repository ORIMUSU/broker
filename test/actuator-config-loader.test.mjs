// actuator-config/<kind>.json is read through the one common safe loader by every actuator, guard try and guard doctor.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from './helpers/sock-dir.mjs';
import { brokerAsk } from '../src/cli/guard-approve-cli.mjs';
import { loadFixture, delegationSet } from './conformance/harness.mjs';
import { REGISTRY } from '../src/actuators/index.mjs';
import { actuatorConfig } from '../src/actuators/config.mjs';
import { delegationSha } from '../src/delegation.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('acl-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const stops = [];
const up = [];
const guard = (...args) => { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; };
test.after(async () => {
  for (const ws of up) guard('down', '--dir', ws);
  for (const s of stops) await s();
  rmSync(BASE, { recursive: true, force: true });
});
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
const cfgOf = (ws, kind) => join(ws, 'broker', 'actuator-config', kind + '.json');

test('guard up: no actuator falls back to an actuator config the common loader refuses', { timeout: 120000 }, async () => {
  const ws = join(BASE, 'ws');
  ok('init', '--dir', ws);
  const fxDir = join(BASE, 'fx'); mkdirSync(fxDir, { mode: 0o700 });
  const bcPath = join(ws, 'broker', 'guard-broker.json');
  const bc = json(bcPath);
  const delsPath = join(ws, 'broker', 'delegations.json');
  const dels = json(delsPath);
  const cases = [];
  for (const [kind] of REGISTRY) {
    if (kind === 'discord.post') continue;
    const fx = await loadFixture(kind);
    const d = join(fxDir, kind); mkdirSync(d, { mode: 0o700 });
    const cp = await fx.counterparty(d, Array(10).fill('ok')); stops.push(() => cp.stop());
    put(cfgOf(ws, kind), cp.ctxFor().config);
    const del = { ...delegationSet(kind, fx, new Date(Date.now() + 3600000).toISOString()).valid, agent: 'agent:local' };
    bc.actuators[kind] = {};
    dels.push(del);
    cases.push({ kind, fx, del });
  }
  put(bcPath, bc); put(delsPath, dels);
  ok('up', '--dir', ws); up.push(ws);
  const sock = join(ws, 'run', 'broker.sock');
  for (const { kind, fx, del } of cases) {
    const f = cfgOf(ws, kind);
    const q = () => ({ request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: kind, delegation_sha: delegationSha(del), args: fx.args('config check') });
    const prepare = () => brokerAsk(sock, { op: 'actuate_prepare', ...q() }, 20000);
    const good = await prepare();
    assert.equal(good.verdict, 'PREPARED', kind + ' with a 0600 config: ' + JSON.stringify(good));

    chmodSync(f, 0o666);
    const wide = await prepare();
    assert.notEqual(wide.verdict, 'PREPARED', kind + ' used a group/other-writable config: ' + JSON.stringify(wide));
    const run = await brokerAsk(sock, { op: 'actuate', ...q() }, 20000);
    assert.equal(run.target_id ?? null, null, kind + ' resolved a target from a writable config: ' + JSON.stringify(run));
    chmodSync(f, 0o600);

    const moved = f + '.real';
    renameSync(f, moved); symlinkSync(moved, f);
    const link = await prepare();
    assert.notEqual(link.verdict, 'PREPARED', kind + ' followed a symlinked config: ' + JSON.stringify(link));
    rmSync(f); renameSync(moved, f);

    const again = await prepare();
    assert.equal(again.verdict, 'PREPARED', kind + ' after restoring: ' + JSON.stringify(again));
  }
  ok('down', '--dir', ws);
});

test('guard try refuses an unsafe actuator config', { timeout: 60000 }, () => {
  const ws = join(BASE, 'try');
  ok('init', '--dir', ws);
  const f = cfgOf(ws, 'git.push_commits');
  chmodSync(f, 0o666);
  const r = guard('try', '--dir', ws);
  assert.notEqual(r.rc, 0, r.out);
  assert.match(r.err + r.out, /GUARD_ACTUATOR_CONFIG_BAD/);
  chmodSync(f, 0o600);
  ok('try', '--dir', ws, '--yes');
});

test('the common loader refuses a FIFO without blocking, and actuator modules never open the files themselves', () => {
  const d = join(BASE, 'fifo'); mkdirSync(join(d, 'actuator-config'), { recursive: true, mode: 0o700 });
  assert.equal(spawnSync('mkfifo', ['-m', '600', join(d, 'actuator-config', 'toy.note.json')]).status, 0);
  assert.equal(actuatorConfig('toy.note', null, d), null);
  const A = join(ROOT, 'src', 'actuators');
  for (const n of readdirSync(A).filter((x) => x.endsWith('.mjs') && x !== 'config.mjs')) {
    assert.doesNotMatch(readFileSync(join(A, n), 'utf8'), /['"`]actuator-config['"`/]/, n + ' builds an actuator-config path');
  }
});
