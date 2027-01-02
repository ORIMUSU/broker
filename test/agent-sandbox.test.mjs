// guard agent-sandbox: the opt-in bwrap sandbox of a strict workspace, through the normal CLI entries.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sockDir } from './helpers/sock-dir.mjs';
import { buildStrictBwrapArgs, probeStrictSandbox } from '../src/security/strict-sandbox.mjs';
import { readAgentSandboxMarker } from '../src/cli/guard-agent-sandbox-cli.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('as-', 32);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const probe = probeStrictSandbox();
const uid = (n) => { const r = spawnSync('/usr/bin/id', ['-u', '--', n], { encoding: 'utf8' }); return r.status === 0 ? Number(r.stdout.trim()) : null; };
const BU = ['nobody', 'daemon', 'bin'].find((n) => { const u = uid(n); return u !== null && u !== 0 && u !== process.getuid(); });
const skip = process.platform !== 'linux' || !probe.ok || !BU || process.getuid() === 0 ? 'needs a working /usr/bin/bwrap as an unprivileged Linux user' : false;
const up = [];
test.after(() => { for (const ws of up) guard('down', '--dir', ws); rmSync(BASE, { recursive: true, force: true }); });

function guard(...args) { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; }
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const no = (code, ...args) => { const r = guard(...args); assert.equal(r.rc, 2, r.err + r.out); assert.match(r.err, new RegExp('guard: ' + code), r.err); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const row = (o, n) => o.checks.find((c) => c.name === n);
const doctor = (ws, ...x) => JSON.parse(guard('doctor', '--dir', ws, '--json', ...x).out);
const script = (f, fn) => writeFileSync(f, '(' + fn.toString() + ')().catch((e) => { console.error(e); process.exit(8); });\n');

async function inside() {
  const fs = await import('node:fs'); const { connect } = await import('node:net');
  const cfg = JSON.parse(process.argv[2]); const NL = '\n';
  const broker = await new Promise((res) => { let b = ''; const s = connect(process.env.GUARD_BROKER_SOCKET);
    s.on('connect', () => s.write(JSON.stringify({ id: 1, op: 'actuate', request_id: '0'.repeat(32), agent: 'agent:local', op_kind: 'git.push_commits', delegation_sha: cfg.del, args: { ref: 'refs/heads/main' } }) + NL));
    s.on('data', (d) => { b += d; if (b.includes(NL)) { res(JSON.parse(b.slice(0, b.indexOf(NL)))); s.destroy(); } });
    s.on('error', (e) => res({ unreachable: e.code })); s.on('close', () => res({ unreachable: 'closed' })); });
  const net = await new Promise((res) => { const s = connect(cfg.port, '127.0.0.1'); s.on('connect', () => { s.destroy(); res(true); }); s.on('error', () => res(false)); });
  fs.writeFileSync('out.json', JSON.stringify({ broker, run: fs.readdirSync('/run/broker'), key: fs.existsSync(cfg.key), state: fs.existsSync(cfg.state), net,
    secret: process.env.HOST_SECRET ?? null, passed: process.env.PASSED ?? null, ro: fs.existsSync(cfg.ro) }));
  process.exitCode = 5;
}
test('sandbox mounts cannot overlap protected paths', () => {
  const d = join(BASE, 'm'); mkdirSync(join(d, '..x'), { recursive: true });
  assert.equal(buildStrictBwrapArgs({ agentWorkDir: d, brokerStateDir: join(d, '..x'), command: '/bin/true' }).code, 'STRICT_SANDBOX_OVERLAP_DENIED');
  assert.equal(buildStrictBwrapArgs({ agentWorkDir: d, protectedPaths: ['/usr/share'], command: '/bin/true' }).code, 'STRICT_SANDBOX_OVERLAP_DENIED');
  if (process.platform === 'linux') {
    assert.equal(buildStrictBwrapArgs({ agentWorkDir: d, protectedPaths: [join(BASE, 'none')], command: '/bin/true' }).ok, true);
  }
});

test('agent-sandbox is an opt-in of the strict setup', { skip, timeout: 90000 }, () => {
  no('GUARD_USAGE', 'init', '--dir', join(BASE, 'l0'), '--agent-sandbox');
  assert.equal(existsSync(join(BASE, 'l0')), false);
  const light = join(BASE, 'l1'); ok('init', '--dir', light);
  no('GUARD_SANDBOX_STRICT_ONLY', 'agent-sandbox', 'enable', '--dir', light);
  no('GUARD_SANDBOX_OFF', 'agent-sandbox', 'run', '--dir', light, '--work', BASE, '--', '/bin/true');

  const ws = join(BASE, 's0'); ok('init', '--dir', ws, '--profile', 'strict', '--broker-user', BU);
  assert.equal(json(join(ws, 'guard.json')).agent_sandbox, undefined);
  let o = doctor(ws);
  assert.equal(o.isolation.sandbox_used, false);
  assert.match(row(o, 'isolation: bwrap').msg, /optional --agent-sandbox/);
  assert.equal(row(o, 'agent sandbox').st, 'INFO');
  assert.equal(row(doctor(ws, '--profile', 'strict'), 'agent sandbox').st, 'INFO');

  ok('agent-sandbox', 'enable', '--dir', ws);
  assert.equal(json(join(ws, 'guard.json')).agent_sandbox, true);
  o = doctor(ws);
  assert.equal(o.isolation.sandbox_used, true);
  assert.match(row(o, 'isolation: bwrap').msg, /used by guard agent-sandbox/);
  assert.equal(row(o, 'agent sandbox').st, 'PASS');
  assert.equal(row(doctor(ws, '--profile', 'strict'), 'agent sandbox').st, 'PASS');
  no('GUARD_SANDBOX_NO_BROKER', 'agent-sandbox', 'run', '--dir', ws, '--work', BASE, '--', '/bin/true');

  const m = join(ws, 'agent-sandbox.json');
  // The owner and the Broker user differ after the strict layout; a Broker-owned marker is refused.
  const fake = (p) => ({ isFile: () => p === m, isSymbolicLink: () => false, mode: 0o444, uid: uid(BU) });
  assert.match(readAgentSandboxMarker(ws, fake).error, /Broker user/);
  chmodSync(m, 0o666);
  assert.equal(row(doctor(ws), 'agent sandbox').st, 'FAIL');
  no('GUARD_SANDBOX_MARKER_BAD', 'agent-sandbox', 'run', '--dir', ws, '--work', BASE, '--', '/bin/true');
  rmSync(m);
  assert.match(row(doctor(ws), 'agent sandbox').msg, /disagree/);
  ok('agent-sandbox', 'disable', '--dir', ws);
  assert.equal(json(join(ws, 'guard.json')).agent_sandbox, undefined);
  assert.equal(doctor(ws).isolation.sandbox_used, false);
});

test('guard agent-sandbox run confines the agent and reaches the real Broker and MCP gate', { skip, timeout: 120000 }, async () => {
  const root = join(BASE, 'r'); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws'), work = join(root, 'w');
  mkdirSync(work, { mode: 0o700 });
  const i = ok('init', '--dir', ws, '--profile', 'strict', '--broker-user', BU, '--agent-sandbox');
  assert.match(i.out, /Agent sandbox \(opt-in\)/);
  assert.match(i.out, /agent-sandbox run --dir /);
  const w = json(join(ws, 'guard.json'));
  assert.equal(w.agent_sandbox, true);
  ok('up', '--dir', ws); up.push(ws);

  const srv = createServer((c) => c.end('hi'));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  script(join(work, 'probe.mjs'), inside);
  const extra = join(root, 'x'); mkdirSync(extra);
  const arg = JSON.stringify({ del: w.delegation_sha, port: srv.address().port, key: w.owner_key, state: join(ws, 'broker'), ro: extra });
  const launch = (flags, env = {}) => new Promise((res) => {
    const k = spawn(process.execPath, [BIN, 'agent-sandbox', 'run', '--dir', ws, '--work', work, ...flags, '--', process.execPath, '/work/probe.mjs', arg], { env: { ...ENV, HOST_SECRET: 's', ...env } });
    let err = ''; k.stderr.on('data', (d) => { err += d; }); k.on('exit', (rc) => res({ rc, err }));
  });
  try {
    let r = await launch([]);
    assert.equal(r.rc, 5, r.err);
    let o = json(join(work, 'out.json'));
    assert.equal(o.broker.unreachable, undefined, JSON.stringify(o.broker));
    assert.equal(o.broker.id, 1, JSON.stringify(o.broker));
    assert.deepEqual(o.run, ['broker.sock']);
    assert.equal(o.key, false); assert.equal(o.state, false);
    assert.equal(o.net, false, 'no network by default');
    assert.equal(o.secret, null); assert.equal(o.ro, false);
    r = await launch(['--network', '--ro', extra, '--env', 'PASSED'], { PASSED: 'p' });
    assert.equal(r.rc, 5, r.err);
    assert.match(r.err, /--network/);
    o = json(join(work, 'out.json'));
    assert.equal(o.net, true); assert.equal(o.ro, true); assert.equal(o.passed, 'p'); assert.equal(o.secret, null);
  } finally { srv.close(); }

  const run = (...x) => ['agent-sandbox', 'run', '--dir', ws, ...x, '--', '/bin/true'];
  no('STRICT_SANDBOX_OVERLAP_DENIED', ...run('--work', root));
  no('STRICT_SANDBOX_OVERLAP_DENIED', ...run('--work', work, '--ro', ws));
  symlinkSync(join(ws, 'owner'), join(root, 'ln'));
  no('STRICT_SANDBOX_OVERLAP_DENIED', ...run('--work', work, '--ro', join(root, 'ln')));
  no('GUARD_SANDBOX_RO_MISSING', ...run('--work', work, '--ro', join(root, 'gone')));
  no('GUARD_USAGE', ...run('--work', work, '--env', 'GUARD_BROKER_SOCKET'));
  assert.match(no('GUARD_SANDBOX_MCP_UNSUPPORTED', ...run('--work', work, '--mcp-server', 'payments')).err, /KILL_SWITCH_STATE_CORRUPT/);
  // an argument meant for the agent is not taken as guard's help
  assert.equal(guard('agent-sandbox', 'run', '--dir', ws, '--work', work, '--', '/bin/sh', '-c', 'exit 3', '--help').rc, 3);
});
