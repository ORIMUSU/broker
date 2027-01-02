// The strict deployment kits' start commands, run through guard http-serve, guard pin http and guard http-relay.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync, chmodSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sockDir } from '../helpers/sock-dir.mjs';
import { probeStrictSandbox } from '../../src/security/strict-sandbox.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BASE = sockDir('dw-', 40);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const kids = [];
test.after(() => { for (const k of kids) if (k.exitCode === null && k.signalCode === null) k.kill('SIGKILL'); rmSync(BASE, { recursive: true, force: true }); });
const BIN = join(ROOT, 'bin', 'guard.mjs');
const guard = (...a) => { const r = spawnSync(process.execPath, [BIN, ...a], { encoding: 'utf8', env: ENV, timeout: 30000 }); return { rc: r.status, out: r.stdout, err: r.stderr }; };
const ok = (...a) => { const r = guard(...a); assert.equal(r.rc, 0, a.join(' ') + '\n' + r.err + r.out); return r; };
const no = (code, ...a) => { const r = guard(...a); assert.equal(r.rc, 2, r.err + r.out); assert.match(r.err, new RegExp('guard: ' + code)); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const SECRET = 'svc-' + 'q7'.repeat(12);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((r) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const EXEC = "import { createHash } from 'node:crypto';\n" +
  "export async function execute({ args, credentials }) {\n" +
  "  const c = credentials?.service_token;\n" +
  "  if (args.fail) throw new Error('upstream rejected ' + c);\n" +
  "  return { result: { got: c ? createHash('sha256').update(c).digest('hex') : null, leak: c ?? null } };\n}\n" +
  "export async function readback({ credentials }) { return { status: credentials?.service_token ? 'MATCH' : 'UNVERIFIED' }; }\n";
import { createHash } from 'node:crypto';
const DIGEST = createHash('sha256').update(SECRET).digest('hex');

let n = 0;
function layout() {
  const root = join(BASE, 'r' + ++n); mkdirSync(root, { mode: 0o700 });
  const L = { root, state: join(root, 's'), ch: join(root, 'c'), cr: join(root, 'k'), ex: join(root, 'e.mjs'), key: join(root, 'owner') };
  mkdirSync(L.state, { mode: 0o700 }); mkdirSync(L.ch); chmodSync(L.ch, 0o2750); mkdirSync(L.cr, { mode: 0o700 });
  writeFileSync(join(L.cr, 'service_token'), SECRET + '\n', { mode: 0o400 });
  writeFileSync(L.ex, EXEC);
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', L.key]).status, 0);
  return L;
}
const pin = (L, ...x) => ok('pin', 'http', '--dir', L.state, '--owner-key', L.key, '--key', L.key, '--executor', L.ex, '--class', 'svc/send=LOGGED', ...x);
const both = (L) => ['--channel-dir', L.ch, '--credentials-dir', L.cr];
async function start(args, ready, bin = BIN) {
  const k = spawn(process.execPath, [bin, ...args], { env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k);
  const o = { k, log: '' };
  k.stdout.on('data', (d) => { o.log += d; }); k.stderr.on('data', (d) => { o.log += d; });
  const t0 = Date.now();
  while (!existsSync(ready)) { if (k.exitCode !== null || Date.now() - t0 > 15000) throw Error('did not start: ' + o.log); await sleep(25); }
  o.stop = () => new Promise((r) => { k.once('exit', r); k.kill('SIGTERM'); });
  return o;
}
const propose = async (t, args) => { const r = await fetch(t.url + '/v1/actions/propose', { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify({ server: 'svc', tool: 'send', args }) }); return r.text(); };
const files = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? files(join(d, e.name)) : e.isFile() ? [join(d, e.name)] : []);
const rebase = (L, port) => (s) => ({ '/var/lib/orimusu-broker': L.state, '/run/orimusu-broker': L.ch, '/run/credentials': L.cr, '/etc/orimusu-broker/credentials': L.cr, '/opt/orimusu-executor/executor.mjs': L.ex, '41880': String(port) })[s] ?? s;

test('the systemd kit command runs the executor with its credentials over the shared channel', { timeout: 90000 }, async () => {
  const L = layout(); const port = await freePort();
  const unit = readFileSync(join(ROOT, 'deploy/systemd/orimusu-broker.service'), 'utf8');
  const args = unit.match(/^ExecStart=(.*)$/m)[1].split(' ').slice(2).map(rebase(L, port));
  pin(L, ...both(L));
  const tok = join(L.ch, 'http-token.json');
  const s = await start(args, tok);
  const t = json(tok);
  assert.equal(t.port, port);
  assert.equal(statSync(tok).mode & 0o777, 0o640);
  const so = statSync(join(L.ch, 'http.sock'));
  assert.ok(so.isSocket()); assert.equal(so.mode & 0o777, 0o660); assert.equal(so.gid, statSync(L.ch).gid);
  const body = await propose(t, { n: 1 });
  const b = JSON.parse(body);
  assert.equal(b.status, 'executed', body);
  assert.equal(b.result.got, DIGEST);
  assert.equal(b.result.leak, '[REDACTED]');
  assert.equal(b.readback.status, 'MATCH');
  const bad = await propose(t, { n: 2, fail: true });
  assert.ok(!body.includes(SECRET) && !bad.includes(SECRET));
  // a second server cannot take over the live channel
  no('HTTP_CHANNEL_BUSY', 'http-serve', '--dir', L.state, '--executor', L.ex, ...both(L));
  assert.equal(json(tok).token, t.token);
  no('HTTP_RELAY_BIND', 'http-relay', '--channel-dir', L.ch);
  await s.stop();
  assert.deepEqual(readdirSync(L.ch), []);
  assert.ok(!s.log.includes(SECRET) && !s.log.includes(t.token));
  for (const f of files(L.state)) assert.ok(!readFileSync(f, 'utf8').includes(SECRET), f);
  const p = json(join(L.state, 'mcp-gate', 'http-pin.json'));
  assert.deepEqual(p.launch, { channel: { dir: L.ch, gid: statSync(L.ch).gid }, credentials: { dir: L.cr, names: ['service_token'] } });
});

test('the Docker kit files start the server and the relay reaches it from another network namespace', { timeout: 90000, skip: probeStrictSandbox().ok ? false : 'needs bwrap' }, async () => {
  const L = layout(); const port = await freePort();
  const df = readFileSync(join(ROOT, 'deploy/docker/Dockerfile'), 'utf8');
  const app = join(L.root, 'app'); mkdirSync(app);
  for (const [, src, dst] of df.matchAll(/^COPY\s+--\S+\s+(\S+)\s+\/app\/(\S+)$/gm)) cpSync(join(ROOT, src), join(app, dst), { recursive: true });
  const bin = join(app, 'bin', 'guard.mjs');
  const yml = readFileSync(join(ROOT, 'deploy/docker/docker-compose.strict.yml'), 'utf8');
  const cmds = [...yml.matchAll(/^    command: (\[.*\])$/gm)].map((m) => JSON.parse(m[1]).map(rebase(L, port)));
  pin(L, ...both(L));
  const tok = join(L.ch, 'http-token.json');
  const s = await start(cmds[0], tok, bin);
  const agent = join(L.root, 'agent.mjs');
  writeFileSync(agent, '(' + (async () => {
    const { spawn } = await import('node:child_process'); const fs = await import('node:fs');
    const [bin, relay] = JSON.parse(process.argv[2]);
    const k = spawn(process.execPath, [bin, ...relay, '--json'], { stdio: ['ignore', 'pipe', 'inherit'] });
    const info = await new Promise((r, j) => { k.stdout.once('data', (d) => r(JSON.parse(String(d)))); k.once('exit', (c) => j(Error('relay ' + c))); });
    const t = JSON.parse(fs.readFileSync(info.token_file, 'utf8'));
    const res = await fetch(info.url + '/v1/actions/propose', { method: 'POST', headers: { Authorization: 'Bearer ' + t.token, 'Content-Type': 'application/json' }, body: JSON.stringify({ server: 'svc', tool: 'send', args: { n: 3 } }) });
    process.stdout.write(await res.text());
    k.kill('SIGTERM');
  }).toString() + ')();');
  const out = await new Promise((res, rej) => {
    const k = spawn('/usr/bin/bwrap', ['--unshare-user', '--unshare-net', '--die-with-parent', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--', process.execPath, agent, JSON.stringify([bin, cmds[2]])], { env: ENV });
    let o = '', e = ''; k.stdout.on('data', (d) => { o += d; }); k.stderr.on('data', (d) => { e += d; });
    k.on('exit', (c) => c === 0 ? res(o) : rej(Error(e + o)));
  });
  const b = JSON.parse(out);
  assert.equal(b.status, 'executed', out);
  assert.equal(b.result.got, DIGEST);
  await s.stop();
});

test('unsafe channel and credential directories are refused, and the pin covers both', { timeout: 90000 }, async () => {
  const L = layout();
  const serve = (...x) => ['http-serve', '--dir', L.state, '--executor', L.ex, ...x];
  pin(L);
  no('HTTP_LAUNCH_MISMATCH', ...serve(...both(L)));
  no('HTTP_LAUNCH_MISMATCH', ...serve('--channel-dir', L.ch));
  no('HTTP_LAUNCH_MISMATCH', ...serve('--credentials-dir', L.cr));
  assert.deepEqual(readdirSync(L.ch), []);

  // default http-serve: private token file, no channel, no credentials
  const tok = join(L.root, 't');
  let s = await start(serve('--token-file', tok), tok);
  assert.equal(statSync(tok).mode & 0o777, 0o600);
  assert.equal(json(tok).socket, undefined);
  let b = JSON.parse(await propose(json(tok), { n: 4 }));
  assert.equal(b.status, 'executed', JSON.stringify(b));
  assert.equal(b.result.got, null);
  await s.stop();
  assert.equal(json(join(L.state, 'mcp-gate', 'http-pin.json')).launch, undefined);
  // a pin that adds them after the start refuses calls
  s = await start(serve('--token-file', tok), tok);
  pin(L, ...both(L));
  b = JSON.parse(await propose(json(tok), { n: 5 }));
  assert.equal(b.code, 'HTTP_LAUNCH_MISMATCH', JSON.stringify(b));
  await s.stop();
  pin(L);

  for (const mode of [0o755, 0o751, 0o754, 0o770, 0o777, 0o700]) {
    chmodSync(L.ch, mode);
    no('HTTP_CHANNEL_BAD', ...serve('--channel-dir', L.ch));
    no('HTTP_CHANNEL_BAD', 'pin', 'http', '--dir', L.state, '--key', L.key, '--executor', L.ex, '--channel-dir', L.ch);
  }
  chmodSync(L.ch, 0o2750);
  no('HTTP_CHANNEL_BAD', ...serve('--channel-dir', L.state));

  const f = join(L.cr, 'extra');
  const refuse = () => { const r = no('HTTP_CREDENTIALS_BAD', ...serve('--credentials-dir', L.cr)); assert.ok(!(r.err + r.out).includes(SECRET)); rmSync(f, { recursive: true, force: true }); };
  mkdirSync(f, { mode: 0o700 }); refuse();
  symlinkSync(join(L.cr, 'service_token'), f); refuse();
  assert.equal(spawnSync('mkfifo', ['-m', '600', f]).status, 0); refuse();
  writeFileSync(f, SECRET, { mode: 0o644 }); chmodSync(f, 0o644); refuse();
  writeFileSync(f, '', { mode: 0o600 }); refuse();
  chmodSync(L.cr, 0o750); no('HTTP_CREDENTIALS_BAD', ...serve('--credentials-dir', L.cr)); chmodSync(L.cr, 0o700);
  no('HTTP_CREDENTIALS_BAD', 'http-serve', '--dir', L.state, '--credentials-dir', L.cr);

  pin(L, ...both(L));
  no('HTTP_LAUNCH_MISMATCH', ...serve('--channel-dir', L.ch));
  no('HTTP_LAUNCH_MISMATCH', ...serve('--credentials-dir', L.cr));
  // another channel or credentials directory, even with the same credential names
  const ch2 = join(L.root, 'd'), cr2 = join(L.root, 'm');
  mkdirSync(ch2); chmodSync(ch2, 0o2750); mkdirSync(cr2, { mode: 0o700 });
  writeFileSync(join(cr2, 'service_token'), SECRET + '\n', { mode: 0o400 });
  no('HTTP_LAUNCH_MISMATCH', ...serve('--channel-dir', ch2, '--credentials-dir', L.cr));
  no('HTTP_LAUNCH_MISMATCH', ...serve('--channel-dir', L.ch, '--credentials-dir', cr2));
  assert.deepEqual(readdirSync(ch2), []);
  writeFileSync(f, 'another-secret-value', { mode: 0o600 });
  no('HTTP_LAUNCH_MISMATCH', ...serve(...both(L)));
  rmSync(f);
  // dropping the pinned channel and credentials is refused at start
  no('HTTP_LAUNCH_MISMATCH', ...serve('--token-file', tok));
  // rotating a value keeps the pin
  chmodSync(join(L.cr, 'service_token'), 0o600); writeFileSync(join(L.cr, 'service_token'), SECRET + 'x');
  s = await start(serve(...both(L)), join(L.ch, 'http-token.json'));
  b = JSON.parse(await propose(json(join(L.ch, 'http-token.json')), { n: 6 }));
  assert.equal(b.status, 'executed', JSON.stringify(b));
  await s.stop();
});

test('rendered kits are the shipped files with the given values', () => {
  const d = join(BASE, 'out');
  const r = JSON.parse(ok('deploy', 'init-systemd', '--render', join(d, 's'), '--json').out);
  assert.equal(r.reference_only, true);
  for (const f of readdirSync(join(ROOT, 'deploy/systemd'))) assert.equal(readFileSync(join(d, 's', f), 'utf8'), readFileSync(join(ROOT, 'deploy/systemd', f), 'utf8'));
  ok('deploy', 'init-systemd', '--render', join(d, 's2'), '--broker-user', 'bk', '--state-dir', '/var/lib/bk', '--runtime-dir', '/run/bk', '--cred-dir', '/etc/bk', '--executor', '/srv/e.mjs', '--port', '5000');
  const u = readFileSync(join(d, 's2', 'orimusu-broker.service'), 'utf8');
  assert.match(u, /^User=bk$/m); assert.match(u, /^StateDirectory=bk$/m);
  assert.match(u, /--dir \/var\/lib\/bk --host 127\.0\.0\.1 --port 5000 --profile strict --channel-dir \/run\/bk --executor \/srv\/e\.mjs --credentials-dir \/etc\/bk$/m);
  assert.match(readFileSync(join(d, 's2', 'orimusu-broker-remote-approve.service'), 'utf8'), /^RuntimeDirectory=bk-remote$/m);
  assert.match(readFileSync(join(d, 's2', 'orimusu-broker.tmpfiles.conf'), 'utf8'), /^d \/run\/bk 2750 bk orimusu-clients -$/m);
  ok('deploy', 'init-docker', '--render', join(d, 'd'), '--broker-uid', '20001', '--agent-uid', '20002', '--client-gid', '20003', '--port', '6000');
  const y = readFileSync(join(d, 'd', 'docker-compose.strict.yml'), 'utf8'), df = readFileSync(join(d, 'd', 'Dockerfile'), 'utf8');
  assert.doesNotMatch(y + df, /1000[123]|41880/);
  assert.match(df, /^USER 20001:20001$/m); assert.match(y, /user: "20002:20002"/);
  assert.ok(y.includes('dockerfile: ' + join(d, 'd', 'Dockerfile')));
  no('STRICT_BAD_PARAM', 'deploy', 'init-docker', '--client-gid', '10001');
});

test('the preflight sample fits the layout the kits create', () => {
  const L = layout(); pin(L, ...both(L)); chmodSync(L.ex, 0o644);
  const s = json(join(ROOT, 'strict-check.json'));
  const map = (p) => p.replace(s.stateDir, L.state).replace(s.credentialsDir, L.cr).replace(s.executorPath, L.ex).replace(s.channelDir, L.ch);
  const cfg = { ...s, stateDir: L.state, credentialsDir: L.cr, secretFiles: s.secretFiles.map(map), allowedSignersPath: map(s.allowedSignersPath), executorPath: L.ex, channelDir: L.ch };
  const run = (c = cfg) => { const f = join(L.root, 'chk.json'); writeFileSync(f, JSON.stringify(c)); return JSON.parse(guard('deploy', 'check-strict', '--config', f, '--json').out); };
  assert.equal(statSync(cfg.allowedSignersPath).mode & 0o777, 0o644);
  assert.deepEqual(run().findings, []);
  const codes = (c) => run(c).findings.map((x) => x.code);
  chmodSync(cfg.allowedSignersPath, 0o664); assert.deepEqual(codes(), ['STRICT_SECRET_PERMS_TOO_OPEN']); chmodSync(cfg.allowedSignersPath, 0o644);
  const other = join(L.root, 'other'); writeFileSync(other, readFileSync(cfg.allowedSignersPath)); chmodSync(other, 0o644);
  assert.deepEqual(codes({ ...cfg, allowedSignersPath: other }), ['STRICT_SECRET_PERMS_TOO_OPEN']);
  chmodSync(dirname(cfg.allowedSignersPath), 0o750); assert.deepEqual(codes(), ['STRICT_DIR_PERMS_TOO_OPEN']); chmodSync(dirname(cfg.allowedSignersPath), 0o700);
  assert.deepEqual(codes({ ...cfg, executorPath: join(L.root, 'none') }), ['STRICT_EXECUTOR_MISSING']);
  chmodSync(L.ex, 0o666); assert.deepEqual(codes(), ['STRICT_EXECUTOR_WRITABLE']); chmodSync(L.ex, 0o644);
  chmodSync(L.ch, 0o755); assert.deepEqual(codes(), ['STRICT_CHANNEL_BAD']);
});
