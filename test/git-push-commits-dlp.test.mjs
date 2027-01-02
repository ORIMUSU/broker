// DLP reads what a git.push_commits bundle introduces, through guard up and the Broker socket.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sockDir } from './helpers/sock-dir.mjs';
import { brokerAsk } from '../src/cli/guard-approve-cli.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('gd-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const G = { PATH: '/usr/bin:/bin', HOME: BASE, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com' };
const ws = join(BASE, 'ws');
test.after(() => { guard('down', '--dir', ws); rmSync(BASE, { recursive: true, force: true }); });
function guard(...args) { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; }
const ok = (...a) => { const r = guard(...a); assert.equal(r.rc, 0, a.join(' ') + '\n' + r.err + r.out); return r; };
const git = (...a) => { const r = spawnSync('/usr/bin/git', a, { encoding: 'utf8', env: G, maxBuffer: 64 << 20 }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
const hex = () => randomBytes(4).toString('hex');

test('secrets inside a git.push_commits bundle are refused before anything is pushed', { timeout: 180000 }, async () => {
  ok('init', '--dir', ws);
  const w = JSON.parse(readFileSync(join(ws, 'guard.json'), 'utf8'));
  const bare = w.sandbox;
  const tip = (ref) => git('--git-dir=' + bare, 'rev-parse', ref);
  // a secret that the remote already holds
  const seed = join(BASE, 'seed'); git('clone', '-q', bare, seed);
  writeFileSync(join(seed, 'old.txt'), 'token ' + SECRET + '\nline\n');
  writeFileSync(join(seed, 'old.bin'), Buffer.from([0, 1, 2, 3]));
  writeFileSync(join(seed, 'held.bin'), Buffer.concat([Buffer.from([0, 10]), Buffer.from(SECRET + '\n'), Buffer.from('tail\n')]));
  git('-C', seed, 'add', '.'); git('-C', seed, 'commit', '-q', '-m', 'seed');
  git('-C', seed, 'push', '-q', 'origin', 'HEAD:refs/heads/main');

  ok('up', '--dir', ws);
  const grant = JSON.parse(ok('grant', 'issue', '--dir', ws, '--op', 'git.push_commits', '--target', 'git-commits:refs/heads/feature/*', '--uses', '50', '--ttl', '1h', '--json').out).grant_id;
  const sock = join(ws, 'run', 'broker.sock');
  const bundle = (edit) => {
    const t = hex(), ref = 'refs/heads/feature/' + t, c = join(BASE, 'c' + t), b = join(BASE, 'b' + t);
    const from = tip('refs/heads/main');
    git('--git-dir=' + bare, 'update-ref', ref, from);
    git('clone', '-q', bare, c);
    const commit = (msg = 'change') => { git('-C', c, 'add', '-A'); git('-C', c, 'commit', '-q', '--allow-empty', '-m', msg); };
    edit({ c, put: (p, v) => writeFileSync(join(c, p), v), commit, git: (...a) => git('-C', c, ...a) });
    const head = git('-C', c, 'rev-parse', 'HEAD');
    git('-C', c, 'update-ref', 'refs/heads/bdl', head);
    git('-C', c, 'bundle', 'create', '-q', b, 'refs/heads/bdl', '^' + from);
    const data = readFileSync(b).toString('base64');
    rmSync(c, { recursive: true, force: true }); rmSync(b);
    return { ref, new_sha: head, bundle: data };
  };
  const req = (args) => ({ request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: 'git.push_commits', delegation_sha: w.delegation_sha, args });
  const run = (args) => brokerAsk(sock, { op: 'actuate', ...req(args), grant_id: grant }, 60000);
  const prepare = (args) => brokerAsk(sock, { op: 'actuate_prepare', ...req(args) }, 60000);
  const clear = () => ok('ifc', 'clear', '--dir', ws);

  const cases = {
    'new file': (x) => { x.put('new.txt', 'key=' + SECRET + '\n'); x.commit(); },
    'added line': (x) => { x.put('old.txt', 'token ' + SECRET + '\nline\n' + 'ghp_' + 'Z'.repeat(10) + 'abcdefghij1234\n'); x.commit(); },
    'commit message': (x) => { x.commit('rotate ' + SECRET); },
    'new path': (x) => { x.put(SECRET + '.txt', 'plain\n'); x.commit(); },
    'intermediate commit': (x) => { x.put('tmp.txt', SECRET + '\n'); x.commit(); rmSync(join(x.c, 'tmp.txt')); x.commit(); },
    'new binary': (x) => { x.put('b.bin', Buffer.concat([Buffer.from([0, 255, 0]), Buffer.from(' ' + SECRET + ' '), Buffer.from([0])])); x.commit(); },
    'changed binary': (x) => { x.put('old.bin', Buffer.concat([Buffer.from([0, 1]), Buffer.from(' ' + SECRET + ' '), Buffer.from([0])])); x.commit(); },
    'binary read whole': (x) => { x.put('held.bin', Buffer.concat([Buffer.from([0, 10]), Buffer.from(SECRET + '\n'), Buffer.from('other\n')])); x.commit(); },
    'author': (x) => { x.git('commit', '-q', '--allow-empty', '--author=' + SECRET + ' <t@example.com>', '-m', 'change'); },
    'merge': (x) => { x.git('checkout', '-q', '-b', 'side'); x.put('side.txt', 's\n'); x.commit(); x.git('checkout', '-q', '-'); x.put('main.txt', 'm\n'); x.commit(); x.git('merge', '-q', '--no-ff', '--no-commit', 'side'); x.put('main.txt', 'm\n' + SECRET + '\n'); x.commit('merge'); },
    'across pieces': (x) => { x.put('big.txt', 'a'.repeat((1 << 20) - 10) + ' ' + SECRET + ' ' + 'b'.repeat(1 << 20)); x.commit(); },
    'long added line': (x) => { x.put('old.txt', 'token ' + SECRET + '\nline\n' + 'c'.repeat(3 << 20) + ' ' + SECRET + '\n'); x.commit(); },
  };
  for (const [name, edit] of Object.entries(cases)) {
    const args = bundle(edit), before = tip(args.ref);
    const r = await run(args);
    assert.equal(r.reason, 'DLP_SECRET_BLOCKED', name + ' ' + JSON.stringify(r));
    assert.ok(!JSON.stringify(r).includes(SECRET));
    assert.equal(tip(args.ref), before, name);
    clear();
  }
  const p = await prepare(bundle(cases['new file']));
  assert.equal(p.reason, 'DLP_SECRET_BLOCKED', JSON.stringify(p));
  const audit = readFileSync(join(ws, 'broker', 'dlp-audit.jsonl'), 'utf8');
  assert.ok(!audit.includes(SECRET));
  assert.equal((await run(bundle((x) => { x.put('ok.txt', 'ok\n'); x.commit(); }))).reason, 'IFC_TAINT_EGRESS_BLOCKED');
  clear();

  // a secret already on the remote does not block a later change to the same file
  const later = bundle((x) => { x.put('old.txt', 'token ' + SECRET + '\nline\nmore\n'); x.commit(); });
  const r1 = await run(later); assert.equal(r1.outcome, 'DELIVERED', JSON.stringify(r1));
  // more than 12 MiB of ordinary content is read in pieces
  const large = bundle((x) => { x.put('large.txt', 'an ordinary line of text\n'.repeat(800000)); x.commit(); });
  const r2 = await run(large); assert.equal(r2.outcome, 'DELIVERED', JSON.stringify(r2));
  assert.equal(tip(large.ref), large.new_sha);
  assert.ok(existsSync(join(ws, 'broker', 'actuator-journal.jsonl')));
  ok('down', '--dir', ws);
});
