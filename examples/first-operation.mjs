// A first operation through ORIMUSU Broker, offline and without credentials.
//   node examples/first-operation.mjs
// It creates a throwaway workspace with guard init, adds file.delete, starts the Broker with guard up and sends requests
// over the Broker socket: one without a grant, one covered by a grant, and one after that grant is used up.
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const GUARD = join(ROOT, 'bin', 'guard.mjs');

// a private directory short enough for the Broker socket path
function scratch() {
  for (const b of [process.env.TMPDIR, join(ROOT, '.tmp-run'), join(homedir(), '.orimusu-example')]) {
    if (!b || !isAbsolute(b)) continue;
    const base = existsSync(b) ? realpathSync(b) : resolve(b);
    if (/^\/(private\/)?(tmp|var\/tmp|dev\/shm)(\/|$)/.test(base)) continue;
    if (Buffer.byteLength(join(base, 'fXXXXXX', 'w', 'run', 'approve.sock')) > 100) continue;
    const had = existsSync(base);
    let dir;
    try { mkdirSync(base, { recursive: true, mode: 0o700 }); dir = realpathSync(mkdtempSync(join(base, 'f'))); } catch { continue; }
    chmodSync(dir, 0o700);
    return { dir, remove: () => { rmSync(dir, { recursive: true, force: true }); if (!had && !readdirSync(base).length) rmSync(base, { recursive: true, force: true }); } };
  }
  throw Error('no directory short enough for the Broker socket; set TMPDIR to a short absolute path');
}

const s = scratch();
const env = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: s.dir, TMPDIR: s.dir, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const run = (...args) => spawnSync(process.execPath, [GUARD, ...args], { encoding: 'utf8', env, timeout: 60000 });
const guard = (...args) => { const r = run(...args); if (r.status !== 0) throw Error('guard ' + args[0] + ' failed: ' + (r.stderr || r.stdout).trim()); return r.stdout; };

const ws = join(s.dir, 'w');
function ask(msg) {
  return new Promise((ok, no) => {
    const c = connect(join(ws, 'run', 'broker.sock')); let buf = '';
    c.setEncoding('utf8'); c.on('error', no);
    c.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { c.destroy(); ok(JSON.parse(buf.slice(0, i))); } });
    c.write(JSON.stringify({ id: 1, ...msg }) + '\n');
  });
}

let started = false;
try {
  guard('init', '--dir', ws);
  const { delegation_sha } = JSON.parse(guard('add', 'file.delete', '--dir', ws, '--json'));

  // the folder file.delete may touch, with two practice files
  const files = join(s.dir, 'files');
  mkdirSync(join(files, 'notes'), { recursive: true, mode: 0o700 }); chmodSync(files, 0o700);
  for (const n of ['a.txt', 'b.txt']) writeFileSync(join(files, 'notes', n), 'practice note', { mode: 0o600 });
  writeFileSync(join(ws, 'broker', 'actuator-config', 'file.delete.json'), JSON.stringify({ root: files }), { mode: 0o600 });

  started = true; guard('up', '--dir', ws);
  const del = (path, extra = {}) => ask({ op: 'actuate', request_id: randomBytes(16).toString('hex'), agent: 'agent:local', op_kind: 'file.delete', delegation_sha, args: { path }, ...extra });

  const withoutGrant = await del('notes/a.txt');
  const { grant_id } = JSON.parse(guard('grant', 'issue', '--dir', ws, '--op', 'file.delete', '--target', 'broker-dir:notes', '--uses', '1', '--ttl', '10m', '--json'));
  const allowed = await del('notes/a.txt', { grant_id });
  const spent = await del('notes/b.txt', { grant_id });
  guard('down', '--dir', ws); started = false;
  const journal = JSON.parse(guard('anchor', 'verify', '--dir', ws, '--json'));

  const left = readdirSync(join(files, 'notes'));
  if (withoutGrant.verdict !== 'DENIED' || allowed.outcome !== 'DELIVERED' || spent.verdict !== 'DENIED' || left.join() !== 'b.txt' || !journal.ok) {
    throw Error('EXAMPLE_FAILED ' + JSON.stringify({ withoutGrant, allowed, spent, left, journal }));
  }
  console.log(JSON.stringify({
    operation: 'file.delete',
    without_grant: withoutGrant.reason,
    with_grant: allowed.outcome,
    read_back: allowed.verify,
    grant_used_up: spent.reason,
    files_left: left,
    journal: 'OK',
  }));
} catch (e) {
  process.stderr.write('first-operation: ' + e.message + '\n');
  process.exitCode = 1;
} finally {
  if (started) run('down', '--dir', ws);
  s.remove();
}
