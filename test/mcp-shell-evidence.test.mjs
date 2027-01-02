// The MCP shell keeps its Guard's evidence in mcp/state/guard-evidence.jsonl.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync, statSync, symlinkSync, readdirSync, truncateSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { openEvidenceFile, verifyEvidenceFile, EVIDENCE_FILE, EVIDENCE_FILE_MAX } from '../src/evidence.mjs';
import { evidencePathOf } from '../src/mcp/guard-wiring.mjs';
import { redactRow } from '../src/security/evidence-bundle.mjs';
import { sockDir } from './helpers/sock-dir.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('se-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const kids = [];
const up = [];
test.after(() => {
  for (const ws of up) guard('down', '--dir', ws);
  for (const k of kids) { try { if (k.exitCode === null) k.kill('SIGKILL'); } catch {} }
  rmSync(BASE, { recursive: true, force: true });
});

function guard(...args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 40000 });
  return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' };
}
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const no = (code, ...args) => { const r = guard(...args); assert.equal(r.rc, 2, args.join(' ') + '\n' + r.err + r.out); assert.match(r.err, new RegExp('^guard: ' + code + '\n')); };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  return { root, ws, key: join(ws, 'owner', 'owner_ed25519'), w: json(join(ws, 'guard.json')) };
}
function bundleArgs(root, bare, ref) {
  const G = { PATH: '/usr/bin:/bin', HOME: root, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t.invalid' };
  const git = (...a) => { const r = spawnSync('/usr/bin/git', a, { encoding: 'utf8', env: G }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
  const tag = randomBytes(4).toString('hex');
  const c = join(root, 'c' + tag);
  git('clone', '-q', bare, c);
  const tip = git('-C', c, 'rev-parse', 'HEAD');
  writeFileSync(join(c, 'f' + tag), tag);
  git('-C', c, 'add', '.'); git('-C', c, 'commit', '-q', '-m', tag);
  const head = git('-C', c, 'rev-parse', 'HEAD');
  const b = join(root, 'b' + tag);
  git('-C', c, 'update-ref', 'refs/heads/bdl', head);
  git('-C', c, 'bundle', 'create', '-q', b, 'refs/heads/bdl', '^' + tip);
  return { ref, new_sha: head, bundle: readFileSync(b).toString('base64') };
}

async function startShell(ws) {
  const k = spawn(process.execPath, [join(ROOT, 'bin', 'guard-mcp.mjs'), join(ws, 'mcp', 'guard-mcp.json')], { env: ENV, stdio: ['pipe', 'pipe', 'pipe'] }); kids.push(k);
  let buf = '', err = ''; const wait = new Map(); let id = 0;
  k.stderr.on('data', (d) => { err += d; });
  k.stdout.setEncoding('utf8');
  k.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { const m = JSON.parse(l); wait.get(m.id)?.(m); } } });
  const rpc = (method, params) => new Promise((res, rej) => { const i = ++id; const t = setTimeout(() => rej(Error('mcp timeout ' + method + ' ' + err)), 25000); wait.set(i, (m) => { clearTimeout(t); res(m); }); k.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'ks', version: '1' } });
  k.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  const tool = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r.result?.structuredContent ?? r; };
  const stop = () => new Promise((res) => { k.once('exit', res); k.stdin.end(); k.kill('SIGTERM'); });
  return { tool, stop, kid: k, stderr: () => err };
}
const tipOf = (bare, ref = 'refs/heads/main') => spawnSync('/usr/bin/git', ['--git-dir=' + bare, 'rev-parse', ref], { encoding: 'utf8' }).stdout.trim();
const cliApprove = (ws, key, pid, target = 'git-commits:refs/heads/main') => spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-approve-mcp.mjs'), 'approve', '--socket', join(ws, 'run', 'approve.sock'), '--pending-id', pid, '--key', key, '--confirm', target], { encoding: 'utf8', env: ENV, timeout: 40000 });


const evFile = (ws) => join(ws, 'mcp', 'state', EVIDENCE_FILE);
const lines = (ws) => readFileSync(evFile(ws), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const types = (ls) => ls.map((l) => l.row.type);

test('the shell keeps Guard decisions and approvals and starts again from its own rows', { timeout: 120000 }, async () => {
  const f = fresh();
  ok('up', '--dir', f.ws); up.push(f.ws);
  let m = await startShell(f.ws);
  try {
    const c = await m.tool('git_push_commits', bundleArgs(f.root, f.w.sandbox, 'refs/heads/main'));
    assert.equal(c.status, 'pending_approval', JSON.stringify(c));
    assert.ok(lines(f.ws).some((l) => l.row.type === 'decision' && l.row.decision === 'APPROVE'));
    const r = cliApprove(f.ws, f.key, c.pending_id);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const t = types(lines(f.ws));
    assert.ok(t.includes('approval-screen') && t.includes('approval'), t.join(','));
  } finally { await m.stop(); }
  const st = statSync(evFile(f.ws));
  assert.deepEqual([st.mode & 0o777, st.uid, st.nlink], [0o600, process.getuid(), 1]);
  assert.equal(statSync(dirname(evFile(f.ws))).mode & 0o777, 0o700);
  no('EVIDENCE_BUSY', 'evidence', 'export', '--dir', f.ws, '--out', join(f.root, 'busy'));
  const first = lines(f.ws);
  assert.ok(types(first).includes('guard-start') && types(first).includes('session-closed'));
  verifyEvidenceFile(readFileSync(evFile(f.ws)));

  m = await startShell(f.ws);
  try {
    const c = await m.tool('git_push_commits', bundleArgs(f.root, f.w.sandbox, 'refs/heads/main'));
    assert.equal(c.status, 'pending_approval', JSON.stringify(c));
  } finally { await m.stop(); }
  const both = lines(f.ws);
  assert.equal(both[first.length - 1].hash, first.at(-1).hash);
  assert.equal(both[first.length].row.seq, 0);
  verifyEvidenceFile(readFileSync(evFile(f.ws)));
  const mt = spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-metrics.mjs'), '--json', evFile(f.ws)], { encoding: 'utf8', env: ENV });
  assert.equal(mt.status, 0, mt.stderr);
  assert.equal(JSON.parse(mt.stdout).inputs.evidence_rows, both.length);

  m = await startShell(f.ws);
  {
    const done = new Promise((r) => m.kid.once('exit', r));
    const text = readFileSync(evFile(f.ws), 'utf8');
    writeFileSync(evFile(f.ws), text.replace(/"at":"(\d)/, (_, d) => '"at":"' + (d === '2' ? '1' : '2')));
    m.tool('git_push_commits', bundleArgs(f.root, f.w.sandbox, 'refs/heads/main')).catch(() => {});
    assert.equal(await done, 2);
    assert.match(m.stderr(), /M8_STORE_INTEGRITY/);
    const again = spawnSync(process.execPath, [join(ROOT, 'bin', 'guard-mcp.mjs'), join(f.ws, 'mcp', 'guard-mcp.json')], { encoding: 'utf8', env: ENV, timeout: 30000, input: '' });
    assert.equal(again.status, 2);
    assert.match(again.stderr, /STARTUP_EVIDENCE_CHAIN_BAD/);
    writeFileSync(evFile(f.ws), text);
  }
  ok('down', '--dir', f.ws);

  const bun = join(f.root, 'ev');
  no('EVIDENCE_UNSAFE_PATH', 'evidence', 'export', '--dir', f.ws, '--out', join(f.ws, 'ev'));
  const r = JSON.parse(ok('evidence', 'export', '--dir', f.ws, '--out', bun, '--json').out);
  const names = r.journals.map((j) => j.journal);
  for (const n of ['broker', 'shell_blocks', 'shell_approvals', 'shell_guard']) assert.ok(names.includes(n), names.join(','));
  const text = readdirSync(bun).map((n) => readFileSync(join(bun, n), 'utf8')).join('\n');
  const nonces = lines(f.ws).map((l) => l.row.nonce).filter((x) => typeof x === 'string' && x.length > 16);
  assert.ok(nonces.length > 0);
  for (const n of nonces) assert.ok(!text.includes(n));
  const hk = readFileSync(join(f.ws, 'broker', 'evidence-hmac.key'));
  for (const enc of ['hex', 'base64', 'base64url']) assert.ok(!text.includes(hk.toString(enc)));
  assert.ok(names.includes('kill_switch'), names.join(','));
  assert.ok(readFileSync(join(bun, 'shell_guard.jsonl'), 'utf8').includes('"approval-screen"'));
  const ver = (...x) => ['evidence', 'verify', '--from', bun, '--pubkey', f.key + '.pub', ...x];
  ok(...ver());
  const g = ok('evidence', 'export', '--dir', f.ws, '--out', join(f.root, 'ev2'), '--only', 'broker');
  assert.ok(g.out.includes('broker') && !g.out.includes('shell_guard'));
  const other = join(f.root, 'k');
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', other]).status, 0);
  no('EVIDENCE_SIGNATURE_BAD', 'evidence', 'verify', '--from', bun, '--pubkey', other + '.pub');
  writeFileSync(join(bun, 'extra'), 'x'); no('EVIDENCE_TAMPERED', ...ver()); rmSync(join(bun, 'extra'));
  const bp = join(bun, 'broker.jsonl'), bb = readFileSync(bp);
  writeFileSync(bp, Buffer.concat([bb, bb])); no('EVIDENCE_TAMPERED', ...ver());
  rmSync(bp); symlinkSync(join(f.root, 'ev2', 'broker.jsonl'), bp); no('EVIDENCE_UNSAFE_PATH', ...ver());
  const aj = join(f.ws, 'mcp', 'state', 'approval-journal.jsonl'), ab = readFileSync(aj);
  writeFileSync(aj, ab.toString().replace('"approve"', '"reject"'));
  no('EVIDENCE_JOURNAL_BAD', 'evidence', 'export', '--dir', f.ws, '--out', join(f.root, 'ev3'));
  writeFileSync(aj, ab);
  symlinkSync(aj, join(f.ws, 'broker', 'dlp-audit.jsonl'));
  no('EVIDENCE_UNSAFE_PATH', 'evidence', 'export', '--dir', f.ws, '--out', join(f.root, 'ev3'));
  rmSync(join(f.ws, 'broker', 'dlp-audit.jsonl'));

  const out = join(f.root, 'b');
  ok('backup', 'create', '--dir', f.ws, '--out', out);
  const saved = readFileSync(join(out, 'tree', 'mcp', 'state', EVIDENCE_FILE));
  assert.ok(saved.equals(readFileSync(evFile(f.ws))));
  ok('backup', 'verify', '--from', out, '--pubkey', f.key + '.pub');
  const e = openEvidenceFile(evFile(f.ws)); e.append('decision', { op: 'x' }); e.close();
  const longer = readFileSync(evFile(f.ws));
  ok('backup', 'restore', '--dir', f.ws, '--from', out);
  assert.ok(longer.equals(readFileSync(evFile(f.ws))));
  const out2 = join(f.root, 'b2');
  ok('backup', 'create', '--dir', f.ws, '--out', out2);
  writeFileSync(evFile(f.ws), saved);
  no('RESTORE_STATE_BEHIND', 'backup', 'restore', '--dir', f.ws, '--from', out2);
  writeFileSync(evFile(f.ws), longer.subarray(0, longer.length - 5));
  no('BACKUP_JOURNAL_BAD', 'backup', 'create', '--dir', f.ws, '--out', join(f.root, 'b3'));
});

test('the evidence file is private, chains across runs and fails closed', () => {
  const d = join(BASE, 'u'); mkdirSync(d, { mode: 0o700 }); chmodSync(d, 0o700);
  const p = join(d, EVIDENCE_FILE);
  const a = openEvidenceFile(p); a.append('decision', { op: 'a', none: undefined }); a.append('decision', { op: 'b' });
  assert.equal(a.intact(), null); a.close();
  const b = openEvidenceFile(p);
  assert.deepEqual(b.rows(), []);
  b.append('decision', { op: 'c' });
  assert.equal(verifyEvidenceFile(readFileSync(p)).seq, 3);
  chmodSync(p, 0o644);
  assert.throws(() => b.append('decision', { op: 'd' }), /EVIDENCE_FILE_FAILED/);
  chmodSync(p, 0o600);
  assert.ok(b.latched()); assert.equal(b.rows().length, 1); b.close();
  const l = readFileSync(p, 'utf8').split('\n');
  assert.throws(() => verifyEvidenceFile(Buffer.from([l[0], l[2], ''].join('\n'))), /STARTUP_EVIDENCE_CHAIN_BAD/);
  const big = join(d, 'big'); writeFileSync(big, '', { mode: 0o600 }); truncateSync(big, EVIDENCE_FILE_MAX + 1);
  assert.throws(() => openEvidenceFile(big), /STARTUP_EVIDENCE_TOO_LARGE/);
  const s = join(d, 'link'); symlinkSync(p, s);
  assert.throws(() => openEvidenceFile(s), /STARTUP_EVIDENCE_BAD/);
  chmodSync(d, 0o755); assert.throws(() => openEvidenceFile(p), /STARTUP_EVIDENCE_BAD/); chmodSync(d, 0o700);
  assert.equal(evidencePathOf({ block_store: { path: join(d, 'block.jsonl') } }), p);
  assert.equal(evidencePathOf({ block_store: { path: join(d, 'block.jsonl') }, nonce_store: { path: p } }), null);
});

test('bundle rows lose secrets and nonces and keep outcomes', () => {
  const tok = 'ghp_' + 'a1B2'.repeat(9), jwt = 'eyJhbGciOiJIUzI1NiJ9' + '.eyJzdWIiOiIxMjMifQ' + '.c2lnbmF0dXJlMTIzNDU2';
  const nonce = 'ab'.repeat(16);
  const r = redactRow({ type: 'card', outcome: 'DELIVERED', op_kind: 'payment.refund', mac: 'm', prev: 'p', nonce, confirm_nonce: nonce, apiKey: 'v1', nested: [{ accessToken: 'v2', clientSecret: 'v3' }],
    why: 'leak ' + tok, jwt, sig: 'raw-sig-value', proof_k: 'feed', args_summary: { to: 'someone@example.com', webhook: 'https://hook', amount: 5 } });
  const s = JSON.stringify(r);
  for (const x of [tok, jwt, nonce, 'v1', 'v2', 'v3', 'raw-sig-value', 'someone@example.com', 'https://hook']) assert.ok(!s.includes(x), x + ' ' + s);
  assert.deepEqual([r.outcome, r.op_kind, r.proof_k, r.args_summary.amount, r.mac], ['DELIVERED', 'payment.refund', 'feed', 5, undefined]);
});
