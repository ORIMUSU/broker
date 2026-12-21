// Unified interactive approval watch E2E for generic MCP gate (guard mcp wrap-config / guard mcp serve)
// AND Broker MCP (approve.sock) coexistence:
//   1) Normal-risk gate tool (fs/fs_write): s shows full card, y signs & approves -> retry executes real upstream MCP tool
//   2) Gate rejection (n): records durable denial -> retry of identical call returns MCP_APPROVAL_DENIED & upstream not called
//   3) High-risk gate tool (git/git_push_remote): bare "y" is REFUSED (card stays waiting); explicit "approve <id10>" approves & executes
//   4) Coexistence: unified watch loop handles BOTH a Broker MCP approve.sock card AND a guard mcp serve card in the same workspace
//   5) Non-TTY fail-closed: "echo y | node bin/guard.mjs approve --dir <ws>" fails closed with GUARD_TTY_REQUIRED on a gate-only workspace
//   6) Clean teardown with 0 lingering child processes
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, existsSync, chmodSync,
} from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PassThrough } from 'node:stream';
import { createServer } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import {
  runWatchLoop,
  highRiskConfirmToken,
  isHighRiskGateCard,
} from '../tools/guard-approve-mcp.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GUARD = join(ROOT, 'bin', 'guard.mjs');
const FS = join(ROOT, 'test', 'fixtures', 'mcp-upstream-fs.mjs');
const GIT = join(ROOT, 'test', 'fixtures', 'mcp-upstream-git.mjs');
const sha = (b) => createHash('sha256').update(b).digest('hex');

const TMP_BASE = (() => {
  const envDir = process.env.GUARD_TEST_SOCK_DIR;
  if (envDir && existsSync(envDir)) return mkdtempSync(join(envDir, 'ug-'));
  const t = process.env.TMPDIR || join(ROOT, '.tmp-run');
  mkdirSync(t, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(t, 'ug-'));
})();
chmodSync(TMP_BASE, 0o700);

const spawnedPids = new Set();
const activeServers = [];

test.after(async () => {
  for (const srv of activeServers) { try { srv.close(); } catch {} }
  for (const pid of spawnedPids) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  rmSync(TMP_BASE, { recursive: true, force: true });
});

const waitFor = async (fn, ms = 10000, step = 40) => {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const v = fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, step));
  }
  throw new Error('waitFor timed out after ' + ms + 'ms');
};

function setupGateWorkspace(label) {
  const base = mkdtempSync(join(TMP_BASE, label + '-'));
  const ownerDir = join(base, 'owner');
  mkdirSync(ownerDir, { mode: 0o700 });
  const key = join(ownerDir, 'owner_ed25519');
  assert.equal(spawnSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'owner', '-f', key]).status, 0);
  chmodSync(key, 0o600);

  const ws = join(base, 'ws');
  const fsRoot = join(base, 'fs-root');
  const fsState = join(base, 'fs-state');
  const gitState = join(base, 'git-state');
  for (const d of [fsRoot, fsState, gitState]) mkdirSync(d, { mode: 0o700 });

  const clientFile = join(base, 'client', 'mcp.json');
  mkdirSync(dirname(clientFile), { mode: 0o700 });
  writeFileSync(clientFile, JSON.stringify({
    mcpServers: {
      fs: { command: process.execPath, args: [FS, '--root', fsRoot, '--state', fsState] },
      git: { command: process.execPath, args: [GIT, '--state', gitState] },
    },
  }, null, 2) + '\n', { mode: 0o644 });

  const env = { PATH: process.env.PATH, HOME: base, LANG: 'C', TMPDIR: TMP_BASE };
  const guard = (...args) => spawnSync(process.execPath, [GUARD, ...args], { encoding: 'utf8', env, cwd: base, timeout: 30000 });

  const w = guard('mcp', 'wrap-config', '--config', clientFile, '--dir', ws, '--owner-key', key);
  assert.equal(w.status, 0, w.stderr + w.stdout);

  const gateFile = join(ws, 'mcp-gate', 'gate.json');
  const g = JSON.parse(readFileSync(gateFile, 'utf8'));
  g.classes = {
    'fs/fs_read': 'ALLOW',
    'fs/fs_write': 'APPROVE',
    'git/git_status': 'ALLOW',
    'git/git_push_remote': 'APPROVE',
    '*': 'DENY',
  };
  writeFileSync(gateFile, JSON.stringify(g, null, 2) + '\n', { mode: 0o600 });

  const p = guard('pin', 'mcp', '--dir', ws, '--json');
  assert.equal(p.status, 0, p.stderr + p.stdout);

  const startGate = (server) => {
    const child = spawn(process.execPath, [GUARD, 'mcp', 'serve', '--dir', ws, '--server', server], {
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    spawnedPids.add(child.pid);
    const s = { child, pid: child.pid, err: '', waits: new Map(), id: 0 };
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (d) => { s.err += d; });
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const m = JSON.parse(buf.slice(0, i));
        buf = buf.slice(i + 1);
        const fn = s.waits.get(m.id);
        if (fn) { s.waits.delete(m.id); fn(m); }
      }
    });
    s.exited = new Promise((res) => child.on('exit', (code, signal) => {
      spawnedPids.delete(child.pid);
      res({ code, signal });
    }));
    s.request = (method, params = {}) => new Promise((res, rej) => {
      const id = ++s.id;
      const t = setTimeout(() => rej(new Error('timeout waiting for ' + method + ': ' + s.err)), 15000);
      s.waits.set(id, (m) => { clearTimeout(t); res(m); });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
    s.init = async () => {
      await s.request('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    };
    s.call = (name, args = {}) => s.request('tools/call', { name, arguments: args });
    s.close = async () => {
      try { child.stdin.end(); } catch {}
      const r = await Promise.race([
        s.exited,
        new Promise((res) => setTimeout(() => { try { child.kill('SIGKILL'); } catch {} res({ killed: true }); }, 5000)),
      ]);
      return r;
    };
    return s;
  };

  const calls = (st) => existsSync(join(st, 'calls.log'))
    ? readFileSync(join(st, 'calls.log'), 'utf8').trim().split('\n').filter(Boolean)
    : [];

  return { base, ws, key, fsRoot, fsState, gitState, env, guard, startGate, calls };
}

const codeOf = (m) => m.result?.isError ? m.result._meta?.['io.immune-guard/gate']?.code : null;
const cardIdOf = (m) => m.result?._meta?.['io.immune-guard/gate']?.card_id ?? null;

test('Unified watch E2E: guard mcp serve normal approve (s + y), reject (n) -> retry blocked, non-TTY fail-closed, 0 lingering processes', async () => {
  const ctx = setupGateWorkspace('main');
  const fsGate = ctx.startGate('fs');
  const fsPid = fsGate.pid;
  try {
    await fsGate.init();

    // 1. Trigger an APPROVE card on fs/fs_write
    const r1 = await fsGate.call('fs_write', { path: 'hello.txt', content: 'approved via watch' });
    assert.equal(codeOf(r1), 'MCP_APPROVAL_REQUIRED');
    const card1 = cardIdOf(r1);
    assert.match(card1, /^[0-9a-f]{32}$/);
    assert.equal(ctx.calls(ctx.fsState).length, 0, 'upstream not called before approval');

    // 2. Non-TTY fail-closed check via real CLI subprocess on gate-only workspace (no guard.json!)
    const piped = spawnSync(process.execPath, [GUARD, 'approve', '--dir', ctx.ws], {
      input: 'y\n',
      encoding: 'utf8',
      env: ctx.env,
      timeout: 15000,
    });
    assert.equal(piped.status, 2, 'non-TTY must fail closed with exit 2');
    assert.match(piped.stderr, /GUARD_TTY_REQUIRED/);
    assert.ok(!existsSync(join(ctx.ws, 'mcp-gate', 'cards', card1 + '.sig')), 'piped stdin must NOT sign the card');

    // 3. Run unified interactive watch loop: s (show), then y (approve)
    const stdin = new PassThrough();
    let outBuf = '';
    let errBuf = '';
    const watchPromise = runWatchLoop({
      key: ctx.key,
      dir: ctx.ws,
      gateDir: ctx.ws,
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 60,
      attachSignals: false,
    });

    await waitFor(() => outBuf.includes('=== ORIMUSU Broker Approval Request ===') && outBuf.includes('fs/fs_write'));
    stdin.write('s\n');
    await waitFor(() => outBuf.includes('--- Details & Full Gate Card ---') && outBuf.includes(card1) && outBuf.includes('[mcp-gate]') && outBuf.includes('approved via watch'));
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('approved [mcp-gate] card ' + card1));

    // Retry the call through guard mcp serve -> real upstream executes!
    const r1Exec = await fsGate.call('fs_write', { path: 'hello.txt', content: 'approved via watch' });
    assert.ok(!r1Exec.result?.isError, 'approved retry must succeed: ' + JSON.stringify(r1Exec));
    assert.equal(readFileSync(join(ctx.fsRoot, 'hello.txt'), 'utf8'), 'approved via watch');
    assert.equal(ctx.calls(ctx.fsState).length, 1);

    // 4. Trigger a second APPROVE card and reject with "n" -> retry must be blocked!
    const r2 = await fsGate.call('fs_write', { path: 'blocked.txt', content: 'should be denied' });
    assert.equal(codeOf(r2), 'MCP_APPROVAL_REQUIRED');
    const card2 = cardIdOf(r2);
    await waitFor(() => (outBuf.match(/=== ORIMUSU Broker Approval Request ===/g) || []).length >= 2);
    stdin.write('n\n');
    await waitFor(() => outBuf.includes('denied [mcp-gate] card ' + card2));

    // Retry identical call -> blocked with MCP_APPROVAL_DENIED, file not written
    const r2Retry = await fsGate.call('fs_write', { path: 'blocked.txt', content: 'should be denied' });
    assert.equal(codeOf(r2Retry), 'MCP_APPROVAL_DENIED', JSON.stringify(r2Retry));
    assert.ok(!existsSync(join(ctx.fsRoot, 'blocked.txt')));
    assert.equal(ctx.calls(ctx.fsState).length, 1, 'upstream must NOT be called after denial');

    // Quit cleanly
    stdin.write('q\n');
    const rc = await watchPromise;
    assert.equal(rc, 0, errBuf);
    assert.match(outBuf, /Exiting approval watch/);
  } finally {
    await fsGate.close();
  }
  // Confirm 0 lingering process for fsGate
  let alive = true;
  try { process.kill(fsPid, 0); } catch { alive = false; }
  assert.equal(alive, false, 'gate child process must be fully exited');
});

test('Unified watch E2E: high-risk gate tool (git/git_push_remote) refuses bare "y" and requires "approve <id10>"', async () => {
  const ctx = setupGateWorkspace('highrisk');
  const gitGate = ctx.startGate('git');
  try {
    await gitGate.init();
    const r1 = await gitGate.call('git_push_remote', { remote: 'origin', branch: 'main' });
    assert.equal(codeOf(r1), 'MCP_APPROVAL_REQUIRED');
    const cardId = cardIdOf(r1);
    assert.equal(isHighRiskGateCard({ server: 'git', tool: 'git_push_remote' }, false), true);
    const confirmToken = highRiskConfirmToken(cardId);

    const stdin = new PassThrough();
    let outBuf = '';
    let errBuf = '';
    const watchPromise = runWatchLoop({
      key: ctx.key,
      dir: ctx.ws,
      gateDir: ctx.ws,
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 60,
      attachSignals: false,
    });

    await waitFor(() => outBuf.includes('HIGH RISK') && outBuf.includes('approve ' + cardId.slice(0, 10)));
    // Bare "y" must be refused and card must remain unsigned
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('Refused: bare "y" cannot approve a HIGH RISK operation'));
    assert.ok(!existsSync(join(ctx.ws, 'mcp-gate', 'cards', cardId + '.sig')));

    // Explicit confirm token approves & signs
    stdin.write(confirmToken + '\n');
    await waitFor(() => outBuf.includes('approved [mcp-gate] card ' + cardId));
    stdin.write('q\n');
    assert.equal(await watchPromise, 0, errBuf);

    // Retry executes upstream git_push_remote
    const rExec = await gitGate.call('git_push_remote', { remote: 'origin', branch: 'main' });
    assert.ok(!rExec.result?.isError, JSON.stringify(rExec));
    assert.equal(ctx.calls(ctx.gitState).length, 1);
  } finally {
    await gitGate.close();
  }
});

test('Unified watch coexistence: handles BOTH approve.sock (mcp-broker) AND mcp-gate cards in one workspace without dropping either', async () => {
  const ctx = setupGateWorkspace('coexist');
  const fsGate = ctx.startGate('fs');

  // Create a lightweight approve.sock receiver alongside mcp-gate in the same workspace
  const runDir = join(ctx.ws, 'run');
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  const sockPath = join(runDir, 'approve.sock');
  const brokerPendingId = 'p_' + randomBytes(16).toString('hex');
  const statement = 'IMMUNE_GUARD_APPROVAL_V1\n' + JSON.stringify({
    op: 'git.push',
    recipient: { id: 'repo:demo/coexist' },
    preview: { text: 'push demo commit' },
    preview_obj: { core_fields: { reversible: true }, adapter_note: 'Push demo commit to coexistence test repo' },
  });
  let brokerCardOpen = true;
  let brokerApproved = false;

  const srv = createServer((conn) => {
    let buf = '';
    conn.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx < 0) return;
      const msg = JSON.parse(buf.slice(0, idx));
      if (msg.op === 'list') {
        const cards = brokerCardOpen ? [{
          pending_id: brokerPendingId,
          op_kind: 'git.push',
          target: 'repo:demo/coexist',
          expires_at: new Date(Date.now() + 300000).toISOString(),
          statement,
          statement_sha256: sha(Buffer.from(statement)),
        }] : [];
        conn.end(JSON.stringify({ ok: true, cards }) + '\n');
      } else if (msg.op === 'approve' && msg.pending_id === brokerPendingId) {
        assert.ok(typeof msg.sig === 'string' && msg.sig.includes('BEGIN SSH SIGNATURE'));
        brokerCardOpen = false;
        brokerApproved = true;
        conn.end(JSON.stringify({ ok: true, status: 'executed' }) + '\n');
      } else {
        conn.end(JSON.stringify({ ok: false, code: 'UNKNOWN_OP' }) + '\n');
      }
    });
  });
  activeServers.push(srv);
  await new Promise((res) => srv.listen(sockPath, res));

  try {
    await fsGate.init();
    const rGate = await fsGate.call('fs_write', { path: 'coexist.txt', content: 'both sources work' });
    assert.equal(codeOf(rGate), 'MCP_APPROVAL_REQUIRED');
    const gateCardId = cardIdOf(rGate);

    const stdin = new PassThrough();
    let outBuf = '';
    let errBuf = '';
    const watchPromise = runWatchLoop({
      socket: sockPath,
      key: ctx.key,
      dir: ctx.ws,
      gateDir: ctx.ws,
      stdin,
      out: (s) => { outBuf += s; },
      err: (s) => { errBuf += s; },
      isTTY: true,
      pollMs: 60,
      attachSignals: false,
    });

    // First, broker card appears -> approve with y
    await waitFor(() => outBuf.includes('git.push') && outBuf.includes('repo:demo/coexist') && outBuf.includes('[y] approve'));
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('executed\n'));
    assert.equal(brokerApproved, true);

    // Next, gate card appears immediately -> approve with y
    await waitFor(() => outBuf.includes('fs/fs_write') && (outBuf.match(/=== ORIMUSU Broker Approval Request ===/g) || []).length >= 2);
    stdin.write('y\n');
    await waitFor(() => outBuf.includes('approved [mcp-gate] card ' + gateCardId));

    // Quit cleanly
    stdin.write('q\n');
    assert.equal(await watchPromise, 0, errBuf);

    // Verify gate card executes cleanly
    const rExec = await fsGate.call('fs_write', { path: 'coexist.txt', content: 'both sources work' });
    assert.ok(!rExec.result?.isError, JSON.stringify(rExec));
    assert.equal(readFileSync(join(ctx.fsRoot, 'coexist.txt'), 'utf8'), 'both sources work');
  } finally {
    try { srv.close(); } catch {}
    await fsGate.close();
  }
});

test('Approval card What happens (mcp-gate): long JSON arguments end with "... (press s for full)" within the 160-char limit; short arguments get no suffix', { timeout: 60000 }, async () => {
  const HINT = '... (press s for full)';
  for (const c of [
    { label: 'whlong', content: 'L'.repeat(400), long: true },
    { label: 'whshort', content: 'short', long: false },
  ]) {
    const ctx = setupGateWorkspace(c.label);
    const fsGate = ctx.startGate('fs');
    try {
      await fsGate.init();
      const r1 = await fsGate.call('fs_write', { path: 'what.txt', content: c.content });
      assert.equal(codeOf(r1), 'MCP_APPROVAL_REQUIRED');
      const card1 = cardIdOf(r1);
      const stdin = new PassThrough();
      let outBuf = '', errBuf = '';
      const watchPromise = runWatchLoop({
        key: ctx.key, dir: ctx.ws, gateDir: ctx.ws, stdin,
        out: (s) => { outBuf += s; }, err: (s) => { errBuf += s; },
        isTTY: true, pollMs: 60, attachSignals: false,
      });
      await waitFor(() => outBuf.includes('=== ORIMUSU Broker Approval Request ===') && outBuf.includes('  What happens : '));
      stdin.write('q\n');
      assert.equal(await watchPromise, 0, errBuf);
      assert.ok(outBuf.includes('  Summary      : '), outBuf);
      const line = outBuf.split('\n').find((l) => l.startsWith('  What happens : '));
      assert.ok(line, outBuf);
      const value = line.slice('  What happens : '.length);
      assert.ok(value.length <= 160, 'What happens value must fit the 160-char display limit, got ' + value.length);
      if (c.long) {
        assert.ok(value.endsWith(HINT), 'long What happens must end with the hint: ' + value);
        assert.ok(value.includes('L'), value);
      } else {
        assert.ok(!value.includes(HINT) && !outBuf.includes(HINT), 'short What happens must not get the suffix: ' + value);
      }
      assert.ok(!existsSync(join(ctx.ws, 'mcp-gate', 'cards', card1 + '.sig')), 'quitting must not sign the card');
    } finally {
      await fsGate.close();
    }
  }
});
