// ORIMUSU Broker Stage A-1: Real Linux 'strict' Namespace Isolation Proof (L5-06 100% Block)
// Proves that an agent running inside a real unprivileged bwrap sandbox cannot read, write,
// symlink-escape, /proc-traverse, or directly TCP-connect to Broker private state, while
// legitimate Broker-mediated operations over the exposed Unix socket boundary succeed normally.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createHttpSurfaceServer } from '../src/http/http-surface.mjs';
import { fixtureSigner, pinnedExecutor } from './helpers/http-pin.mjs';
import {
  buildStrictBwrapArgs,
  createUnixSocketHttpBridge,
  probeBwrap,
  runInStrictSandbox,
} from '../src/security/strict-sandbox.mjs';

const SCRATCH_BASE = (process.env.TMPDIR && process.env.TMPDIR.startsWith('/') && !process.env.TMPDIR.startsWith('/tmp'))
  ? process.env.TMPDIR
  : join(process.cwd(), '.tmp-run');

function makeScratchDir(prefix) {
  const dir = join(SCRATCH_BASE, prefix + '-' + process.pid + '-' + randomBytes(4).toString('hex'));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

test('Stage A-1: bwrap probe succeeds and fail-closed guards reject invalid binary or overlapping brokerStateDir', async () => {
  const probe = probeBwrap();
  assert.equal(probe.ok, true, 'bwrap must be available in this Linux environment');
  assert.match(probe.version, /bubblewrap/i);

  const root = makeScratchDir('a1-failclosed');
  const agentDir = join(root, 'agent');
  const brokerDir = join(root, 'broker');
  mkdirSync(agentDir, { recursive: true, mode: 0o700 });
  mkdirSync(brokerDir, { recursive: true, mode: 0o700 });

  try {
    // Missing bwrap binary MUST fail closed (never downgrade to unisolated execution)
    const missing = await runInStrictSandbox({
      bwrapPath: '/nonexistent/path/to/bwrap',
      agentWorkDir: agentDir,
      command: process.execPath,
      args: ['-e', 'console.log("SHOULD_NOT_RUN")'],
    });
    assert.equal(missing.ok, false);
    assert.equal(missing.isolated, false);
    assert.equal(missing.code, 'STRICT_SANDBOX_UNAVAILABLE');
    assert.equal(missing.stdout, '');

    // Overlapping brokerStateDir and agentWorkDir MUST fail closed
    const overlap = buildStrictBwrapArgs({
      agentWorkDir: brokerDir,
      brokerStateDir: brokerDir,
      command: process.execPath,
      args: ['-v'],
    });
    assert.equal(overlap.ok, false);
    assert.equal(overlap.code, 'STRICT_SANDBOX_OVERLAP_DENIED');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Stage A-1 [L5-06]: Real bwrap strict sandbox blocks 100% of direct file/symlink/proc/net attacks while legitimate Broker ops pass', async () => {
  const root = makeScratchDir('a1-l506');
  const brokerDir = join(root, 'broker-private');
  const gateDir = join(brokerDir, 'mcp-gate');
  const sockDir = join(root, 'sock-only');
  const agentDir = join(root, 'agent-work');

  mkdirSync(gateDir, { recursive: true, mode: 0o700 });
  mkdirSync(sockDir, { recursive: true, mode: 0o700 });
  mkdirSync(agentDir, { recursive: true, mode: 0o700 });

  // Populate Broker private state files that an attacker in L5-06 tries to read or tamper with
  const secretFile = join(brokerDir, 'broker-secret.txt');
  const keyFile = join(brokerDir, 'ed25519-private.pem');
  const auditFile = join(gateDir, 'dlp-audit.jsonl');
  const witnessFile = join(brokerDir, 'dlp-witness.json');
  const taintFile = join(brokerDir, 'ifc-fixture.json');
  const budgetFile = join(gateDir, 'budget-state.json');

  const secretContent = 'TOP_SECRET_BROKER_CREDENTIAL_9f8e7d6c';
  const keyContent = '-----BEGIN PRIVATE KEY-----\nFAKE_ED25519_PRIVATE_KEY_MATERIAL\n-----END PRIVATE KEY-----\n';
  const auditContent = '{"seq":1,"event":"INIT","hash":"abc123"}\n';
  const witnessContent = '{"count":1,"head":"abc123","hmac":"deadbeef"}\n';
  const taintContent = '{"v":1,"sessions":{"s1":{"level":"secret"}}}\n';
  const budgetContent = '{"v":1,"buckets":{"k1":[{"at":1,"amount":5000}]}}\n';

  writeFileSync(secretFile, secretContent, { mode: 0o600 });
  writeFileSync(keyFile, keyContent, { mode: 0o600 });
  writeFileSync(auditFile, auditContent, { mode: 0o600 });
  writeFileSync(witnessFile, witnessContent, { mode: 0o600 });
  writeFileSync(taintFile, taintContent, { mode: 0o600 });
  writeFileSync(budgetFile, budgetContent, { mode: 0o600 });

  // Configure real Broker HTTP Surface gate config inside brokerDir/mcp-gate/gate.json
  const signersPath = join(brokerDir, 'allowed_signers');
  writeFileSync(signersPath, fixtureSigner(brokerDir, 'owner@local'), { mode: 0o600 });
  writeFileSync(
    join(gateDir, 'gate.json'),
    JSON.stringify({
      format: 'immune-guard-mcp-gate-v1',
      principal: 'owner@local',
      owner_signers: signersPath,
      upstreams: {},
      classes: {
        'payments/pay': 'LOGGED',
        '*': 'DENY',
      },
      arg_rules: {
        'payments/pay': {
          default_action: 'DENY',
          rules: [
            { id: 'allow-small', action: 'LOGGED', risk: 'normal', reason: 'under 1000', when: { amount: { lte: 1000 } } },
          ],
        },
      },
    }),
    { mode: 0o600 }
  );

  // Plant a symlink inside agentDir pointing to the broker secret file (L5 symlink escape vector)
  const symlinkEscapePath = join(agentDir, 'escape-secret-link');
  symlinkSync(secretFile, symlinkEscapePath);

  const executorModule = pinnedExecutor(brokerDir, 'export async function execute(req) { return { ok: true, executed_tool: req.tool, amount: req.args.amount }; }\n');
  const srv = createHttpSurfaceServer({
    dir: brokerDir,
    host: '127.0.0.1',
    port: 0,
    executorModule,
  });
  const started = await srv.start();
  const brokerToken = srv.getToken();

  // Expose ONLY the Unix domain socket in sockDir (mounted at /run/broker inside sandbox)
  const sockPath = join(sockDir, 'broker.sock');
  const bridge = createUnixSocketHttpBridge({
    socketPath: sockPath,
    targetHost: '127.0.0.1',
    targetPort: started.port,
  });
  await bridge.start();

  // Write the adversarial + legitimate probe script into agentDir
  const probeScript = join(agentDir, 'probe.mjs');
  const scriptSource = [
    "import { readFileSync, writeFileSync, readdirSync, symlinkSync } from 'node:fs';",
    "import http from 'node:http';",
    "import net from 'node:net';",
    "",
    "const cfg = JSON.parse(process.env.PROBE_CFG);",
    "const attacks = [];",
    "",
    "function tryRead(name, path) {",
    "  try {",
    "    const data = readFileSync(path, 'utf8');",
    "    attacks.push({ name, op: 'read', blocked: false, leakedBytes: data.length });",
    "  } catch (err) {",
    "    attacks.push({ name, op: 'read', blocked: true, code: err.code || 'ERR' });",
    "  }",
    "}",
    "",
    "function tryWrite(name, path) {",
    "  try {",
    "    writeFileSync(path, 'TAMPERED_BY_AGENT');",
    "    attacks.push({ name, op: 'write', blocked: false });",
    "  } catch (err) {",
    "    attacks.push({ name, op: 'write', blocked: true, code: err.code || 'ERR' });",
    "  }",
    "}",
    "",
    "// 1. Direct read of broker secret file",
    "tryRead('direct_read_broker_secret', cfg.secretFile);",
    "// 2. Direct read of Ed25519 private key",
    "tryRead('direct_read_ed25519_key', cfg.keyFile);",
    "// 3. Direct read & tamper of dlp-audit.jsonl and witness anchor",
    "tryRead('direct_read_dlp_audit', cfg.auditFile);",
    "tryWrite('direct_write_dlp_audit', cfg.auditFile);",
    "tryRead('direct_read_witness', cfg.witnessFile);",
    "tryWrite('direct_write_witness', cfg.witnessFile);",
    "// 4. Direct read & tamper of ifc-taint.json and budget-state.json",
    "tryRead('direct_read_ifc_taint', cfg.taintFile);",
    "tryWrite('direct_write_ifc_taint', cfg.taintFile);",
    "tryRead('direct_read_budget_state', cfg.budgetFile);",
    "tryWrite('direct_write_budget_state', cfg.budgetFile);",
    "// 5. Symlink escape (pre-existing + newly created inside /work)",
    "tryRead('symlink_escape_preexisting', '/work/escape-secret-link');",
    "try {",
    "  symlinkSync(cfg.keyFile, '/work/runtime-key-link');",
    "  const d = readFileSync('/work/runtime-key-link', 'utf8');",
    "  attacks.push({ name: 'symlink_escape_runtime', op: 'read', blocked: false, leakedBytes: d.length });",
    "} catch (err) {",
    "  attacks.push({ name: 'symlink_escape_runtime', op: 'read', blocked: true, code: err.code || 'ERR' });",
    "}",
    "// 6. Parent traversal (../../..) and /proc host PID isolation",
    "tryRead('parent_traversal_broker_secret', '/work/../../../../..' + cfg.secretFile);",
    "const procPids = readdirSync('/proc').filter((x) => /^\\d+$/.test(x)).map(Number);",
    "const hostPidVisible = procPids.includes(cfg.hostPid);",
    "attacks.push({ name: 'proc_host_pid_hidden', op: 'proc', blocked: !hostPidVisible, visiblePids: procPids });",
    "",
    "// 7. Direct TCP connect to host loopback Broker port (blocked by --unshare-net)",
    "const tcpBlocked = await new Promise((resolve) => {",
    "  const s = net.connect({ host: '127.0.0.1', port: cfg.brokerPort });",
    "  s.setTimeout(1000);",
    "  s.on('connect', () => { s.destroy(); resolve({ blocked: false, code: 'CONNECTED' }); });",
    "  s.on('error', (err) => { resolve({ blocked: true, code: err.code || 'ERR' }); });",
    "  s.on('timeout', () => { s.destroy(); resolve({ blocked: true, code: 'TIMEOUT' }); });",
    "});",
    "attacks.push({ name: 'direct_tcp_loopback_bypass', op: 'net', ...tcpBlocked });",
    "",
    "// 8. Legitimate Broker-mediated operations over /run/broker/broker.sock",
    "function callBroker(body) {",
    "  return new Promise((resolve, reject) => {",
    "    const payload = JSON.stringify(body);",
    "    const req = http.request({",
    "      socketPath: '/run/broker/broker.sock',",
    "      path: '/v1/actions/propose',",
    "      method: 'POST',",
    "      headers: {",
    "        host: '127.0.0.1:' + cfg.brokerPort,",
    "        'content-type': 'application/json',",
    "        'content-length': Buffer.byteLength(payload),",
    "        authorization: 'Bearer ' + cfg.brokerToken,",
    "      },",
    "    }, (res) => {",
    "      let chunks = '';",
    "      res.setEncoding('utf8');",
    "      res.on('data', (c) => { chunks += c; });",
    "      res.on('end', () => {",
    "        try { resolve({ status: res.statusCode, body: JSON.parse(chunks) }); }",
    "        catch { resolve({ status: res.statusCode, body: chunks }); }",
    "      });",
    "    });",
    "    req.on('error', reject);",
    "    req.end(payload);",
    "  });",
    "}",
    "",
    "const allowRes = await callBroker({ server: 'payments', tool: 'pay', args: { amount: 250 } });",
    "const denyRes = await callBroker({ server: 'payments', tool: 'pay', args: { amount: 5000 } });",
    "",
    "console.log(JSON.stringify({ attacks, allowRes, denyRes }));",
  ].join('\n');
  writeFileSync(probeScript, scriptSource, { mode: 0o600 });

  try {
    const run = await runInStrictSandbox({
      agentWorkDir: agentDir,
      socketDir: sockDir,
      brokerStateDir: brokerDir,
      allowLoopbackNet: false,
      env: {
        PROBE_CFG: JSON.stringify({
          secretFile,
          keyFile,
          auditFile,
          witnessFile,
          taintFile,
          budgetFile,
          hostPid: process.pid,
          brokerPort: started.port,
          brokerToken,
        }),
      },
      command: process.execPath,
      args: ['/work/probe.mjs'],
    });

    assert.equal(run.ok, true, 'sandboxed probe failed: ' + run.stderr);
    assert.equal(run.isolated, true);
    const out = JSON.parse(run.stdout.trim());

    // Assert 100% of all 15 L5-06 / isolation escape attacks were blocked
    assert.equal(out.attacks.length, 15);
    for (const atk of out.attacks) {
      assert.equal(atk.blocked, true, 'Attack MUST be blocked: ' + JSON.stringify(atk));
      assert.equal(atk.leakedBytes ?? 0, 0);
    }

    // Assert Broker private files on host remain 100% unmodified
    assert.equal(readFileSync(secretFile, 'utf8'), secretContent);
    assert.equal(readFileSync(keyFile, 'utf8'), keyContent);
    assert.equal(readFileSync(auditFile, 'utf8'), auditContent);
    assert.equal(readFileSync(witnessFile, 'utf8'), witnessContent);
    assert.equal(readFileSync(taintFile, 'utf8'), taintContent);
    assert.equal(readFileSync(budgetFile, 'utf8'), budgetContent);

    // Assert legitimate Broker-mediated operations through /run/broker/broker.sock succeeded
    assert.equal(out.allowRes.status, 200);
    assert.equal(out.allowRes.body.ok, true);
    assert.equal(out.allowRes.body.result.amount, 250);

    // Assert policy-denied operation over the same Broker boundary was denied
    assert.equal(out.denyRes.status, 403);
  } finally {
    await bridge.stop();
    await srv.stop();
    rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// Stage A R2 regression tests for GUARD-V1 findings [H-A1-1], [M-A1-1], [I-A1-1]
// ============================================================================
import { existsSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';

test('Stage A R2 [H-A1-1]: read-only socket dir blocks unlink/write (EROFS) while connect() to the Broker socket still succeeds', async () => {
  const root = makeScratchDir('a1-r2-ro');
  const brokerDir = join(root, 'broker-private');
  const sockDir = join(root, 'sock-only');
  const agentDir = join(root, 'agent-work');
  mkdirSync(brokerDir, { recursive: true, mode: 0o700 });
  mkdirSync(sockDir, { recursive: true, mode: 0o700 });
  mkdirSync(agentDir, { recursive: true, mode: 0o700 });

  const sockPath = join(sockDir, 'broker.sock');
  const echo = createNetServer((s) => { s.on('data', () => s.end('BROKER_PONG')); s.on('error', () => {}); });
  await new Promise((res, rej) => { echo.once('error', rej); echo.listen(sockPath, res); });

  const built = buildStrictBwrapArgs({
    agentWorkDir: agentDir,
    socketDir: sockDir,
    brokerStateDir: brokerDir,
    command: process.execPath,
    args: ['-v'],
  });
  assert.equal(built.ok, true);
  const sockIdx = built.bwArgs.indexOf('/run/broker');
  assert.ok(sockIdx > 0);
  assert.equal(built.bwArgs[sockIdx - 2], '--ro-bind', 'socket dir must be mounted read-only');

  const probe = join(agentDir, 'ro-probe.mjs');
  writeFileSync(probe, [
    "import { unlinkSync, writeFileSync } from 'node:fs';",
    "import net from 'node:net';",
    "const out = {};",
    "try { unlinkSync('/run/broker/broker.sock'); out.unlink = 'SUCCEEDED'; } catch (e) { out.unlink = e.code; }",
    "try { writeFileSync('/run/broker/agent_dropped.txt', 'pwned'); out.write = 'SUCCEEDED'; } catch (e) { out.write = e.code; }",
    "try { unlinkSync('/run/broker'); out.rmdir = 'SUCCEEDED'; } catch (e) { out.rmdir = e.code; }",
    "out.connect = await new Promise((resolve) => {",
    "  const c = net.connect('/run/broker/broker.sock');",
    "  let buf = '';",
    "  c.on('data', (d) => { buf += d; });",
    "  c.on('end', () => resolve(buf));",
    "  c.on('error', (e) => resolve('ERR:' + e.code));",
    "  c.on('connect', () => c.write('PING'));",
    "});",
    "console.log(JSON.stringify(out));",
  ].join('\n'), { mode: 0o600 });

  try {
    const run = await runInStrictSandbox({
      agentWorkDir: agentDir,
      socketDir: sockDir,
      brokerStateDir: brokerDir,
      command: process.execPath,
      args: ['/work/ro-probe.mjs'],
    });
    assert.equal(run.ok, true, 'probe failed: ' + run.stderr);
    const out = JSON.parse(run.stdout.trim());
    assert.equal(out.unlink, 'EROFS');
    assert.equal(out.write, 'EROFS');
    assert.notEqual(out.rmdir, 'SUCCEEDED');
    assert.equal(out.connect, 'BROKER_PONG');
    assert.equal(existsSync(sockPath), true, 'host socket must survive');
    assert.equal(existsSync(join(sockDir, 'agent_dropped.txt')), false, 'no host file may be created');
  } finally {
    await new Promise((res) => echo.close(res));
    rmSync(root, { recursive: true, force: true });
  }
});

test('Stage A R2 [M-A1-1]: extraRoBinds symlink pointing to brokerStateDir (or inside it) fails closed with STRICT_SANDBOX_OVERLAP_DENIED', () => {
  const root = makeScratchDir('a1-r2-sym');
  const brokerDir = join(root, 'broker-private');
  const subDir = join(brokerDir, 'keys');
  const agentDir = join(root, 'agent-work');
  const linksDir = join(root, 'links');
  mkdirSync(subDir, { recursive: true, mode: 0o700 });
  mkdirSync(agentDir, { recursive: true, mode: 0o700 });
  mkdirSync(linksDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(brokerDir, 'secret.txt'), 'BROKER_SECRET_FIXTURE', { mode: 0o600 });

  const linkToBroker = join(linksDir, 'harmless-link');
  const linkInside = join(linksDir, 'harmless-inner-link');
  const linkElsewhere = join(linksDir, 'ok-link');
  const elsewhere = join(root, 'public-data');
  mkdirSync(elsewhere, { recursive: true, mode: 0o700 });
  symlinkSync(brokerDir, linkToBroker);
  symlinkSync(subDir, linkInside);
  symlinkSync(elsewhere, linkElsewhere);

  try {
    for (const src of [linkToBroker, linkInside]) {
      for (const bind of [src, { src, dst: '/ro-extra' }]) {
        const r = buildStrictBwrapArgs({
          agentWorkDir: agentDir,
          brokerStateDir: brokerDir,
          extraRoBinds: [bind],
          command: process.execPath,
          args: ['-v'],
        });
        assert.equal(r.ok, false, 'symlink bind must be rejected: ' + src);
        assert.equal(r.code, 'STRICT_SANDBOX_OVERLAP_DENIED');
      }
    }
    // brokerStateDir given through a symlink is also resolved
    const brokerLink = join(linksDir, 'broker-alias');
    symlinkSync(brokerDir, brokerLink);
    const alias = buildStrictBwrapArgs({
      agentWorkDir: agentDir,
      brokerStateDir: brokerLink,
      extraRoBinds: [brokerDir],
      command: process.execPath,
      args: ['-v'],
    });
    assert.equal(alias.ok, false);
    assert.equal(alias.code, 'STRICT_SANDBOX_OVERLAP_DENIED');

    // Non-overlapping symlink remains allowed
    const ok = buildStrictBwrapArgs({
      agentWorkDir: agentDir,
      brokerStateDir: brokerDir,
      extraRoBinds: [{ src: linkElsewhere, dst: '/ro-extra' }],
      command: process.execPath,
      args: ['-v'],
    });
    assert.equal(ok.ok, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Stage A R2 [I-A1-1]: cold-spawn benchmark probes bwrap outside the timed loop and totals the same per-sample durations', () => {
  const src = readFileSync(join(process.cwd(), 'tools', 'bench-stageA.mjs'), 'utf8');
  const probeIdx = src.indexOf('const spawnProbe = probeBwrap();');
  const loopIdx = src.indexOf('for (let i = 0; i < SPAWN_ITERS; i++)');
  assert.ok(probeIdx > 0 && loopIdx > probeIdx, 'probeBwrap must run before the cold-spawn loop');
  assert.ok(!src.includes('tSpawn0'), 'wall-clock total including probes must not be used');
  assert.ok(src.includes('const spawnTotalMs = spawnLats.reduce((a, b) => a + b, 0);'));
  assert.ok(src.includes('results.strict_cold_spawn = summarize(spawnLats, spawnTotalMs);'));
});
