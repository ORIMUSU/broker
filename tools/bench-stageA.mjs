#!/usr/bin/env node
// ORIMUSU Broker Stage A-1: Reproducible Performance Benchmark (light vs strict bwrap isolation)
// Measures throughput (ops/sec) and latency percentiles (p50, p95, p99) across:
//   1. allow          - Permitted action via Broker HTTP Surface
//   2. deny           - Policy-denied action via Broker HTTP Surface
//   3. dlp_ifc        - Outbound DLP + IFC taint inspection path
//   4. budget_reserve - Stateful cumulative budget reservation path
//   5. strict_spawn   - Cold-start bwrap namespace spawn overhead (strict profile)
// Usage: node tools/bench-stageA.mjs [--n 200] [--warmup 20] [--write-docs]
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import os from 'node:os';
import { createHttpSurfaceServer } from '../src/http/http-surface.mjs';
import { fileURLToPath } from 'node:url';
import {
  createUnixSocketHttpBridge,
  probeBwrap,
  runInStrictSandbox,
} from '../src/security/strict-sandbox.mjs';

const BT = String.fromCharCode(96);
const FENCE = BT + BT + BT;
const args = process.argv.slice(2);
const getArg = (flag, def) => {
  const i = args.indexOf(flag);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};
const ITERATIONS = Math.max(20, Number(getArg('--n', '200')));
const WARMUP = Math.max(5, Number(getArg('--warmup', '20')));
const SPAWN_ITERS = Math.max(10, Number(getArg('--spawn-n', '25')));
const WRITE_DOCS = args.includes('--write-docs');

function summarize(latenciesMs, totalMs) {
  const sorted = [...latenciesMs].sort((a, b) => a - b);
  const pct = (p) => {
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return Number(sorted[idx].toFixed(3));
  };
  const sum = sorted.reduce((a, b) => a + b, 0);
  const opsPerSec = totalMs > 0 ? (sorted.length / (totalMs / 1000)) : 0;
  return {
    samples: sorted.length,
    totalMs: Number(totalMs.toFixed(2)),
    opsPerSec: Number(opsPerSec.toFixed(1)),
    meanMs: Number((sum / sorted.length).toFixed(3)),
    p50Ms: pct(50),
    p95Ms: pct(95),
    p99Ms: pct(99),
    minMs: Number(sorted[0].toFixed(3)),
    maxMs: Number(sorted[sorted.length - 1].toFixed(3)),
  };
}

function createGateConfig(signersPath) {
  return {
    format: 'immune-guard-mcp-gate-v1',
    principal: 'owner@local',
    owner_signers: signersPath,
    upstreams: {},
    classes: {
      'payments/pay': 'LOGGED',
      'payments/budgeted': 'LOGGED',
      '*': 'DENY',
    },
    dlp: { enabled: true, mode: 'block', check_secrets: true, check_pii: false },
    ifc: { enabled: true, ttl_s: 3600 },
    cumulative_budget: { enabled: true, max_cumulative: 100000000, window_s: 3600 },
    arg_rules: {
      'payments/pay': {
        default_action: 'DENY',
        rules: [
          { id: 'small', action: 'LOGGED', risk: 'normal', reason: 'under 1000', when: { amount: { lte: 1000 } } },
        ],
      },
      'payments/budgeted': {
        default_action: 'DENY',
        cumulative_budget: { max_cumulative: 100000000, window_s: 3600 },
        rules: [
          { id: 'budget-ok', action: 'LOGGED', risk: 'normal', reason: 'budgeted', when: { amount: { lte: 1000 } } },
        ],
      },
    },
  };
}

const OPS = [
  {
    name: 'allow',
    label: 'Allowed operation (ALLOW)',
    expectedStatus: 200,
    payload: { server: 'payments', tool: 'pay', args: { amount: 100, memo: 'ok' } },
  },
  {
    name: 'deny',
    label: 'Policy-denied operation (DENY)',
    expectedStatus: 403,
    payload: { server: 'payments', tool: 'pay', args: { amount: 9999, memo: 'over-cap' } },
  },
  {
    name: 'budget_reserve',
    label: 'Cumulative budget reservation',
    expectedStatus: 200,
    payload: { server: 'payments', tool: 'budgeted', args: { amount: 10 } },
  },
  {
    name: 'dlp_ifc',
    label: 'DLP + IFC inspection (blocked secret)',
    expectedStatus: 403,
    payload: { server: 'payments', tool: 'pay', args: { amount: 50, note: 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2' } },
  },
];

async function runLightBench(baseUrl, token) {
  const headers = { 'content-type': 'application/json', authorization: 'Bearer ' + token };
  const results = {};
  for (const op of OPS) {
    const body = JSON.stringify(op.payload);
    for (let i = 0; i < WARMUP; i++) {
      const r = await fetch(baseUrl + '/v1/actions/propose', { method: 'POST', headers, body });
      await r.text();
    }
    const lats = [];
    const tAll0 = performance.now();
    for (let i = 0; i < ITERATIONS; i++) {
      const t0 = performance.now();
      const r = await fetch(baseUrl + '/v1/actions/propose', { method: 'POST', headers, body });
      const txt = await r.text();
      const dt = performance.now() - t0;
      if (r.status !== op.expectedStatus) {
        throw new Error('Light bench unexpected status for ' + op.name + ': ' + r.status + ' body=' + txt);
      }
      lats.push(dt);
    }
    const totalMs = performance.now() - tAll0;
    results[op.name] = summarize(lats, totalMs);
  }
  return results;
}

async function runStrictBench({ agentDir, sockDir, brokerDir, token, brokerPort }) {
  const workerPath = join(agentDir, 'strict-bench-worker.mjs');
  const workerCode = [
    "import http from 'node:http';",
    'const cfg = JSON.parse(process.env.BENCH_CFG);',
    'function postOnce(payloadStr) {',
    '  return new Promise((resolve, reject) => {',
    '    const req = http.request({',
    "      socketPath: '/run/broker/broker.sock',",
    "      path: '/v1/actions/propose',",
    "      method: 'POST',",
    '      headers: {',
    "        host: '127.0.0.1:' + cfg.brokerPort,",
    "        'content-type': 'application/json',",
    "        'content-length': Buffer.byteLength(payloadStr),",
    "        authorization: 'Bearer ' + cfg.token,",
    '      },',
    '    }, (res) => {',
    '      res.resume();',
    "      res.on('end', () => resolve(res.statusCode));",
    '    });',
    "    req.on('error', reject);",
    '    req.end(payloadStr);',
    '  });',
    '}',
    'const out = {};',
    'for (const op of cfg.ops) {',
    '  const payloadStr = JSON.stringify(op.payload);',
    '  for (let i = 0; i < cfg.warmup; i++) await postOnce(payloadStr);',
    '  const lats = [];',
    '  const tAll0 = performance.now();',
    '  for (let i = 0; i < cfg.iterations; i++) {',
    '    const t0 = performance.now();',
    '    const st = await postOnce(payloadStr);',
    '    const dt = performance.now() - t0;',
    "    if (st !== op.expectedStatus) throw new Error('Strict bench unexpected status for ' + op.name + ': ' + st);",
    '    lats.push(dt);',
    '  }',
    '  out[op.name] = { lats, totalMs: performance.now() - tAll0 };',
    '}',
    'console.log(JSON.stringify(out));',
  ].join('\n');
  writeFileSync(workerPath, workerCode, { mode: 0o600 });

  const run = await runInStrictSandbox({
    agentWorkDir: agentDir,
    socketDir: sockDir,
    brokerStateDir: brokerDir,
    allowLoopbackNet: false,
    timeoutMs: 120000,
    env: {
      BENCH_CFG: JSON.stringify({
        token,
        brokerPort,
        ops: OPS,
        warmup: WARMUP,
        iterations: ITERATIONS,
      }),
    },
    command: process.execPath,
    args: ['/work/strict-bench-worker.mjs'],
  });
  if (!run.ok) {
    throw new Error('Strict benchmark worker failed: ' + run.stderr);
  }
  const raw = JSON.parse(run.stdout.trim());
  const results = {};
  for (const op of OPS) {
    results[op.name] = summarize(raw[op.name].lats, raw[op.name].totalMs);
  }

  // Also measure cold-start bwrap + node spawn overhead.
  // [I-A1-1] Probe bwrap once BEFORE the timed loop; each timed sample uses the spawn
  // duration reported by runInStrictSandbox (which excludes its own availability probe),
  // and totalMs is the sum of those same per-sample durations, so meanMs and
  // totalMs / samples measure exactly the same scope.
  const spawnProbe = probeBwrap();
  if (!spawnProbe.ok) throw new Error('bwrap unavailable before cold-spawn measurement: ' + spawnProbe.reason);
  const spawnLats = [];
  for (let i = 0; i < SPAWN_ITERS; i++) {
    const r = await runInStrictSandbox({
      agentWorkDir: agentDir,
      socketDir: sockDir,
      brokerStateDir: brokerDir,
      allowLoopbackNet: false,
      command: process.execPath,
      args: ['-e', 'process.exit(0)'],
    });
    if (!r.ok) throw new Error('Strict spawn failed: ' + r.stderr);
    spawnLats.push(r.durationMs);
  }
  const spawnTotalMs = spawnLats.reduce((a, b) => a + b, 0);
  results.strict_cold_spawn = summarize(spawnLats, spawnTotalMs);
  return results;
}

function renderMarkdown(report) {
  const lines = [
    '# ORIMUSU Broker Stage A-1: Performance Benchmark (' + BT + 'light' + BT + ' vs ' + BT + 'strict' + BT + ')',
    '',
    'This report records reproducible throughput and latency measurements comparing the ' + BT + 'light' + BT + ' profile (same-namespace loopback HTTP) against the ' + BT + 'strict' + BT + ' profile (real Linux ' + BT + 'bwrap' + BT + ' mount/PID/IPC/user/network namespace isolation communicating exclusively over a mounted Unix domain socket ' + BT + '/run/broker/broker.sock' + BT + ').',
    '',
    '## Environment',
    '',
    '| Field | Value |',
    '|---|---|',
    '| Measured at (UTC) | ' + BT + report.environment.timestamp_utc + BT + ' |',
    '| Node.js | ' + BT + report.environment.node_version + BT + ' |',
    '| OS / Kernel | ' + BT + report.environment.platform + ' ' + report.environment.release + ' (' + report.environment.arch + ')' + BT + ' |',
    '| CPU | ' + BT + report.environment.cpu_model + BT + ' (' + report.environment.cpu_count + ' cores) |',
    '| Bubblewrap (' + BT + 'bwrap' + BT + ') | ' + BT + report.environment.bwrap_version + BT + ' |',
    '| Warmup / Measured Iterations | ' + report.config.warmup + ' warmup / ' + report.config.iterations + ' measured per operation (' + report.config.spawn_iterations + ' cold-start spawns) |',
    '',
    '## Steady-State Governance Throughput & Latency',
    '',
    '| Profile | Operation | Samples | Throughput (ops/sec) | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |',
    '|---|---|---:|---:|---:|---:|---:|---:|',
  ];

  for (const profile of ['light', 'strict']) {
    for (const op of OPS) {
      const m = report.results[profile][op.name];
      lines.push(
        '| ' + BT + profile + BT + ' | ' + op.label + ' | ' + m.samples + ' | **' + m.opsPerSec + '** | ' + m.p50Ms + ' | ' + m.p95Ms + ' | ' + m.p99Ms + ' | ' + m.meanMs + ' |'
      );
    }
  }

  const sp = report.results.strict.strict_cold_spawn;
  lines.push('');
  lines.push('## ' + BT + 'strict' + BT + ' Sandbox Cold-Start Spawn Overhead (' + BT + 'bwrap' + BT + ' + Node.js)');
  lines.push('');
  lines.push('| Metric | Samples | Throughput (spawns/sec) | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |');
  lines.push('|---|---:|---:|---:|---:|---:|---:|');
  lines.push('| Cold ' + BT + 'bwrap' + BT + ' + Node.js process spawn | ' + sp.samples + ' | ' + sp.opsPerSec + ' | ' + sp.p50Ms + ' | ' + sp.p95Ms + ' | ' + sp.p99Ms + ' | ' + sp.meanMs + ' |');
  lines.push('');
  lines.push('## Reproduction Command (source checkout)');
  lines.push('');
  lines.push(FENCE + 'bash');
  lines.push('node tools/bench-stageA.mjs --n ' + report.config.iterations + ' --warmup ' + report.config.warmup + ' --spawn-n ' + report.config.spawn_iterations);
  lines.push(FENCE);
  lines.push('');
  lines.push('Raw JSON artifact: [' + BT + 'docs/stageA1-benchmark.json' + BT + '](stageA1-benchmark.json).');
  lines.push('');
  return lines.join('\n');
}

async function main() {
  const probe = probeBwrap();
  if (!probe.ok) {
    console.error('bwrap unavailable:', probe.reason);
    process.exit(1);
  }

  const root = join(process.cwd(), '.tmp-run', 'bench-a1-' + process.pid + '-' + randomBytes(4).toString('hex'));
  const brokerDir = join(root, 'broker');
  const gateDir = join(brokerDir, 'mcp-gate');
  const sockDir = join(root, 'sock');
  const agentDir = join(root, 'agent');
  mkdirSync(gateDir, { recursive: true, mode: 0o700 });
  mkdirSync(sockDir, { recursive: true, mode: 0o700 });
  mkdirSync(agentDir, { recursive: true, mode: 0o700 });

  const signersPath = join(brokerDir, 'allowed_signers');
  const ownerKey = join(brokerDir, 'owner_ed25519');
  if (spawnSync('/usr/bin/ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', ownerKey, '-q']).status !== 0) throw new Error('ssh-keygen failed');
  writeFileSync(signersPath, 'owner@local ' + readFileSync(ownerKey + '.pub', 'utf8').trim() + '\n', { mode: 0o600 });
  writeFileSync(join(gateDir, 'gate.json'), JSON.stringify(createGateConfig(signersPath)), { mode: 0o600 });

  const executorModule = join(brokerDir, 'fixture-executor.mjs');
  writeFileSync(executorModule, 'export async function execute(req) { return { ok: true, amount: req.args.amount }; }\n', { mode: 0o600 });
  const pin = spawnSync(process.execPath, [fileURLToPath(new URL('../bin/guard.mjs', import.meta.url)), 'pin', 'http', '--dir', brokerDir, '--key', ownerKey, '--executor', executorModule], { encoding: 'utf8' });
  if (pin.status !== 0) throw new Error('guard pin http failed: ' + pin.stderr + pin.stdout);
  const srv = createHttpSurfaceServer({
    dir: brokerDir,
    host: '127.0.0.1',
    port: 0,
    executorModule,
  });
  const started = await srv.start();
  const token = srv.getToken();
  const baseUrl = 'http://127.0.0.1:' + started.port;

  const bridge = createUnixSocketHttpBridge({
    socketPath: join(sockDir, 'broker.sock'),
    targetHost: '127.0.0.1',
    targetPort: started.port,
  });
  await bridge.start();

  try {
    const light = await runLightBench(baseUrl, token);
    const cl = spawnSync(process.execPath, [fileURLToPath(new URL('../bin/guard.mjs', import.meta.url)), 'ifc', 'clear', '--dir', brokerDir, '--key', ownerKey], { encoding: 'utf8' });
    if (cl.status !== 0) throw new Error('guard ifc clear failed: ' + cl.stderr + cl.stdout);
    const strict = await runStrictBench({ agentDir, sockDir, brokerDir, token, brokerPort: started.port });

    const cpus = os.cpus();
    const report = {
      schema_version: 1,
      stage: 'A-1',
      environment: {
        timestamp_utc: new Date().toISOString(),
        node_version: process.version,
        platform: process.platform,
        release: os.release(),
        arch: process.arch,
        cpu_model: cpus[0] ? cpus[0].model : 'unknown',
        cpu_count: cpus.length,
        bwrap_version: probe.version,
      },
      config: {
        warmup: WARMUP,
        iterations: ITERATIONS,
        spawn_iterations: SPAWN_ITERS,
      },
      results: { light, strict },
    };

    if (WRITE_DOCS) {
      const jsonPath = resolve(process.cwd(), 'docs/stageA1-benchmark.json');
      const mdPath = resolve(process.cwd(), 'docs/STAGE-A1-BENCHMARK.md');
      writeFileSync(jsonPath, JSON.stringify(report, null, 2) + '\n');
      writeFileSync(mdPath, renderMarkdown(report));
    }

    console.log(JSON.stringify(report, null, 2));
  } finally {
    await bridge.stop();
    await srv.stop();
    rmSync(root, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
