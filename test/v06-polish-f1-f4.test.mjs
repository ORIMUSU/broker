// v0.6 polish regression tests for the offline audit findings F1-F4.
// F1: v0.5.0-rc1 presets ported (presets/, docs/PRESETS.md, "guard presets" CLI, --suite presets).
// F2: version strings report 0.8.0-rc1.
// F3: README describes the implemented argument-level policy (--arg-rules, docs/MCP-ARG-POLICY.md).
// F4: the strict-check.json sample referenced by docs/STRICT-DEPLOY.md ships at the documented path.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, mkdtempSync, mkdirSync, rmSync, statSync, chmodSync, writeFileSync } from 'node:fs';
import { join, dirname, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { checkArgRules } from '../src/mcp/arg-policy.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const GUARD = join(ROOT, 'bin', 'guard.mjs');
const SCRATCH = process.env.TMPDIR || join(ROOT, '.tmp-run');
const VERSION = '0.8.0-rc1';
const BT = String.fromCharCode(96);
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
const guard = (args, opts = {}) => spawnSync(process.execPath, [GUARD, ...args], { encoding: 'utf8', cwd: ROOT, ...opts });

// ---------- F1 ----------
test('F1: the three built-in presets ship and pass checkArgRules', () => {
  for (const n of ['github-pr-guard', 'outbound-allowlist', 'refund-cap']) {
    const p = join(ROOT, 'presets', n + '.json');
    assert.ok(existsSync(p), p);
    assert.doesNotThrow(() => checkArgRules(JSON.parse(readFileSync(p, 'utf8'))), n);
  }
  assert.ok(existsSync(join(ROOT, 'docs', 'PRESETS.md')));
  assert.match(read('docs/PRESETS.md'), /0\.8\.0-rc1/);
  assert.doesNotMatch(read('docs/PRESETS.md'), /0\.5\.0-rc1/);
});

test('F1: guard presets list / init / help / error paths, alongside v0.6 deploy and remote-approve', () => {
  const list = guard(['presets', 'list', '--json']);
  assert.equal(list.status, 0, list.stderr);
  assert.deepEqual(JSON.parse(list.stdout).presets.map((p) => p.name), ['github-pr-guard', 'outbound-allowlist', 'refund-cap']);

  const help = guard(['--help']);
  assert.match(help.stdout, /guard presets list \[--json\] \| init <name>/);
  assert.match(help.stdout, /guard deploy \(check-strict/);
  assert.match(help.stdout, /guard remote-approve/);
  const phelp = guard(['presets', '--help']);
  assert.equal(phelp.status, 0, phelp.stderr);

  mkdirSync(SCRATCH, { recursive: true, mode: 0o700 });
  const tmp = mkdtempSync(join(SCRATCH, 'v06-polish-presets-'));
  try {
    const out = join(tmp, 'rules.json');
    const init = guard(['presets', 'init', 'github-pr-guard', '--out', out]);
    assert.equal(init.status, 0, init.stderr);
    assert.equal(statSync(out).mode & 0o777, 0o600);
    assert.equal(readFileSync(out, 'utf8'), read('presets/github-pr-guard.json'));
    const again = guard(['presets', 'init', 'github-pr-guard', '--out', out]);
    assert.notEqual(again.status, 0);
    assert.match(again.stderr, /GUARD_FILE_EXISTS/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const unknown = guard(['presets', 'init', 'no-such-preset']);
  assert.notEqual(unknown.status, 0);
  assert.match(unknown.stderr, /GUARD_PRESET_NOT_FOUND/);
  const bad = guard(['presets', 'frobnicate']);
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /GUARD_USAGE/);

  // v0.6 commands still dispatch
  const dep = guard(['deploy', 'init-docker', '--dry-run']);
  assert.equal(dep.status, 0, dep.stderr + dep.stdout);
});

test('F1: README and docs index reference the presets; run-tests knows --suite presets', () => {
  assert.match(read('README.md'), /## Try it in 5 minutes \(`0\.8\.0-rc1` presets & integration surfaces\)/);
  assert.match(read('README.md'), /\[docs\/PRESETS\.md\]\(docs\/PRESETS\.md\)/);
  assert.match(read('docs/README.md'), /\(PRESETS\.md\)/);
  assert.match(read('docs/README.md'), /\(REMOTE-APPROVAL\.md\)/);
  assert.match(read('docs/README.md'), /\(STRICT-DEPLOY\.md\)/);
  const r = spawnSync(process.execPath, [join(ROOT, 'tools', 'run-tests.mjs'), '--suite', 'bogus'], { encoding: 'utf8', cwd: ROOT });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /presets/);
});

// ---------- F2 ----------
test('F2: package.json, guard --version and guard --help report 0.8.0-rc1', () => {
  assert.equal(JSON.parse(read('package.json')).version, VERSION);
  assert.equal(guard(['--version']).stdout.trim(), 'guard ' + VERSION);
  assert.match(guard(['--help']).stdout.split('\n')[0], /\(ORIMUSU Broker 0\.8\.0-rc1\)/);
  const m = spawnSync(process.execPath, [join(ROOT, 'tools', 'guard-metrics.mjs'), '--version'], { encoding: 'utf8', cwd: ROOT });
  assert.match(m.stdout, /0\.8\.0-rc1/);
});

test('F2: current-version headings in README, QUICKSTART and docs say 0.8.0-rc1, not 0.4.0-rc1', () => {
  assert.match(read('README.md').split('\n')[0], /`0\.8\.0-rc1`/);
  assert.match(read('QUICKSTART.md').split('\n')[0], /`0\.8\.0-rc1`/);
  assert.match(read('docs/README.md').split('\n')[0], /`0\.8\.0-rc1`/);
  assert.match(read('docs/MCP-QUICKSTART.md').split('\n')[0], /`0\.8\.0-rc1`/);
  for (const f of ['README.md', 'QUICKSTART.md', 'docs/README.md', 'docs/PRESETS.md']) {
    assert.doesNotMatch(read(f).split('\n')[0], /0\.4\.0-rc1|0\.5\.0-rc1/, f);
  }
  assert.doesNotMatch(read('QUICKSTART.md'), /orimusu-broker-0\.4\.0-rc1/);
  assert.match(read('docs/VERSIONING.md'), /Linux\): \*\*0\.8\.0-rc1\*\*/);
});

// ---------- F3 ----------
test('F3: README no longer claims the level applies only to a whole tool and points to --arg-rules', () => {
  const s = read('README.md');
  assert.doesNotMatch(s, /The level applies to a whole tool, not to individual arguments\./);
  assert.match(s, /`--arg-rules FILE`/);
  assert.match(s, /\[docs\/MCP-ARG-POLICY\.md\]\(docs\/MCP-ARG-POLICY\.md\)/);
  assert.ok(existsSync(join(ROOT, 'docs', 'MCP-ARG-POLICY.md')));
});

// ---------- F4 ----------
test('F4: docs/STRICT-DEPLOY.md references ./strict-check.json and the sample ships there', () => {
  const doc = read('docs/STRICT-DEPLOY.md');
  const refs = [...doc.matchAll(/check-strict --config ([^\s`,]+)/g)].map((m) => m[0]);
  assert.ok(refs.includes('check-strict --config ./strict-check.json'));
  const refs2 = refs.filter((x) => x !== 'check-strict --config FILE'); // generic usage line
  assert.ok(refs.length >= 2, 'docs reference the config');
  for (const r of refs2) assert.equal(r, 'check-strict --config ./strict-check.json');
  assert.ok(existsSync(join(ROOT, 'strict-check.json')));
  const cfg = JSON.parse(read('strict-check.json'));
  assert.ok(!('rootDir' in cfg), 'rootDir omitted on purpose (state lives outside the credentials root)');
  for (const k of ['brokerUid', 'agentUid', 'stateDir', 'credentialsDir', 'secretFiles', 'allowedSignersPath', 'remoteApproval', 'env']) {
    assert.ok(k in cfg, 'sample field ' + k);
    assert.match(doc, new RegExp(String.fromCharCode(96) + k + String.fromCharCode(96)), 'docs describe ' + k);
  }
  assert.notEqual(cfg.brokerUid, cfg.agentUid);
  assert.ok(cfg.brokerUid > 0 && cfg.agentUid > 0);
});

test('F4: check-strict --config ./strict-check.json loads the bundled sample (no ENOENT) and reports structured findings', () => {
  const r = guard(['deploy', 'check-strict', '--config', './strict-check.json', '--json']);
  assert.doesNotMatch(r.stderr + r.stdout, /ENOENT|Failed to load strict config/);
  assert.notEqual(r.status, 2, 'config must load');
  const j = JSON.parse(r.stdout);
  assert.equal(typeof j.ok, 'boolean');
  assert.ok(Array.isArray(j.findings));
  assert.equal(j.checked.brokerUid, 10001);
  assert.equal(j.checked.agentUid, 10002);
  assert.equal(r.status, j.ok ? 0 : 1);
  for (const f of j.findings) assert.match(f.code, /^STRICT_/);
});

test('F4: the bundled sample passes (exit 0) once its layout exists with strict permissions', () => {
  mkdirSync(SCRATCH, { recursive: true, mode: 0o700 });
  const base = mkdtempSync(join(SCRATCH, 'v06-polish-strict-'));
  try {
    const cfg = JSON.parse(read('strict-check.json'));
    // Rebase the sample's absolute host paths under a scratch root, keeping the same relative layout.
    const rebase = (p) => join(base, p.replace(/^\//, ''));
    const local = {
      ...cfg,
      rootDir: base,
      stateDir: rebase(cfg.stateDir),
      credentialsDir: rebase(cfg.credentialsDir),
      secretFiles: cfg.secretFiles.map(rebase),
      allowedSignersPath: rebase(cfg.allowedSignersPath),
      executorPath: rebase(cfg.executorPath),
      channelDir: rebase(cfg.channelDir),
    };
    mkdirSync(local.stateDir, { recursive: true, mode: 0o700 });
    chmodSync(local.stateDir, 0o700);
    mkdirSync(local.credentialsDir, { recursive: true, mode: 0o700 });
    chmodSync(local.credentialsDir, 0o700);
    for (const f of local.secretFiles) { writeFileSync(f, 'placeholder-not-a-secret', { mode: 0o400 }); chmodSync(f, 0o400); }
    mkdirSync(dirname(local.allowedSignersPath), { mode: 0o700 }); chmodSync(dirname(local.allowedSignersPath), 0o700);
    writeFileSync(local.allowedSignersPath, 'approver@example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly1234567890\n', { mode: 0o644 });
    chmodSync(local.allowedSignersPath, 0o644);
    mkdirSync(dirname(local.executorPath), { recursive: true }); writeFileSync(local.executorPath, ''); chmodSync(local.executorPath, 0o644);
    mkdirSync(local.channelDir, { recursive: true }); chmodSync(local.channelDir, 0o2750);
    const cfgPath = join(base, 'strict-check.json');
    writeFileSync(cfgPath, JSON.stringify(local), { mode: 0o600 });
    const r = guard(['deploy', 'check-strict', '--config', cfgPath, '--json']);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.equal(JSON.parse(r.stdout).ok, true);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test('F4: a missing strict config still fails closed with exit 2 (not silently accepted)', () => {
  const r = guard(['deploy', 'check-strict', '--config', './no-such-strict-check.json']);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Failed to load strict config/);
});

// ---------- M-V1: npm tarball packaging (presets, strict-check sample, deploy kit) and packaged Markdown links ----------
function packList() {
  const cache = join(SCRATCH, 'v06-polish-npm-cache');
  mkdirSync(cache, { recursive: true, mode: 0o700 });
  const r = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    cwd: ROOT, encoding: 'utf8',
    env: { ...process.env, npm_config_cache: cache, npm_config_offline: 'true', npm_config_update_notifier: 'false' },
  });
  assert.equal(r.status, 0, 'npm pack --dry-run failed: ' + r.stderr);
  return JSON.parse(r.stdout)[0].files.map((f) => f.path);
}

test('M-V1: package.json "files" ships presets/, strict-check.json and deploy/ in the npm tarball', () => {
  const files = JSON.parse(read('package.json')).files;
  for (const k of ['presets', 'strict-check.json', 'deploy']) assert.ok(files.includes(k), 'files includes ' + k);
  const packed = new Set(packList());
  for (const k of ['presets/github-pr-guard.json', 'presets/outbound-allowlist.json', 'presets/refund-cap.json', 'docs/PRESETS.md', 'strict-check.json',
    'deploy/docker/Dockerfile', 'deploy/docker/docker-compose.strict.yml', 'deploy/docker/.env.example', 'deploy/docker/README.md',
    'deploy/systemd/orimusu-broker.service', 'deploy/systemd/orimusu-broker-remote-approve.service']) {
    assert.ok(packed.has(k), 'tarball contains ' + k);
  }
  assert.ok(![...packed].some((f) => /\.(pem|key|p12|pfx)$/.test(f)), 'no key files packaged');
});

test('M-V1: every relative Markdown link in the packaged .md files resolves to a packaged file (0 broken)', () => {
  const packed = packList();
  const set = new Set(packed);
  let n = 0; const broken = [];
  for (const f of packed.filter((x) => x.endsWith('.md'))) {
    const s = read(f).replace(new RegExp(BT + BT + BT + '[\\s\\S]*?' + BT + BT + BT, 'g'), '');
    for (const m of s.matchAll(/\]\(([^)\s]+)\)/g)) {
      const t = m[1];
      if (/^(https?:|mailto:|#)/.test(t)) continue;
      n++;
      const p = resolve(dirname(join(ROOT, f)), decodeURI(t.split('#')[0]));
      const rel = relative(ROOT, p).split(sep).join('/');
      const present = p.startsWith(ROOT + sep) && (set.has(rel) || packed.some((x) => x.startsWith(rel + '/')));
      if (!present) broken.push(f + ' -> ' + t);
    }
  }
  assert.ok(n > 150, 'links checked: ' + n);
  assert.deepEqual(broken, []);
});

// ---------- L-V1: release pack script version checks ----------
test('L-V1: packaging/build-rc-pack.sh parses, checks guard --version against package.json and the MCP shell against the frozen SERVER_VERSION', () => {
  const syn = spawnSync('bash', ['-n', 'packaging/build-rc-pack.sh'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(syn.status, 0, syn.stderr);
  const sh = read('packaging/build-rc-pack.sh');
  assert.match(sh, /grep -q "\^guard \$VERSION\$"/);
  assert.match(sh, /MCP_VERSION=\$\(node -p /);
  assert.ok(sh.includes('grep -qxF "immune-guard-mcp $MCP_VERSION (package $VERSION)"'));
  assert.ok(sh.includes('grep -qxF "mcp-shell-admin $MCP_VERSION (package $VERSION)"'));
  assert.doesNotMatch(sh, /immune-guard-mcp \$VERSION\$"|mcp-shell-admin \$VERSION\$"/);
  assert.match(sh, /grep -q "\^guard-approve-mcp \$VERSION\$"/);
  const serverVersion = read('src/mcp/tool-table.mjs').split('SERVER_VERSION=')[1].split("'")[1];
  assert.equal(serverVersion, '0.4.0-rc1');
  assert.match(read('docs/VERSIONING.md'), /MCP shell version .* still .0\.4\.0-rc1./);
  for (const k of ['presets/refund-cap.json', 'strict-check.json', 'deploy/docker/Dockerfile']) assert.ok(sh.includes(k), 'pack script requires ' + k);
});

// ---------- I-V1 / I-V2 ----------
test('I-V1/I-V2: CHANGELOG has a 0.8.0-rc1 section and the README outbound-allowlist row matches docs/PRESETS.md', () => {
  assert.match(read('CHANGELOG.md'), /^## 0\.8\.0-rc1/m);
  assert.match(read('CHANGELOG.md'), /^## 0\.8\.0-rc1 — unreleased candidate/m);
  assert.equal((read('CHANGELOG.md').match(/^## Unreleased/gm) || []).length, 0);
  const row = read('README.md').split('\n').find((l) => l.startsWith('| [' + BT + 'outbound-allowlist' + BT + ']'));
  assert.ok(row.includes(BT + '#release-notes' + BT) && row.includes(BT + '#general' + BT), row);
});
