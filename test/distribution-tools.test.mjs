// Development-only tools stay in the repository, and what ships depends only on shipped files.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { scratchDir } from './helpers/matrix-scratch.mjs';
import { distFiles } from '../packaging/dist-sums.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ONLY = ['run-tests.mjs', 'bench-stageA.mjs', 'check-platform-compat.mjs', 'generate-supply-chain.mjs', 'guard-live-e2e.mjs', 'live-e2e-brief.mjs'].map((n) => 'tools/' + n);
const s = scratchDir();
test.after(() => s.remove());
const r = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 16 << 20, env: { ...process.env, npm_config_cache: join(s.dir, 'npm'), npm_config_offline: 'true', npm_config_update_notifier: 'false' } });
assert.equal(r.status, 0, r.stderr);
const shipped = new Set(JSON.parse(r.stdout)[0].files.map((f) => f.path));

test('development-only tools are kept in the repository and left out of the package', () => {
  for (const f of REPO_ONLY) { assert.ok(existsSync(join(ROOT, f)), f); assert.ok(!shipped.has(f), f + ' is shipped'); }
  for (const f of ['tools/run-matrix.mjs', 'tools/matrix-entrypoints.mjs', 'tools/conformance-kit.mjs', 'tools/check-governance-invariants.mjs', 'tools/discord-mock-receiver.mjs']) assert.ok(shipped.has(f), f);
});

test('shipped modules load only shipped files', () => {
  const missing = [];
  for (const f of shipped) {
    if (!f.endsWith('.mjs')) continue;
    const src = readFileSync(join(ROOT, f), 'utf8');
    const deps = [];
    for (const m of src.matchAll(/(?:from\s*|import\s*\(\s*|import\s+)['"](\.{1,2}\/[^'"]+)['"]/g)) deps.push(normalize(join(dirname(f), m[1])));
    for (const m of src.matchAll(/join\(\s*(?:ROOT|WT|root|rootDir)\s*,\s*((?:'[\w.-]+'\s*,?\s*)+)\)/g)) deps.push([...m[1].matchAll(/'([\w.-]+)'/g)].map((x) => x[1]).join('/'));
    for (const m of src.matchAll(/join\(\s*(?:ROOT|WT|root|rootDir)\s*,\s*'((?:tools|bin|src|config|examples)\/[\w./-]+)'\s*\)/g)) deps.push(m[1]);
    for (const d of deps) if (/\.(mjs|js|json|c|py|sh)$/.test(d) && existsSync(join(ROOT, d)) && !shipped.has(d)) missing.push(f + ' -> ' + d);
  }
  assert.deepEqual(missing, []);
});

test('SHA256SUMS.dist lists exactly the shipped files with their current sha256', () => {
  assert.ok(shipped.has('SHA256SUMS.dist'));
  const lines = readFileSync(join(ROOT, 'SHA256SUMS.dist'), 'utf8').split('\n').filter(Boolean).map((l) => { const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(l); assert.ok(m, l); return [m[2], m[1]]; });
  const names = lines.map(([f]) => f);
  const want = [...shipped].filter((f) => f !== 'SHA256SUMS' && f !== 'SHA256SUMS.dist').sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  assert.deepEqual(names, want, 'run bash packaging/update-sums.sh');
  const all = readFileSync(join(ROOT, 'SHA256SUMS'), 'utf8').split('\n').filter(Boolean).map((l) => l.slice(66));
  assert.deepEqual(distFiles(all, JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).files), want);
  assert.deepEqual(lines.filter(([f, h]) => createHash('sha256').update(readFileSync(join(ROOT, f))).digest('hex') !== h).map(([f]) => f), []);
});
