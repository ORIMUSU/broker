// The conformance kit's report and command line. The live run shares the attack matrix run in test/matrix/wave1-matrix.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { canonicalJson } from '../src/security/governance-invariants.mjs';
import { matrixSuites, conformanceReport } from '../tools/conformance-kit.mjs';
import { scratchDir } from './helpers/matrix-scratch.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const KIT = join(ROOT, 'tools', 'conformance-kit.mjs');
const IDS = ['D.approve.gate', 'D.dlp.gate', 'D.ks.gate', 'D.poison.gate', 'D.replay.actuate', 'D.overload.http', 'O.rule.gate', 'O.pii.gate', 'O.cooldown.gate', 'O.tenant.gate', 'O.file-trash.actuate'];
const fake = () => ({ gate_pass: true, cases: IDS.map((id) => ({ group: id.startsWith('D.') ? 'default' : 'opt-in', id, entry: id.split('.').at(-1), expected: 'NO', code: 'NO', reached: false, passed: true, open: false })), legitimate_ops: [{ group: 'default', id: 'L.gate', entry: 'gate', expected: 'OK', code: 'OK', passed: true }] });
const noBwrap = { available: false, reason: 'no bwrap' };

test('conformance report keeps default and opt-in apart, writes --out and carries a SHA-256 digest', async () => {
  const s = scratchDir();
  try {
    const out = join(s.dir, 'report.json');
    const e = conformanceReport(fake(), noBwrap, out);
    assert.ok(existsSync(out));
    assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), e);
    const r = e.report;
    assert.equal(r.schema_version, 'orimusu-broker-conformance-v2');
    assert.equal(r.offline_only, true);
    assert.equal(r.external_dependencies, 0);
    assert.equal(r.verdict, 'CONFORMANT_PARTIAL');
    assert.equal(r.summary.total_suites, 13);
    assert.equal(r.summary.skipped_suites, 1);
    assert.equal(r.groups.default.blocked_total, 6);
    assert.equal(r.groups.opt_in.blocked_total, 5);
    assert.equal(r.suites.find((s) => s.id === 'opt_in_agent_sandbox').status, 'SKIPPED_NO_BWRAP');
    assert.equal(e.report_sha256, createHash('sha256').update(canonicalJson(r)).digest('hex'));
  } finally { s.remove(); }
});

test('a failed, open, missing or unassigned case makes the report non-conformant', async () => {
  const verdict = async (m) => conformanceReport(m, noBwrap).report;
  let m = fake(); Object.assign(m.cases[0], { passed: false, code: 'OK' });
  let r = await verdict(m);
  assert.equal(r.verdict, 'NON_CONFORMANT');
  assert.equal(r.groups.default.failed, 1); assert.equal(r.groups.opt_in.failed, 0);
  m = fake(); Object.assign(m.cases[6], { passed: false, open: true });
  r = await verdict(m);
  assert.equal(r.verdict, 'NON_CONFORMANT'); assert.equal(r.groups.opt_in.failed, 1);
  m = fake(); m.cases.splice(1, 1);
  assert.equal((await verdict(m)).verdict, 'NON_CONFORMANT');
  m = fake(); m.cases.push({ ...m.cases[0], id: 'setup.default' });
  assert.equal(matrixSuites(m).find((s) => s.id === 'default_unassigned').status, 'FAIL');
  m = fake(); m.legitimate_ops[0].passed = false;
  assert.equal((await verdict(m)).verdict, 'NON_CONFORMANT');
});


test('only a complete run is CONFORMANT; a failure overrides a skipped sandbox', () => {
  const ok = { id: 'O.sandbox', entry: 'cli', expected: 'hidden', code: 'hidden', passed: true };
  const sandbox = { available: true, version: 'test', cases: [ok], legitimate_ops: [] };
  assert.equal(conformanceReport(fake(), sandbox).report.verdict, 'CONFORMANT');
  assert.equal(conformanceReport(fake(), noBwrap).report.verdict, 'CONFORMANT_PARTIAL');
  const m = fake(); m.gate_pass = false;
  assert.equal(conformanceReport(m, noBwrap).report.verdict, 'NON_CONFORMANT');
  assert.equal(conformanceReport(fake(), { ...sandbox, cases: [{ ...ok, passed: false }] }).report.verdict, 'NON_CONFORMANT');
});

test('the MCP shell kill-switch cases belong to default_kill_switch and cannot be missing from a live result', () => {
  const shell = {
    cases: [{ group: 'default', id: 'D.ks-shell.mcp', entry: 'mcp-shell', expected: 'KILL_SWITCH_ACTIVE', code: 'KILL_SWITCH_ACTIVE', reached: false, passed: true }],
    legitimate_ops: [{ group: 'default', id: 'L.ks-shell-after', entry: 'mcp-shell', expected: 'DELIVERED', code: 'DELIVERED', passed: true }],
  };
  const kill = (s) => conformanceReport(fake(), noBwrap, null, s).report.suites.find((x) => x.id === 'default_kill_switch');
  const r = kill(shell);
  assert.equal(r.status, 'PASS');
  assert.deepEqual(r.entries, ['gate', 'mcp-shell']);
  assert.equal(conformanceReport(fake(), noBwrap, null, { ...shell, cases: ['D.ks-shell.mcp', 'D.ks-shell-approve.mcp', 'D.ks-shell-status.mcp'].map((id) => ({ ...shell.cases[0], id })), legitimate_ops: ['L.ks-shell-before', 'L.ks-shell-after'].map((id) => ({ ...shell.legitimate_ops[0], id })) }).report.suites.some((x) => x.id.endsWith('_unassigned')), false);
  assert.equal(r.blocked_total, 2);
  assert.equal(r.legitimate_total, 1);
  assert.match(r.name, /MCP shell/);
  assert.doesNotMatch(kill(null).name, /MCP shell|every entry/);
  assert.equal(kill({ cases: [], legitimate_ops: [] }).status, 'FAIL');
  shell.cases[0].passed = false;
  assert.equal(conformanceReport(fake(), noBwrap, null, shell).report.verdict, 'NON_CONFORMANT');
});

test('conformance kit command line', () => {
  const h = spawnSync(process.execPath, [KIT, '--help'], { encoding: 'utf8' });
  assert.equal(h.status, 0); assert.match(h.stdout, /conformance-kit\.mjs \[--out/);
  assert.equal(spawnSync(process.execPath, [KIT, '--op', 'x'], { encoding: 'utf8' }).status, 2);
});
