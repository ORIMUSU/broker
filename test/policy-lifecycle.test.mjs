// Policies are verified when they are written, pinned and loaded; guard policy keeps and restores them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sockDir } from './helpers/sock-dir.mjs';
import { gatePolicy, TOOL } from './helpers/gate-policy.mjs';
import { PRESET_CATALOG, loadPreset } from '../src/cli/guard-presets-cli.mjs';
import { verifyPolicy } from '../src/security/policy-verifier.mjs';
import { loadGateConfig, policyWarnings } from '../src/mcp/generic-gate.mjs';
import { replayShadowEvents, promotePolicyToEnforce } from '../src/policy/shadow-replay.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('pl-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
const guard = (...a) => { const r = spawnSync(process.execPath, [BIN, ...a], { encoding: 'utf8', env: ENV, timeout: 40000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; };
const ok = (...a) => { const r = guard(...a); assert.equal(r.rc, 0, a.join(' ') + '\n' + r.err + r.out); return r; };
const js = (...a) => JSON.parse(ok(...a, '--json').out);
const read = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => writeFileSync(f, typeof o === 'string' ? o : JSON.stringify(o, null, 2) + '\n', { mode: 0o600 });
const broken = (key) => ({ [key]: { rules: [{ id: 'never', action: 'DENY', when: { amount: { gt: 10, lt: 1 } } }, { id: 'all', action: 'ALLOW', when: { amount: { gte: 0 } } }] } });
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + ++n); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws'); ok('init', '--dir', ws);
  return { root, ws, gp: join(ws, 'mcp-gate', 'gate.json') };
}

test('bundled presets, recipes and drafted policies pass without complaints', () => {
  for (const p of PRESET_CATALOG) {
    const { raw, parsed } = loadPreset(ROOT, p.name);
    assert.deepEqual(verifyPolicy(parsed, { raw, rulesOnly: true }), { ok: true, errors: [], warnings: [] }, p.name);
  }
  const rf = readFileSync(join(LIB, 'refund-cap-logged.json'), 'utf8');
  assert.deepEqual(verifyPolicy(JSON.parse(rf), { raw: rf, rulesOnly: true }), { ok: true, errors: [], warnings: [] });
  const d = js('policy', 'draft', '--from', join(ROOT, 'examples', 'sample-shadow.jsonl'));
  assert.deepEqual(d.warnings, []);
});

test('pin, load and policy commands verify by default', { timeout: 180000 }, () => {
  const f = fresh();
  const KEY = 'payments/stripe_refund';
  const client = join(f.root, 'client.json');
  put(client, { mcpServers: { payments: { command: process.execPath, args: [join(LIB, 'practice-payments-mcp.mjs'), '--ledger', join(f.root, 'l')] } } });
  const bad = join(f.root, 'bad.json'); put(bad, broken(KEY));
  const w = guard('mcp', 'wrap-config', '--config', client, '--dir', f.ws, '--arg-rules', bad);
  assert.notEqual(w.rc, 0); assert.match(w.err, /UNREACHABLE_RULE/);
  assert.equal(existsSync(f.gp), false);

  ok('mcp', 'wrap-config', '--config', client, '--dir', f.ws, '--arg-rules', join(LIB, 'refund-cap-logged.json'));
  const g = read(f.gp); g.classes[KEY] = 'LOGGED'; put(f.gp, g);
  const first = js('pin', 'mcp', '--dir', f.ws);
  assert.deepEqual(first.policy, { warnings: [] });
  const [s1] = js('policy', 'history', '--dir', f.ws).snapshots;
  assert.equal(s1.label, 'pin-mcp'); assert.equal(s1.pin_sha256, first.pin_sha256);

  // a repeated key or a dead DENY rule stops loading and pinning
  const good = readFileSync(f.gp, 'utf8');
  put(f.gp, good.replace('"classes": {', '"classes": {"' + KEY + '": "ALLOW",'));
  assert.throws(() => loadGateConfig(f.ws), (e) => e.code === 'MCP_GATE_CONFIG_BAD' && /DUPLICATE_JSON_KEY/.test(e.detail));
  assert.match(guard('pin', 'mcp', '--dir', f.ws).err, /DUPLICATE_JSON_KEY/);
  put(f.gp, { ...g, arg_rules: broken(KEY) });
  assert.match(guard('pin', 'mcp', '--dir', f.ws).err, /UNREACHABLE_RULE/);
  assert.equal(guard('policy', 'verify', '--dir', f.ws).rc, 1);
  put(f.gp, good);
  const h = guard('pin', 'http', '--dir', f.ws, '--no-executor', '--arg-rules', bad);
  assert.match(h.err, /UNREACHABLE_RULE/);
  assert.equal(readFileSync(f.gp, 'utf8'), good);

  // warnings do not stop the pin
  put(f.gp, { ...g, classes: { ...g.classes, [KEY]: 'ALLOW' }, output_fence: false });
  assert.deepEqual(policyWarnings(loadGateConfig(f.ws)).map((x) => x.code), ['PROTECTION_OFF']);
  const drift = js('policy', 'drift', '--dir', f.ws);
  assert.equal(drift.snapshot, s1.id);
  assert.deepEqual(drift.changes.map((c) => c.at), ['classes.' + KEY, 'output_fence']);
  const second = js('pin', 'mcp', '--dir', f.ws);
  assert.deepEqual(second.policy.warnings.map((x) => x.code), ['PROTECTION_OFF']);
  assert.equal(second.policy.changes_since_last_pin.length, 2);
  assert.match(ok('pin', 'mcp', '--dir', f.ws).out, /policy warnings \(1\)/);

  const e = js('policy', 'explain', '--dir', f.ws, '--tool', KEY, '--args', JSON.stringify({ customer_id: 'c1', amount: 9000, currency: 'USD' }));
  assert.equal(e.decision, 'APPROVE');
  const target = join(f.root, 't.json'); put(target, g);
  assert.equal(js('policy', 'diff', '--dir', f.ws, '--to', target).changes.length, 2);
  assert.equal(js('policy', 'snapshot', '--dir', f.ws, '--label', 'mine').label, 'mine');
  assert.equal(js('policy', 'rollback', '--dir', f.ws, '--snapshot', s1.id, '--dry-run').changes.length, 2);
  assert.equal(read(f.gp).output_fence, false);
  ok('policy', 'rollback', '--dir', f.ws, '--snapshot', s1.id);
  assert.deepEqual(read(f.gp), g);
  assert.equal(js('policy', 'verify', '--dir', f.ws).ok, true);
  const back = js('pin', 'mcp', '--dir', f.ws);
  assert.deepEqual(back.policy.warnings, []);
});

test('shadow replay and enforce refuse an invalid policy and enforce keeps the replaced one', { timeout: 60000 }, () => {
  const badP = gatePolicy({}, { arg_rules: broken(TOOL) });
  const rep = replayShadowEvents({ events: [], candidatePolicy: badP });
  assert.equal(rep.policy_validation_error, 'UNREACHABLE_RULE'); assert.equal(rep.exit_code, 1);
  assert.throws(() => promotePolicyToEnforce({ draft: badP }), (e) => e.code === 'UNREACHABLE_RULE');
  const f = fresh();
  const badFile = join(f.root, 'bad.json');
  put(badFile, '{"classes":{"*":"DENY"},"classes":{"*":"DENY"}}');
  const log = join(ROOT, 'examples', 'sample-shadow.jsonl');
  const r = guard('policy', 'replay', '--from', log, '--policy', badFile, '--json');
  assert.equal(r.rc, 1); assert.equal(JSON.parse(r.out).policy_validation_error, 'DUPLICATE_JSON_KEY');
  assert.match(guard('policy', 'enforce', '--draft', badFile).err, /DUPLICATE_JSON_KEY/);

  ok('pin', 'http', '--dir', f.ws, '--no-executor', '--http-only', '--class', 'payments/stripe_refund=APPROVE', '--decide', 'payments/stripe_refund=APPROVE');
  const before = read(f.gp);
  const draft = join(f.root, 'draft.json');
  put(draft, { classes: { '*': 'DENY', 'payments/stripe_refund': 'DENY' }, arg_rules: {} });
  const out = js('policy', 'enforce', '--draft', draft, '--dir', f.ws);
  assert.match(out.snapshot, /^[0-9]{6}$/);
  assert.equal(read(f.gp).classes['payments/stripe_refund'], 'DENY');
  ok('policy', 'rollback', '--dir', f.ws, '--snapshot', out.snapshot);
  assert.deepEqual(read(f.gp), before);
});
