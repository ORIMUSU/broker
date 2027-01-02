// guard backup: signed backup of the real journals and state, forward-only restore, anchored recovery and compaction.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync, closeSync, cpSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { sockDir } from '../helpers/sock-dir.mjs';
import { sshSign } from '../../src/mcp/gate-core.mjs';
import { gatePaths, claimIdempotency, checkIdempotency, idempotencyDigest, spendCard, loadGateConfig } from '../../src/mcp/generic-gate.mjs';
import { appendGateHmacJournal, verifyGateHmacJournal, gateRestoreCutoff, GATE_JOURNAL_SEGMENT_BYTES } from '../../src/mcp/gate-hmac-journal.mjs';
import { tryConsumeGateGrant } from '../../src/mcp/gate-grant.mjs';
import { openGateAnchor } from '../../src/mcp/gate-anchor.mjs';
import { openJournal, journalWrite, anchorBodyOf, canonLine } from '../../src/actuator-journal.mjs';
import { ANCHOR_DOMAIN, ANCHOR_CODES, createActuatorEngine, retireRestoredJournal } from '../../src/actuate.mjs';
import { loadEvidenceKey } from '../../src/evidence-key.mjs';
import { buildWitnessSink } from '../../src/anchor/config.mjs';
import { buildGrantStatement, GRANT_V2_NS } from '../../src/grant.mjs';
import { CumulativeBudgetTracker } from '../../src/security/velocity-budget.mjs';
import { ApprovalCooldownTracker } from '../../src/security/approval-ux.mjs';
import { checkKillSwitch } from '../../src/security/kill-switch.mjs';
import { delegationSha } from '../../src/delegation.mjs';
import { buildStatement } from '../../src/approval.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('bk-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
test.after(() => rmSync(BASE, { recursive: true, force: true }));
const guard = (...args) => { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 60000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; };
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const no = (code, ...args) => { const r = guard(...args); assert.equal(r.rc, 2, args.join(' ') + '\n' + r.err + r.out); assert.match(r.err, new RegExp('^guard: ' + code + '\\n')); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
const hex = (n = 16) => randomBytes(n).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const KEY = 'payments/stripe_refund';
const rule = json(join(LIB, 'refund-cap-logged.json'))[KEY];
let n = 0;
function fresh() {
  const root = join(BASE, 'r' + (++n)); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  const cfg = join(root, 'client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [join(LIB, 'practice-payments-mcp.mjs'), '--ledger', join(root, 'l')] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', ws, '--arg-rules', join(LIB, 'refund-cap-logged.json'));
  const P = gatePaths(ws);
  for (const d of [P.cards, P.spent, P.grants, P.grantUsage]) mkdirSync(d, { mode: 0o700, recursive: true });
  const key = join(root, 'signer'); cpSync(join(ws, 'owner', 'owner_ed25519'), key); cpSync(join(ws, 'owner', 'owner_ed25519.pub'), key + '.pub'); chmodSync(key, 0o600);
  return { root, ws, P, key, jf: join(ws, 'broker', 'actuator-journal.jsonl'), hmac: loadEvidenceKey(join(ws, 'broker', 'evidence-hmac.key')).hmac };
}
const spec = { domain: 'ajournal', badCode: 'ACTUATOR_JOURNAL_BAD', writeCode: 'W', anchor: { domain: ANCHOR_DOMAIN, codes: ANCHOR_CODES },
  anchorStats: (s) => ({ attempts: s.a, proofs: s.p.size, proofs_h: s.h }),
  init: () => ({ a: 0, p: new Set(), h: '0'.repeat(64) }),
  apply: (s, r) => { if (r.proof_k && (r.type === 'consume' || r.type === 'begin') && !s.p.has(r.proof_k)) { s.p.add(r.proof_k); s.h = sha(s.h + r.proof_k); } if (r.type === 'begin') s.a++; } };
function brokerRows(f, rows) {
  const J = openJournal(f.jf, f.hmac, spec);
  assert.ok(J.ok, J.code);
  for (const r of rows) journalWrite(J, f.hmac, r);
  const b = anchorBodyOf(J); closeSync(J.fd);
  return { ...b, mac: f.hmac(canonLine(b), ANCHOR_DOMAIN) };
}
function grant(f, id = hex(), issued = Date.now() - 1000, expires = Date.now() + 3600000) {
  const g = json(f.P.config); const key = g.owner_key ?? join(f.ws, 'owner', 'owner_ed25519');
  const k = existsSync(key) ? key : f.key;
  const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', k + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
  const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'bk', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 8, allow_high_risk: true,
    budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 60000, max_per_op: 6000 }, issued_at: new Date(issued).toISOString(), expires_at: new Date(expires).toISOString(), issuer_fingerprint: fp });
  writeFileSync(join(f.P.grants, id + '.grant'), bytes, { mode: 0o600 });
  writeFileSync(join(f.P.grants, id + '.grant.sig'), sshSign(k, GRANT_V2_NS, bytes), { mode: 0o600 });
  return id;
}
const useGrant = (f, nowMs = Date.now()) => tryConsumeGateGrant({ P: f.P, cfg: loadGateConfig(f.ws), server: 'payments', tool: 'stripe_refund', toolPolicy: rule, args: { customer_id: 'cabc', amount: 10, currency: 'USD' }, args_sha256: 'a'.repeat(64), nowMs });
const card = (f, expires = Date.now() + 600000) => { const id = hex(); put(join(f.P.cards, id + '.json'), { card_id: id, expires_at: new Date(expires).toISOString() }); writeFileSync(join(f.P.cards, id + '.sig'), 'x', { mode: 0o600 }); return id; };
const bk = (f, sub, ...a) => ['backup', sub, '--dir', f.ws, ...a];

test('backup is signed and a tampered backup is refused', { timeout: 90000 }, () => {
  const f = fresh(), out = join(f.root, 'b');
  brokerRows(f, [{ type: 'consume', request_id: 'r1', proof_k: 'p' }]);
  appendGateHmacJournal(f.P, { event: 'x' });
  no('BACKUP_UNSAFE_PATH', ...bk(f, 'create', '--out', join(f.ws, 'b')));
  ok(...bk(f, 'create', '--out', out));
  assert.ok(existsSync(join(out, 'tree', 'broker', 'actuator-journal.jsonl')));
  assert.ok(!existsSync(join(out, 'tree', 'owner', 'owner_ed25519')));
  no('BACKUP_EXISTS', ...bk(f, 'create', '--out', out));
  ok('backup', 'verify', '--from', out, '--pubkey', f.key + '.pub');
  const other = fresh();
  no('BACKUP_SIGNATURE_BAD', 'backup', 'verify', '--from', out, '--pubkey', other.key + '.pub');
  no('RESTORE_PATH_MISMATCH', ...bk(other, 'restore', '--from', out, '--pubkey', f.key + '.pub'));
  const t = join(out, 'tree', 'mcp-gate', 'gate.json');
  writeFileSync(t, readFileSync(t, 'utf8') + ' ');
  no('BACKUP_TAMPERED', ...bk(f, 'restore', '--from', out));
  writeFileSync(f.jf, readFileSync(f.jf, 'utf8').replace('r1', 'r9'));
  no('BACKUP_JOURNAL_BAD', ...bk(f, 'create', '--out', join(f.root, 'b2')));
  assert.ok(!existsSync(join(f.root, 'b2')));
});

test('restore fills missing records and never replaces newer local state', { timeout: 90000 }, () => {
  const f = fresh(), out = join(f.root, 'b');
  brokerRows(f, [{ type: 'consume', request_id: 'r1', proof_k: 'p' }]);
  appendGateHmacJournal(f.P, { event: 'x' });
  const c1 = card(f); spendCard(f.P, c1);
  const k1 = idempotencyDigest('one'), k2 = idempotencyDigest('two');
  claimIdempotency(f.P, k1, 'payments', 'stripe_refund', 'a', 'mcp-gate');
  const gid = grant(f); assert.ok(useGrant(f).matched);
  const usage = join(f.P.grantUsage, gid + '.jsonl');
  const c2 = card(f);
  put(join(f.P.g, 'cumulative-budget.json'), { v: 1, buckets: { a: [{ at: Date.now(), amount: 1 }] } });
  ok(...bk(f, 'create', '--out', out));
  const oldBroker = readFileSync(f.jf), oldAnchor = readFileSync(f.jf + '.anchor');
  // life goes on after the backup
  brokerRows(f, [{ type: 'consume', request_id: 'r2', proof_k: 'q' }]);
  spendCard(f.P, c2);
  claimIdempotency(f.P, k2, 'payments', 'stripe_refund', 'b', 'mcp-gate');
  assert.ok(useGrant(f).matched);
  appendGateHmacJournal(f.P, { event: 'y' });
  put(join(f.P.g, 'cumulative-budget.json'), { v: 1, buckets: { a: [{ at: Date.now(), amount: 5 }] } });
  const budget = readFileSync(join(f.P.g, 'cumulative-budget.json')), bnow = readFileSync(f.jf), unow = readFileSync(usage);
  // some files are lost
  rmSync(join(f.P.spent, c1)); rmSync(join(f.P.idempotency, k1 + '.json')); rmSync(f.P.hmacKey); rmSync(join(f.ws, 'broker', 'evidence-hmac.key'));
  const r = JSON.parse(ok(...bk(f, 'restore', '--from', out, '--json')).out);
  assert.equal(r.mode, 'repair'); assert.equal(r.restored.length, 4, JSON.stringify(r));
  for (const c of [c1, c2]) assert.ok(existsSync(join(f.P.spent, c)));
  for (const k of [k1, k2]) assert.ok(checkIdempotency(f.P, k, 'payments', 'stripe_refund', 'a'));
  assert.deepEqual(readFileSync(usage), unow); assert.deepEqual(readFileSync(f.jf), bnow);
  assert.deepEqual(readFileSync(join(f.P.g, 'cumulative-budget.json')), budget);
  assert.ok(verifyGateHmacJournal(f.P.hmacJournal, f.P.hmacKey).ok);
  // a grant file removed later is not revived
  const gb = readFileSync(join(f.P.grants, gid + '.grant')); rmSync(join(f.P.grants, gid + '.grant'));
  assert.ok(JSON.parse(ok(...bk(f, 'restore', '--from', out, '--json')).out).not_restored.includes('mcp-gate/grants/' + gid + '.grant'));
  assert.ok(!existsSync(join(f.P.grants, gid + '.grant')));
  writeFileSync(join(f.P.grants, gid + '.grant'), gb, { mode: 0o600 });
  // a missing usage ledger of a live grant is not put back from an older backup
  rmSync(usage); no('RESTORE_STATE_MISSING', ...bk(f, 'restore', '--from', out)); writeFileSync(usage, unow, { mode: 0o600 });
  rmSync(join(f.P.g, 'cumulative-budget.json')); no('RESTORE_STATE_MISSING', ...bk(f, 'restore', '--from', out)); writeFileSync(join(f.P.g, 'cumulative-budget.json'), budget, { mode: 0o600 });
  // a different key on disk stays and the restore stops
  const kb = readFileSync(f.P.hmacKey); writeFileSync(f.P.hmacKey, 'f'.repeat(64) + '\n');
  assert.equal(guard(...bk(f, 'restore', '--from', out)).rc, 2); assert.equal(readFileSync(f.P.hmacKey, 'utf8'), 'f'.repeat(64) + '\n');
  writeFileSync(f.P.hmacKey, kb);
  // a conflicting spending record is not overwritten
  const ir = join(f.P.idempotency, k1 + '.json'), ib = readFileSync(ir); put(ir, { ...json(ir), entry: 'other' });
  no('RESTORE_CONFLICT', ...bk(f, 'restore', '--from', out)); assert.equal(json(ir).entry, 'other'); writeFileSync(ir, ib);
  // --recover never overwrites an existing workspace
  no('RESTORE_TARGET_IN_USE', ...bk(f, 'restore', '--from', out, '--recover', '--pubkey', f.key + '.pub'));
  // a journal shorter than the backup is refused
  const out2 = join(f.root, 'b2'); ok(...bk(f, 'create', '--out', out2));
  writeFileSync(f.jf, oldBroker); writeFileSync(f.jf + '.anchor', oldAnchor);
  no('RESTORE_STATE_BEHIND', ...bk(f, 'restore', '--from', out2));
  // without an anchor a lost workspace is not rebuilt
  rmSync(f.ws, { recursive: true });
  no('RESTORE_STATE_MISSING', ...bk(f, 'restore', '--from', out, '--pubkey', f.key + '.pub'));
  no('RESTORE_ANCHOR_REQUIRED', ...bk(f, 'restore', '--from', out, '--recover', '--pubkey', f.key + '.pub'));
  assert.ok(!existsSync(f.ws));
});

test('anchored recovery retires earlier authority and refuses a stale backup', { timeout: 120000 }, async () => {
  const f = fresh(), out = join(f.root, 'b');
  const wd = join(f.root, 'w'); mkdirSync(wd, { mode: 0o700 });
  const wk = join(wd, 'wk'); writeFileSync(wk, randomBytes(32), { mode: 0o600 });
  const bc = join(f.ws, 'broker', 'guard-broker.json');
  put(bc, { ...json(bc), anchor: { require: 'all', witness: { dir: wd, key_path: wk } } });
  ok('pin', 'mcp', '--dir', f.ws);
  const body = brokerRows(f, [{ type: 'card', request_id: 'r1', op_kind: 'git.push_commits', plan_k: 'x', deadline: Date.now() + 600000, nonce: 'n' }, { type: 'approve', request_id: 'r1' },
    { type: 'grant', v: 1, grant_id: hex(), agent: 'a', op_kind: 'git.push_commits', target_kind: 'git_ref', target_pattern: 'x', max_uses: 3, issued_at: new Date().toISOString(), expires_at: new Date(Date.now() + 3600000).toISOString() }]);
  const sink = buildWitnessSink({ dir: wd, key_path: wk });
  assert.ok((await sink.publish(body)).ok);
  appendGateHmacJournal(f.P, { event: 'x' });
  await openGateAnchor(f.ws, f.P).anchorJournal();
  const c = card(f), gid = grant(f); assert.ok(useGrant(f).matched);
  const k = idempotencyDigest('z'); claimIdempotency(f.P, k, 'payments', 'stripe_refund', 'a', 'mcp-gate');
  ok(...bk(f, 'create', '--out', out));
  const keepDir = join(f.root, 'saved'); cpSync(f.ws, keepDir, { recursive: true });
  rmSync(f.ws, { recursive: true });
  const r = JSON.parse(ok(...bk(f, 'restore', '--from', out, '--recover', '--pubkey', f.key + '.pub', '--json')).out);
  assert.equal(r.mode, 'recover'); assert.deepEqual(r.retired.broker, { cards: 1, grants: 1 });
  const wait = Date.parse(r.issued_after) - Date.now(); assert.ok(wait > 240000 && wait <= 300000, r.issued_after);
  assert.ok(checkKillSwitch(join(f.ws, 'kill-switch'), {}).blocked);
  const rows = readFileSync(f.jf, 'utf8').trim().split('\n').map((l) => JSON.parse(l).type);
  assert.deepEqual(rows.slice(-3), ['burn', 'grant-revoke', 'restore']);
  ok('anchor', 'verify', '--dir', f.ws);
  assert.ok(existsSync(join(f.P.spent, c))); assert.ok(!existsSync(join(f.P.grants, gid + '.grant')));
  assert.ok(checkIdempotency(f.P, k, 'payments', 'stripe_refund', 'a'));
  assert.ok(!existsSync(join(f.ws, 'mcp', 'guard-mcp.json')));
  await openGateAnchor(f.ws, f.P).checkJournal();
  const bt = new CumulativeBudgetTracker({ max_cumulative: 10, statePath: join(f.P.g, 'cumulative-budget.json'), shared: true, strictState: true });
  assert.equal(bt.checkAndRecord({ amount: 1 }).code, 'BUDGET_RESTORE_HOLD');
  assert.ok(bt.checkAndRecord({ amount: 1, nowMs: Date.now() + 3700000 }).ok);
  const ct = new ApprovalCooldownTracker({ enabled: true, statePath: join(f.P.g, 'approval-cooldown.json'), shared: true, strictState: true });
  assert.equal(ct.checkAndRecord({ principal: 'p' }).code, 'COOLDOWN_RESTORE_HOLD');
  // the old grant put back by hand stays void, also after the journal rotated
  cpSync(join(keepDir, 'mcp-gate', 'grants'), f.P.grants, { recursive: true });
  assert.equal(useGrant(f).fallback_reason, 'GRANT_EXPIRED');
  appendGateHmacJournal(f.P, { event: 'pad', pad: 'x'.repeat(GATE_JOURNAL_SEGMENT_BYTES) });
  appendGateHmacJournal(f.P, { event: 'next' });
  const cold = spawnSync(process.execPath, ['--input-type=module', '-e', 'import {gatePaths} from ' + JSON.stringify(join(ROOT, 'src/mcp/generic-gate.mjs')) + ';import {gateRestoreCutoff} from ' + JSON.stringify(join(ROOT, 'src/mcp/gate-hmac-journal.mjs')) + ';console.log(gateRestoreCutoff(gatePaths(' + JSON.stringify(f.ws) + ')))'], { encoding: 'utf8', env: ENV });
  assert.equal(Number(cold.stdout.trim()), gateRestoreCutoff(f.P), cold.stderr); assert.ok(Number(cold.stdout) > Date.now());
  const later = gateRestoreCutoff(f.P) + 1000;
  grant(f, hex(), later, later + 3600000);
  assert.ok(useGrant(f, later + 1000).matched);
  // once the anchor moved on, the same backup is refused
  await openGateAnchor(f.ws, f.P).anchorJournal();
  rmSync(f.ws, { recursive: true });
  no('ANCHOR_ROLLBACK_DETECTED', ...bk(f, 'restore', '--from', out, '--recover', '--pubkey', f.key + '.pub'));
  assert.ok(!existsSync(f.ws));
});

test('a restored Broker journal refuses statements issued before the restore', async () => {
  const d = join(BASE, 'eng'); mkdirSync(d, { mode: 0o700 });
  const kf = join(d, 'k'); writeFileSync(kf, randomBytes(32), { mode: 0o600 });
  const { hmac } = loadEvidenceKey(kf), jf = join(d, 'actuator-journal.jsonl');
  const D = { v: 1, delegator: 'owner:s', agent: 'agent:a1', op_kind: 'http.request', target: { kind: 'counter', id_pattern: 'counter:*' }, conditions: [], expires_at: new Date(Date.now() + 3600000).toISOString(), approval: 'pre' };
  const m = { meta: { op_kind: 'http.request', tool: 'toy_http_request', target_kind: 'counter', exit: 'EXIT-SEND-PARTNER', control: ['to'], target_from: { arg: 'to', prefix: '', content_arg: 'text' }, resolve_network: true },
    resolveTarget(q) { const t = q.args.text; return { ok: true, plan: { target_kind: 'counter', target_id: q.args.to, facts: { chars: t.length }, body: { content: t }, body_digest: sha(t) } }; },
    async execute(p, k) { return { outcome: 'DELIVERED', record_ref: k, claims: { key: k } }; }, async verify() { return { reachable: true, found: false, observed: {} }; } };
  const engine = () => createActuatorEngine({ actuators: new Map([['http.request', m]]), ctxFor: () => ({}), journalFile: jf, hmac, delegations: { get: () => D }, agents: new Map([['agent:a1', new Set([1000])]]), approvalMode: 'test', verifier: async () => true, execTimeoutMs: 2000, selfUid: 4242 });
  const ask = (e) => { const now = Date.now(); const statement = buildStatement({ kind: 'approve', guard: 'g', epoch: 1, op: 'x', nonce: hex(), fp: 'f', labels: { c: 'public', i: 'high' }, recipient: { id: 'counter:c1' }, purpose: { text: 'p' }, reasons: [], issued_at: new Date(now - 1000).toISOString(), expires_at: new Date(now + 300000).toISOString(), policy: 'p', env: 'E-C', preview: { files: [], text: 'hello' } }).bytes.toString('utf8');
    return e.request({ request_id: hex(), agent: 'agent:a1', op_kind: 'http.request', delegation_sha: delegationSha(D), args: { to: 'counter:c1', text: 'hello' }, proof: { statement, sig: 'x' } }, { uid: 1000 }); };
  const first = await ask(engine()); assert.ok(!JSON.stringify(first).includes('IFC_PROOF_REUSED'), JSON.stringify(first));
  retireRestoredJournal(jf, hmac);
  const again = await ask(engine()); assert.match(JSON.stringify(again), /IFC_PROOF_REUSED/);
});

test('compaction archives expired cards and grants and keeps every live record', { timeout: 90000 }, () => {
  const f = fresh(), out = join(f.root, 'c');
  appendGateHmacJournal(f.P, { event: 'x' });
  const old = Date.now() - 10 * 86400000;
  const gone = card(f, old); spendCard(f.P, gone);
  const busy = card(f, old); spendCard(f.P, busy); appendGateHmacJournal(f.P, { phase: 'intent', card_id: busy, outcome: 'INTENT' });
  const recent = card(f, Date.now() - 3600000); spendCard(f.P, recent);
  const live = card(f); spendCard(f.P, live);
  const orphan = hex(); spendCard(f.P, orphan);
  const nd = join(f.P.g, 'remote-nonces'); mkdirSync(nd, { mode: 0o700, recursive: true });
  put(join(nd, 'a'.repeat(64) + '.json'), { card_id: gone }); put(join(nd, 'b'.repeat(64) + '.json'), { card_id: live });
  const k = idempotencyDigest('old'); claimIdempotency(f.P, k, 'payments', 'stripe_refund', 'a', 'mcp-gate');
  const g1 = grant(f, hex(), old - 3600000, old); put(join(f.P.grantUsage, g1 + '.jsonl'), { at_ms: old - 10, amount: 1 });
  const g2 = grant(f); assert.ok(useGrant(f).matched);
  const j0 = readFileSync(f.P.hmacJournal);
  const dry = JSON.parse(ok(...bk(f, 'compact', '--dry-run', '--json')).out);
  assert.deepEqual([dry.cards, dry.grants], [1, 1]); assert.ok(existsSync(join(f.P.cards, gone + '.json')));
  no('BACKUP_USAGE', ...bk(f, 'compact'));
  assert.match(no('GUARD_USAGE', 'backup').err, /wait more than 5 minutes/);
  ok(...bk(f, 'compact', '--out', out));
  assert.ok(existsSync(join(out, 'tree', 'mcp-gate', 'spent', gone)));
  assert.ok(!existsSync(join(f.P.cards, gone + '.json')) && !existsSync(join(f.P.cards, gone + '.sig')) && !existsSync(join(f.P.spent, gone)) && !existsSync(join(nd, 'a'.repeat(64) + '.json')));
  assert.ok(!existsSync(join(f.P.grants, g1 + '.grant')) && !existsSync(join(f.P.grantUsage, g1 + '.jsonl')));
  for (const id of [busy, recent, live, orphan]) assert.ok(existsSync(join(f.P.spent, id)));
  assert.ok(existsSync(join(nd, 'b'.repeat(64) + '.json')) && existsSync(join(f.P.grantUsage, g2 + '.jsonl')));
  assert.ok(checkIdempotency(f.P, k, 'payments', 'stripe_refund', 'a'));
  assert.deepEqual(readFileSync(f.P.hmacJournal), j0);
  // restoring that archive brings back no card or grant
  ok(...bk(f, 'restore', '--from', out));
  assert.ok(!existsSync(join(f.P.cards, gone + '.json')) && !existsSync(join(f.P.grants, g1 + '.grant')));
});

test('a chained Grant v2 at the gate spends from its parent and needs it', { timeout: 60000 }, () => {
  const f = fresh();
  const t0 = Date.now() - 2000, t1 = t0 + 3600000;
  const cfg = json(f.P.config), k = existsSync(cfg.owner_key ?? join(f.ws, 'owner', 'owner_ed25519')) ? (cfg.owner_key ?? join(f.ws, 'owner', 'owner_ed25519')) : f.key;
  const fp = spawnSync('/usr/bin/ssh-keygen', ['-lf', k + '.pub'], { encoding: 'utf8' }).stdout.trim().split(/\s+/)[1];
  const putG = (id, o = {}) => {
    const bytes = buildGrantStatement({ v: 2, grant_id: id, agent: 'bk', op_kind: rule.grant.op_kind, target_kind: rule.grant.target_kind, target_pattern: 'c*', max_uses: 2, allow_high_risk: true,
      budget: { metric: rule.grant.metric, unit: rule.grant.unit, max_total: 60000, max_per_op: 6000 }, issued_at: new Date(t0).toISOString(), expires_at: new Date(t1).toISOString(), issuer_fingerprint: fp, ...o });
    writeFileSync(join(f.P.grants, id + '.grant'), bytes, { mode: 0o600 });
    writeFileSync(join(f.P.grants, id + '.grant.sig'), sshSign(k, GRANT_V2_NS, bytes), { mode: 0o600 });
  };
  const parent = 'f'.repeat(32), a = '0'.repeat(32), b = '1'.repeat(32);
  putG(parent);
  putG(b, { parent_grant_id: parent, max_uses: 3 });
  const used = (id) => readFileSync(join(f.P.grantUsage, id + '.jsonl'), 'utf8').trim().split('\n').length;
  assert.equal(useGrant(f).grant_id, parent);   // b widens its parent
  putG(a, { parent_grant_id: parent, target_pattern: 'ca*' });
  assert.equal(useGrant(f).grant_id, a);
  assert.deepEqual([used(a), used(parent)], [1, 2]);
  assert.equal(useGrant(f).matched, false);
  rmSync(join(f.P.grants, parent + '.grant'));
  assert.equal(useGrant(f).fallback_reason, 'GRANT_PARENT_MISSING');
});
