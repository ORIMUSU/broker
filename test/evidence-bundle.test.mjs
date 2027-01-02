// guard evidence: every journal type of a workspace, at the paths its configuration names.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sockDir } from './helpers/sock-dir.mjs';
import { sshSign } from '../src/mcp/gate-core.mjs';
import { gatePaths } from '../src/mcp/generic-gate.mjs';
import { appendGateHmacJournal, GATE_JOURNAL_SEGMENT_BYTES, gateJournalSegmentsDir } from '../src/mcp/gate-hmac-journal.mjs';
import { journal } from '../src/cli/guard-mcp-cards.mjs';
import { ledgerAppend, newRunId, scanWrite } from '../src/mcp/memory-ops.mjs';
import { RuntimeBehaviorMonitor } from '../src/security/runtime-monitor.mjs';
import { appendDlpAudit, inspectOutboundDlp } from '../src/security/dlp.mjs';
import { journalWrite } from '../src/actuator-journal.mjs';
import { openJournal as openWebhookJournal, WEBHOOK_JOURNAL_FILE } from '../src/webhook-broker.mjs';
import { DLP_JOURNAL } from '../src/actuate.mjs';
import { loadEvidenceKey } from '../src/evidence-key.mjs';
import { openEvidenceFile } from '../src/evidence.mjs';
import { loadConfig } from '../src/mcp/config.mjs';
import { evidencePathOf } from '../src/mcp/guard-wiring.mjs';
import { openBlockStoreCore } from '../src/mcp/block-store-core.mjs';
import { openNonceStoreCore } from '../src/mcp/nonce-store-core.mjs';
import { openReceiverJournal } from '../src/mcp/approval-receiver.mjs';
import { buildReleaseStatement, engageKillSwitch, initKillSwitch, KILL_SWITCH_RELEASE_NS, killSwitchPaths, releaseKillSwitch, verifyKillSwitchIntegrity } from '../src/security/kill-switch.mjs';
import { redactRow } from '../src/security/evidence-bundle.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'guard.mjs');
const LIB = join(ROOT, 'docs', 'recipes', 'lib');
const BASE = sockDir('eb-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
test.after(() => rmSync(BASE, { recursive: true, force: true }));
const guard = (...args) => { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 60000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; };
const ok = (...args) => { const r = guard(...args); assert.equal(r.rc, 0, args.join(' ') + '\n' + r.err + r.out); return r; };
const no = (code, ...args) => { const r = guard(...args); assert.equal(r.rc, 2, args.join(' ') + '\n' + r.err + r.out); assert.match(r.err, new RegExp('^guard: ' + code + '\n')); return r; };
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const put = (f, o) => { writeFileSync(f, JSON.stringify(o) + '\n', { mode: 0o600 }); chmodSync(f, 0o600); };
const rows = (f) => readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const hex = (n = 16) => randomBytes(n).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const TOKEN = 'ghp_' + 'a1B2c3D4'.repeat(5);

function workspace() {
  const root = join(BASE, 'r'); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  ok('init', '--dir', ws);
  const cfg = join(root, 'client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: [join(LIB, 'practice-payments-mcp.mjs'), '--ledger', join(root, 'l')] } } }));
  ok('mcp', 'wrap-config', '--config', cfg, '--dir', ws);
  return { root, ws, P: gatePaths(ws), key: join(ws, 'owner', 'owner_ed25519') };
}
function dlpRow(path, witnessPath = null) {
  const r = inspectOutboundDlp({ note: 'x ' + TOKEN }, { mode: 'block' });
  appendDlpAudit(path, { surface: 'test', server: 'payments', tool: 'stripe_refund', mode: r.mode, action: 'blocked', code: r.code, findings: r.findings, witnessPath });
}

test('every journal type is exported from the configured paths', { timeout: 180000 }, () => {
  const f = workspace(), { ws, P, root } = f;
  const nonce = hex(20);
  // Broker side
  const bkey = loadEvidenceKey(join(ws, 'broker', 'evidence-hmac.key')).hmac;
  const W = openWebhookJournal(join(ws, 'broker', WEBHOOK_JOURNAL_FILE), bkey); assert.ok(W.ok, W.code);
  journalWrite(W, bkey, { type: 'begin', attempt_id: 'a1', ref: 'r1', body_k: 'abcd', mode: 'observe' });
  journalWrite(W, bkey, { type: 'end', attempt_id: 'a1', mode: 'observe', outcome: 'DELIVERED', http_status: 200 });
  closeSync(W.fd);
  const wit = join(root, 'wit'); mkdirSync(wit, { mode: 0o700 });
  const bc = json(join(ws, 'broker', 'guard-broker.json'));
  const custom = join(root, 'ks');
  const [kt, blob] = readFileSync(f.key + '.pub', 'utf8').trim().split(/\s+/);
  const owner = { publicKey: kt + ' ' + blob };
  initKillSwitch(custom, { owner });
  initKillSwitch(join(ws, 'broker', 'kill-switch'), { owner });
  put(join(ws, 'broker', 'guard-broker.json'), { ...bc, dlp: { witness_path: join(wit, 'b.json') }, kill_switch: { dir: custom, required: true } });
  dlpRow(join(ws, 'broker', DLP_JOURNAL), join(wit, 'b.json'));
  const e = engageKillSwitch(custom, { scope: 'global', reason: 'stop' });
  const issued_at = new Date().toISOString();
  const signature = sshSign(f.key, KILL_SWITCH_RELEASE_NS, buildReleaseStatement({ scope: 'global', target: '*', seq: e.seq, nonce, reason: 'done', issued_at }));
  assert.ok(releaseKillSwitch(custom, { scope: 'global', seq: e.seq, nonce, reason: 'done', issued_at, signature }).ok);

  // Gate side
  put(P.config, { ...json(P.config), dlp: { witness_path: join(wit, 'g.json') } });
  dlpRow(P.dlpAudit, join(wit, 'g.json'));
  appendGateHmacJournal(P, { event: 'big', pad: 'z'.repeat(GATE_JOURNAL_SEGMENT_BYTES) });
  const argsSha = sha('args');
  appendGateHmacJournal(P, { server: 'payments', tool: 'stripe_refund', args_sha256: argsSha, args_summary: { customer_id: 'cabc', amount: 10 }, decision: 'ALLOW', outcome: 'DONE' });
  assert.ok(existsSync(gateJournalSegmentsDir(P.hmacJournal)));
  journal(P, { event: 'decide', card_id: hex(), after_decision: 'approved', note: 'seen ' + nonce }, (c) => { throw Error(c); });
  const margs = { memo: 'hello world', cookie: 'cookie-value-1', email: 'person@example.com' };
  ledgerAppend(P.memoryLedger, { run: { run_id: newRunId(), started_at: new Date().toISOString() }, server: 'payments', tool: 'remember', tier: 'LOGGED', decision: 'ALLOW', args: margs, args_sha256: argsSha, flags: scanWrite(margs) });
  const mon = new RuntimeBehaviorMonitor({ max_response_bytes: 10, server: 'payments', journalPath: P.runtimeMonitor });
  assert.ok(mon.inspect('stripe_refund', { content: [{ type: 'text', text: 'a long response' }] }).blocked);

  // Shell side, moved out of mcp/state
  const sd = join(root, 'shell'); mkdirSync(sd, { mode: 0o700 });
  const mc = join(ws, 'mcp', 'guard-mcp.json'), c = json(mc);
  put(mc, { ...c, block_store_path: join(sd, 'b.jsonl'), nonce_store_path: join(sd, 'n.jsonl'), approval_receiver: { ...c.approval_receiver, journal_path: join(sd, 'a.jsonl') } });
  const sc = loadConfig(mc);
  const env = { ownerUid: process.getuid(), now: Date.now };
  const bs = openBlockStoreCore(sc.block_store, env); assert.ok(bs.ok, bs.code); bs.store.close();
  const ns = openNonceStoreCore(sc.nonce_store, env); assert.ok(ns.ok, ns.code);
  assert.ok(ns.store.record(sha('clear')).ok); ns.store.close();
  openReceiverJournal(sc.approval_receiver.journal_path).append({ type: 'approve', request_id: hex() });
  const ev = openEvidenceFile(evidencePathOf(sc)); ev.append('decision', { decision: 'APPROVE', nonce }); ev.close();

  const out = join(root, 'out');
  const r = JSON.parse(ok('evidence', 'export', '--dir', ws, '--out', out, '--json').out);
  const names = r.journals.map((j) => j.journal).sort();
  assert.deepEqual(names, ['broker_dlp', 'broker_kill_switch', 'gate', 'gate_dlp', 'gate_memory', 'gate_monitor', 'gate_policy', 'kill_switch', 'kill_switch_default', 'shell_approvals', 'shell_blocks', 'shell_clear_nonces', 'shell_guard', 'webhook']);
  const B = (n) => rows(join(out, n + '.jsonl'));
  const all = readdirSync(out).map((n) => readFileSync(join(out, n), 'utf8')).join('\n');
  for (const x of [TOKEN, nonce, sha('clear'), 'person@example.com', 'cookie-value-1', readFileSync(P.hmacKey, 'utf8').trim(), root]) assert.ok(!all.includes(x), x);
  assert.equal(statSync(out).mode & 0o777, 0o700);
  assert.equal(B('webhook')[1].outcome, 'DELIVERED');
  assert.equal(B('gate').length >= 2, true);
  const g = B('gate').at(-1);
  assert.deepEqual([g.decision, g.args_sha256, g.args_summary.customer_id, g.segment_link, g.mac], ['ALLOW', argsSha, 'cabc', undefined, undefined]);
  assert.equal(B('gate_dlp')[0].event, 'dlp_inspection');
  assert.equal(B('broker_dlp')[0].findings[0].kind, 'secret');
  assert.equal(B('gate_monitor')[0].event, 'upstream_response_anomaly');
  assert.equal(B('gate_memory')[0].args.memo, 'hello world');
  assert.equal(B('shell_guard')[0].nonce, '[REDACTED]');
  assert.equal(B('kill_switch').at(-1).detail.nonce, '[REDACTED]');
  const m = json(join(out, 'evidence-manifest.json'));
  const kv = verifyKillSwitchIntegrity(custom);
  const km = m.files.find((x) => x.journal === 'kill_switch');
  assert.deepEqual([km.head, km.source], [{ seq: kv.journalSeq, chain: kv.journalTip }, 'outside workspace: kill-switch-journal.jsonl']);
  ok('evidence', 'verify', '--from', out, '--pubkey', f.key + '.pub');

  // damage in each journal is refused
  const again = (code) => { no(code, 'evidence', 'export', '--dir', ws, '--out', join(root, 'bad')); assert.ok(!existsSync(join(root, 'bad'))); };
  const damage = (p) => { const b0 = readFileSync(p); writeFileSync(p, Buffer.concat([b0, Buffer.from('{"seq":99}\n')])); again('EVIDENCE_JOURNAL_BAD'); writeFileSync(p, b0); };
  for (const p of [join(ws, 'broker', WEBHOOK_JOURNAL_FILE), P.hmacJournal, P.policyJournal, P.memoryLedger, P.dlpAudit, P.runtimeMonitor, sc.block_store.path, sc.nonce_store.path, evidencePathOf(sc), killSwitchPaths(custom).journal]) damage(p);
  const bd = join(ws, 'broker', DLP_JOURNAL), keep = readFileSync(bd);
  rmSync(bd); again('EVIDENCE_JOURNAL_BAD'); writeFileSync(bd, keep, { mode: 0o600 });

  // a shell config that does not load stops the export unless no shell journal is asked for
  chmodSync(sd, 0o755);
  again('EVIDENCE_CONFIG_BAD');
  ok('evidence', 'export', '--dir', ws, '--out', join(root, 'only'), '--only', 'webhook');
  chmodSync(sd, 0o700);
  renameSync(mc, mc + '.retired');
  ok('evidence', 'export', '--dir', ws, '--out', join(root, 'ret'), '--only', 'shell_guard');
});

test('digests, ids and times survive redaction', () => {
  for (let i = 0; i < 200; i++) {
    const row = { at: new Date(1767000000000 + i * 7777).toISOString(), args_sha256: sha('' + i), card_id: hex(), run_id: hex(8), request_id: 'p_' + hex(), expires_ms: 1767000000000 + i };
    assert.deepEqual(redactRow(row), row);
  }
  // M-S3R5-01: an ID that is itself a Luhn-valid 13 to 19 digit number is redacted like a card number
  assert.equal(redactRow({ run_id: '6537607885100058' }).run_id, '[REDACTED:credit_card]');
});
