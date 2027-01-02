// M-S3R5-01: guard evidence export redacts card numbers in every field, including structural ID and digest fields.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sockDir } from './helpers/sock-dir.mjs';
import { canon } from '../src/canon.mjs';
import { chainAppend } from '../src/mcp/gate-core.mjs';
import { gatePaths } from '../src/mcp/generic-gate.mjs';
import { newRunId } from '../src/mcp/memory-ops.mjs';
import { randomIdHex, randomPrefixedId } from '../src/id-random.mjs';
import { createSessions } from '../src/session.mjs';
import { luhnValid } from '../src/security/dlp.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
const BIN = join(ROOT, 'bin', 'guard.mjs');
const BASE = sockDir('ec-', 30);
const ENV = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: BASE, TMPDIR: BASE, GUARD_NO_NATIVE_NOTIFY: '1', LANG: 'C' };
test.after(() => rmSync(BASE, { recursive: true, force: true }));
const guard = (...args) => { const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: ENV, timeout: 120000 }); return { rc: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }; };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const CARD = '4111111111111111';
const RUN = '6537607885100058';
const RED = '[REDACTED:credit_card]';

function workspace() {
  const root = join(BASE, 'w' + randomBytes(4).toString('hex')); mkdirSync(root, { mode: 0o700 });
  const ws = join(root, 'ws');
  const init = guard('init', '--dir', ws);
  assert.equal(init.rc, 0, init.err + init.out);
  const cfg = join(root, 'client.json');
  writeFileSync(cfg, JSON.stringify({ mcpServers: { payments: { command: process.execPath, args: ['server.mjs'] } } }));
  const wrap = guard('mcp', 'wrap-config', '--config', cfg, '--dir', ws);
  assert.equal(wrap.rc, 0, wrap.err + wrap.out);
  return { root, ws, journal: gatePaths(ws).policyJournal };
}

// append one record to the policy journal, a hash-chained journal whose rows keep their own fields
function appendPolicy(f, fields) {
  chainAppend(f.journal, { event: 'note', ...fields });
}

function exportBundle(f, name) {
  const out = join(f.root, name);
  const r = guard('evidence', 'export', '--dir', f.ws, '--out', out, '--only', 'gate_policy');
  return { ...r, out, text: existsSync(join(out, 'gate_policy.jsonl')) ? readFileSync(join(out, 'gate_policy.jsonl'), 'utf8') : '' };
}
const exported = (text) => text.split('\n').filter(Boolean).map((l) => JSON.parse(l));

test('card numbers in ID fields, ID arrays, nested IDs and digest fields are redacted by guard evidence export', () => {
  const f = workspace();
  appendPolicy(f, { run_id: CARD, request_ids: [CARD], ids: [CARD], outer: { run_id: CARD }, sha256: CARD, id: CARD, card_id: CARD, note: 'card ' + CARD });
  const r = exportBundle(f, 'cards');
  assert.equal(r.rc, 0, r.err + r.out);
  assert.ok(!r.text.includes(CARD), r.text);
  const row = exported(r.text).at(-1);
  assert.equal(row.run_id, RED);
  assert.deepEqual(row.request_ids, [RED]);
  assert.deepEqual(row.ids, [RED]);
  assert.equal(row.outer.run_id, RED);
  assert.equal(row.sha256, RED);
  assert.equal(row.id, RED);
  assert.equal(row.card_id, RED);
  assert.equal(row.note, 'card ' + RED);
});

test('a fixed Luhn-valid value in an ID field is redacted, while generated IDs are not', () => {
  assert.equal(luhnValid(RUN), true);
  const f = workspace();
  let clock = 1798848000000;
  const luhn = (s) => { let sum = 0; for (let i = 0; i < s.length; i++) { let d = Number(s[s.length - 1 - i]); if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; } sum += d; } return sum % 10 === 0; };
  while (!luhn(String(clock))) clock++;
  const sessions = createSessions({ evidence: { append() {} }, now: () => clock });
  const generated = {
    run_id: newRunId(),
    request_id: randomPrefixedId('p_', 16),
    card_id: randomIdHex(16),
    grant_id: randomIdHex(16),
    session: sessions.open('E-C').id,
  };
  const digest = sha('evidence');
  appendPolicy(f, { fixed_run_id: RUN, fixed_request_id: RUN, ...generated, args_sha256: digest, digest: 'sha256:' + digest, sha512: sha('a') + sha('b'), at: '2027-01-02T02:03:04.000Z', expires_ms: 1767000000000 });
  const r = exportBundle(f, 'generated');
  assert.equal(r.rc, 0, r.err + r.out);
  const row = exported(r.text).at(-1);
  assert.equal(row.fixed_run_id, RED);
  assert.equal(row.fixed_request_id, RED);
  for (const [k, v] of Object.entries(generated)) assert.equal(row[k], v, k);
  assert.equal(row.args_sha256, digest);
  assert.equal(row.digest, 'sha256:' + digest);
  assert.equal(row.sha512, sha('a') + sha('b'));
  assert.equal(row.at, '2027-01-02T02:03:04.000Z');
  assert.equal(row.expires_ms, 1767000000000);
  assert.ok(!r.text.includes(RUN));
});

test('a digest field that is not a digest of the expected length is redacted normally', () => {
  const f = workspace();
  appendPolicy(f, { sha256: CARD, args_sha256: RUN, digest: CARD, sha1: CARD });
  const r = exportBundle(f, 'digest');
  assert.equal(r.rc, 0, r.err + r.out);
  const row = exported(r.text).at(-1);
  assert.equal(row.sha256, RED);
  assert.equal(row.args_sha256, RED);
  assert.equal(row.digest, RED);
  assert.equal(row.sha1, RED);
});

test('export stops with EVIDENCE_CARD_LEAK when a card number remains after redaction', () => {
  const f = workspace();
  // redaction scans strings; a card stored as a JSON number is only caught by the post-check
  appendPolicy(f, { amount_ref: 4222222222222 });
  const r = exportBundle(f, 'leak');
  assert.equal(r.rc, 2, r.err + r.out);
  assert.match(r.err, /^guard: EVIDENCE_CARD_LEAK\n/);
  assert.ok(!existsSync(r.out));
  assert.ok(!r.err.includes('4222222222222'));
});
