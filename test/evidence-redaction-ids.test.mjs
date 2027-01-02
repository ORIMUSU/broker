// L-S3R4-01 and M-S3R5-01: card numbers are redacted in every field, including ID fields; digests of the expected length and timestamps survive.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { redactRow } from '../src/security/evidence-bundle.mjs';
import { inspectOutboundDlp, luhnValid } from '../src/security/dlp.mjs';
import { avoidCardLike, idLooksLikeCard, randomIdHex, randomPrefixedId } from '../src/id-random.mjs';
import { newRunId } from '../src/mcp/memory-ops.mjs';

const RUN = '6537607885100058';
const CARD = '4242424242424242';
const RED = '[REDACTED:credit_card]';

function luhn(s) {
  let sum = 0;
  for (let i = 0; i < s.length; i++) {
    let d = Number(s[s.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

test('a fixed Luhn-valid value in an ID field is redacted, and digests and timestamps survive', () => {
  assert.equal(luhnValid(RUN), true);
  const digest = RUN + 'a'.repeat(48);
  const row = {
    run_id: RUN,
    request_id: 'p_' + RUN,
    nested: { card_id: RUN, use_id: RUN },
    args_sha256: digest,
    digest: 'sha256:' + RUN + 'b'.repeat(48),
    at: '2027-01-02T02:03:04.000Z',
    started_at: '2027-01-02T11:03:04+09:00',
    request_ids: [RUN, RUN],
  };
  assert.deepEqual(redactRow(row), {
    ...row,
    run_id: RED,
    request_id: 'p_' + RED,
    nested: { card_id: RED, use_id: RED },
    request_ids: [RED, RED],
  });
  // a card number after a prefix is redacted too; generated prefixed IDs avoid card-like digit runs
  assert.equal(redactRow({ request_id: 'p_' + RUN }).request_id, 'p_' + RED);
});

test('card numbers in free text, notes and ID fields are redacted', () => {
  const o = redactRow({ text: 'paid with ' + CARD, notes: CARD, run: 'run ' + RUN, message: 'contact person@example.com' });
  assert.equal(o.text, 'paid with ' + RED);
  assert.equal(o.notes, RED);
  assert.equal(o.run, 'run ' + RED);
  assert.equal(o.message, 'contact [REDACTED:email_address]');
  assert.deepEqual(redactRow({ run_id: RUN, notes: CARD }), { run_id: RED, notes: RED });
  assert.equal(redactRow({ run_id: 'paid with ' + CARD }).run_id, 'paid with ' + RED);
  assert.equal(redactRow({ run_id: '4242-4242-4242-4242' }).run_id, RED);
  assert.equal(redactRow({ timestamp: CARD }).timestamp, RED);
  assert.equal(redactRow({ sha256: CARD }).sha256, RED);
});

test('card-like values in non-ID fields and in user-supplied arguments are still redacted', () => {
  const o = redactRow({
    value: CARD,
    payment: { amount_ref: RUN },
    list: [CARD],
    args: { customer: CARD, request_id: CARD },
    args_summary: { run_id: RUN },
    content_sha256: 'x ' + CARD,
    at: 'seen ' + CARD,
  });
  assert.equal(o.value, RED);
  assert.deepEqual(o.list, [RED]);
  assert.equal(o.payment.amount_ref, RED);
  assert.equal(o.args.customer, RED);
  assert.equal(o.args.request_id, RED);
  assert.equal(o.args_summary.run_id, RED);
  assert.equal(o.content_sha256, 'x ' + RED);
  assert.equal(o.at, 'seen ' + RED);
  // secrets and sensitive keys are still removed
  const token = 'ghp_' + 'a1B2c3D4'.repeat(5);
  assert.ok(!JSON.stringify(redactRow({ request_id: token })).includes(token));
  assert.equal(redactRow({ session_id: RUN }).session_id, '[REDACTED]');
  // outbound DLP itself is unchanged
  assert.equal(inspectOutboundDlp({ run_id: CARD }, { mode: 'sanitize', check_pii: true }).sanitized.run_id, RED);
});

test('generated IDs never pass the Luhn check', () => {
  assert.equal(idLooksLikeCard(RUN), true);
  assert.equal(idLooksLikeCard('p_' + CARD), true);
  let state = 0x5eed1234;
  const next = () => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state; };
  const digits = (n) => { let s = ''; for (let i = 0; i < n; i++) s += String(next() % 10); return s; };
  const original = crypto.randomBytes;
  let calls = 0;
  crypto.randomBytes = (...args) => {
    const n = args[0];
    if (typeof n !== 'number') return original(...args);
    calls++;
    if (calls % 3 !== 0 && n >= 8) {
      const head = calls % 3 === 1 ? RUN : CARD;
      return Buffer.from(head + digits(n * 2 - 16), 'hex');
    }
    return Buffer.from(Array.from({ length: n }, () => (next() >>> 16) & 0xff));
  };
  syncBuiltinESMExports();
  try {
    for (let i = 0; i < 300; i++) {
      const ids = [newRunId(), randomIdHex(8), randomIdHex(12), randomIdHex(16), randomPrefixedId('http-', 8)];
      for (const id of ids) {
        assert.match(id, /^(?:http-)?[0-9a-f]+$/);
        const body = id.replace(/^http-/, '');
        // DLP looks at the whole value and at digit runs delimited by a non-alphanumeric character
        if (/^[0-9]+$/.test(body)) assert.equal(luhnValid(body), false, id);
        assert.equal(idLooksLikeCard(id), false, id);
        for (const run of body.match(/[0-9]{13,19}/g) || []) {
          if (run === body) assert.equal(luhn(run), false, id);
        }
      }
      assert.equal(ids[0].length, 16);
    }
  } finally {
    crypto.randomBytes = original;
    syncBuiltinESMExports();
  }
  assert.ok(calls > 1500, 'card-like candidates were regenerated: ' + calls);

  let seq = 0;
  const samples = [RUN, CARD, '0123456789abcdef'];
  assert.equal(avoidCardLike(() => samples[seq++]), '0123456789abcdef');
  assert.equal(seq, 3);
  assert.throws(() => avoidCardLike(() => RUN), /card number/);
});

test('sessions open when the clock itself passes the generic Luhn checksum, keeping format and uniqueness', async () => {
  const { createSessions } = await import('../src/session.mjs');
  let clock = 1798848000000;
  while (!luhn(String(clock))) clock++;
  assert.equal(idLooksLikeCard(String(clock)), true);
  assert.equal(luhnValid(String(clock)), false);
  let state = 0x1234abcd;
  const next = () => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state; };
  const hex = (n) => { let s = ''; for (let i = 0; i < n; i++) s += (next() >>> 28).toString(16); return s; };
  let calls = 0;
  const rand = () => {
    calls++;
    if (calls % 3 === 1) return RUN + 'a'.repeat(8) + '-abcdef01';
    return hex(24) + '-' + hex(8);
  };
  const rows = [];
  const sessions = createSessions({ evidence: { append: (type, f) => rows.push({ type, ...f }) }, now: () => clock, rand });
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const env = i % 2 ? 'E-P' : 'E-C';
    const s = sessions.open(env);
    assert.match(s.id, new RegExp('^' + env + '-' + clock + '-[0-9a-f]{24}-[0-9a-f]{8}$'));
    assert.equal(s.id.length, env.length + 1 + 13 + 1 + 24 + 1 + 8);
    const random = s.id.slice(env.length + 1 + 13 + 1);
    assert.equal(idLooksLikeCard(random), false, s.id);
    assert.equal(inspectOutboundDlp({ notes: s.id }, { mode: 'sanitize', check_pii: true }).sanitized.notes, s.id);
    assert.equal(sessions.get(s.id), s);
    seen.add(s.id);
  }
  assert.equal(seen.size, 200);
  assert.equal(rows.length, 200);
  assert.ok(calls > 200, 'card-like random suffixes were regenerated');

  // digits of the clock joined by a hyphen to the random suffix are avoided too
  const short = '1234567890';
  let tail = '';
  for (let d = 0; d <= 9; d++) if (luhn(short + '12345' + d)) tail = '12345' + d;
  const values = [tail + 'a', 'abcdef12'];
  let k = 0;
  const joined = createSessions({ evidence: { append() {} }, now: () => Number(short), rand: () => values[k++] });
  assert.equal(joined.open('E-C').id, 'E-C-' + short + '-abcdef12');
  assert.equal(k, 2);
});
