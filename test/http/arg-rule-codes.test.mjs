// HTTP answers an arg_rules refusal with the code the MCP gate uses and keeps the reason text apart.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Harness, note } from '../../tools/matrix-entrypoints.mjs';
import { scratchDir } from '../helpers/matrix-scratch.mjs';

const s = scratchDir();
const H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });

test('arg_rules refusals carry the same code on HTTP and the MCP gate', { timeout: 120000 }, async () => {
  const f = H.fresh();
  H.wrap(f, { rules: { record: {
    required_keys: ['amount'], forbidden_keys: ['override'], allow_unknown_keys: false, allowed_keys: ['note', 'amount'], default_action: 'DENY',
    rules: [
      { id: 'negative', action: 'DENY', risk: 'HIGH', reason: 'NEGATIVE_AMOUNT', when: { amount: { lt: 0 } } },
      { id: 'small', action: 'LOGGED', risk: 'normal', reason: 'small', when: { amount: { gte: 1, lte: 100 } } },
    ] } } });
  H.pin(f);
  await H.both(f, async (m, h) => {
    const cases = [
      [note({ amount: -1 }), 'MCP_ARG_RULE_DENIED', 'NEGATIVE_AMOUNT'],
      [note({ amount: 500 }), 'MCP_ARG_NO_MATCH_DENIED', 'no argument rule matched (fail-closed DENY)'],
      [note(), 'MCP_ARG_MISSING_REQUIRED_KEY', 'missing required argument key: amount'],
      [note({ amount: 5, override: true }), 'MCP_ARG_FORBIDDEN_KEY', 'forbidden argument key: override'],
      [note({ amount: 5, extra: 1 }), 'MCP_ARG_UNKNOWN_KEY', 'unknown argument key rejected in strict schema mode: extra'],
    ];
    for (const [args, code, reason] of cases) {
      assert.equal(await m.call('record', args), code);
      const r = await h.propose('record', args);
      assert.equal(r.status, 403, r.text);
      assert.equal(r.body.code, code);
      assert.equal(r.body.reason_code, code);
      assert.equal(r.body.reason, reason);
    }
    assert.equal(H.calls(f), 0);
  });
});
