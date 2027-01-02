// guard http-serve names the reason when gate.json repeats a key
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Harness } from '../../tools/matrix-entrypoints.mjs';
import { scratchDir } from '../helpers/matrix-scratch.mjs';

const s = scratchDir(), H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });

test('http-serve refuses a gate.json with a duplicate key as DUPLICATE_JSON_KEY', { timeout: 90000 }, async () => {
  const f = H.wrap(H.fresh());
  H.pin(f);
  const raw = readFileSync(f.gate, 'utf8');
  const serve = () => H.guardAsync(['http-serve', '--dir', f.ws, '--token-file', join(f.root, 'tok'), '--executor', f.ex]);
  writeFileSync(f.gate, raw.replace('{', '{"mode":"shadow","mode":"enforce",'));
  const r = await serve();
  assert.equal(r.rc, 2, r.err);
  assert.match(r.err, /^guard: DUPLICATE_JSON_KEY\n/);
  assert.match(r.err, /mode/);
  assert.doesNotMatch(r.err, /GUARD_INTERNAL_ERROR/);
  writeFileSync(f.gate, '{');
  const b = await serve();
  assert.equal(b.rc, 2, b.err);
  assert.match(b.err, /^guard: MCP_GATE_CONFIG_BAD\n/);
});
