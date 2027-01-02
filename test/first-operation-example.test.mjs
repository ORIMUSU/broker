// examples/first-operation.mjs runs on this package alone
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from '../tools/matrix-entrypoints.mjs';
import { scratchDir } from './helpers/matrix-scratch.mjs';

test('examples/first-operation.mjs runs one granted operation and cleans up', { timeout: 90000 }, () => {
  const s = scratchDir();
  try {
    const r = spawnSync(process.execPath, [join(ROOT, 'examples', 'first-operation.mjs')], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: s.dir, TMPDIR: s.dir }, timeout: 80000 });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), { operation: 'file.delete', without_grant: 'IFC_PROOF_REQUIRED', with_grant: 'DELIVERED', read_back: 'MATCH', grant_used_up: 'GRANT_BUDGET_EXHAUSTED', files_left: ['b.txt'], journal: 'OK' });
    assert.deepEqual(readdirSync(s.dir), []);
  } finally { s.remove(); }
});
