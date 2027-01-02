// guard pin tool-list and guard pin s4-tree
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { Harness, ROOT } from '../tools/matrix-entrypoints.mjs';
import { scratchDir } from './helpers/matrix-scratch.mjs';
import { computeListSha256 } from '../src/mcp/tool-table.mjs';
import { s4SrcPin } from '../src/mcp/guard-wiring.mjs';

const s = scratchDir(), H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });
const old = (...a) => spawnSync(process.execPath, [join(ROOT, 'tools', 'mcp-pin.mjs'), ...a], { encoding: 'utf8', env: H.env });

test('guard pin tool-list and s4-tree print the guard-mcp pins', () => {
  const t = H.ok('pin', 'tool-list', 'git_push_commits', 'file_delete').out.trim();
  assert.equal(t, computeListSha256(['git_push_commits', 'file_delete']));
  assert.equal(old('tool-list', 'git_push_commits', 'file_delete').stdout.trim(), t);
  const uid = String(process.getuid());
  const p = H.ok('pin', 's4-tree', ROOT, '--owner-uid', uid).out.trim();
  assert.equal(p, s4SrcPin(ROOT, { rootUid: Number(uid) }));
  assert.equal(old('s4-tree', ROOT, '--owner-uid', uid).stdout.trim(), p);
  assert.match(H.ok('pin', 'tool-list', '--help').out, /guard pin tool-list/);
});

test('guard pin value errors', () => {
  for (const [args, code] of [[['tool-list'], 'PIN_USAGE'], [['tool-list', '--manifest'], 'PIN_USAGE'], [['s4-tree', 'relative'], 'PIN_USAGE'], [['s4-tree', ROOT, 'x', 'y'], 'PIN_USAGE'], [['s4-tree', ROOT, '--owner-uid', 'me'], 'PIN_USAGE']]) {
    const r = H.guard('pin', ...args);
    assert.equal(r.rc, 2, args.join(' ')); assert.match(r.err, new RegExp('guard: ' + code)); assert.equal(r.out, '');
  }
  const u = H.guard('pin', 'tool-list', 'no_such_tool');
  assert.equal(u.rc, 2); assert.doesNotMatch(u.err, /GUARD_INTERNAL_ERROR/);
  if (process.getuid() !== 0) assert.match(H.guard('pin', 's4-tree', ROOT).err, /WIRING_PATH_UNTRUSTED/);
});
