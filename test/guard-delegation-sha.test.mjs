// guard delegation sha
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Harness, ROOT } from '../tools/matrix-entrypoints.mjs';
import { scratchDir } from './helpers/matrix-scratch.mjs';

const s = scratchDir(), H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });

test('guard delegation sha prints delegation ids', { timeout: 60000 }, () => {
  const f = H.fresh();
  const file = join(f.ws, 'broker', 'delegations.json');
  assert.equal(H.ok('delegation', 'sha', file).out.trim(), f.w.delegation_sha);
  assert.equal(H.ok('delegation', 'sha', '--dir', f.ws).out.trim(), f.w.delegation_sha);
  assert.equal(spawnSync(process.execPath, [join(ROOT, 'tools', 'delegation-sha.mjs'), file], { encoding: 'utf8', env: H.env }).stdout.trim(), f.w.delegation_sha);
  const added = JSON.parse(H.ok('add', 'file.delete', '--dir', f.ws, '--json').out).delegation_sha;
  assert.deepEqual(H.ok('delegation', 'sha', '--dir', f.ws).out.trim().split('\n'), [f.w.delegation_sha, added]);
  assert.match(H.ok('delegation', '--help').out, /guard delegation sha/);

  const [d] = JSON.parse(readFileSync(file, 'utf8'));
  const mixed = join(f.root, 'mixed.json');
  writeFileSync(mixed, JSON.stringify([d, { ...d, op_kind: 'no.such' }, null]));
  const r = H.guard('delegation', 'sha', mixed);
  assert.equal(r.rc, 1); assert.equal(r.out.trim(), f.w.delegation_sha); assert.match(r.err, /DELEGATION_MALFORMED OP_KIND/);

  writeFileSync(join(f.root, 'bad.json'), '{');
  for (const [args, code] of [[[], 'GUARD_USAGE'], [['list'], 'GUARD_USAGE'], [['sha'], 'GUARD_USAGE'], [['sha', '--dir', f.ws, file], 'GUARD_USAGE'], [['sha', '--manifest', file, '--broker-config', f.broker, file], 'GUARD_USAGE'],
    [['sha', join(f.root, 'bad.json')], 'DELEGATIONS_UNREADABLE'], [['sha', join(f.root, 'none.json')], 'DELEGATIONS_UNREADABLE'], [['sha', '--dir', join(f.root, 'none')], 'GUARD_NOT_INITIALISED']]) {
    const x = H.guard('delegation', ...args);
    assert.equal(x.rc, 2, args.join(' ')); assert.match(x.err, new RegExp('guard: ' + code)); assert.equal(x.out, '');
  }
  const m = H.guard('delegation', 'sha', '--manifest', join(f.root, 'none.json'), file);
  assert.equal(m.rc, 2); assert.match(m.err, /ACTUATOR_MANIFEST/);
  const cfg = JSON.parse(readFileSync(f.broker, 'utf8')); delete cfg.delegations_path; writeFileSync(f.broker, JSON.stringify(cfg));
  const none = H.guard('delegation', 'sha', '--dir', f.ws);
  assert.equal(none.rc, 2); assert.match(none.err, /guard: DELEGATIONS_UNREADABLE/); assert.equal(none.out, '');
});
