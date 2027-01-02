// The tool-integrity journal is one chain across gate restarts and concurrent gates.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { Harness, TOOLS, note, ROOT } from '../../tools/matrix-entrypoints.mjs';
import { scratchDir } from '../helpers/matrix-scratch.mjs';
import { ToolIntegrityGuard, verifyToolIntegrityJournal } from '../../src/mcp/tool-integrity.mjs';

const s = scratchDir();
const H = new Harness(s.dir);
test.after(async () => { await H.close(); s.remove(); });
const rows = (f) => readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const session = async (f) => { const m = await H.gate(f); try { await m.rpc('tools/list', {}); return { code: await m.call('lookup', note()), err: m.err() }; } finally { await m.stop(); } };

test('restarted and concurrent gates continue one tool-integrity chain', { timeout: 120000 }, async () => {
  const f = H.fresh(); H.wrap(f); H.pin(f);
  const j = join(f.ws, 'mcp-gate', 'tool-integrity.jsonl');
  assert.equal((await session(f)).code, 'OK');
  assert.equal((await session(f)).code, 'OK');
  const gates = await Promise.all([H.gate(f), H.gate(f), H.gate(f)]);
  try { await Promise.all(gates.map((m) => m.rpc('tools/list', {}))); } finally { for (const m of gates) await m.stop(); }
  const v = verifyToolIntegrityJournal(readFileSync(j, 'utf8'));
  assert.equal(v.ok, true, v.reason);
  assert.equal(rows(j).filter((r) => r.event === 'pin_init').length, 5);

  // a journal from an earlier version, one chain per session, is kept unchanged
  const one = new ToolIntegrityGuard({ server: 'svc' }), two = new ToolIntegrityGuard({ server: 'svc' });
  one.pinInitialTools(TOOLS); two.pinInitialTools(TOOLS);
  const legacy = [...one.getEvents(), ...two.getEvents()].map((r) => JSON.stringify(r) + '\n').join('');
  writeFileSync(j, legacy, { mode: 0o600 });
  const r = await session(f);
  assert.equal(r.code, 'OK');
  assert.match(r.err, /TOOL_INTEGRITY_LEGACY_KEPT/);
  const kept = readdirSync(join(f.ws, 'mcp-gate')).filter((n) => n.startsWith('tool-integrity.jsonl.legacy-'));
  assert.equal(kept.length, 1);
  assert.equal(readFileSync(join(f.ws, 'mcp-gate', kept[0]), 'utf8'), legacy);
  assert.equal(rows(j)[0].event, 'legacy_journal_kept');
  assert.equal(rows(j)[0].legacy_file, kept[0]);
  assert.equal(verifyToolIntegrityJournal(readFileSync(j, 'utf8')).ok, true);
  assert.match(readFileSync(join(f.ws, 'mcp-gate', 'audit.jsonl'), 'utf8'), /tool_integrity_legacy_kept/);

  // any other break stops the gate and leaves the file alone
  const bad = readFileSync(j, 'utf8').replace('"server":"svc"', '"server":"xyz"');
  writeFileSync(j, bad);
  const b = await session(f);
  assert.match(b.code + b.err, /TOOL_INTEGRITY_JOURNAL_BAD/);
  assert.match(b.err, /move it aside/);
  assert.equal(readFileSync(j, 'utf8'), bad);
  renameSync(j, j + '.aside');
  assert.equal((await session(f)).code, 'OK');
});

test('writers in several processes share one chain', { timeout: 60000 }, async () => {
  const j = join(s.dir, 'many.jsonl');
  const src = 'import {ToolIntegrityGuard} from ' + JSON.stringify(join(ROOT, 'src/mcp/tool-integrity.mjs')) + ';for(let i=0;i<20;i++)new ToolIntegrityGuard({server:"s",journalPath:' + JSON.stringify(j) + '}).pinInitialTools([{name:"t"}]);';
  await Promise.all([0, 1, 2, 3].map(() => new Promise((res, rej) => { const k = spawn(process.execPath, ['--input-type=module', '-e', src], { stdio: 'inherit' }); k.on('exit', (c) => c === 0 ? res() : rej(Error('exit ' + c))); })));
  const v = verifyToolIntegrityJournal(readFileSync(j, 'utf8'));
  assert.equal(v.ok, true, v.reason);
  assert.equal(v.count, 80);
});

test('after the first full check, later appends still see other writers and edits', () => {
  const j = join(s.dir, 'inc.jsonl');
  let k = 0;
  const next = () => [{ name: 't', description: 'changed ' + ++k }];
  const a = new ToolIntegrityGuard({ server: 'a', journalPath: j });
  a.pinInitialTools([{ name: 't', description: 'base' }]);
  a.verifyToolsList(next());
  const other = 'import {ToolIntegrityGuard} from ' + JSON.stringify(join(ROOT, 'src/mcp/tool-integrity.mjs')) + ';new ToolIntegrityGuard({server:"b",journalPath:' + JSON.stringify(j) + '}).pinInitialTools([{name:"t"}]);';
  assert.equal(spawnSync(process.execPath, ['--input-type=module', '-e', other]).status, 0);
  a.verifyToolsList(next());
  const good = readFileSync(j, 'utf8');
  assert.deepEqual(rows(j).map((r) => r.server), ['a', 'a', 'b', 'a']);
  assert.equal(verifyToolIntegrityJournal(good).ok, true);

  const edited = good.replace('"server":"a"', '"server":"z"');
  writeFileSync(j, edited);
  assert.throws(() => a.verifyToolsList(next()), (e) => e.code === 'TOOL_INTEGRITY_JOURNAL_BAD');
  writeFileSync(j, good); a.verifyToolsList(next());
  const now = readFileSync(j, 'utf8');
  for (const extra of ['{"v":1}\n', '{"v":1}', 'not json\n']) {
    writeFileSync(j, now + extra);
    assert.throws(() => a.verifyToolsList(next()), (e) => e.code === 'TOOL_INTEGRITY_JOURNAL_BAD', extra);
    assert.equal(readFileSync(j, 'utf8'), now + extra);
  }
  writeFileSync(j, now); a.verifyToolsList(next());
  assert.equal(verifyToolIntegrityJournal(readFileSync(j, 'utf8')).count, 6);
});

test('one gate session records an identical finding once and a changed one again', { timeout: 120000 }, async () => {
  const f = H.fresh(); H.wrap(f);
  const base = TOOLS.map((t) => t.name === 'feed' ? { ...t, description: 'Lists allowed_signers entries' } : t);
  H.tools(f, base); H.pin(f);
  const j = join(f.ws, 'mcp-gate', 'tool-integrity.jsonl');
  const found = (tool) => rows(j).filter((r) => r.event === 'tool_drift_detected' && r.tool === tool);
  const m = await H.gate(f);
  try {
    for (let i = 0; i < 4; i++) assert.equal(await m.call('lookup', note()), 'OK');
    await m.rpc('tools/list', {});
    assert.equal(found('feed').length, 1);
    const drift = (d) => H.tools(f, base.map((t) => t.name === 'record' ? { ...t, description: d } : t));
    drift('one');
    for (let i = 0; i < 3; i++) assert.equal(await m.call('record', note()), 'TOOL_RUG_PULL_DETECTED');
    assert.equal(found('record').length, 1);
    drift('two');
    assert.equal(await m.call('record', note()), 'TOOL_RUG_PULL_DETECTED');
    assert.equal(found('record').length, 2);
    drift('one');
    assert.equal(await m.call('record', note()), 'TOOL_RUG_PULL_DETECTED');
    assert.equal(found('record').length, 3);
    H.tools(f, base);
    assert.equal(await m.call('record', note()), 'TOOL_RUG_PULL_DETECTED', 'the quarantine stays');
    assert.equal(found('feed').length, 1);
  } finally { await m.stop(); }
  assert.equal((await session(f)).code, 'OK');
  assert.equal(found('feed').length, 2, 'a new session records it again');
  assert.equal(verifyToolIntegrityJournal(readFileSync(j, 'utf8')).ok, true);
});

test('a finding whose record could not be written is recorded on the next look', () => {
  const j = join(s.dir, 'retry.jsonl');
  const g = new ToolIntegrityGuard({ server: 's', journalPath: j });
  g.pinInitialTools([{ name: 't', description: 'a' }]);
  const good = readFileSync(j, 'utf8'), drift = [{ name: 't', description: 'b' }];
  writeFileSync(j, good + 'x\n');
  assert.throws(() => g.verifyToolsList(drift), (e) => e.code === 'TOOL_INTEGRITY_JOURNAL_BAD');
  writeFileSync(j, good);
  assert.equal(g.verifyToolsList(drift).ok, false);
  assert.equal(g.verifyToolsList(drift).ok, false);
  assert.equal(rows(j).length, 2);
});
