// CLI handler for: guard kill-switch <engage|status|release|verify> [options]
import { lstatSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  engageKillSwitch,
  getKillSwitchStatus,
  releaseKillSwitch,
  verifyKillSwitchIntegrity,
  buildReleaseStatement,
  signReleaseEd25519,
  KILL_SWITCH_SCOPES,
  normalizeOwnerPin,
} from '../security/kill-switch.mjs';
import { sharedKillSwitch, killSwitchStore, derivedOwner, initWorkspaceKillSwitch } from '../security/kill-switch-wiring.mjs';

const USAGE = [
  'Usage:',
  '  guard kill-switch init    [--dir DIR] [--json]   (pins the workspace owner key; an existing pin cannot change)',
  '  guard kill-switch init    --dir DIR (--owner-pub FILE | --allowed-signers FILE --principal ID)   (only a new standalone kill switch)',
  '  guard kill-switch engage  --scope <global|tenant|agent|tool> [--target NAME] [--reason TEXT] [--dir DIR] [--json]',
  '  guard kill-switch status  [--dir DIR] [--json]',
  '  guard kill-switch verify  [--dir DIR] [--json]',
  '  guard kill-switch release --scope <global|tenant|agent|tool> [--target NAME] --seq N --nonce NONCE --issued-at ISO',
  '                            (--sig FILE | --sig-b64 BASE64)   (signed by the owner key pinned at initialization)',
  '                            [--reason TEXT] [--dir DIR] [--json]',
  '  DIR may be a workspace or its broker directory. --store PATH addresses a further store listed by status (init, release).',
].join('\n');

export async function killSwitchCmd(rest, { fail, say, wsDir }) {
  const sub = rest[0];
  if (!sub || sub === '--help' || sub === '-h' || sub === 'help') {
    say(USAGE);
    return 0;
  }
  const { values: v } = parseArgs({
    args: rest.slice(1),
    strict: false,
    options: {
      dir: { type: 'string' },
      store: { type: 'string' },
      'witness-path': { type: 'string' },
      scope: { type: 'string' },
      target: { type: 'string' },
      reason: { type: 'string' },
      actor: { type: 'string' },
      seq: { type: 'string' },
      nonce: { type: 'string' },
      'issued-at': { type: 'string' },
      sig: { type: 'string' },
      'sig-b64': { type: 'string' },
      'sig-format': { type: 'string' },
      'owner-pub': { type: 'string' },
      'allowed-signers': { type: 'string' },
      principal: { type: 'string' },
      json: { type: 'boolean' },
    },
  });

  const baseDir = v.dir ? resolve(v.dir) : wsDir(v);
  const guard = (fn) => { try { return fn(); } catch (e) { if (e && typeof e.code === 'string' && e.code.startsWith('KILL_SWITCH_')) fail(e.code, e.detail || e.message); throw e; } };
  const ks = guard(() => sharedKillSwitch(baseDir, { witnessPath: v['witness-path'] ? resolve(v['witness-path']) : null }));
  if (v.store !== undefined && sub !== 'init' && sub !== 'release') fail('KILL_SWITCH_STORE_UNKNOWN', '--store is accepted only by init and release');
  const { dir: ksDir, witnessPath, required } = guard(() => killSwitchStore(ks, v.store !== undefined ? resolve(v.store) : null));
  const further = () => ks.others.filter((o) => { try { lstatSync(o); return true; } catch (e) { return e.code !== 'ENOENT'; } })
    .map((o) => ({ store: o, ...getKillSwitchStatus(o) }));
  const keyArgs = ['owner-pub', 'allowed-signers', 'principal'].filter((k) => v[k] !== undefined);
  if (keyArgs.length && sub !== 'init') fail('KILL_SWITCH_RELEASE_KEY_NOT_ACCEPTED', 'the owner key is fixed by guard init or guard kill-switch init; --' + keyArgs[0] + ' is not accepted by ' + sub);

  if (sub === 'init') {
    const given = v['allowed-signers'] !== undefined
      ? { allowedSigners: readFileSync(resolve(v['allowed-signers']), 'utf8'), principal: v.principal }
      : v['owner-pub'] !== undefined ? { publicKey: readFileSync(resolve(v['owner-pub']), 'utf8') } : null;
    const res = guard(() => initWorkspaceKillSwitch(baseDir, { witnessPath, given, store: ksDir }));
    say(v.json ? JSON.stringify({ ok: true, dir: ksDir, seq: res.seq, journalSeq: res.journalSeq, owner_pinned: true }, null, 2) : `kill-switch initialized: owner key pinned (seq=${res.seq})`);
    return 0;
  }

  if (sub === 'status') {
    let st = getKillSwitchStatus(ksDir, { witnessPath, requireInitialized: required });
    const more = further();
    const broken = more.find((x) => !x.ok);
    if (st.ok && broken) st = { ok: false, failClosed: true, code: broken.code, reason: broken.store + ': ' + broken.reason, active: [] };
    else if (st.ok && more.length) st = { ...st, initialized: st.initialized || more.some((x) => x.initialized), active: [...st.active, ...more.flatMap((x) => x.active.map((e) => ({ ...e, store: x.store })))],
      stores: more.map((x) => ({ store: x.store, initialized: x.initialized, seq: x.seq, owner_pinned: x.owner_pinned, active: x.active.length })) };
    if (v.json) {
      say(JSON.stringify(st, null, 2));
    } else if (!st.ok) {
      say(`KILL_SWITCH_STATE_CORRUPT (fail-closed): ${st.reason}`);
    } else if (!st.initialized || st.active.length === 0) {
      say(`kill-switch: CLEAR (initialized=${st.initialized}, seq=${st.seq})`);
    } else {
      say(`kill-switch: ENGAGED (${st.active.length} active, seq=${st.seq})`);
      for (const e of st.active) {
        say(`  - [${e.scope}] ${e.target} (seq=${e.seq}, at=${e.engaged_at}, reason=${e.reason})` + (e.store ? ` --store ${e.store}` : ''));
      }
    }
    if (!v.json) for (const x of st.stores ?? []) say(`  further store --store ${x.store}: current seq=${x.seq}, initialized=${x.initialized}, owner_pinned=${x.owner_pinned}, active=${x.active}`);
    return st.ok ? 0 : 1;
  }

  if (sub === 'verify') {
    let res = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
    const broken = res.ok ? further().find((x) => !x.ok) : null;
    if (broken) res = { ok: false, code: broken.code, reason: broken.store + ': ' + broken.reason };
    if (v.json) {
      say(JSON.stringify({ ok: res.ok, code: res.code ?? null, reason: res.reason ?? null, seq: res.seq ?? 0, journalSeq: res.journalSeq ?? 0, journalTip: res.journalTip ?? null }, null, 2));
    } else if (res.ok) {
      say(`kill-switch integrity: OK (seq=${res.seq}, journal_seq=${res.journalSeq}, tip=${res.journalTip})`);
    } else {
      say(`kill-switch integrity: FAIL (${res.code}): ${res.reason}`);
    }
    return res.ok ? 0 : 1;
  }

  if (sub === 'engage') {
    if (!v.scope || !KILL_SWITCH_SCOPES.includes(v.scope)) {
      fail('KILL_SWITCH_SCOPE_INVALID', `--scope must be one of: ${KILL_SWITCH_SCOPES.join(', ')}`);
    }
    const cur = verifyKillSwitchIntegrity(ksDir, { witnessPath });
    let owner = null;
    if (cur.ok && !cur.initialized) { try { owner = derivedOwner(baseDir); if (owner) normalizeOwnerPin(owner); } catch { owner = null; } }
    const res = guard(() => engageKillSwitch(ksDir, {
      owner,
      scope: v.scope,
      target: v.target,
      reason: v.reason || 'operator emergency stop',
      actor: v.actor || 'operator',
      witnessPath,
    }));
    if (v.json) {
      say(JSON.stringify({ ok: true, entry: res.entry, seq: res.seq, journalSeq: res.journalSeq, journalTip: res.journalTip }, null, 2));
    } else {
      say(`kill-switch ENGAGED: [${res.entry.scope}] ${res.entry.target} (seq=${res.seq}, tip=${res.journalTip.slice(0, 16)})`);
    }
    return 0;
  }

  if (sub === 'release') {
    if (!v.scope || !KILL_SWITCH_SCOPES.includes(v.scope)) {
      fail('KILL_SWITCH_SCOPE_INVALID', `--scope must be one of: ${KILL_SWITCH_SCOPES.join(', ')}`);
    }
    const seqNum = Number.parseInt(String(v.seq || ''), 10);
    const sig = v['sig-b64'] || (v.sig ? readFileSync(resolve(v.sig), 'utf8').trim() : '');
    const res = guard(() => releaseKillSwitch(ksDir, {
      scope: v.scope,
      target: v.target,
      seq: seqNum,
      nonce: v.nonce,
      reason: v.reason || 'owner-verified release',
      issued_at: v['issued-at'],
      signature: sig,
      signatureFormat: v['sig-format'],
      actor: v.actor || 'owner',
      witnessPath,
    }));
    if (v.json) {
      say(JSON.stringify({ ok: true, released: res.released, seq: res.seq, journalSeq: res.journalSeq, journalTip: res.journalTip }, null, 2));
    } else {
      say(`kill-switch RELEASED: [${res.released.scope}] ${res.released.target} (seq=${res.seq}, tip=${res.journalTip.slice(0, 16)})`);
    }
    return 0;
  }

  fail('KILL_SWITCH_SUBCOMMAND_BAD', `unknown kill-switch subcommand "${sub}".\n${USAGE}`);
}

export { buildReleaseStatement, signReleaseEd25519 };
