// CLI handler for: guard kill-switch <engage|status|release|verify> [options]
import { readFileSync } from 'node:fs';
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
} from '../security/kill-switch.mjs';

const USAGE = [
  'Usage:',
  '  guard kill-switch engage  --scope <global|tenant|agent|tool> [--target NAME] [--reason TEXT] [--dir DIR] [--json]',
  '  guard kill-switch status  [--dir DIR] [--json]',
  '  guard kill-switch verify  [--dir DIR] [--json]',
  '  guard kill-switch release --scope <global|tenant|agent|tool> [--target NAME] --seq N --nonce NONCE --issued-at ISO',
  '                            (--sig FILE | --sig-b64 BASE64) (--owner-pub FILE | --allowed-signers FILE --principal ID)',
  '                            [--reason TEXT] [--dir DIR] [--json]',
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
  const ksDir = join(baseDir, 'kill-switch');
  const witnessPath = v['witness-path'] ? resolve(v['witness-path']) : null;

  if (sub === 'status') {
    const st = getKillSwitchStatus(ksDir, { witnessPath });
    if (v.json) {
      say(JSON.stringify(st, null, 2));
    } else if (!st.ok) {
      say(`KILL_SWITCH_STATE_CORRUPT (fail-closed): ${st.reason}`);
    } else if (!st.initialized || st.active.length === 0) {
      say(`kill-switch: CLEAR (initialized=${st.initialized}, seq=${st.seq})`);
    } else {
      say(`kill-switch: ENGAGED (${st.active.length} active, seq=${st.seq})`);
      for (const e of st.active) {
        say(`  - [${e.scope}] ${e.target} (seq=${e.seq}, at=${e.engaged_at}, reason=${e.reason})`);
      }
    }
    return st.ok ? 0 : 1;
  }

  if (sub === 'verify') {
    const res = verifyKillSwitchIntegrity(ksDir, { witnessPath, requireInitialized: true });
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
    const res = engageKillSwitch(ksDir, {
      scope: v.scope,
      target: v.target,
      reason: v.reason || 'operator emergency stop',
      actor: v.actor || 'operator',
      witnessPath,
    });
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
    const ownerPublicKey = v['owner-pub'] ? readFileSync(resolve(v['owner-pub']), 'utf8') : undefined;
    const allowedSignersPath = v['allowed-signers'] ? resolve(v['allowed-signers']) : undefined;
    const res = releaseKillSwitch(ksDir, {
      scope: v.scope,
      target: v.target,
      seq: seqNum,
      nonce: v.nonce,
      reason: v.reason || 'owner-verified release',
      issued_at: v['issued-at'],
      signature: sig,
      signatureFormat: v['sig-format'],
      ownerPublicKey,
      allowedSignersPath,
      principal: v.principal,
      actor: v.actor || 'owner',
      witnessPath,
    });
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
