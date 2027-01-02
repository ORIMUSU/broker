// guard backup create|verify|restore|compact
import { parseArgs } from 'node:util';
import { gateAnchorLaunch } from '../mcp/gate-anchor.mjs';
import { createWorkspaceBackup, verifyWorkspaceBackup, restoreWorkspaceBackup, compactWorkspace } from '../security/workspace-backup.mjs';

export const BACKUP_USAGE = [
  'guard backup create  [--dir DIR] --out BACKUP [--key FILE] [--anchor-config FILE] [--json]',
  'guard backup verify  --from BACKUP --pubkey FILE [--json]',
  'guard backup restore [--dir DIR] --from BACKUP [--pubkey FILE] [--recover] [--anchor-config FILE] [--json]',
  'guard backup compact [--dir DIR] (--out BACKUP | --dry-run) [--key FILE] [--keep-days N] [--anchor-config FILE] [--json]',
  'After restore --recover, wait more than 5 minutes before issuing new grants, statements or IFC releases.',
].join('\n');
const s = { type: 'string' }, f = { type: 'boolean' };
const OPTS = {
  create: { dir: s, out: s, key: s, 'anchor-config': s, json: f },
  verify: { from: s, pubkey: s, json: f },
  restore: { dir: s, from: s, pubkey: s, recover: f, 'anchor-config': s, json: f },
  compact: { dir: s, out: s, key: s, 'keep-days': s, 'dry-run': f, 'anchor-config': s, json: f },
};

export async function backupCmd(rest, { fail, say, wsDir }) {
  const sub = rest[0];
  if (!Object.hasOwn(OPTS, sub ?? '')) fail('GUARD_USAGE', BACKUP_USAGE);
  let v; try { v = parseArgs({ args: rest.slice(1), allowPositionals: false, options: OPTS[sub] }).values; } catch (e) { fail('GUARD_USAGE', String(e.message).split('\n')[0] + '\n' + BACKUP_USAGE); }
  if ((sub === 'create' && !v.out) || ((sub === 'verify' || sub === 'restore') && !v.from) || (sub === 'verify' && !v.pubkey)) fail('GUARD_USAGE', BACKUP_USAGE);
  const dir = sub === 'verify' ? null : wsDir(v);
  let r;
  try {
    const launch = gateAnchorLaunch(v);
    if (sub === 'create') r = await createWorkspaceBackup({ dir, out: v.out, key: v.key, launch });
    else if (sub === 'verify') r = await verifyWorkspaceBackup({ from: v.from, pubkey: v.pubkey });
    else if (sub === 'restore') r = await restoreWorkspaceBackup({ dir, from: v.from, pubkey: v.pubkey, launch, recover: v.recover === true });
    else r = await compactWorkspace({ dir, out: v.out, key: v.key, launch, keepDays: v['keep-days'] === undefined ? 7 : Number(v['keep-days']), dryRun: v['dry-run'] === true });
  } catch (e) {
    if (typeof e?.code === 'string' && /^(BACKUP_|RESTORE_|ANCHOR_|WITNESS_|MCP_|EVIDENCE_KEY_|KILL_SWITCH_|ACTUATOR_|IDENTITY_)/.test(e.code)) fail(e.code, e.detail || e.message || e.code);
    if (e?.code === 'ENOENT' || e?.code === 'EEXIST') fail('BACKUP_' + e.code, e.path ?? e.message);
    throw e;
  }
  if (v.json) { say(JSON.stringify(r)); return 0; }
  if (sub === 'create') say('backup of ' + r.files + ' files written to ' + r.backup + ' (it holds the journal keys and secrets of this workspace; the owner key is left out)');
  else if (sub === 'verify') say('backup OK: ' + r.files + ' files of ' + r.workspace + ' taken at ' + r.created_at);
  else if (sub === 'restore' && r.mode === 'repair') {
    say('restored ' + r.restored.length + ' missing files; existing state was kept');
    for (const x of r.restored) say('  + ' + x);
    for (const x of r.not_restored) say('  not put back: ' + x);
  } else if (sub === 'restore') {
    say('workspace recovered. Earlier cards, grants and statements are void, budgets are held for one window and the kill switch is engaged' + (r.retired.mcp_shell ? '; the MCP shell config was set aside at ' + r.retired.mcp_shell : ''));
    say('Wait more than 5 minutes before issuing new grants, statements or IFC releases: issue them after ' + r.issued_after + '; a grant issued sooner is refused with GRANT_TIME_BAD.');
  }
  else say((r.dry_run ? 'would remove ' : 'removed ') + r.cards + ' expired cards and ' + r.grants + ' expired grants' + (r.backup ? ' (backup: ' + r.backup + ')' : '') + '; journals and idempotency keys are kept');
  return 0;
}
