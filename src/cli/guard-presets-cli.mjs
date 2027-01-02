// ORIMUSU Broker preset CLI helper: list and initialize ready-to-use argument-policy presets.
import { readFileSync, writeFileSync, existsSync, chmodSync, mkdirSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { parseArgs } from 'node:util';
import { assertPolicy } from '../security/policy-verifier.mjs';

export const PRESET_CATALOG = Object.freeze([
  {
    name: 'github-pr-guard',
    file: 'github-pr-guard.json',
    summary: 'Auto-allow feature PRs/pushes; require SSH-signed approval for main push or branch deletion; block force push and default-branch deletion.',
    tools: ['github/create_pr', 'github/push', 'github/delete_branch'],
  },
  {
    name: 'outbound-allowlist',
    file: 'outbound-allowlist.json',
    summary: 'Auto-allow messages/emails to allowlisted internal domains and channels; require approval for partner/announcement targets; deny unknown external destinations.',
    tools: ['outbound/send_email', 'outbound/post_message'],
  },
  {
    name: 'refund-cap',
    file: 'refund-cap.json',
    summary: 'Allow USD refunds <= 5000 cents ($50.00) under a scoped Grant v2 (or normal approval); require high-risk SSH approval above $50.00; deny non-positive or non-USD refunds.',
    tools: ['payments/stripe_refund'],
  },
]);

export function loadPreset(ROOT, name) {
  const entry = PRESET_CATALOG.find((p) => p.name === name);
  if (!entry) return null;
  const fullPath = join(ROOT, 'presets', entry.file);
  const raw = readFileSync(fullPath, 'utf8');
  const parsed = JSON.parse(raw);
  assertPolicy(parsed, { raw, rulesOnly: true });
  return { entry, fullPath, raw, parsed };
}

export async function presetsCmd(rest, { fail, say, ROOT }) {
  const sub = rest[0];
  if (!sub || sub === '--help' || sub === '-h') {
    say('Usage:');
    say('  guard presets list [--json]');
    say('  guard presets init <name> [--out FILE] [--force] [--json]');
    say('');
    say('Available presets: ' + PRESET_CATALOG.map((p) => p.name).join(', '));
    return sub ? 0 : 2;
  }

  if (sub === 'list') {
    let p;
    try {
      p = parseArgs({ args: rest.slice(1), allowPositionals: false, options: { json: { type: 'boolean' } } });
    } catch (e) {
      fail('GUARD_USAGE', 'guard presets list [--json] (' + String(e.message).split('\n')[0] + ')');
    }
    if (p.values.json) {
      say(JSON.stringify({ ok: true, presets: PRESET_CATALOG }, null, 2));
      return 0;
    }
    say('Built-in argument-policy presets (docs/PRESETS.md):');
    for (const item of PRESET_CATALOG) {
      say('  ' + item.name.padEnd(20) + ' ' + item.summary);
      say('  ' + ' '.repeat(20) + ' tools: ' + item.tools.join(', '));
    }
    say('');
    say('Next step: node bin/guard.mjs presets init <name> --out ./arg-rules.json');
    return 0;
  }

  if (sub === 'init') {
    let p;
    try {
      p = parseArgs({
        args: rest.slice(1),
        allowPositionals: true,
        options: {
          out: { type: 'string' },
          force: { type: 'boolean' },
          json: { type: 'boolean' },
        },
      });
    } catch (e) {
      fail('GUARD_USAGE', 'guard presets init <name> [--out FILE] [--force] [--json] (' + String(e.message).split('\n')[0] + ')');
    }
    const name = p.positionals[0];
    if (!name) {
      fail('GUARD_USAGE', 'specify a preset name: ' + PRESET_CATALOG.map((x) => x.name).join(', '));
    }
    const loaded = loadPreset(ROOT, name);
    if (!loaded) {
      fail('GUARD_PRESET_NOT_FOUND', 'unknown preset "' + name + '"; available: ' + PRESET_CATALOG.map((x) => x.name).join(', '));
    }
    const outPath = resolve(p.values.out || ('./' + loaded.entry.file));
    if (existsSync(outPath) && !p.values.force) {
      fail('GUARD_FILE_EXISTS', outPath + ' already exists; pass --force to overwrite or choose another --out path');
    }
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, loaded.raw, { mode: 0o600 });
    chmodSync(outPath, 0o600);
    if (p.values.json) {
      say(JSON.stringify({ ok: true, preset: loaded.entry.name, out: outPath, tools: loaded.entry.tools }, null, 2));
      return 0;
    }
    say('Wrote preset "' + loaded.entry.name + '" to ' + outPath + ' (mode 0600).');
    say('Next step (MCP gate):');
    say('  node bin/guard.mjs mcp wrap-config --config <client-mcp.json> --dir ~/guard-ws --arg-rules ' + outPath);
    say('Next step (Local HTTP API):');
    say('  Copy the JSON under "arg_rules" in ~/guard-ws/mcp-gate/gate.json, run node bin/guard.mjs pin http --dir ~/guard-ws --executor ./my-executor.mjs (and guard pin mcp --dir ~/guard-ws if gate.json has an MCP upstream), then run: node bin/guard.mjs http-serve --dir ~/guard-ws --executor ./my-executor.mjs');
    return 0;
  }

  fail('GUARD_USAGE', 'unknown presets subcommand "' + sub + '"; use "list" or "init"');
}
