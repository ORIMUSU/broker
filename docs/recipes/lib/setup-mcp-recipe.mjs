#!/usr/bin/env node
// Builds a practice workspace for the Claude Desktop / Cursor recipes and prints the wrapped
// client config. Everything stays local: a simulated payments upstream, no network, no credentials.
//
//   node ../lib/setup-mcp-recipe.mjs --variant claude|cursor --dir <parent dir> [--preset shipped|logged]
//   node ../lib/setup-mcp-recipe.mjs --variant claude|cursor --dir <parent dir> --clean
//
// --preset logged  (default) lib/refund-cap-logged.json: USD refunds <= 5000 cents run and are logged (LOGGED)
// --preset shipped           presets/refund-cap.json from v0.6.0-rc1 unchanged: USD refunds <= 5000 cents
//                            need owner approval unless an owner-signed Grant v2 covers them (APPROVE)
import { rmSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { brokerRoot, setupMcpWorkspace, RECIPES_DIR, reportRecipeError } from './common.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const variant = opt('--variant', 'claude');
const dir = opt('--dir');
const preset = opt('--preset', 'logged');
if (!dir || !['claude', 'cursor'].includes(variant) || !['logged', 'shipped'].includes(preset)) {
  console.error('usage: setup-mcp-recipe.mjs --variant claude|cursor --dir <parent dir> [--preset shipped|logged] [--clean]');
  process.exit(2);
}
const parent = resolve(dir);
if (args.includes('--clean')) {
  rmSync(parent, { recursive: true, force: true });
  console.log('removed ' + parent);
  process.exit(0);
}
const { root, bin } = brokerRoot();
const policyFile = preset === 'logged' ? join(RECIPES_DIR, 'lib', 'refund-cap-logged.json') : join(root, 'presets', 'refund-cap.json');
if (!existsSync(policyFile)) { console.error('policy file missing: ' + policyFile); process.exit(2); }
// A too-long --dir (GUARD_DIR_TOO_LONG) prints one clean English line and exits 1, never a Node stack trace.
let s;
try {
  s = setupMcpWorkspace({ bin, workDir: parent, variant, policyFile });
} catch (e) {
  reportRecipeError(e);
  process.exit(process.exitCode || 1);
}
const say = (l) => process.stdout.write(l + '\n');
say('Workspace ready: ' + s.ws);
say('Policy: ' + policyFile + ' (' + preset + ')');
say('');
say('Wrapped client config written by "guard mcp wrap-config" to ' + s.clientCfg + ' :');
say(s.wrapped.trimEnd());
say('');
say('Review cards:   node ' + bin + ' mcp cards --dir ' + s.ws);
say('Show a card:    node ' + bin + ' mcp show --dir ' + s.ws + ' --card <card-id>');
say('Approve:        node ' + bin + ' mcp approve --dir ' + s.ws + ' --card <card-id>');
say('Deny:           node ' + bin + ' mcp deny --dir ' + s.ws + ' --card <card-id> --reason "<why>"');
say('Audit log:      ' + join(s.ws, 'mcp-gate', 'audit.jsonl'));
say('HMAC journal:   ' + join(s.ws, 'mcp-gate', 'hmac-journal.jsonl'));
say('');
say('light profile: one OS user. Policy, SSH-signed approvals and the HMAC journal are enforced, but an agent');
say('with shell access as this same OS user can read the Broker files and the local owner key. Use strict (Linux,');
say('separate OS user) before adding real credentials.');
