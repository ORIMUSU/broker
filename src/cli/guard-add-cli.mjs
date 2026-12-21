// IMMUNE Guard: 1-command built-in operation onboarding ("guard add").
//   guard add --list
//   guard add <op> --dir DIR [--target PATTERN] [--key FILE] [--expires-days N]
// Updates broker/delegations.json, broker/guard-broker.json, starter broker/actuator-config/<op>.json (if absent),
// optional broker/external-actuators/ manifest & adapter module, mcp/guard-mcp.json (expose, tool_table_pin, delegations),
// re-signs charter/MANIFEST.{json,sig,local.sig} with the owner key, and updates guard.json so "guard doctor" stays green
// with zero manual JSON editing. All multi-file updates run inside an atomic rollback transaction.
import {
  readFileSync, writeFileSync, existsSync, chmodSync, lstatSync, accessSync,
  renameSync, mkdirSync, rmSync, rmdirSync, readdirSync, realpathSync, constants as FSC,
} from 'node:fs';
import { join, dirname, basename, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { TARGET_NS } from '../actuators/index.mjs';
import { delegationSha } from '../delegation.mjs';
import { computeListSha256 } from '../mcp/tool-table.mjs';
import { loadMcpManifestTools } from '../mcp/manifest-tools.mjs';
import { checkSupportedOs } from '../platform.mjs';

export const BUILTIN_OPS = Object.freeze({
  'slack.post': Object.freeze({
    mcpTool: 'slack_post',
    targetKind: 'slack_channel',
    defaultTarget: 'slack:*',
    approval: 'card',
    description: 'Post a message to a configured Slack channel (owner card required)',
    starterConfig: { channels: {} },
    configHint: 'add Slack channel IDs and token file path in broker/actuator-config/slack.post.json',
  }),
  'discord.post': Object.freeze({
    mcpTool: 'discord_post',
    targetKind: 'discord_dest',
    defaultTarget: 'discord:*',
    approval: 'card',
    description: 'Post a message to a configured Discord webhook destination (owner card required)',
    starterConfig: { destinations: {} },
    configHint: 'add Discord destination IDs and webhook file path in broker/actuator-config/discord.post.json',
  }),
  'github.release': Object.freeze({
    mcpTool: 'github_release',
    targetKind: 'github_repo',
    defaultTarget: 'github:*',
    approval: 'card',
    description: 'Publish a GitHub release on a configured repository (owner card required)',
    starterConfig: { repos: {} },
    configHint: 'add repository and token file path in broker/actuator-config/github.release.json',
  }),
  'github.pr_create': Object.freeze({
    mcpTool: null,
    targetKind: 'github_repo',
    defaultTarget: 'github-pr:*',
    approval: 'card',
    description: 'Create a GitHub pull request via Broker direct path (owner card required)',
    starterConfig: { repos: {} },
    configHint: 'add repository and token file path in broker/actuator-config/github.pr_create.json',
  }),
  'http.request': Object.freeze({
    mcpTool: 'http_request',
    targetKind: 'http_endpoint',
    defaultTarget: 'http:*',
    approval: 'card',
    description: 'Send one HTTP request to a named endpoint (owner card required)',
    starterConfig: { endpoints: {} },
    configHint: 'add named endpoints in broker/actuator-config/http.request.json',
  }),
  'mail.send': Object.freeze({
    mcpTool: 'mail_send',
    targetKind: 'mail_recipient',
    defaultTarget: 'mail:*',
    approval: 'card',
    description: 'Send one email to an allowed recipient (owner card required)',
    starterConfig: { recipients: [] },
    configHint: 'add SMTP/mail transport settings in broker/actuator-config/mail.send.json',
  }),
  'git.push': Object.freeze({
    mcpTool: 'git_push',
    targetKind: 'git_ref',
    defaultTarget: 'git:refs/heads/*',
    approval: 'card',
    description: 'Push a git ref to a configured repository (owner card required)',
    starterConfig: { refs: ['refs/heads/main'] },
    configHint: 'configure bare/remote path and allowed refs in broker/actuator-config/git.push.json',
  }),
  'git.push_commits': Object.freeze({
    mcpTool: 'git_push_commits',
    targetKind: 'git_ref',
    defaultTarget: 'git-commits:refs/heads/*',
    approval: 'pre',
    description: 'Push fast-forward git commits via git bundle (included by guard init)',
    starterConfig: null,
    configHint: 'already configured by guard init in broker/actuator-config/git.push_commits.json',
  }),
  'file.delete': Object.freeze({
    mcpTool: 'file_delete',
    targetKind: 'broker_dir',
    defaultTarget: 'broker-dir:*',
    approval: 'card',
    description: 'Move one file inside the Broker root to .trash/ (owner card required)',
    starterConfig: { root: '' },
    configHint: 'set the managed root directory in broker/actuator-config/file.delete.json',
  }),
  'payment.refund': Object.freeze({
    mcpTool: 'payment_refund',
    targetKind: 'payment_intent',
    defaultTarget: 'stripe:pi_*',
    approval: 'card',
    description: 'Refund a payment intent with signed amount and currency (owner card required)',
    starterConfig: { payment_intents: {} },
    configHint: 'configure Stripe credentials and payment intents in broker/actuator-config/payment.refund.json',
  }),
  'resource.delete': Object.freeze({
    mcpTool: 'resource_delete',
    targetKind: 'external_resource',
    defaultTarget: 'db:*',
    approval: 'card',
    description: 'Delete a configured external database, bucket, or branch (owner card required)',
    starterConfig: { resources: {} },
    configHint: 'configure external resources in broker/actuator-config/resource.delete.json',
  }),
  'authority.grant': Object.freeze({
    mcpTool: 'authority_grant',
    targetKind: 'authority_scope',
    defaultTarget: 'apikey:*',
    approval: 'card',
    description: 'Issue an API key or grant IAM/OAuth scopes (owner card required; never grantable)',
    starterConfig: { principals: {} },
    configHint: 'configure target principals in broker/actuator-config/authority.grant.json',
  }),
  'deploy.staging_release': Object.freeze({
    mcpTool: 'deploy_staging_release',
    targetKind: 'deploy_env',
    defaultTarget: 'deploy:*',
    allowedPrefixes: Object.freeze(['deploy:']),
    approval: 'card',
    description: 'Async staging deployment with independent artifact SHA read-back verification (owner card required)',
    starterConfig: { api_base: '', token_file: '', http_timeout_ms: 5000 },
    configHint: 'set api_base and token_file in broker/actuator-config/deploy.staging_release.json (or set GUARD_STAGING_DEPLOY_URL and GUARD_STAGING_DEPLOY_TOKEN)',
    externalManifest: Object.freeze({
      sourceModule: join('examples', 'ops', 'staging-deploy', 'staging-deploy.mjs'),
      moduleName: 'staging-deploy.mjs',
      spec: Object.freeze({
        module: 'staging-deploy.mjs',
        risk_class: 'state_change',
        reversible: true,
        execution_mode: 'async',
        precondition_mode: 'broker_recheck',
        max_evidence_tier: 'E3',
        settle_delay_s: 0,
        pending_max_s: 3600,
        reconcile: Object.freeze({ lookup: 'attempt_key' }),
      }),
    }),
  }),
});

function atomicWrite(p, data, mode = 0o600) {
  const t = join(dirname(p), '.' + basename(p) + '.guard-tmp-' + randomBytes(6).toString('hex'));
  try {
    writeFileSync(t, data, { mode, flag: 'wx' });
    chmodSync(t, mode);
    renameSync(t, p);
  } catch (err) {
    try { rmSync(t, { force: true }); } catch {}
    throw err;
  }
}

function collectFilesRecursive(dirPath, out = []) {
  if (!existsSync(dirPath)) return out;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) collectFilesRecursive(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function createFileTransaction() {
  const fileBackups = new Map(); // path -> { existed: boolean, data?: Buffer, mode?: number }
  const createdDirs = [];
  const watchedDirs = [];

  function snapshotFile(p) {
    if (fileBackups.has(p)) return;
    if (existsSync(p)) {
      const st = lstatSync(p);
      fileBackups.set(p, { existed: true, data: readFileSync(p), mode: st.mode & 0o777 });
    } else {
      fileBackups.set(p, { existed: false });
    }
  }

  function snapshotDirTree(dirPath) {
    if (!existsSync(dirPath)) return;
    watchedDirs.push(dirPath);
    for (const f of collectFilesRecursive(dirPath)) snapshotFile(f);
  }

  function ensureDir(dirPath, mode = 0o700) {
    if (!existsSync(dirPath)) {
      mkdirSync(dirPath, { mode });
      chmodSync(dirPath, mode);
      createdDirs.push(dirPath);
    }
  }

  function write(p, data, mode = 0o600) {
    snapshotFile(p);
    atomicWrite(p, data, mode);
  }

  function rollback() {
    // Remove any untracked files created inside watched directories (for example under charter/).
    for (const dirPath of watchedDirs) {
      for (const f of collectFilesRecursive(dirPath)) {
        if (!fileBackups.has(f)) {
          try { rmSync(f, { force: true }); } catch {}
        }
      }
    }
    // Restore all snapshotted files to their exact original bytes and modes, or delete newly created files.
    for (const [p, snap] of fileBackups.entries()) {
      try {
        if (snap.existed) {
          atomicWrite(p, snap.data, snap.mode);
        } else if (existsSync(p)) {
          rmSync(p, { force: true });
        }
      } catch {}
    }
    // Remove newly created directories in reverse order if empty.
    for (let i = createdDirs.length - 1; i >= 0; i--) {
      try { rmdirSync(createdDirs[i]); } catch {}
    }
  }

  return { snapshotFile, snapshotDirTree, ensureDir, write, rollback };
}

function checkKeyStrict(keyPath, fail) {
  if (typeof keyPath !== 'string' || !keyPath) fail('GUARD_KEY_UNREADABLE', 'pass --key FILE or initialize a workspace with guard init');
  let st;
  try { st = lstatSync(keyPath); } catch (e) { fail('GUARD_KEY_UNREADABLE', 'cannot stat owner key ' + keyPath + ' (' + (e && e.code || 'error') + ')'); }
  if (!st.isFile()) fail('GUARD_KEY_UNREADABLE', 'owner key must be a regular file (not a symlink or directory): ' + keyPath);
  if ((st.mode & 0o077) !== 0) fail('GUARD_KEY_BAD_MODE', 'owner key permissions are too open (mode 0' + (st.mode & 0o777).toString(8) + '); run chmod 0600 ' + keyPath);
  try { accessSync(keyPath, FSC.R_OK); } catch (e) { fail('GUARD_KEY_UNREADABLE', 'owner key is not readable: ' + keyPath); }
}

export async function addCmd(v, positionals, deps) {
  const { fail, say, ROOT, wsDir, readWorkspace, paths } = deps;
  const os = checkSupportedOs();
  if (!os.ok) fail(os.code, os.next);

  if (v.list) {
    if (v.json) {
      const ops = Object.entries(BUILTIN_OPS).map(([op, s]) => ({
        op_kind: op,
        mcp_tool: s.mcpTool,
        target_kind: s.targetKind,
        default_target: s.defaultTarget,
        approval: s.approval,
        description: s.description,
      }));
      say(JSON.stringify({ operations: ops }));
      return 0;
    }
    say('Built-in operations available for  guard add <op> --dir DIR [--target PATTERN]:\n');
    for (const [op, s] of Object.entries(BUILTIN_OPS)) {
      const toolLabel = s.mcpTool ? s.mcpTool : '(broker direct)';
      say('  ' + op.padEnd(23) + ' tool: ' + toolLabel.padEnd(23) + ' target: ' + s.defaultTarget.padEnd(24) + ' ' + s.description);
    }
    say('\nExample:  node bin/guard.mjs add slack.post --dir ~/guard-ws --target "slack:ops-*"');
    say('          node bin/guard.mjs add deploy.staging_release --dir ~/guard-ws --target "deploy:staging"');
    say('For custom external operations (zero src/ edits), see docs/ADD-OPERATION-GUIDE.md.');
    return 0;
  }

  const op = positionals[0];
  if (!op || positionals.length !== 1) {
    fail('GUARD_USAGE', 'guard add <op> --dir DIR [--target PATTERN] [--key FILE] [--expires-days N]  (or: guard add --list)');
  }
  if (!Object.hasOwn(BUILTIN_OPS, op)) {
    fail('GUARD_UNKNOWN_OP', 'unknown built-in operation "' + op + '"; run  guard add --list  to see supported operations');
  }

  const spec = BUILTIN_OPS[op];
  const d = wsDir(v);
  const w = readWorkspace(d);
  const P = paths(d);
  const key = typeof v.key === 'string' ? resolve(v.key) : w.owner_key;
  checkKeyStrict(key, fail);

  const targetPattern = typeof v.target === 'string' ? v.target : spec.defaultTarget;
  const allowedPrefixes = spec.allowedPrefixes ?? TARGET_NS[op] ?? [];
  if (!allowedPrefixes.some((p) => targetPattern.startsWith(p) && targetPattern.length > p.length)) {
    fail('GUARD_TARGET_BAD', '--target for ' + op + ' must start with ' + allowedPrefixes.join(' or ') + ' (for example: ' + spec.defaultTarget + ')');
  }

  let expDays = 90;
  if (v['expires-days'] !== undefined) {
    expDays = Number(v['expires-days']);
    if (!Number.isInteger(expDays) || expDays < 1 || expDays > 3650) {
      fail('GUARD_USAGE', '--expires-days must be an integer between 1 and 3650');
    }
  }
  const exp = new Date(Date.now() + expDays * 86400000).toISOString();

  // Read and validate all existing workspace configs BEFORE mutating any file on disk.
  const delPath = join(P.broker, 'delegations.json');
  let dels = [];
  try { dels = JSON.parse(readFileSync(delPath, 'utf8')); } catch { fail('GUARD_WORKSPACE_BAD', 'cannot read ' + delPath); }
  if (!Array.isArray(dels)) fail('GUARD_WORKSPACE_BAD', delPath + ' must be a JSON array');

  const brokerCfgPath = join(P.broker, 'guard-broker.json');
  let brokerCfg;
  try { brokerCfg = JSON.parse(readFileSync(brokerCfgPath, 'utf8')); } catch { fail('GUARD_WORKSPACE_BAD', 'cannot read ' + brokerCfgPath); }
  if (!brokerCfg.actuators || typeof brokerCfg.actuators !== 'object') brokerCfg.actuators = {};

  const mcpCfgPath = join(P.mcp, 'guard-mcp.json');
  let mcpCfg;
  try { mcpCfg = JSON.parse(readFileSync(mcpCfgPath, 'utf8')); } catch { fail('GUARD_WORKSPACE_BAD', 'cannot read ' + mcpCfgPath); }
  if (!Array.isArray(mcpCfg.expose)) mcpCfg.expose = [];
  if (!mcpCfg.guard_wiring?.host_options) fail('GUARD_WORKSPACE_BAD', 'guard_wiring.host_options missing in ' + mcpCfgPath);
  if (!mcpCfg.guard_wiring.host_options.delegations || typeof mcpCfg.guard_wiring.host_options.delegations !== 'object') {
    mcpCfg.guard_wiring.host_options.delegations = {};
  }

  let extSrcBytes = null;
  if (spec.externalManifest) {
    const extSrcPath = join(ROOT, spec.externalManifest.sourceModule);
    try { extSrcBytes = readFileSync(extSrcPath); } catch {
      fail('GUARD_ADAPTER_MISSING', 'built-in external adapter not found at ' + extSrcPath);
    }
  }

  const tx = createFileTransaction();
  const actCfgPath = join(P.broker, 'actuator-config', op + '.json');
  let createdStarter = false;
  let manifestPath = typeof brokerCfg.actuator_manifest === 'string' && brokerCfg.actuator_manifest
    ? brokerCfg.actuator_manifest
    : null;

  const newDel = {
    v: 1,
    delegator: 'owner:local',
    agent: w.agent,
    op_kind: op,
    target: { kind: spec.targetKind, id_pattern: targetPattern },
    conditions: [],
    expires_at: exp,
    approval: spec.approval,
  };
  const delSha = delegationSha(newDel);
  const updatedDels = dels.filter((x) => !(x && x.op_kind === op && x.agent === w.agent));
  updatedDels.push(newDel);

  try {
    // 0. If this operation uses a Common Spec v2 external actuator manifest, install module + manifest inside broker/
    if (spec.externalManifest) {
      const realBroker = realpathSync(P.broker);
      if (!manifestPath) {
        const extDir = join(realBroker, 'external-actuators');
        tx.ensureDir(extDir, 0o700);
        manifestPath = join(extDir, 'actuators.json');
      } else {
        tx.ensureDir(dirname(manifestPath), 0o700);
      }
      const modDest = join(dirname(manifestPath), spec.externalManifest.moduleName);
      tx.write(modDest, extSrcBytes, 0o600);

      let manifestObj = { v: 2, operations: {} };
      if (existsSync(manifestPath)) {
        try { manifestObj = JSON.parse(readFileSync(manifestPath, 'utf8')); } catch {
          fail('GUARD_WORKSPACE_BAD', 'cannot parse existing actuator manifest ' + manifestPath);
        }
        if (!manifestObj || typeof manifestObj !== 'object' || manifestObj.v !== 2 || !manifestObj.operations || typeof manifestObj.operations !== 'object') {
          fail('GUARD_WORKSPACE_BAD', 'existing actuator manifest must be v2 with an operations object: ' + manifestPath);
        }
      }
      manifestObj.operations[op] = { ...spec.externalManifest.spec };
      tx.write(manifestPath, JSON.stringify(manifestObj, null, 2) + '\n', 0o600);
      brokerCfg.actuator_manifest = manifestPath;
      mcpCfg.actuator_manifest = manifestPath;
    }

    // 1. Update broker/delegations.json
    tx.write(delPath, JSON.stringify(updatedDels, null, 2) + '\n', 0o600);

    // 2. Update broker/guard-broker.json
    if (!Object.hasOwn(brokerCfg.actuators, op)) brokerCfg.actuators[op] = {};
    tx.write(brokerCfgPath, JSON.stringify(brokerCfg, null, 2) + '\n', 0o600);

    // 3. Create starter non-secret actuator config if absent
    if (spec.starterConfig !== null && !existsSync(actCfgPath)) {
      tx.write(actCfgPath, JSON.stringify(spec.starterConfig, null, 2) + '\n', 0o600);
      createdStarter = true;
    }

    // 4. Update mcp/guard-mcp.json (if MCP-exposable)
    if (spec.mcpTool && !mcpCfg.expose.includes(spec.mcpTool)) {
      mcpCfg.expose.push(spec.mcpTool);
    }
    let extraGated;
    if (typeof mcpCfg.actuator_manifest === 'string' && mcpCfg.actuator_manifest) {
      extraGated = (await loadMcpManifestTools(mcpCfg.actuator_manifest)).extraGated;
    }
    mcpCfg.tool_table_pin = computeListSha256(mcpCfg.expose, extraGated);
    mcpCfg.guard_wiring.host_options.delegations[op] = delSha;
    tx.write(mcpCfgPath, JSON.stringify(mcpCfg, null, 2) + '\n', 0o600);

    // 5. Re-init & re-sign charter with all current delegations and exposed tools
    tx.snapshotDirTree(P.charter);
    const charterId = w.charter_id || 'local';
    const charterTools = [...new Set([...mcpCfg.expose, 'answer'])];
    const delFlags = [];
    for (const dItem of updatedDels) {
      if (dItem && typeof dItem.op_kind === 'string') {
        delFlags.push('--delegation', dItem.op_kind + '=' + delegationSha(dItem));
      }
    }
    const ch = spawnSync(process.execPath, [
      join(ROOT, 'tools', 'guard-charter.mjs'), 'init',
      '--dir', P.charter,
      '--id', charterId,
      '--profile', w.profile,
      '--broker-socket', P.sock,
      '--agent', w.agent,
      ...delFlags,
      '--tools', charterTools.join(','),
      '--expires-at', exp,
      '--purpose', 'Local workspace charter',
    ], { encoding: 'utf8' });
    if (ch.status !== 0) fail('GUARD_CHARTER_FAILED', 'charter init failed: ' + String(ch.stdout || ch.stderr).trim());

    const cs = spawnSync(process.execPath, [
      join(ROOT, 'tools', 'guard-charter.mjs'), 'sign', '--dir', P.charter, '--key', key,
    ], { encoding: 'utf8' });
    if (cs.status !== 0) fail('GUARD_CHARTER_SIGN_FAILED', 'check the owner key ' + key);

    if (w.profile === 'light') {
      const cl = spawnSync(process.execPath, [
        join(ROOT, 'tools', 'guard-charter.mjs'), 'sign', '--dir', P.charter, '--key', key, '--local',
      ], { encoding: 'utf8' });
      if (cl.status !== 0) fail('GUARD_CHARTER_SIGN_FAILED', 'check the owner key ' + key);
    }

    // 6. Update guard.json
    w.tool_table_pin = mcpCfg.tool_table_pin;
    tx.write(join(d, 'guard.json'), JSON.stringify(w, null, 2) + '\n', 0o600);
  } catch (err) {
    tx.rollback();
    throw err;
  }

  if (v.json) {
    say(JSON.stringify({
      ok: true,
      op_kind: op,
      mcp_tool: spec.mcpTool,
      target_pattern: targetPattern,
      delegation_sha: delSha,
      tool_table_pin: mcpCfg.tool_table_pin,
      expose: mcpCfg.expose,
      charter_resigned: true,
      actuator_manifest: manifestPath,
      starter_config_created: createdStarter ? actCfgPath : null,
    }));
    return 0;
  }

  say('guard add: enabled ' + op + (spec.mcpTool ? ' (MCP tool: ' + spec.mcpTool + ')' : ' (Broker direct)') + ' in ' + d);
  say('  target pattern    ' + targetPattern + '  (approval: ' + spec.approval + ', expires ' + exp.slice(0, 10) + ')');
  say('  delegation sha    ' + delSha);
  say('  tool table pin    ' + mcpCfg.tool_table_pin + '  (expose: ' + mcpCfg.expose.join(', ') + ')');
  if (manifestPath) say('  actuator manifest ' + manifestPath);
  say('  charter           re-signed with ' + key);
  if (createdStarter) say('  starter config    ' + actCfgPath + '  (0600)');
  say('  next step         ' + spec.configHint + '; then run  node bin/guard.mjs doctor --dir ' + d);
  return 0;
}
