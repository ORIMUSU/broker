// ORIMUSU Broker CLI: "orimusu-broker deploy" / "guard deploy" (Phase 6B)
// Unprivileged strict-profile preflight verification and dry-run/render deployment kit CLI.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  checkStrictDeployment,
  parseJsonFailClosed,
  renderSystemdTemplates,
  renderDockerTemplates,
  writeRenderedFiles,
} from '../deploy/strict-preflight.mjs';

const DEPLOY_HELP = [
  'Usage:',
  '  guard deploy check-strict --config FILE [--json]',
  '  guard deploy init-systemd [--dry-run] [--render DIR] [--broker-user NAME] [--install-dir DIR] [--state-dir DIR] [--cred-dir DIR] [--runtime-dir DIR] [--executor FILE] [--port PORT] [--remote-host HOST] [--remote-port PORT] [--allowed-hosts HOSTS] [--json]',
  '  guard deploy init-docker  [--dry-run] [--render DIR] [--broker-uid UID] [--agent-uid UID] [--client-gid GID] [--port PORT] [--json]',
  '',
  'All commands run unprivileged (zero sudo) and never modify host system paths (/etc, /var, /run).',
  'The Docker and systemd kits are reference examples; see docs/STRICT-DEPLOY.md for what was verified.',
].join('\n');

export async function deployCmd(argv, { fail, say }) {
  if (!argv.length || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') {
    say(DEPLOY_HELP);
    return argv.length ? 0 : 2;
  }
  const sub = argv[0];
  const rest = argv.slice(1);
  if (rest.some((a) => a === '--help' || a === '-h')) {
    say(DEPLOY_HELP);
    return 0;
  }

  if (sub === 'check-strict') {
    let p;
    try {
      p = parseArgs({
        args: rest,
        allowPositionals: false,
        options: {
          config: { type: 'string' },
          json: { type: 'boolean' },
        },
      });
    } catch (e) {
      fail('GUARD_USAGE', 'guard deploy check-strict --config FILE [--json] (' + String(e.message).split('\n')[0] + ')');
    }
    const v = p.values;
    if (!v.config) {
      fail('GUARD_USAGE', 'guard deploy check-strict requires --config FILE');
    }
    let cfg;
    try {
      const raw = readFileSync(resolve(v.config), 'utf8');
      cfg = parseJsonFailClosed(raw, v.config);
    } catch (e) {
      fail(e.code || 'STRICT_CONFIG_READ_ERROR', 'Failed to load strict config: ' + String(e.message));
    }
    const res = checkStrictDeployment(cfg);
    if (v.json) {
      say(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      say(
        'STRICT PREFLIGHT: PASS (brokerUid=' + res.checked.brokerUid +
        ', agentUid=' + res.checked.agentUid +
        ', secrets=' + res.checked.secretFilesCount +
        ', signers=' + res.checked.signerCount +
        ', envKeys=' + res.checked.envKeysChecked + ')',
      );
    } else {
      say('STRICT PREFLIGHT: FAIL (' + res.findings.length + ' finding' + (res.findings.length === 1 ? '' : 's') + ')');
      for (const f of res.findings) {
        say('  [' + f.code + '] ' + (f.path ? f.path + ': ' : '') + f.message);
      }
    }
    return res.ok ? 0 : 1;
  }

  if (sub === 'init-systemd') {
    let p;
    try {
      p = parseArgs({
        args: rest,
        allowPositionals: false,
        options: {
          'dry-run': { type: 'boolean' },
          render: { type: 'string' },
          'broker-user': { type: 'string' },
          'install-dir': { type: 'string' },
          'state-dir': { type: 'string' },
          'cred-dir': { type: 'string' },
          'runtime-dir': { type: 'string' },
          executor: { type: 'string' },
          port: { type: 'string' },
          'remote-host': { type: 'string' },
          'remote-port': { type: 'string' },
          'allowed-hosts': { type: 'string' },
          json: { type: 'boolean' },
        },
      });
    } catch (e) {
      fail('GUARD_USAGE', 'guard deploy init-systemd [--dry-run] [--render DIR] ... (' + String(e.message).split('\n')[0] + ')');
    }
    const v = p.values;
    let items;
    try {
      items = renderSystemdTemplates({
        brokerUser: v['broker-user'],
        installDir: v['install-dir'],
        stateDir: v['state-dir'],
        credDir: v['cred-dir'],
        runtimeDir: v['runtime-dir'],
        executor: v.executor,
        port: v.port !== undefined ? Number(v.port) : undefined,
        remoteHost: v['remote-host'],
        remotePort: v['remote-port'] !== undefined ? Number(v['remote-port']) : undefined,
        allowedHosts: v['allowed-hosts'],
      });
    } catch (e) {
      fail(e.code || 'STRICT_BAD_PARAM', String(e.message));
    }

    const dryRun = v['dry-run'] === true || !v.render;
    let written = [];
    if (v.render && !v['dry-run']) {
      written = writeRenderedFiles(v.render, items, ['credentials', 'state']);
    }

    const payload = {
      ok: true,
      mode: dryRun ? 'dry-run' : 'rendered',
      host_modified: false,
      sudo_used: false,
      reference_only: true,
      files: items.map((it) => ({ relPath: it.relPath, targetPath: it.targetPath, mode: '0' + it.mode.toString(8), bytes: Buffer.byteLength(it.content, 'utf8') })),
      written,
    };

    if (v.json) {
      say(JSON.stringify(payload, null, 2));
    } else {
      say('ORIMUSU Broker strict systemd plan (' + payload.mode + ', host_modified=false, sudo_used=false):');
      for (const f of payload.files) {
        say('  - ' + f.relPath + ' -> ' + f.targetPath + ' (mode ' + f.mode + ', ' + f.bytes + ' bytes)');
      }
      say('Reference example: running it under Docker or systemd has not been verified (docs/STRICT-DEPLOY.md).');
      if (written.length) {
        say('Rendered ' + written.length + ' files into ' + resolve(v.render) + ' (plus 0700 credentials/ and state/ dirs).');
      } else {
        say('Dry run only: no files written. Pass --render DIR to write reviewable unit files locally.');
      }
    }
    return 0;
  }

  if (sub === 'init-docker') {
    let p;
    try {
      p = parseArgs({
        args: rest,
        allowPositionals: false,
        options: {
          'dry-run': { type: 'boolean' },
          render: { type: 'string' },
          'broker-uid': { type: 'string' },
          'agent-uid': { type: 'string' },
          'client-gid': { type: 'string' },
          port: { type: 'string' },
          json: { type: 'boolean' },
        },
      });
    } catch (e) {
      fail('GUARD_USAGE', 'guard deploy init-docker [--dry-run] [--render DIR] [--broker-uid UID] [--agent-uid UID] [--port PORT] [--json] (' + String(e.message).split('\n')[0] + ')');
    }
    const v = p.values;
    let items;
    try {
      items = renderDockerTemplates({
        brokerUid: v['broker-uid'] !== undefined ? Number(v['broker-uid']) : undefined,
        agentUid: v['agent-uid'] !== undefined ? Number(v['agent-uid']) : undefined,
        port: v.port !== undefined ? Number(v.port) : undefined,
        clientGid: v['client-gid'] !== undefined ? Number(v['client-gid']) : undefined,
        outDir: v.render && !v['dry-run'] ? v.render : undefined,
      });
    } catch (e) {
      fail(e.code || 'STRICT_BAD_PARAM', String(e.message));
    }

    const dryRun = v['dry-run'] === true || !v.render;
    let written = [];
    if (v.render && !v['dry-run']) {
      written = writeRenderedFiles(v.render, items, ['secrets', 'executor']);
    }

    const payload = {
      ok: true,
      mode: dryRun ? 'dry-run' : 'rendered',
      host_modified: false,
      sudo_used: false,
      reference_only: true,
      files: items.map((it) => ({ relPath: it.relPath, targetPath: it.targetPath, mode: '0' + it.mode.toString(8), bytes: Buffer.byteLength(it.content, 'utf8') })),
      written,
    };

    if (v.json) {
      say(JSON.stringify(payload, null, 2));
    } else {
      say('ORIMUSU Broker strict Docker plan (' + payload.mode + ', host_modified=false, sudo_used=false):');
      for (const f of payload.files) {
        say('  - ' + f.relPath + ' -> ' + f.targetPath + ' (mode ' + f.mode + ', ' + f.bytes + ' bytes)');
      }
      say('Reference example: running it under Docker or systemd has not been verified (docs/STRICT-DEPLOY.md).');
      if (written.length) {
        say('Rendered ' + written.length + ' files into ' + resolve(v.render) + ' (plus 0700 secrets/ and executor/ dirs).');
      } else {
        say('Dry run only: no files written. Pass --render DIR to write reviewable Compose files locally.');
      }
    }
    return 0;
  }

  fail('GUARD_USAGE', 'Unknown deploy subcommand "' + sub + '". Use check-strict, init-systemd, or init-docker.');
}
