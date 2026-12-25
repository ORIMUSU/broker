// IMMUNE Wave 2 (W2-1): CLI handler for "node bin/guard.mjs policy <draft|replay|enforce>"
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  parseShadowLog,
  generatePolicyDraft,
  replayShadowEvents,
  formatReplayReport,
  promotePolicyToEnforce,
} from '../policy/shadow-replay.mjs';

const HELP = [
  'Usage: node bin/guard.mjs policy <subcommand> [options]',
  '',
  'Subcommands:',
  '  draft    --from <jsonl> [--out <file>] [--server <name>] [--strict] [--json]',
  '           Generate a conservative policy draft from shadow/audit JSONL logs (respects Wave 1 3-axis assurance floors).',
  '  replay   --from <jsonl> --policy <file> [--baseline <file>] [--fail-on-breaking] [--json]',
  '           Replay historical JSONL events against a candidate policy and report ALLOW/LOGGED/APPROVE/DENY diffs.',
  '  enforce  --draft <file> [--out <file>] [--dir <workspace>] [--replay <jsonl>] [--allow-breaking] [--json]',
  '           Validate and promote a drafted policy to Enforce mode (preflight + optional CI replay gate).',
  '',
  'Example (offline sample included in this repo):',
  '  node bin/guard.mjs policy draft   --from examples/sample-shadow.jsonl --out ./gate-draft.json',
  '  node bin/guard.mjs policy replay  --from examples/sample-shadow.jsonl --policy ./gate-draft.json --fail-on-breaking',
  '  node bin/guard.mjs policy enforce --draft ./gate-draft.json --replay examples/sample-shadow.jsonl --out ./gate-enforce.json',
].join('\n');

const SUB_HELP = {
  draft: [
    'Usage: node bin/guard.mjs policy draft --from <jsonl> [--out <file>] [--server <name>] [--strict] [--json]',
    '',
    'Generate a conservative gate.json policy draft from shadow/audit JSONL logs.',
    'Respects Wave 1 3-axis assurance floors (irreversible/out-of-scope ops are never drafted as ALLOW).',
    'Try the bundled sample: --from examples/sample-shadow.jsonl',
  ].join('\n'),
  replay: [
    'Usage: node bin/guard.mjs policy replay --from <jsonl> --policy <file> [--baseline <file>] [--fail-on-breaking] [--json]',
    '',
    'Replay historical JSONL events against a candidate policy and output ALLOW/LOGGED/APPROVE/DENY transitions.',
    'Exits 1 when assurance violations occur, or when --fail-on-breaking is set and previously allowed events become DENY.',
  ].join('\n'),
  enforce: [
    'Usage: node bin/guard.mjs policy enforce --draft <file> [--out <file>] [--dir <workspace>] [--replay <jsonl>] [--allow-breaking] [--json]',
    '',
    'Validate a policy draft against Wave 1 assurance floors and promote it to Enforce mode (0600 permissions).',
    'Pass --replay <jsonl> to gate promotion on CI replay, and --allow-breaking if breaking DENY tightening is intentional.',
  ].join('\n'),
};

function opt(argv, name) {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : null;
}
function has(argv, name) {
  return argv.includes(name);
}

function readInputFile(filePath, label) {
  const abs = resolve(filePath);
  if (!existsSync(abs)) {
    const e = new Error(
      label + ' not found: ' + filePath + ' (resolved: ' + abs + '). ' +
      'Pass an existing path or try the bundled sample: examples/sample-shadow.jsonl'
    );
    e.code = 'POLICY_FILE_NOT_FOUND';
    throw e;
  }
  return readFileSync(abs, 'utf8');
}

function formatErrorLine(e) {
  const code = e?.code || 'POLICY_CLI_ERROR';
  let msg = typeof e?.message === 'string' ? e.message : 'policy command failed';
  // Never emit duplicated "CODE: CODE" prefixes
  if (msg === code) {
    if (code === 'POLICY_ENFORCE_BREAKING_REPLAY') {
      const rep = e?.replay;
      const trans = rep && rep.transitions ? Object.entries(rep.transitions).map(([k, v]) => k + '=' + v).join(', ') : 'none';
      const brk = rep ? rep.breaking_count : 'one or more';
      msg = 'CI replay found ' + brk + ' breaking transition(s) [' + trans + ']; review the diff or re-run with --allow-breaking to confirm intentional tightening';
    } else if (code === 'POLICY_ENFORCE_ASSURANCE_VIOLATION') {
      msg = 'draft policy violates Wave 1 3-axis assurance floor; fix the offending rule before promoting to Enforce';
    } else {
      msg = 'policy command failed';
    }
  } else if (msg.startsWith(code + ': ')) {
    msg = msg.slice(code.length + 2);
  }
  return code + ': ' + msg;
}

export async function policyMain(argv) {
  const sub = argv[0];
  if (!sub || sub === '--help' || sub === '-h') {
    process.stdout.write(HELP + '\n');
    return 0;
  }
  const rest = argv.slice(1);
  if (has(rest, '--help') || has(rest, '-h')) {
    if (Object.hasOwn(SUB_HELP, sub)) {
      process.stdout.write(SUB_HELP[sub] + '\n');
      return 0;
    }
    process.stdout.write(HELP + '\n');
    return 0;
  }
  const asJson = has(rest, '--json');

  try {
    if (sub === 'draft') {
      const from = opt(rest, '--from');
      if (!from) {
        process.stderr.write('POLICY_CLI_ERROR: --from <jsonl> is required (example: --from examples/sample-shadow.jsonl)\n');
        return 2;
      }
      const text = readInputFile(from, 'shadow/audit log');
      const parsed = parseShadowLog(text);
      const draft = generatePolicyDraft(parsed.events, {
        serverFilter: opt(rest, '--server'),
        strict: has(rest, '--strict'),
      });
      const outPath = opt(rest, '--out');
      if (outPath) {
        const abs = resolve(outPath);
        mkdirSync(dirname(abs), { recursive: true, mode: 0o700 });
        writeFileSync(abs, JSON.stringify(draft, null, 2) + '\n', { mode: 0o600 });
        chmodSync(abs, 0o600);
      }
      if (asJson) {
        process.stdout.write(JSON.stringify({ ok: true, out: outPath ? resolve(outPath) : null, parsed: { events: parsed.events.length, malformed: parsed.malformed, skipped: parsed.skipped }, draft }, null, 2) + '\n');
      } else {
        process.stdout.write(
          'Policy draft generated: ' + parsed.events.length + ' event(s), ' +
          draft._draft_summary.distinct_tools + ' tool(s)' +
          (outPath ? ' -> ' + resolve(outPath) : '') + '\n'
        );
        if (!outPath) process.stdout.write(JSON.stringify(draft, null, 2) + '\n');
      }
      return 0;
    }

    if (sub === 'replay') {
      const from = opt(rest, '--from');
      const policyPath = opt(rest, '--policy');
      if (!from || !policyPath) {
        process.stderr.write('POLICY_CLI_ERROR: --from <jsonl> and --policy <file> are required\n');
        return 2;
      }
      const parsed = parseShadowLog(readInputFile(from, 'shadow/audit log'));
      const candidatePolicy = JSON.parse(readInputFile(policyPath, 'candidate policy'));
      const basePath = opt(rest, '--baseline');
      const baselinePolicy = basePath ? JSON.parse(readInputFile(basePath, 'baseline policy')) : null;
      const report = replayShadowEvents({
        events: parsed.events,
        candidatePolicy,
        baselinePolicy,
        failOnBreaking: has(rest, '--fail-on-breaking'),
        failOnAssuranceViolation: true,
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        process.stdout.write(formatReplayReport(report) + '\n');
      }
      return report.exit_code;
    }

    if (sub === 'enforce') {
      const draftPath = opt(rest, '--draft');
      if (!draftPath) {
        process.stderr.write('POLICY_CLI_ERROR: --draft <file> is required\n');
        return 2;
      }
      const draft = JSON.parse(readInputFile(draftPath, 'draft policy'));
      const dir = opt(rest, '--dir');
      let outPath = opt(rest, '--out');
      let existingConfig = null;
      if (dir) {
        const wsGate = join(resolve(dir), 'mcp-gate', 'gate.json');
        if (!outPath) outPath = wsGate;
        if (existsSync(wsGate)) {
          existingConfig = JSON.parse(readFileSync(wsGate, 'utf8'));
        }
      }
      const replayFrom = opt(rest, '--replay');
      const events = replayFrom ? parseShadowLog(readInputFile(replayFrom, 'replay log')).events : null;
      const res = promotePolicyToEnforce({
        draft,
        existingConfig,
        events,
        allowBreaking: has(rest, '--allow-breaking'),
        outPath: outPath ? resolve(outPath) : null,
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(res, null, 2) + '\n');
      } else {
        process.stdout.write(
          'Policy promoted to Enforce mode' +
          (res.out_path ? ': ' + res.out_path : '') +
          ' (next: run node bin/guard.mjs pin mcp if MCP tools changed)\n'
        );
      }
      return 0;
    }

    process.stderr.write('POLICY_CLI_ERROR: unknown subcommand "' + sub + '"\n' + HELP + '\n');
    return 2;
  } catch (e) {
    const line = formatErrorLine(e);
    const code = e?.code || 'POLICY_CLI_ERROR';
    if (asJson) {
      process.stdout.write(JSON.stringify({ ok: false, code, message: line, replay: e?.replay ?? null }, null, 2) + '\n');
    } else {
      process.stderr.write(line + '\n');
    }
    return 1;
  }
}
