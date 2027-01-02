// CLI handler for "node bin/guard.mjs policy <subcommand>"
import { readdirSync, readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import {
  parseShadowLog,
  generatePolicyDraft,
  replayShadowEvents,
  formatReplayReport,
  promotePolicyToEnforce,
} from '../policy/shadow-replay.mjs';
import { verifyPolicy, assertPolicy, describeWarning } from '../security/policy-verifier.mjs';
import { diffPolicy, policyDigest, takeSnapshot, listSnapshots, policyDrift, rollbackPolicy, explainCall } from '../security/policy-migration.mjs';
import { gatePaths, gateIfcSettings } from '../mcp/generic-gate.mjs';
import { readGateFile, checkGatePath, reviewText } from '../mcp/gate-core.mjs';
import { workspaceIfc } from '../security/ifc-taint.mjs';
import { actor } from './guard-mcp-cards.mjs';

const HELP = [
  'Usage: node bin/guard.mjs policy <subcommand> [options]',
  '',
  'Subcommands:',
  '  draft    --from <jsonl> [--out <file>] [--dir <workspace>] [--server <name>] [--strict] [--json]',
  '           Generate a conservative policy draft from shadow/audit JSONL logs (respects Wave 1 3-axis assurance floors).',
  '  replay   --from <jsonl> --policy <file> [--baseline <file>] [--fail-on-breaking] [--json]',
  '           Replay historical JSONL events against a candidate policy and report ALLOW/LOGGED/APPROVE/DENY diffs.',
  '  enforce  --draft <file> [--out <file>] [--dir <workspace>] [--replay <jsonl>] [--allow-breaking] [--json]',
  '           Validate and promote a drafted policy to Enforce mode (preflight + optional CI replay gate).',
  '  verify   [--policy <file> | --dir <workspace>] [--json]',
  '           Check a policy: errors fail, concerns are listed as warnings. Every policy command and pin runs this check.',
  '  explain  [--policy <file> | --dir <workspace>] --tool <server/tool> [--args <json>] [--json]',
  '           Show how the policy decides one call.',
  '  diff     [--from <file>] --to <file> [--dir <workspace>] [--json]',
  '           List what changes between two policies (without --from: from the workspace); ! marks changes that loosen.',
  '  snapshot [--dir <workspace>] [--label <name>] [--json]       Keep the workspace policy.',
  '  history  [--dir <workspace>] [--json]                       List kept policies (each pin keeps one).',
  '  drift    [--dir <workspace>] [--snapshot <id>] [--json]     Show changes since a snapshot.',
  '  rollback [--dir <workspace>] --snapshot <id> [--dry-run] [--json]',
  '           Put a kept policy back into gate.json; pin again afterwards.',
  '',
  'Example (offline sample included in this repo):',
  '  node bin/guard.mjs policy draft   --from examples/sample-shadow.jsonl --out ./gate-draft.json',
  '  node bin/guard.mjs policy replay  --from examples/sample-shadow.jsonl --policy ./gate-draft.json --fail-on-breaking',
  '  node bin/guard.mjs policy enforce --draft ./gate-draft.json --replay examples/sample-shadow.jsonl --out ./gate-enforce.json',
].join('\n');

const SUB_HELP = {
  draft: [
    'Usage: node bin/guard.mjs policy draft --from <jsonl> [--out <file>] [--dir <workspace>] [--server <name>] [--strict] [--json]',
    '',
    'Generate a conservative gate.json policy draft from shadow/audit JSONL logs.',
    'Respects Wave 1 3-axis assurance floors (irreversible/out-of-scope ops are never drafted as ALLOW).',
    'With --dir, settings that guard-broker.json gate_safety supplies are left out.',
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

function brokerFor(dir) {
  if (!dir || !existsSync(resolve(dir))) throw Object.assign(new Error('POLICY_FILE_NOT_FOUND: workspace not found: ' + (dir ?? '--dir')), { code: 'POLICY_FILE_NOT_FOUND' });
  return workspaceIfc(resolve(dir)).broker;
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
  const text = readFileSync(abs, 'utf8');
  // a long gate HMAC journal keeps its earlier entries in sealed segments beside it
  if (basename(abs) === 'hmac-journal.jsonl' && existsSync(abs + '.segments')) {
    const d = abs + '.segments';
    return readdirSync(d).filter((n) => /^\d{12}\.jsonl$/.test(n)).sort().map((n) => readFileSync(join(d, n), 'utf8')).join('') + text;
  }
  return text;
}

function readPolicy(path, label) {
  const raw = readInputFile(path, label);
  let p; try { p = JSON.parse(raw); } catch { throw Object.assign(new Error('INVALID_POLICY: ' + label + ' is not valid JSON'), { code: 'INVALID_POLICY' }); }
  return { p, raw };
}
function readWsPolicy(P) {
  const raw = readGateFile(P.config).toString('utf8');
  let p; try { p = JSON.parse(raw); } catch { throw Object.assign(new Error('MCP_GATE_CONFIG_BAD: cannot read ' + P.config), { code: 'MCP_GATE_CONFIG_BAD' }); }
  return { p, raw };
}
const warnText = (w) => !w?.length ? '' : 'Policy warnings (' + w.length + '):\n' + w.map((x) => '  ' + reviewText(describeWarning(x))).join('\n') + '\n';
const changeText = (c) => !c.length ? 'No changes.\n' : c.map((x) => '  ' + (x.loosened ? '! ' : '  ') + reviewText(x.at + ': ' + x.kind)).join('\n') + '\n';

function lifecycle(sub, rest, asJson, wsDir) {
  const out = (o, text) => process.stdout.write(asJson ? JSON.stringify(o, null, 2) + '\n' : text);
  const need = (k) => { const v = opt(rest, k); if (!v) throw Object.assign(new Error('GUARD_USAGE: ' + k + ' is required'), { code: 'GUARD_USAGE' }); return v; };
  const dirOf = () => wsDir ? wsDir({ dir: opt(rest, '--dir') ?? undefined }) : resolve(need('--dir'));
  const P = () => { const x = gatePaths(dirOf()); if (!existsSync(x.config)) throw Object.assign(new Error('POLICY_FILE_NOT_FOUND: no ' + x.config), { code: 'POLICY_FILE_NOT_FOUND' }); checkGatePath(x.g, { kind: 'dir', priv: true }); return x; };
  const source = () => opt(rest, '--policy') ? readPolicy(opt(rest, '--policy'), 'policy') : readWsPolicy(P());
  if (sub === 'verify') {
    const { p, raw } = source();
    const rulesOnly = !!p && typeof p === 'object' && !Object.hasOwn(p, 'classes') && !Object.hasOwn(p, 'format') && Object.keys(p).length > 0 && Object.keys(p).every((k) => k.includes('/'));
    const r = verifyPolicy(p, { raw, rulesOnly });
    out(r, (r.ok ? 'Policy verified.\n' : 'Policy has ' + r.errors.length + ' error(s):\n' + r.errors.map((x) => '  ' + reviewText(describeWarning(x))).join('\n') + '\n') + warnText(r.warnings));
    return r.ok ? 0 : 1;
  }
  if (sub === 'explain') {
    const { p, raw } = source();
    assertPolicy(p, { raw });
    let args = {};
    if (opt(rest, '--args') !== null) { try { args = JSON.parse(opt(rest, '--args')); } catch { throw Object.assign(new Error('GUARD_USAGE: --args takes a JSON object'), { code: 'GUARD_USAGE' }); } }
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw Object.assign(new Error('GUARD_USAGE: --args takes a JSON object'), { code: 'GUARD_USAGE' });
    const dlp = opt(rest, '--policy') ? p.dlp : gateIfcSettings(dirOf(), p).settings.dlp;
    const r = explainCall(p, need('--tool'), args, dlp);
    out({ ok: true, ...r }, r.tool + ': ' + r.decision + (r.shadow ? ' (shadow mode: observed only)' : '') + '\n' + r.steps.map((s) => '  ' + reviewText(s.step + ' -> ' + s.decision + (s.rule_id ? ' [' + s.rule_id + ']' : '') + ' ' + s.reason)).join('\n') + '\n');
    return 0;
  }
  if (sub === 'diff') {
    const a = opt(rest, '--from') !== null || !wsDir && !opt(rest, '--dir') ? readPolicy(need('--from'), 'policy') : readWsPolicy(P());
    const b = readPolicy(need('--to'), 'policy');
    assertPolicy(a.p, { raw: a.raw });
    const warnings = assertPolicy(b.p, { raw: b.raw });
    const changes = diffPolicy(a.p, b.p);
    out({ ok: true, changes, warnings }, changeText(changes) + warnText(warnings));
    return 0;
  }
  const X = P(), who = actor('guard policy ' + sub);
  if (sub === 'snapshot') {
    const { p, raw } = readWsPolicy(X);
    const warnings = assertPolicy(p, { raw });
    const s = takeSnapshot(X, { label: opt(rest, '--label') ?? 'manual', cfg: p, actor: who });
    out({ ok: true, ...s, warnings }, 'Kept snapshot ' + s.id + ' (' + s.label + ')\n' + warnText(warnings));
    return 0;
  }
  if (sub === 'history') {
    const l = listSnapshots(X);
    out({ ok: true, snapshots: l }, l.length ? l.map((s) => reviewText(s.id + '  ' + s.at + '  ' + s.label + '  ' + String(s.policy_sha256).slice(0, 16))).join('\n') + '\n' : 'No snapshots.\n');
    return 0;
  }
  if (sub === 'drift') {
    const r = policyDrift(X, opt(rest, '--snapshot'));
    out({ ok: true, ...r }, (r.drifted ? 'Changed since snapshot ' + r.snapshot + ':\n' + changeText(r.changes) : 'Unchanged since snapshot ' + r.snapshot + '.\n'));
    return 0;
  }
  const r = rollbackPolicy(X, need('--snapshot'), { dryRun: has(rest, '--dry-run'), actor: who });
  out({ ok: true, ...r }, (r.dry_run ? 'Rollback to ' + r.snapshot + ' would change:\n' : 'Rolled back to snapshot ' + r.snapshot + '.\n') + changeText(r.changes) + warnText(r.warnings) + (r.dry_run ? '' : 'Run node bin/guard.mjs pin mcp (or pin http) --dir ' + dirOf() + ' to put it in force.\n'));
  return 0;
}
const LIFECYCLE = new Set(['verify', 'explain', 'diff', 'snapshot', 'history', 'drift', 'rollback']);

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
      msg = typeof e.next === 'string' ? e.next : typeof e.detail === 'string' ? e.detail : 'policy command failed';
    }
  } else if (msg.startsWith(code + ': ')) {
    msg = msg.slice(code.length + 2);
  }
  return code + ': ' + msg;
}

export async function policyMain(argv, { wsDir = null } = {}) {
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
        broker: has(rest, '--dir') ? brokerFor(opt(rest, '--dir')) : null,
      });
      const warnings = assertPolicy(draft).filter((w) => w.code !== 'SHADOW_MODE');
      const outPath = opt(rest, '--out');
      if (outPath) {
        const abs = resolve(outPath);
        mkdirSync(dirname(abs), { recursive: true, mode: 0o700 });
        writeFileSync(abs, JSON.stringify(draft, null, 2) + '\n', { mode: 0o600 });
        chmodSync(abs, 0o600);
      }
      if (asJson) {
        process.stdout.write(JSON.stringify({ ok: true, out: outPath ? resolve(outPath) : null, parsed: { events: parsed.events.length, malformed: parsed.malformed, skipped: parsed.skipped }, draft, warnings }, null, 2) + '\n');
      } else {
        process.stdout.write(
          'Policy draft generated: ' + parsed.events.length + ' event(s), ' +
          draft._draft_summary.distinct_tools + ' tool(s)' +
          (outPath ? ' -> ' + resolve(outPath) : '') + '\n'
        );
        if (!outPath) process.stdout.write(JSON.stringify(draft, null, 2) + '\n');
        process.stdout.write(warnText(warnings));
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
      const candRaw = readInputFile(policyPath, 'candidate policy');
      const candidatePolicy = JSON.parse(candRaw);
      const basePath = opt(rest, '--baseline');
      const baselinePolicy = basePath ? JSON.parse(readInputFile(basePath, 'baseline policy')) : null;
      const report = replayShadowEvents({
        events: parsed.events,
        candidatePolicy,
        raw: candRaw,
        baselinePolicy,
        failOnBreaking: has(rest, '--fail-on-breaking'),
        failOnAssuranceViolation: true,
      });
      const check = verifyPolicy(candidatePolicy, { raw: candRaw });
      if (asJson) {
        process.stdout.write(JSON.stringify({ ...report, policy_check: check }, null, 2) + '\n');
      } else {
        process.stdout.write(formatReplayReport(report) + '\n' + warnText(check.warnings.filter((w) => w.code !== 'SHADOW_MODE')));
      }
      return report.exit_code;
    }

    if (sub === 'enforce') {
      const draftPath = opt(rest, '--draft');
      if (!draftPath) {
        process.stderr.write('POLICY_CLI_ERROR: --draft <file> is required\n');
        return 2;
      }
      const draftRaw = readInputFile(draftPath, 'draft policy');
      const draft = JSON.parse(draftRaw);
      if (verifyPolicy(draft, { raw: draftRaw }).errors.some((e) => e.code === 'DUPLICATE_JSON_KEY')) assertPolicy(draft, { raw: draftRaw });
      const dir = opt(rest, '--dir');
      let outPath = opt(rest, '--out');
      let existingConfig = null;
      if (dir) {
        const wsGate = join(resolve(dir), 'mcp-gate', 'gate.json');
        if (!outPath) outPath = wsGate;
        if (existsSync(wsGate)) {
          const wsRaw = readFileSync(wsGate, 'utf8');
          existingConfig = JSON.parse(wsRaw);
          if (verifyPolicy(existingConfig, { raw: wsRaw }).errors.some((e) => e.code === 'DUPLICATE_JSON_KEY')) assertPolicy(existingConfig, { raw: wsRaw });
        }
      }
      const replayFrom = opt(rest, '--replay');
      const events = replayFrom ? parseShadowLog(readInputFile(replayFrom, 'replay log')).events : null;
      const P = dir ? gatePaths(resolve(dir)) : null;
      let saved = null;
      const beforeWrite = existingConfig && outPath && resolve(outPath) === P.config ? () => {
        checkGatePath(P.g, { kind: 'dir', priv: true });
        const last = listSnapshots(P).at(-1);
        saved = last && last.policy_sha256 === policyDigest(existingConfig) ? last.id : takeSnapshot(P, { label: 'before-enforce', cfg: existingConfig, actor: actor('guard policy enforce') }).id;
      } : null;
      const res = promotePolicyToEnforce({
        draft,
        existingConfig,
        events,
        allowBreaking: has(rest, '--allow-breaking'),
        broker: dir ? brokerFor(dir) : null,
        outPath: outPath ? resolve(outPath) : null,
        beforeWrite,
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(saved ? { ...res, snapshot: saved } : res, null, 2) + '\n');
      } else {
        process.stdout.write(
          'Policy promoted to Enforce mode' +
          (res.out_path ? ': ' + res.out_path : '') +
          ' (next: run node bin/guard.mjs pin mcp --dir <workspace>, as the pin covers mode and the other safety settings)\n'
        );
        if (saved) process.stdout.write('Earlier policy kept as snapshot ' + saved + '\n');
        if (res.from_broker) process.stdout.write('Taken from guard-broker.json gate_safety: ' + res.from_broker.join(', ') + '\n');
        process.stdout.write(warnText(res.warnings));
      }
      return 0;
    }

    if (LIFECYCLE.has(sub)) return lifecycle(sub, rest, asJson, wsDir);

    process.stderr.write('POLICY_CLI_ERROR: unknown subcommand "' + sub + '"\n' + HELP + '\n');
    return 2;
  } catch (e) {
    const line = formatErrorLine(e);
    const code = e?.code || 'POLICY_CLI_ERROR';
    if (asJson) {
      process.stdout.write(JSON.stringify({ ok: false, code, message: line, replay: e?.replay ?? null, ...(e?.errors ? { errors: e.errors } : {}) }, null, 2) + '\n');
    } else {
      process.stderr.write(line + '\n');
    }
    return 1;
  }
}
