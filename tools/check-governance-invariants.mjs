#!/usr/bin/env node
// ORIMUSU Broker governance invariants CLI: offline verification of the source tree, not a run-time protection.
// Usage:
//   node tools/check-governance-invariants.mjs [--json] [--manifest <path>] [--diff <patch-or-git-range>]
//                                              [--pubkey <pem>] [--require-signature] [--write-manifest]
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  GOVERNANCE_SCOPE,
  buildGovernanceManifest,
  inspectGovernanceChange,
  verifyGovernanceInvariants,
} from '../src/security/governance-invariants.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function usage() {
  process.stderr.write(
    'Usage: node tools/check-governance-invariants.mjs [--json] [--manifest <path>] [--diff <patch-or-git-range>] [--pubkey <pem>] [--require-signature] [--write-manifest]\n',
  );
}

const args = process.argv.slice(2);
let asJson = false;
let manifestPath = join(ROOT, 'config', 'governance-manifest.json');
let diffArg = null;
let pubkeyPath = null;
let requireSignature = false;
let writeManifest = false;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--json') asJson = true;
  else if (a === '--manifest') manifestPath = resolve(args[++i] || '');
  else if (a === '--diff') diffArg = args[++i] || '';
  else if (a === '--pubkey') pubkeyPath = resolve(args[++i] || '');
  else if (a === '--require-signature') requireSignature = true;
  else if (a === '--write-manifest') writeManifest = true;
  else if (a === '-h' || a === '--help') {
    usage();
    process.exit(0);
  } else {
    process.stderr.write('Unknown argument: ' + a + '\n');
    usage();
    process.exit(2);
  }
}

if (writeManifest) {
  const built = buildGovernanceManifest(ROOT);
  writeFileSync(manifestPath, JSON.stringify(built, null, 2) + '\n', 'utf8');
  if (asJson) {
    process.stdout.write(JSON.stringify({ ok: true, written: manifestPath, manifest_sha256: built.manifest_sha256 }, null, 2) + '\n');
  } else {
    process.stdout.write('Wrote governance manifest: ' + manifestPath + ' (sha256=' + built.manifest_sha256 + ')\n');
  }
  process.exit(0);
}

const publicKeyPem = pubkeyPath ? readFileSync(pubkeyPath, 'utf8') : null;
const invariantResult = verifyGovernanceInvariants({
  rootDir: ROOT,
  manifestPath,
  publicKeyPem,
  requireSignature,
});

let diffResult = null;
if (diffArg) {
  let diffText = '';
  if (existsSync(diffArg)) {
    diffText = readFileSync(diffArg, 'utf8');
  } else {
    const g = spawnSync('git', ['diff', diffArg], { cwd: ROOT, encoding: 'utf8' });
    if (g.status !== 0) {
      process.stderr.write('git diff failed for range: ' + diffArg + '\n' + (g.stderr || ''));
      process.exit(2);
    }
    diffText = g.stdout || '';
  }
  diffResult = inspectGovernanceChange({ diffText });
}

const allViolations = [
  ...invariantResult.violations,
  ...(diffResult ? diffResult.violations : []),
];
const ok = invariantResult.ok && (!diffResult || diffResult.ok);

const report = {
  ok,
  code: ok ? 'OK' : 'GOVERNANCE_INVARIANT_VIOLATION',
  scope: GOVERNANCE_SCOPE,
  manifest_sha256: invariantResult.manifest_sha256,
  checked_files: invariantResult.checked_files,
  diff_inspected: Boolean(diffResult),
  diff_files_inspected: diffResult ? diffResult.files_inspected : 0,
  violations: allViolations,
};

if (asJson) {
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
} else {
  process.stdout.write('=== ORIMUSU Broker Governance Core Invariants ===\n');
  process.stdout.write('Scope            : offline verification of the source tree (not a run-time protection)\n');
  process.stdout.write('Manifest SHA-256 : ' + (report.manifest_sha256 || 'n/a') + '\n');
  process.stdout.write('Core files pinned: ' + report.checked_files + '\n');
  if (diffResult) {
    process.stdout.write('Diff files checked: ' + diffResult.files_inspected + '\n');
  }
  if (allViolations.length > 0) {
    for (const v of allViolations) {
      process.stdout.write('  [FAIL] ' + v.code + (v.file ? ' (' + v.file + ')' : '') + ': ' + v.detail + '\n');
    }
  }
  process.stdout.write('VERDICT: ' + (ok ? 'PASS' : 'FAIL (' + allViolations.length + ' violations)') + '\n');
}

process.exit(ok ? 0 : 1);
