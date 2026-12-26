#!/usr/bin/env node
// ORIMUSU Broker v0.9 Wave 4: Offline Audit Evidence Bundle CLI
// Usage:
//   node tools/evidence-bundle.mjs export --state-dir <dir> --out <dir> [--sign-key <pem-file>] [--json]
//   node tools/evidence-bundle.mjs verify --bundle <dir> [--pub-key <pem-file>] [--json]
import { readFileSync } from 'node:fs';
import { exportEvidenceBundle, verifyEvidenceBundle } from '../src/security/evidence-bundle.mjs';

function parseArgs(argv) {
  const cmd = argv[0] || '';
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') {
      opts.json = true;
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      opts[a.slice(2)] = argv[++i];
    }
  }
  return { cmd, opts };
}

function usage() {
  console.error(
    'Usage:\n' +
      '  node tools/evidence-bundle.mjs export --state-dir <dir> --out <dir> [--sign-key <pem>] [--json]\n' +
      '  node tools/evidence-bundle.mjs verify --bundle <dir> [--pub-key <pem>] [--json]',
  );
  process.exit(2);
}

const { cmd, opts } = parseArgs(process.argv.slice(2));
if (!cmd || (cmd !== 'export' && cmd !== 'verify')) usage();

try {
  if (cmd === 'export') {
    if (!opts['state-dir'] || !opts.out) usage();
    const privateKeyPem = opts['sign-key'] ? readFileSync(opts['sign-key'], 'utf8') : null;
    const res = exportEvidenceBundle({
      stateDir: opts['state-dir'],
      outputDir: opts.out,
      privateKeyPem,
    });
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`EXPORT_OK bundle=${res.bundle_dir} files=${res.files_exported} receipts=${res.receipts_count} witness=${res.witness_entries} signed=${res.bundle_signed}`);
    }
    process.exit(0);
  }

  if (cmd === 'verify') {
    if (!opts.bundle) usage();
    const expectedBundlePublicKeyPem = opts['pub-key'] ? readFileSync(opts['pub-key'], 'utf8') : null;
    const res = verifyEvidenceBundle({
      bundleDir: opts.bundle,
      expectedBundlePublicKeyPem,
    });
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(`VERIFY_OK files=${res.files_verified} epochs=${res.keyring_epochs} witness=${res.witness_entries} receipts=${res.receipts_count} signed=${res.bundle_signed}`);
    } else {
      console.error(`VERIFY_FAILED code=${res.code} reason=${res.reason}`);
    }
    process.exit(res.ok ? 0 : 1);
  }
} catch (err) {
  const payload = { ok: false, code: err.code || 'ERROR', reason: err.message };
  if (opts.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.error(`ERROR code=${payload.code} reason=${payload.reason}`);
  }
  process.exit(1);
}
