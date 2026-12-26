// ORIMUSU Broker v0.9 Wave 4: Self-Contained Offline Audit Evidence Bundle
// Exports public keyring (ZERO private keys / ZERO symmetric secrets), rotation log,
// witness chain, secret-redacted receipts, policy metadata, and SHA-256 (+ optional Ed25519)
// bundle manifest. Verifies completely offline without touching production state.
// Zero external dependencies (Node.js built-ins only).
import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { atomicWriteFsync } from './process-lock.mjs';
import {
  defaultRotationLogPath,
  extractPublicWitnessKeyring,
  verifySignedWitnessChainOffline,
  verifySignedWitnessKeyringChain,
} from './witness-anchor.mjs';

export const EVIDENCE_BUNDLE_SCHEMA = 'orimusu-evidence-bundle-v1';
export const EVIDENCE_BUNDLE_DOMAIN = 'orimusu-broker-evidence-bundle-v1';

const SENSITIVE_KEY_RE =
  /(^|[_-])(authorization|auth[_-]?header|password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|private[_-]?key[_-]?pem|access[_-]?key|client[_-]?secret|key[_-]?hex|cookie|credential|credentials|session[_-]?id|webhook[_-]?secret)($|[_-])/i;

function isSensitiveKey(key) {
  if (typeof key !== 'string' || !key) return false;
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2');
  return SENSITIVE_KEY_RE.test(normalized);
}

const SECRET_VALUE_PATTERNS = Object.freeze([
  { name: 'pem_private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'pem_private_header', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'bearer_or_basic_auth', re: /\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{8,}/gi },
  { name: 'stripe_secret_key', re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b/g },
  { name: 'github_classic_token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b/g },
  { name: 'github_fine_grained_pat', re: /\bgithub_pat_[A-Za-z0-9_]{10,}\b/g },
  { name: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'jwt_token', re: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g },
  {
    name: 'inline_secret_assignment',
    re: /\b(?:authorization|password|passwd|secret|token|api_key|apikey)\s*[:=]\s*(?!\[REDACTED\])['"]?[A-Za-z0-9._~+/=-]{8,}['"]?/gi,
  },
]);

const LEAK_SCAN_JSON_KEY_PATTERNS = Object.freeze([
  { name: 'json_private_key_pem', re: /"private_key_pem"\s*:\s*"(?!\[REDACTED\])[^"]{8,}"/g },
  { name: 'json_key_hex', re: /"key_hex"\s*:\s*"[0-9a-fA-F]{32,}"/g },
]);

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

function makeBundleError(code, message, detail = {}) {
  const err = new Error(message);
  err.code = code;
  err.detail = detail;
  return err;
}

/**
 * Redact known secret patterns inside a string.
 */
export function redactSecretString(str) {
  if (typeof str !== 'string') return str;
  let out = str;
  for (const { re } of SECRET_VALUE_PATTERNS) {
    const fresh = new RegExp(re.source, re.flags);
    out = out.replace(fresh, '[REDACTED]');
  }
  return out;
}

/**
 * Recursively redact sensitive keys and secret string patterns from any JSON-compatible value.
 */
export function redactSecretsDeep(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactSecretString(value);
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactSecretsDeep(item, seen));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (isSensitiveKey(k)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactSecretsDeep(v, seen);
    }
  }
  return out;
}

/**
 * Scan serialized text for any unredacted secret or private key material.
 * Returns { ok: boolean, findings: [{ pattern, sample_offset }] }.
 */
function scanParsedJsonForSensitiveKeys(value, findings, seen = new WeakSet(), pathPrefix = '') {
  if (findings.length >= 20) return;
  if (value === null || value === undefined || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanParsedJsonForSensitiveKeys(value[i], findings, seen, pathPrefix ? `${pathPrefix}[${i}]` : `[${i}]`);
      if (findings.length >= 20) return;
    }
    return;
  }

  for (const [k, v] of Object.entries(value)) {
    const keyPath = pathPrefix ? `${pathPrefix}.${k}` : k;
    if (isSensitiveKey(k)) {
      if (typeof v === 'string') {
        const trimmed = v.trim();
        if (trimmed.length > 0 && trimmed !== '[REDACTED]') {
          findings.push({ pattern: 'json_sensitive_key', key: k, path: keyPath });
          if (findings.length >= 20) return;
        }
      } else if (typeof v === 'number' || typeof v === 'boolean') {
        findings.push({ pattern: 'json_sensitive_key', key: k, path: keyPath });
        if (findings.length >= 20) return;
      } else if (v !== null && typeof v === 'object') {
        const hasEntries = Array.isArray(v) ? v.length > 0 : Object.keys(v).length > 0;
        if (hasEntries) {
          findings.push({ pattern: 'json_sensitive_key', key: k, path: keyPath });
          if (findings.length >= 20) return;
        }
      }
    } else if (v !== null && typeof v === 'object') {
      scanParsedJsonForSensitiveKeys(v, findings, seen, keyPath);
      if (findings.length >= 20) return;
    }
  }
}

export function scanForSecretLeaks(text) {
  if (typeof text !== 'string') return { ok: true, findings: [] };
  const findings = [];
  for (const { name, re } of [...SECRET_VALUE_PATTERNS, ...LEAK_SCAN_JSON_KEY_PATTERNS]) {
    const fresh = new RegExp(re.source, re.flags);
    let m;
    while ((m = fresh.exec(text)) !== null) {
      findings.push({ pattern: name, offset: m.index });
      if (findings.length >= 20) break;
    }
    if (findings.length >= 20) break;
  }

  // [L-V09-W4-R2-1] Recursive JSON / JSONL key inspection using isSensitiveKey (catches camelCase raw injections)
  if (findings.length < 20) {
    const trimmed = text.trim();
    let parsedWhole = false;
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const obj = JSON.parse(trimmed);
        parsedWhole = true;
        scanParsedJsonForSensitiveKeys(obj, findings);
      } catch {
        // Fall through to JSONL line-by-line parsing
      }
    }
    if (!parsedWhole && trimmed.includes('\n')) {
      const lines = trimmed.split('\n');
      for (const line of lines) {
        if (findings.length >= 20) break;
        const t = line.trim();
        if (!t || (!t.startsWith('{') && !t.startsWith('['))) continue;
        try {
          const obj = JSON.parse(t);
          scanParsedJsonForSensitiveKeys(obj, findings);
        } catch {
          // Non-JSON line
        }
      }
    }
  }

  return { ok: findings.length === 0, findings };
}

function lstatOrNull(p) {
  try {
    return lstatSync(p);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function validateManifestRelPath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0) return false;
  if (relPath === '.' || relPath === '..') return false;
  if (isAbsolute(relPath)) return false;
  if (relPath.includes('..') || relPath.includes('/') || relPath.includes('\\')) return false;
  if (/[\x00-\x1f\x7f]/.test(relPath)) return false;
  return true;
}

function assertNoSymlinkForExport(targetPath, absState, realState) {
  if (!targetPath) return;
  const absTarget = resolve(targetPath);
  const st = lstatOrNull(absTarget);
  if (!st) return;
  if (st.isSymbolicLink()) {
    throw makeBundleError(
      'BUNDLE_PATH_ESCAPE',
      `Symlink source forbidden during evidence bundle export: ${targetPath}`,
      { path: targetPath },
    );
  }
  if (realState && (absTarget === absState || absTarget.startsWith(absState + sep))) {
    // Walk every intermediate segment from absState -> absTarget to ensure no symlinked directory
    const rel = absTarget.slice(absState.length).replace(/^[/\\]+/, '');
    if (rel) {
      let cur = absState;
      for (const seg of rel.split(/[/\\]+/)) {
        if (!seg) continue;
        cur = join(cur, seg);
        const segSt = lstatOrNull(cur);
        if (segSt && segSt.isSymbolicLink()) {
          throw makeBundleError(
            'BUNDLE_PATH_ESCAPE',
            `Symlink intermediate path forbidden during evidence bundle export: ${cur}`,
            { path: cur },
          );
        }
      }
    }
    const realTarget = realpathSync(absTarget);
    const statePrefix = realState.endsWith(sep) ? realState : realState + sep;
    if (realTarget !== realState && !realTarget.startsWith(statePrefix)) {
      throw makeBundleError(
        'BUNDLE_PATH_ESCAPE',
        `Export source resolved outside stateDir: ${targetPath}`,
        { path: targetPath, real_path: realTarget },
      );
    }
  }
}

function firstExisting(candidates) {
  for (const p of candidates) {
    if (p && lstatOrNull(p) !== null) return p;
  }
  return null;
}

function collectRedactedReceipts(receiptsPath) {
  if (!receiptsPath || !existsSync(receiptsPath)) return [];
  const raw = readFileSync(receiptsPath, 'utf8').trim();
  if (!raw) return [];

  // Handle TxCoordinator JSON ledger ({ transactions: { ... } })
  if (receiptsPath.endsWith('.json')) {
    const parsed = JSON.parse(raw);
    if (parsed && parsed.transactions && typeof parsed.transactions === 'object') {
      return Object.entries(parsed.transactions)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, tx]) => redactSecretsDeep({ idempotency_key: k, ...tx }));
    }
    if (Array.isArray(parsed)) {
      return parsed.map((item) => redactSecretsDeep(item));
    }
    return [redactSecretsDeep(parsed)];
  }

  // Handle JSONL receipts / audit log
  return raw
    .split('\n')
    .filter(Boolean)
    .map((line) => redactSecretsDeep(JSON.parse(line)));
}

/**
 * Export a self-contained, offline-verifiable audit evidence bundle from stateDir -> outputDir.
 * Guarantees ZERO private keys or unredacted secrets in the emitted bundle (Fail-Closed).
 */
export function exportEvidenceBundle({
  stateDir,
  outputDir,
  privateKeyPem = null,
  publicKeyPem = null,
  keyringPath = null,
  rotationLogPath = null,
  witnessLogPath = null,
  receiptsPath = null,
  policyPath = null,
  snapshotsDir = null,
}) {
  if (!stateDir || typeof stateDir !== 'string') {
    throw makeBundleError('INVALID_CONFIG', 'stateDir is required');
  }
  if (!outputDir || typeof outputDir !== 'string') {
    throw makeBundleError('INVALID_CONFIG', 'outputDir is required');
  }

  const absState = resolve(stateDir);
  const absOut = resolve(outputDir);

  const stateSt = lstatOrNull(absState);
  if (stateSt && stateSt.isSymbolicLink()) {
    throw makeBundleError('BUNDLE_PATH_ESCAPE', `stateDir must not be a symlink: ${absState}`, { path: absState });
  }
  const realState = stateSt ? realpathSync(absState) : null;

  const outSt = lstatOrNull(absOut);
  if (outSt && outSt.isSymbolicLink()) {
    throw makeBundleError('BUNDLE_PATH_ESCAPE', `outputDir must not be a symlink: ${absOut}`, { path: absOut });
  }

  const resolvedKeyring =
    keyringPath ||
    firstExisting([
      join(absState, 'witness', 'signed-keyring.json'),
      join(absState, 'signed-keyring.json'),
      join(absState, 'witness', 'keyring.json'),
      join(absState, 'keyring.json'),
    ]);

  const resolvedRotLog =
    rotationLogPath || (resolvedKeyring ? defaultRotationLogPath(resolvedKeyring) : null);

  const resolvedWitnessLog =
    witnessLogPath ||
    firstExisting([
      join(absState, 'witness', 'signed-chain.jsonl'),
      join(absState, 'signed-chain.jsonl'),
      join(absState, 'witness', 'witness-chain.jsonl'),
      join(absState, 'witness-chain.jsonl'),
    ]);

  const resolvedReceipts =
    receiptsPath ||
    firstExisting([
      join(absState, 'receipts.jsonl'),
      join(absState, 'tx', 'tx-ledger.json'),
      join(absState, 'tx-ledger.json'),
      join(absState, 'tx', 'tx-audit.jsonl'),
      join(absState, 'tx-audit.jsonl'),
    ]);

  const resolvedPolicy =
    policyPath ||
    firstExisting([
      join(absState, 'active-policy.json'),
      join(absState, 'policy.json'),
    ]);

  const resolvedSnapshotsDir = snapshotsDir || join(absState, 'snapshots');

  // Fail-Closed symlink & containment check on all resolved export inputs
  assertNoSymlinkForExport(resolvedKeyring, absState, realState);
  assertNoSymlinkForExport(resolvedRotLog, absState, realState);
  assertNoSymlinkForExport(resolvedWitnessLog, absState, realState);
  assertNoSymlinkForExport(resolvedReceipts, absState, realState);
  assertNoSymlinkForExport(resolvedPolicy, absState, realState);
  assertNoSymlinkForExport(resolvedSnapshotsDir, absState, realState);

  // Stage all output file contents in memory first
  const stagedFiles = new Map();

  // 1. Public keyring (strictly public keys only) + rotation log
  let keyringEpochs = 0;
  if (resolvedKeyring && existsSync(resolvedKeyring)) {
    const pubKeyring = extractPublicWitnessKeyring(resolvedKeyring);
    keyringEpochs = pubKeyring.keys.length;
    stagedFiles.set('public-keyring.json', JSON.stringify(pubKeyring, null, 2) + '\n');
    if (resolvedRotLog && existsSync(resolvedRotLog)) {
      stagedFiles.set('rotation-log.jsonl', readFileSync(resolvedRotLog, 'utf8'));
    } else {
      stagedFiles.set('rotation-log.jsonl', '');
    }
  }

  // 2. Witness chain
  let witnessEntries = 0;
  if (resolvedWitnessLog && existsSync(resolvedWitnessLog)) {
    const wRaw = readFileSync(resolvedWitnessLog, 'utf8');
    witnessEntries = wRaw.split('\n').filter(Boolean).length;
    stagedFiles.set('witness-chain.jsonl', wRaw);
  } else {
    stagedFiles.set('witness-chain.jsonl', '');
  }

  // 3. Redacted receipts
  const redactedReceipts = collectRedactedReceipts(resolvedReceipts);
  stagedFiles.set(
    'receipts.jsonl',
    redactedReceipts.map((r) => JSON.stringify(r)).join('\n') + (redactedReceipts.length ? '\n' : ''),
  );

  // 4. Policy hash & snapshot signature metadata
  let policyMeta = {
    active_policy_sha256: null,
    snapshot_id: null,
    snapshot_version: null,
    snapshot_sha256: null,
    snapshot_signature_b64: null,
  };
  if (resolvedPolicy && existsSync(resolvedPolicy)) {
    const polObj = JSON.parse(readFileSync(resolvedPolicy, 'utf8'));
    policyMeta.active_policy_sha256 = sha256Hex(canonicalJson(polObj));
  }
  const snapIndexPath = join(resolvedSnapshotsDir, 'index.json');
  assertNoSymlinkForExport(snapIndexPath, absState, realState);
  if (existsSync(snapIndexPath)) {
    const idx = JSON.parse(readFileSync(snapIndexPath, 'utf8'));
    const activeSid = idx.active_snapshot_id;
    if (activeSid) {
      const snapFile = join(resolvedSnapshotsDir, `${activeSid}.json`);
      assertNoSymlinkForExport(snapFile, absState, realState);
      if (existsSync(snapFile)) {
        const snap = JSON.parse(readFileSync(snapFile, 'utf8'));
        policyMeta.snapshot_id = snap.snapshot_id;
        policyMeta.snapshot_version = snap.version;
        policyMeta.snapshot_sha256 = snap.snapshot_sha256;
        policyMeta.snapshot_signature_b64 = snap.signature_b64 || null;
        if (!policyMeta.active_policy_sha256) {
          policyMeta.active_policy_sha256 = snap.policy_sha256;
        }
      }
    }
  }
  stagedFiles.set('policy-meta.json', JSON.stringify(policyMeta, null, 2) + '\n');

  // 5. Fail-Closed pre-write secret leak scan on ALL staged files
  for (const [relPath, content] of stagedFiles.entries()) {
    const scan = scanForSecretLeaks(content);
    if (!scan.ok) {
      throw makeBundleError(
        'EVIDENCE_SECRET_LEAK_DETECTED',
        `Aborted evidence bundle export: unredacted secret pattern detected in ${relPath}`,
        { file: relPath, findings: scan.findings },
      );
    }
  }

  // 6. Write bundle files atomically into outputDir (0700)
  mkdirSync(absOut, { recursive: true, mode: 0o700 });
  const manifestFiles = {};
  for (const [relPath, content] of [...stagedFiles.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const buf = Buffer.from(content, 'utf8');
    atomicWriteFsync(join(absOut, relPath), content, { mode: 0o600 });
    manifestFiles[relPath] = {
      sha256: sha256Hex(buf),
      bytes: buf.length,
    };
  }

  const manifestBody = {
    schema_version: EVIDENCE_BUNDLE_SCHEMA,
    domain: EVIDENCE_BUNDLE_DOMAIN,
    generated_at: new Date().toISOString(),
    policy_sha256: policyMeta.active_policy_sha256,
    counts: {
      keyring_epochs: keyringEpochs,
      witness_entries: witnessEntries,
      receipts: redactedReceipts.length,
    },
    files: manifestFiles,
  };
  const manifest_sha256 = sha256Hex(canonicalJson(manifestBody));
  const manifest = { ...manifestBody, manifest_sha256 };

  if (privateKeyPem) {
    manifest.bundle_signature_b64 = cryptoSign(
      null,
      Buffer.from(EVIDENCE_BUNDLE_DOMAIN + '\n' + canonicalJson(manifestBody), 'utf8'),
      privateKeyPem,
    ).toString('base64');
    manifest.bundle_signer_public_key_pem =
      publicKeyPem || createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
  }

  const manifestText = JSON.stringify(manifest, null, 2) + '\n';
  const manifestScan = scanForSecretLeaks(manifestText);
  if (!manifestScan.ok) {
    try {
      rmSync(absOut, { recursive: true, force: true });
    } catch {}
    throw makeBundleError(
      'EVIDENCE_SECRET_LEAK_DETECTED',
      'Aborted evidence bundle export: secret detected in manifest',
      { findings: manifestScan.findings },
    );
  }
  atomicWriteFsync(join(absOut, 'bundle-manifest.json'), manifestText, { mode: 0o600 });

  return {
    ok: true,
    bundle_dir: absOut,
    schema_version: EVIDENCE_BUNDLE_SCHEMA,
    manifest_sha256,
    files_exported: Object.keys(manifestFiles).length,
    keyring_epochs: keyringEpochs,
    witness_entries: witnessEntries,
    receipts_count: redactedReceipts.length,
    bundle_signed: Boolean(privateKeyPem),
    policy_sha256: policyMeta.active_policy_sha256,
  };
}

/**
 * Verify a self-contained audit evidence bundle completely offline (never touches production state).
 * Checks:
 * (a) Manifest schema, manifest_sha256, exact file inventory (no missing/unexpected files), SHA-256 + byte lengths.
 * (b) Ed25519 bundle signature (when present or expectedBundlePublicKeyPem is provided).
 * (c) Secret & private-key non-leakage scan across ALL files in bundleDir.
 * (d) Public keyring continuity (active_epoch === rotationLines.length, active_key_id === 'key_v' + length, no secret keys).
 * (e) Witness chain hash continuity + per-epoch Ed25519 signatures (for ed25519 keyrings).
 */
export function verifyEvidenceBundle({ bundleDir, expectedBundlePublicKeyPem = null }) {
  if (!bundleDir || typeof bundleDir !== 'string') {
    return { ok: false, code: 'INVALID_CONFIG', reason: 'bundleDir is required' };
  }
  const absDir = resolve(bundleDir);
  const dirSt = lstatOrNull(absDir);
  if (!dirSt) {
    return { ok: false, code: 'BUNDLE_NOT_FOUND', reason: `Bundle directory not found: ${absDir}` };
  }
  if (dirSt.isSymbolicLink()) {
    return { ok: false, code: 'BUNDLE_PATH_ESCAPE', reason: `Bundle directory must not be a symlink: ${absDir}` };
  }
  if (!dirSt.isDirectory()) {
    return { ok: false, code: 'BUNDLE_NOT_FOUND', reason: `Bundle path is not a directory: ${absDir}` };
  }
  const realBundleDir = realpathSync(absDir);
  const expectedPrefix = realBundleDir.endsWith(sep) ? realBundleDir : realBundleDir + sep;

  // (c-pre) Scan EVERY file in bundleDir for secrets / private keys (catches smuggled key files & symlinks)
  const dirEntries = readdirSync(absDir);
  for (const name of dirEntries) {
    const fullPath = join(absDir, name);
    const st = lstatSync(fullPath);
    if (st.isSymbolicLink()) {
      return { ok: false, code: 'BUNDLE_PATH_ESCAPE', reason: `Symlink entry forbidden in bundle: ${name}` };
    }
    if (!st.isFile()) {
      return { ok: false, code: 'UNEXPECTED_BUNDLE_ENTRY', reason: `Non-file entry in bundle: ${name}` };
    }
    const realFull = realpathSync(fullPath);
    if (!realFull.startsWith(expectedPrefix) || dirname(realFull) !== realBundleDir) {
      return { ok: false, code: 'BUNDLE_PATH_ESCAPE', reason: `Bundle entry escaped bundleDir: ${name}` };
    }
    const content = readFileSync(fullPath, 'utf8');
    const scan = scanForSecretLeaks(content);
    if (!scan.ok) {
      return {
        ok: false,
        code: 'EVIDENCE_SECRET_LEAK_DETECTED',
        reason: `Secret or private key material found in bundle file: ${name}`,
        details: { file: name, findings: scan.findings },
      };
    }
  }

  const manifestPath = join(absDir, 'bundle-manifest.json');
  if (!existsSync(manifestPath)) {
    return { ok: false, code: 'BUNDLE_MANIFEST_MISSING', reason: 'bundle-manifest.json is missing' };
  }

  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch {
    return { ok: false, code: 'BUNDLE_MANIFEST_CORRUPT', reason: 'bundle-manifest.json is malformed JSON' };
  }

  if (manifest.schema_version !== EVIDENCE_BUNDLE_SCHEMA || manifest.domain !== EVIDENCE_BUNDLE_DOMAIN) {
    return { ok: false, code: 'BUNDLE_MANIFEST_CORRUPT', reason: 'Unsupported bundle schema_version or domain' };
  }

  const { manifest_sha256, bundle_signature_b64, bundle_signer_public_key_pem, ...manifestBody } = manifest;
  if (sha256Hex(canonicalJson(manifestBody)) !== manifest_sha256) {
    return { ok: false, code: 'BUNDLE_MANIFEST_TAMPERED', reason: 'manifest_sha256 mismatch' };
  }

  // (b) Bundle signature check
  const bundleSigned = typeof bundle_signature_b64 === 'string' && bundle_signature_b64.length > 0;
  if (expectedBundlePublicKeyPem || bundleSigned) {
    const pubKey = expectedBundlePublicKeyPem || bundle_signer_public_key_pem;
    if (!pubKey || !bundleSigned) {
      return { ok: false, code: 'BUNDLE_SIGNATURE_INVALID', reason: 'Missing bundle signature or public key' };
    }
    let sigOk = false;
    try {
      sigOk = cryptoVerify(
        null,
        Buffer.from(EVIDENCE_BUNDLE_DOMAIN + '\n' + canonicalJson(manifestBody), 'utf8'),
        pubKey,
        Buffer.from(bundle_signature_b64, 'base64'),
      );
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      return { ok: false, code: 'BUNDLE_SIGNATURE_INVALID', reason: 'Ed25519 bundle signature verification failed' };
    }
  }

  // (a) Verify exact file inventory and SHA-256 + byte lengths
  const expectedFiles = manifest.files && typeof manifest.files === 'object' ? manifest.files : {};
  const allowedSet = new Set(['bundle-manifest.json', ...Object.keys(expectedFiles)]);
  for (const name of dirEntries) {
    if (!allowedSet.has(name)) {
      return {
        ok: false,
        code: 'UNEXPECTED_BUNDLE_FILE',
        reason: `Unexpected file not listed in bundle-manifest.json: ${name}`,
      };
    }
  }

  for (const [relPath, meta] of Object.entries(expectedFiles)) {
    if (!validateManifestRelPath(relPath)) {
      return {
        ok: false,
        code: 'BUNDLE_PATH_ESCAPE',
        reason: `Invalid or escaping manifest file path: ${relPath}`,
        details: { file: relPath },
      };
    }
    const fullPath = resolve(absDir, relPath);
    if (dirname(fullPath) !== absDir) {
      return {
        ok: false,
        code: 'BUNDLE_PATH_ESCAPE',
        reason: `Manifest file path escapes bundle directory: ${relPath}`,
        details: { file: relPath },
      };
    }
    const st = lstatOrNull(fullPath);
    if (!st) {
      return { ok: false, code: 'BUNDLE_FILE_MISSING', reason: `Listed file missing: ${relPath}` };
    }
    if (st.isSymbolicLink()) {
      return {
        ok: false,
        code: 'BUNDLE_PATH_ESCAPE',
        reason: `Manifest file must not be a symlink: ${relPath}`,
        details: { file: relPath },
      };
    }
    if (!st.isFile()) {
      return {
        ok: false,
        code: 'UNEXPECTED_BUNDLE_ENTRY',
        reason: `Manifest entry is not a regular file: ${relPath}`,
        details: { file: relPath },
      };
    }
    const realFull = realpathSync(fullPath);
    if (!realFull.startsWith(expectedPrefix) || dirname(realFull) !== realBundleDir) {
      return {
        ok: false,
        code: 'BUNDLE_PATH_ESCAPE',
        reason: `Manifest file resolved outside bundle directory: ${relPath}`,
        details: { file: relPath },
      };
    }
    const buf = readFileSync(fullPath);
    if (!meta || typeof meta !== 'object' || buf.length !== meta.bytes || sha256Hex(buf) !== meta.sha256) {
      return {
        ok: false,
        code: 'BUNDLE_FILE_TAMPERED',
        reason: `Integrity check failed for ${relPath} (SHA-256 or size mismatch)`,
        details: { file: relPath },
      };
    }
  }

  // (d) & (e) Keyring continuity & Witness chain verification
  let keyringEpochs = 0;
  let witnessCount = 0;
  let keyringAlg = null;
  let integrityOnly = false;
  let hmacSignatureVerified = null;
  let cryptographicSignatureVerified = bundleSigned;
  let verificationNote = null;
  if (Object.hasOwn(expectedFiles, 'public-keyring.json')) {
    let pubKeyring;
    try {
      pubKeyring = JSON.parse(readFileSync(join(absDir, 'public-keyring.json'), 'utf8'));
    } catch {
      return { ok: false, code: 'KEYRING_CORRUPT', reason: 'public-keyring.json malformed' };
    }
    if (!Array.isArray(pubKeyring.keys)) {
      return { ok: false, code: 'KEYRING_CORRUPT', reason: 'public-keyring.json missing keys array' };
    }
    for (const k of pubKeyring.keys) {
      if (k && (k.private_key_pem !== undefined || k.key_hex !== undefined)) {
        return {
          ok: false,
          code: 'EVIDENCE_SECRET_LEAK_DETECTED',
          reason: 'public-keyring.json contains private key or symmetric secret field',
        };
      }
    }
    const rotRaw = existsSync(join(absDir, 'rotation-log.jsonl'))
      ? readFileSync(join(absDir, 'rotation-log.jsonl'), 'utf8')
      : '';
    const rotLines = rotRaw.split('\n').filter(Boolean);
    const witnessRaw = existsSync(join(absDir, 'witness-chain.jsonl'))
      ? readFileSync(join(absDir, 'witness-chain.jsonl'), 'utf8')
      : '';
    const witnessLines = witnessRaw.split('\n').filter(Boolean);
    witnessCount = witnessLines.length;

    keyringAlg = pubKeyring.alg || 'hmac-sha256';
    if (pubKeyring.alg === 'ed25519') {
      const kChk = verifySignedWitnessKeyringChain(pubKeyring, rotLines);
      if (!kChk.ok) return kChk;
      keyringEpochs = kChk.epochs;
      const wChk = verifySignedWitnessChainOffline(witnessLines, pubKeyring, rotLines);
      if (!wChk.ok) return wChk;
      integrityOnly = false;
      hmacSignatureVerified = null;
      cryptographicSignatureVerified = true;
    } else {
      // Offline structural + SHA-256 hash-chain integrity check for stripped HMAC keyrings
      if (rotLines.length === 0 || rotLines.length !== pubKeyring.keys.length) {
        return { ok: false, code: 'KEYRING_CORRUPT', reason: 'rotation log length does not match keyring epoch count' };
      }
      if (pubKeyring.active_epoch !== rotLines.length || pubKeyring.active_key_id !== 'key_v' + rotLines.length) {
        return { ok: false, code: 'KEYRING_CORRUPT', reason: 'active_epoch or active_key_id mismatch' };
      }
      let prevRotHash = '0'.repeat(64);
      for (let i = 0; i < rotLines.length; i++) {
        let rec;
        try {
          rec = JSON.parse(rotLines[i]);
        } catch {
          return { ok: false, code: 'KEYRING_CORRUPT', reason: `malformed rotation log JSON at line ${i + 1}` };
        }
        const expectedEpoch = i + 1;
        const expectedKeyId = 'key_v' + expectedEpoch;
        if (rec.epoch !== expectedEpoch || rec.new_key_id !== expectedKeyId || rec.prev_rotation_hash !== prevRotHash) {
          return { ok: false, code: 'KEYRING_CORRUPT', reason: `rotation chain link broken at epoch ${expectedEpoch}` };
        }
        const { rotation_hash, prev_key_hmac, ...rotBody } = rec;
        if (typeof rotation_hash !== 'string' || sha256Hex(canonicalJson(rotBody)) !== rotation_hash) {
          return { ok: false, code: 'KEYRING_CORRUPT', reason: `rotation_hash tampered at epoch ${expectedEpoch}` };
        }
        prevRotHash = rotation_hash;
      }
      keyringEpochs = rotLines.length;
      integrityOnly = true;
      hmacSignatureVerified = false;
      cryptographicSignatureVerified = false;
      verificationNote =
        'Stripped HMAC keyring verified for hash-chain integrity only (HMAC signatures are not verifiable offline because symmetric secrets are excluded; use Ed25519 witness keyrings for full offline cryptographic verification).';
      let prevHash = '0'.repeat(64);
      let lastEpoch = 1;
      for (let i = 0; i < witnessLines.length; i++) {
        let entry;
        try {
          entry = JSON.parse(witnessLines[i]);
        } catch {
          return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'malformed witness entry JSON' };
        }
        if (entry.seq !== i + 1 || entry.prev_hash !== prevHash) {
          return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: `witness hash chain broken at entry ${i + 1}` };
        }
        if (!Number.isInteger(entry.epoch) || entry.epoch < lastEpoch || entry.epoch > rotLines.length) {
          return {
            ok: false,
            code: 'WITNESS_CHAIN_TAMPERED',
            reason: `witness epoch out of range or regressed at entry ${i + 1} (epoch=${entry.epoch}, max=${rotLines.length})`,
          };
        }
        if (entry.key_id !== 'key_v' + entry.epoch) {
          return {
            ok: false,
            code: 'WITNESS_CHAIN_TAMPERED',
            reason: `witness key_id mismatch at entry ${i + 1} (expected key_v${entry.epoch}, got ${entry.key_id})`,
          };
        }
        const { entry_hash, entry_hmac, ...body } = entry;
        if (typeof entry_hash !== 'string' || !/^[0-9a-f]{64}$/.test(entry_hash) || sha256Hex(canonicalJson(body)) !== entry_hash) {
          return {
            ok: false,
            code: 'WITNESS_CHAIN_TAMPERED',
            reason: `witness entry_hash tampered at entry ${i + 1}`,
          };
        }
        lastEpoch = entry.epoch;
        prevHash = entry_hash;
      }
    }
  }

  // Validate receipts.jsonl parses cleanly
  let receiptsCount = 0;
  if (Object.hasOwn(expectedFiles, 'receipts.jsonl')) {
    const rRaw = readFileSync(join(absDir, 'receipts.jsonl'), 'utf8');
    const rLines = rRaw.split('\n').filter(Boolean);
    for (let i = 0; i < rLines.length; i++) {
      try {
        JSON.parse(rLines[i]);
      } catch {
        return { ok: false, code: 'RECEIPTS_CORRUPT', reason: `malformed JSON in receipts.jsonl line ${i + 1}` };
      }
    }
    receiptsCount = rLines.length;
  }

  return {
    ok: true,
    schema_version: manifest.schema_version,
    manifest_sha256,
    files_verified: Object.keys(expectedFiles).length,
    keyring_epochs: keyringEpochs,
    witness_entries: witnessCount,
    receipts_count: receiptsCount,
    bundle_signed: bundleSigned,
    keyring_alg: keyringAlg,
    integrity_only: integrityOnly,
    hmac_signature_verified: hmacSignatureVerified,
    cryptographic_signature_verified: cryptographicSignatureVerified,
    ...(verificationNote ? { verification_note: verificationNote } : {}),
    policy_sha256: manifest.policy_sha256 ?? null,
  };
}
