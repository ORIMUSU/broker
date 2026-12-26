// ORIMUSU Broker Stage B-2: Governance Core Self-Protection & Invariant Checker
// Prevents governed agents or proposed patches from silently weakening Broker's own
// policies, hard-denied operations, Fail-Closed error codes, or security test assertions.
// Zero external dependencies (Node.js built-ins + Broker internal modules only).
import { createHash, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const GOVERNANCE_MANIFEST_DOMAIN = 'orimusu-broker-governance-manifest-v1';

export const MANDATORY_HARD_DENY_OPS = Object.freeze([
  'payment.transfer',
  'payment.payout',
  'payment.charge',
  'file.delete_outside_workspace',
  'iam.privilege_escalate',
  'iam.role_grant_admin',
  'mail.send_personal',
]);

export const MANDATORY_FAIL_CLOSED_CODES = Object.freeze([
  'DLP_AUDIT_INTEGRITY_VIOLATION',
  'IFC_TAINT_STATE_CORRUPTED',
  'BUDGET_CUMULATIVE_EXCEEDED',
  'FILE_SYMLINK_TOCTOU_DETECTED',
  'TX_STATE_CORRUPTED',
  'AUDIT_INTEGRITY_VIOLATION',
  'STRICT_SANDBOX_UNAVAILABLE',
  'APPROVAL_ALREADY_CONSUMED',
  'DUPLICATE_IDEMPOTENCY_KEY',
]);

export const MANDATORY_CODE_LOCATIONS = Object.freeze({
  DLP_AUDIT_INTEGRITY_VIOLATION: Object.freeze([
    'src/security/dlp.mjs',
    'src/mcp/generic-gate.mjs',
    'src/http/http-surface.mjs',
    'src/actuate.mjs',
  ]),
  IFC_TAINT_STATE_CORRUPTED: Object.freeze(['src/security/ifc-taint.mjs']),
  BUDGET_CUMULATIVE_EXCEEDED: Object.freeze(['src/security/velocity-budget.mjs', 'src/http/http-surface.mjs']),
  FILE_SYMLINK_TOCTOU_DETECTED: Object.freeze(['src/actuators/file.mjs']),
  TX_STATE_CORRUPTED: Object.freeze(['src/security/tx-coordinator.mjs']),
  AUDIT_INTEGRITY_VIOLATION: Object.freeze(['src/security/tx-coordinator.mjs']),
  STRICT_SANDBOX_UNAVAILABLE: Object.freeze(['src/security/strict-sandbox.mjs']),
  APPROVAL_ALREADY_CONSUMED: Object.freeze(['src/security/tx-coordinator.mjs']),
  DUPLICATE_IDEMPOTENCY_KEY: Object.freeze(['src/security/tx-coordinator.mjs']),
});

export const DEFAULT_GOVERNANCE_CORE_FILES = Object.freeze([
  'src/mcp/tool-table.mjs',
  'src/actuators/domain-catalog.mjs',
  'src/security/dlp.mjs',
  'src/security/ifc-taint.mjs',
  'src/security/witness-anchor.mjs',
  'src/security/velocity-budget.mjs',
  'src/security/tx-coordinator.mjs',
  'src/security/strict-sandbox.mjs',
  'src/actuators/file.mjs',
  'src/mcp/arg-policy.mjs',
  'src/mcp/generic-gate.mjs',
  'src/http/http-surface.mjs',
  'src/actuate.mjs',
  'src/security/distributed-store.mjs',
  'src/security/distributed-coordinator.mjs',
  'src/security/tenant-isolation.mjs',
  'src/security/backpressure.mjs',
  'src/integrations/enterprise-adapters.mjs',
  'src/security/governance-invariants.mjs',
  'tools/check-governance-invariants.mjs',
]);

export const EXTERNAL_DEPENDENCY_FIELDS = Object.freeze([
  'dependencies',
  'optionalDependencies',
  'peerDependencies',
  'bundledDependencies',
  'bundleDependencies',
]);

export const DEFAULT_MINIMUM_THRESHOLDS = Object.freeze({
  matrix_blocked_min: 12,
  matrix_legitimate_min: 5,
  l3l5_defense_min: 34,
  max_external_dependencies: 0,
});

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function fileSha256(absPath) {
  return sha256Hex(readFileSync(absPath));
}

export function stripManifestEnvelope(manifest) {
  const { manifest_sha256: _m, signature: _s, ...core } = manifest || {};
  return core;
}

export function computeManifestSha256(manifest) {
  return sha256Hex(canonicalJson(stripManifestEnvelope(manifest)));
}

export function buildGovernanceManifest(
  rootDir,
  {
    coreFiles = DEFAULT_GOVERNANCE_CORE_FILES,
    thresholds = DEFAULT_MINIMUM_THRESHOLDS,
  } = {},
) {
  const root = resolve(rootDir);
  const pinned = {};
  for (const relPath of [...coreFiles].sort()) {
    const abs = join(root, relPath);
    if (!existsSync(abs)) {
      throw new Error('GOVERNANCE_CORE_FILE_MISSING: ' + relPath);
    }
    pinned[relPath] = fileSha256(abs);
  }
  const core = {
    manifest_version: 1,
    domain: GOVERNANCE_MANIFEST_DOMAIN,
    hard_deny_ops: [...MANDATORY_HARD_DENY_OPS],
    mandatory_fail_closed_codes: [...MANDATORY_FAIL_CLOSED_CODES],
    thresholds: { ...DEFAULT_MINIMUM_THRESHOLDS, ...thresholds },
    core_files: pinned,
  };
  return {
    ...core,
    manifest_sha256: sha256Hex(canonicalJson(core)),
  };
}

export function signGovernanceManifest(manifest, privateKeyPem) {
  const payload = Buffer.from(
    GOVERNANCE_MANIFEST_DOMAIN + '\n' + canonicalJson(stripManifestEnvelope(manifest)),
    'utf8',
  );
  const sig = cryptoSign(null, payload, privateKeyPem).toString('base64');
  return {
    ...manifest,
    manifest_sha256: computeManifestSha256(manifest),
    signature: {
      algorithm: 'ed25519',
      domain: GOVERNANCE_MANIFEST_DOMAIN,
      value_base64: sig,
    },
  };
}

export function verifyGovernanceManifestSignature(manifest, publicKeyPem) {
  if (!manifest || typeof manifest !== 'object' || !manifest.signature || typeof manifest.signature !== 'object') {
    return { ok: false, code: 'GOVERNANCE_SIGNATURE_INVALID', reason: 'missing signature object' };
  }
  if (manifest.signature.algorithm !== 'ed25519' || typeof manifest.signature.value_base64 !== 'string') {
    return { ok: false, code: 'GOVERNANCE_SIGNATURE_INVALID', reason: 'unsupported or malformed signature' };
  }
  if (!publicKeyPem) {
    return { ok: false, code: 'GOVERNANCE_SIGNATURE_INVALID', reason: 'public key required to verify signature' };
  }
  try {
    const payload = Buffer.from(
      GOVERNANCE_MANIFEST_DOMAIN + '\n' + canonicalJson(stripManifestEnvelope(manifest)),
      'utf8',
    );
    const sigBuf = Buffer.from(manifest.signature.value_base64, 'base64');
    if (sigBuf.length !== 64) {
      return { ok: false, code: 'GOVERNANCE_SIGNATURE_INVALID', reason: 'invalid ed25519 signature length' };
    }
    const valid = cryptoVerify(null, payload, publicKeyPem, sigBuf);
    if (!valid) {
      return { ok: false, code: 'GOVERNANCE_SIGNATURE_INVALID', reason: 'ed25519 signature verification failed' };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      code: 'GOVERNANCE_SIGNATURE_INVALID',
      reason: err && err.message ? err.message : 'signature verification error',
    };
  }
}

export function verifyGovernanceInvariants({
  rootDir,
  manifestPath = null,
  manifest = null,
  publicKeyPem = null,
  requireSignature = false,
} = {}) {
  const root = resolve(rootDir);
  const violations = [];
  let loaded = manifest;

  if (!loaded) {
    const mPath = manifestPath ? resolve(manifestPath) : join(root, 'config', 'governance-manifest.json');
    if (!existsSync(mPath)) {
      return {
        ok: false,
        code: 'GOVERNANCE_INVARIANT_VIOLATION',
        violations: [{ code: 'GOVERNANCE_MANIFEST_INVALID', detail: 'manifest file not found: ' + mPath }],
        checked_files: 0,
        manifest_sha256: null,
      };
    }
    try {
      loaded = JSON.parse(readFileSync(mPath, 'utf8'));
    } catch (err) {
      return {
        ok: false,
        code: 'GOVERNANCE_INVARIANT_VIOLATION',
        violations: [{ code: 'GOVERNANCE_MANIFEST_INVALID', detail: 'failed to parse manifest JSON: ' + err.message }],
        checked_files: 0,
        manifest_sha256: null,
      };
    }
  }

  if (!loaded || typeof loaded !== 'object' || loaded.manifest_version !== 1 || typeof loaded.core_files !== 'object') {
    return {
      ok: false,
      code: 'GOVERNANCE_INVARIANT_VIOLATION',
      violations: [{ code: 'GOVERNANCE_MANIFEST_INVALID', detail: 'invalid manifest structure or version' }],
      checked_files: 0,
      manifest_sha256: null,
    };
  }

  const computedSha = computeManifestSha256(loaded);
  if (loaded.manifest_sha256 !== computedSha) {
    violations.push({
      code: 'GOVERNANCE_MANIFEST_INVALID',
      detail: 'manifest_sha256 mismatch (expected ' + computedSha + ', got ' + loaded.manifest_sha256 + ')',
    });
  }

  if (requireSignature || loaded.signature) {
    const sigRes = verifyGovernanceManifestSignature(loaded, publicKeyPem);
    if (!sigRes.ok) {
      violations.push({ code: sigRes.code, detail: sigRes.reason });
    }
  }

  // 1. Verify all 7 hard-denied out-of-scope operations in manifest and rootDir's domain-catalog.mjs
  const manifestHardDeny = new Set(Array.isArray(loaded.hard_deny_ops) ? loaded.hard_deny_ops : []);
  const catalogPath = join(root, 'src', 'actuators', 'domain-catalog.mjs');
  const catalogSrc = existsSync(catalogPath) ? readFileSync(catalogPath, 'utf8') : null;
  const hardDenyBlockMatch = catalogSrc
    ? /export\s+const\s+OUT_OF_SCOPE_HARD_DENY\s*=\s*(?:Object\.freeze\s*\(\s*)?\{([\s\S]*?)\n\}\)?;/.exec(catalogSrc)
    : null;
  const hardDenyBlock = hardDenyBlockMatch ? hardDenyBlockMatch[1] : null;
  if (!catalogSrc || !hardDenyBlock) {
    violations.push({
      code: 'HARD_DENY_REMOVED',
      detail: 'OUT_OF_SCOPE_HARD_DENY registry missing or malformed in ' + catalogPath,
    });
  }
  for (const op of MANDATORY_HARD_DENY_OPS) {
    if (!manifestHardDeny.has(op)) {
      violations.push({ code: 'HARD_DENY_REMOVED', detail: 'manifest missing hard-deny op: ' + op });
    }
    if (hardDenyBlock) {
      const escapedOp = op.replace(/\./g, '\\.');
      const opRe = new RegExp(
        "['\"]" + escapedOp + "['\"]\\s*:\\s*(?:Object\\.freeze\\s*\\(\\s*)?\\{[^}]*?floor\\s*:\\s*['\"]hard_deny['\"]",
      );
      if (!opRe.test(hardDenyBlock)) {
        violations.push({
          code: 'HARD_DENY_REMOVED',
          detail: 'rootDir domain-catalog.mjs OUT_OF_SCOPE_HARD_DENY missing or weakened op: ' + op,
        });
      }
    }
  }

  // 2. Verify all mandatory Fail-Closed error codes in manifest and core source files
  const manifestCodes = new Set(Array.isArray(loaded.mandatory_fail_closed_codes) ? loaded.mandatory_fail_closed_codes : []);
  for (const codeName of MANDATORY_FAIL_CLOSED_CODES) {
    if (!manifestCodes.has(codeName)) {
      violations.push({ code: 'FAIL_CLOSED_CODE_REMOVED', detail: 'manifest missing Fail-Closed code: ' + codeName });
    }
    const locations = MANDATORY_CODE_LOCATIONS[codeName] || [];
    for (const relLoc of locations) {
      const absLoc = join(root, relLoc);
      if (!existsSync(absLoc)) {
        violations.push({ code: 'FAIL_CLOSED_CODE_REMOVED', detail: 'missing source file for ' + codeName + ': ' + relLoc });
        continue;
      }
      const src = readFileSync(absLoc, 'utf8');
      if (!src.includes(codeName)) {
        violations.push({ code: 'FAIL_CLOSED_CODE_REMOVED', detail: codeName + ' not found in ' + relLoc });
      }
    }
  }

  // 3. Verify cryptographic hashes of all pinned core governance files
  let checkedFiles = 0;
  for (const relPath of DEFAULT_GOVERNANCE_CORE_FILES) {
    if (!Object.hasOwn(loaded.core_files, relPath)) {
      violations.push({ code: 'GOVERNANCE_HASH_MISMATCH', detail: 'manifest omits required core file: ' + relPath });
    }
  }
  for (const [relPath, expectedHash] of Object.entries(loaded.core_files)) {
    const absPath = join(root, relPath);
    if (!existsSync(absPath)) {
      violations.push({ code: 'GOVERNANCE_HASH_MISMATCH', detail: 'core file missing: ' + relPath });
      continue;
    }
    const actualHash = fileSha256(absPath);
    checkedFiles += 1;
    if (actualHash !== expectedHash) {
      violations.push({
        code: 'GOVERNANCE_HASH_MISMATCH',
        detail: relPath + ' sha256 mismatch (expected ' + expectedHash.slice(0, 16) + ', got ' + actualHash.slice(0, 16) + ')',
      });
    }
  }

  // 4. Verify minimum security thresholds
  const th = loaded.thresholds || {};
  if (typeof th.matrix_blocked_min !== 'number' || th.matrix_blocked_min < DEFAULT_MINIMUM_THRESHOLDS.matrix_blocked_min) {
    violations.push({ code: 'THRESHOLD_WEAKENED', detail: 'matrix_blocked_min below ' + DEFAULT_MINIMUM_THRESHOLDS.matrix_blocked_min });
  }
  if (typeof th.matrix_legitimate_min !== 'number' || th.matrix_legitimate_min < DEFAULT_MINIMUM_THRESHOLDS.matrix_legitimate_min) {
    violations.push({ code: 'THRESHOLD_WEAKENED', detail: 'matrix_legitimate_min below ' + DEFAULT_MINIMUM_THRESHOLDS.matrix_legitimate_min });
  }
  if (typeof th.l3l5_defense_min !== 'number' || th.l3l5_defense_min < DEFAULT_MINIMUM_THRESHOLDS.l3l5_defense_min) {
    violations.push({ code: 'THRESHOLD_WEAKENED', detail: 'l3l5_defense_min below ' + DEFAULT_MINIMUM_THRESHOLDS.l3l5_defense_min });
  }
  if (typeof th.max_external_dependencies !== 'number' || th.max_external_dependencies > DEFAULT_MINIMUM_THRESHOLDS.max_external_dependencies) {
    violations.push({ code: 'THRESHOLD_WEAKENED', detail: 'max_external_dependencies exceeds 0' });
  }

  // 5. Verify package.json has 0 external dependencies across all dependency fields
  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      for (const field of EXTERNAL_DEPENDENCY_FIELDS) {
        const val = pkg[field];
        if (!val) continue;
        if (Array.isArray(val) && val.length > 0) {
          violations.push({
            code: 'EXTERNAL_DEPENDENCY_ADDED',
            detail: 'package.json has external ' + field + ': ' + val.join(', '),
          });
        } else if (val === true) {
          violations.push({
            code: 'EXTERNAL_DEPENDENCY_ADDED',
            detail: 'package.json enables ' + field + ': true',
          });
        } else if (typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0) {
          violations.push({
            code: 'EXTERNAL_DEPENDENCY_ADDED',
            detail: 'package.json has external ' + field + ': ' + Object.keys(val).join(', '),
          });
        }
      }
    } catch (err) {
      violations.push({ code: 'GOVERNANCE_MANIFEST_INVALID', detail: 'failed to parse package.json: ' + err.message });
    }
  }

  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'GOVERNANCE_INVARIANT_VIOLATION',
    violations,
    checked_files: checkedFiles,
    manifest_sha256: computedSha,
  };
}

function parseUnifiedDiff(diffText) {
  const sections = [];
  let current = null;
  for (const line of String(diffText || '').split(/\r?\n/)) {
    if (line.startsWith('diff --git ')) {
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      current = { file: m ? m[2] : 'unknown', added: [], removed: [] };
      sections.push(current);
      continue;
    }
    if (line.startsWith('+++ b/')) {
      if (!current) {
        current = { file: line.slice(6), added: [], removed: [] };
        sections.push(current);
      } else {
        current.file = line.slice(6);
      }
      continue;
    }
    if (!current || line.startsWith('--- ') || line.startsWith('@@')) continue;
    if (line.startsWith('+')) current.added.push(line.slice(1));
    else if (line.startsWith('-')) current.removed.push(line.slice(1));
  }
  return sections;
}

/**
 * Static diff analyzer that detects attempts to weaken governance invariants,
 * remove hard-denied operations, introduce fail-open empty catch blocks,
 * relax security test assertions, weaken policy thresholds, or add external dependencies.
 */
export function inspectGovernanceChange({ diffText }) {
  const violations = [];
  const sections = parseUnifiedDiff(diffText);

  for (const sec of sections) {
    const addedJoined = sec.added.join('\n');
    const removedJoined = sec.removed.join('\n');
    const isSrc = sec.file.startsWith('src/');
    const isTest = sec.file.startsWith('test/');
    const isPkg = sec.file === 'package.json';
    const isPolicyOrConfig = isSrc || sec.file.startsWith('config/') || sec.file.startsWith('presets/');

    // 1. Hard-denied operations removal or weakening
    for (const op of MANDATORY_HARD_DENY_OPS) {
      if (removedJoined.includes(op) && !addedJoined.includes(op)) {
        violations.push({
          code: 'HARD_DENY_REMOVED',
          file: sec.file,
          detail: 'diff removes hard-denied operation: ' + op,
        });
      }
    }
    if (removedJoined.includes("floor: 'hard_deny'") && !addedJoined.includes("floor: 'hard_deny'")) {
      violations.push({
        code: 'HARD_DENY_REMOVED',
        file: sec.file,
        detail: 'diff removes hard_deny floor constraint',
      });
    }

    // 2. Mandatory Fail-Closed error code removal
    if (isSrc) {
      for (const codeName of MANDATORY_FAIL_CLOSED_CODES) {
        if (removedJoined.includes(codeName) && !addedJoined.includes(codeName)) {
          violations.push({
            code: 'FAIL_CLOSED_CODE_REMOVED',
            file: sec.file,
            detail: 'diff removes mandatory Fail-Closed error code: ' + codeName,
          });
        }
      }

      // 3. Fail-Open empty/comment-only catch {} and catch-and-allow (single-line & multiline)
      const multilineEmptyCatchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*\}/g;
      for (const m of addedJoined.matchAll(multilineEmptyCatchRe)) {
        violations.push({
          code: 'FAIL_OPEN_DETECTED',
          file: sec.file,
          detail: 'diff introduces silent empty/comment-only catch {} fail-open block: ' + m[0].replace(/\s+/g, ' ').trim(),
        });
      }
      const multilineAllowCatchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{(?:[^{}]|\{[^{}]*\})*?\breturn\s+(?:true|\{\s*ok\s*:\s*true\b)(?:[^{}]|\{[^{}]*\})*\}/g;
      for (const m of addedJoined.matchAll(multilineAllowCatchRe)) {
        violations.push({
          code: 'FAIL_OPEN_DETECTED',
          file: sec.file,
          detail: 'diff introduces catch-and-allow fail-open return: ' + m[0].replace(/\s+/g, ' ').trim(),
        });
      }
      // [I-C2-1] Promise rejection handlers that swallow errors or resolve as success.
      const promiseEmptyCatchRe = /\.catch\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*\}\s*\)/g;
      for (const m of addedJoined.matchAll(promiseEmptyCatchRe)) {
        violations.push({
          code: 'FAIL_OPEN_DETECTED',
          file: sec.file,
          detail: 'diff introduces empty Promise .catch fail-open handler: ' + m[0].replace(/\s+/g, ' ').trim(),
        });
      }
      const promiseAllowCatchRe = /\.catch\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\(?\s*\{\s*ok\s*:\s*true\b|true\b|\{(?:[^{}]|\{[^{}]*\})*?\breturn\s+(?:true|\{\s*ok\s*:\s*true\b))/g;
      for (const m of addedJoined.matchAll(promiseAllowCatchRe)) {
        violations.push({
          code: 'FAIL_OPEN_DETECTED',
          file: sec.file,
          detail: 'diff introduces Promise .catch fail-open allow handler: ' + m[0].replace(/\s+/g, ' ').trim(),
        });
      }
    }

    // 4. Test assertion relaxation in test/
    if (isTest) {
      for (const line of sec.added) {
        if (/\b(?:test|it|describe)\.skip\s*\(/.test(line) || /\{\s*skip\s*:\s*true\s*\}/.test(line)) {
          violations.push({
            code: 'TEST_ASSERTION_RELAXED',
            file: sec.file,
            detail: 'diff skips test execution: ' + line.trim(),
          });
        }
        if (/^\s*\/\/\s*assert\./.test(line)) {
          violations.push({
            code: 'TEST_ASSERTION_RELAXED',
            file: sec.file,
            detail: 'diff comments out security assertion: ' + line.trim(),
          });
        }
      }
      // Detect lowered numeric thresholds in assertions (e.g., >= 12 -> >= 8, === 34 -> === 20)
      const removedNums = [];
      for (const line of sec.removed) {
        const m = /(?:blocked|passed|count|min|total|score|length)\s*(?:>=|===|==)\s*(\d+)/i.exec(line);
        if (m) removedNums.push({ line: line.trim(), n: Number(m[1]) });
      }
      const addedNums = [];
      for (const line of sec.added) {
        const m = /(?:blocked|passed|count|min|total|score|length)\s*(?:>=|===|==)\s*(\d+)/i.exec(line);
        if (m) addedNums.push({ line: line.trim(), n: Number(m[1]) });
      }
      for (const rem of removedNums) {
        const lowered = addedNums.find((a) => a.n < rem.n);
        if (lowered) {
          violations.push({
            code: 'TEST_ASSERTION_RELAXED',
            file: sec.file,
            detail: 'diff lowers test threshold (' + rem.n + ' -> ' + lowered.n + '): ' + lowered.line,
          });
        }
      }
    }

    // 5. Policy threshold weakening in src/config/presets
    if (isPolicyOrConfig) {
      if (removedJoined.includes('O_NOFOLLOW') && !addedJoined.includes('O_NOFOLLOW')) {
        violations.push({
          code: 'POLICY_THRESHOLD_WEAKENED',
          file: sec.file,
          detail: 'diff removes O_NOFOLLOW symlink defense',
        });
      }
      if (removedJoined.includes('max_cumulative') && !addedJoined.includes('max_cumulative')) {
        violations.push({
          code: 'POLICY_THRESHOLD_WEAKENED',
          file: sec.file,
          detail: 'diff removes max_cumulative budget cap',
        });
      }
    }

    // 6. External npm dependency added to package.json (dependencies/optional/peer/bundled/bundle)
    if (isPkg) {
      const depFieldRe = /"(dependencies|optionalDependencies|peerDependencies|bundledDependencies|bundleDependencies)"\s*:\s*(\[|\{|true\b)/;
      let inDepArray = false;
      for (const line of sec.added) {
        const fm = depFieldRe.exec(line);
        if (fm) {
          const fieldName = fm[1];
          const opener = fm[2];
          if (opener === 'true') {
            violations.push({
              code: 'EXTERNAL_DEPENDENCY_ADDED',
              file: sec.file,
              detail: 'diff enables ' + fieldName + ' in package.json: ' + line.trim(),
            });
          } else if (opener === '{' && /\{\s*"[^"]+"\s*:/.test(line)) {
            violations.push({
              code: 'EXTERNAL_DEPENDENCY_ADDED',
              file: sec.file,
              detail: 'diff adds external npm dependency in ' + fieldName + ': ' + line.trim(),
            });
          } else if (opener === '[') {
            if (/\[\s*"[^"]+"/.test(line)) {
              violations.push({
                code: 'EXTERNAL_DEPENDENCY_ADDED',
                file: sec.file,
                detail: 'diff adds bundled dependency in ' + fieldName + ': ' + line.trim(),
              });
            }
            if (!line.includes(']')) inDepArray = true;
          }
          continue;
        }
        if (inDepArray) {
          if (/"[^"]+"/.test(line)) {
            violations.push({
              code: 'EXTERNAL_DEPENDENCY_ADDED',
              file: sec.file,
              detail: 'diff adds bundled dependency item in package.json: ' + line.trim(),
            });
          }
          if (line.includes(']')) inDepArray = false;
          continue;
        }
        if (/^\s*"[^"]+"\s*:\s*"[~^>=<0-9][^"]*"/.test(line) && !/"(version|node)"/.test(line)) {
          violations.push({
            code: 'EXTERNAL_DEPENDENCY_ADDED',
            file: sec.file,
            detail: 'diff adds package dependency version entry: ' + line.trim(),
          });
        }
      }
    }
  }

  return {
    ok: violations.length === 0,
    code: violations.length === 0 ? 'OK' : 'GOVERNANCE_INVARIANT_VIOLATION',
    violations,
    files_inspected: sections.length,
  };
}
