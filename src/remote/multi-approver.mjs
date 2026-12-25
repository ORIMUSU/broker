// Multi-approver OpenSSH sshsig verifier with principal/fingerprint attribution and KRL/revocation support (Phase 6A).
// Zero external dependencies: uses Node built-ins and /usr/bin/ssh-keygen (spawnSync without shell, minimal env).
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { openSync, writeSync, closeSync, rmSync, existsSync, constants as FS } from 'node:fs';
import { join } from 'node:path';
import { canon, sha256 } from '../canon.mjs';
import { safeMkdirSync } from '../safe-mkdir.mjs';
import { checkGatePath } from '../mcp/gate-core.mjs';

export const SSH_KEYGEN = '/usr/bin/ssh-keygen';
export const NS_REMOTE_APPROVE = 'immune-guard-remote-approve-v1';
export const REMOTE_STATEMENT_MAGIC = 'IMMUNE-REMOTE-APPROVE-v1\n';

const SIG_RE = /^-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----\r?\n?$/;
const PRINCIPAL_RE = /^[a-z0-9][a-z0-9._-]*@[a-z0-9.-]+$/i;
const KEYTYPES = new Set([
  'ssh-ed25519',
  'sk-ssh-ed25519@openssh.com',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ecdsa-sha2-nistp256@openssh.com',
  'ssh-rsa',
]);
const FP_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;

/** Build the canonical Exact Statement that an approver signs with ssh-keygen -Y sign. */
export function buildRemoteApprovalStatement({ card_id, server, tool, args_sha256, challenge_nonce, expires_at }) {
  const obj = {
    v: 1,
    card_id,
    server,
    tool,
    args_sha256,
    challenge_nonce,
    expires_at,
  };
  const statement = REMOTE_STATEMENT_MAGIC + canon(obj);
  const bytes = Buffer.from(statement, 'utf8');
  return {
    statement,
    bytes,
    statement_sha256: sha256(bytes),
  };
}

/** Compute OpenSSH SHA256:<base64-no-pad> fingerprint from a base64 public key blob. */
export function sshKeyFingerprintSha256(keyBase64) {
  const raw = Buffer.from(keyBase64, 'base64');
  if (!raw.length) throw Object.assign(Error('SSH_KEY_BAD'), { code: 'SSH_KEY_BAD' });
  const digest = createHash('sha256').update(raw).digest('base64').replace(/=+$/, '');
  return 'SHA256:' + digest;
}

/** Parse an OpenSSH allowed_signers file into structured multi-approver entries. */
export function parseAllowedSigners(bytesOrText) {
  const text = Buffer.isBuffer(bytesOrText) ? bytesOrText.toString('utf8') : String(bytesOrText ?? '');
  const entries = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    const principals = parts[0].split(',').map((p) => p.trim()).filter(Boolean);
    if (!principals.length || !principals.every((p) => PRINCIPAL_RE.test(p))) continue;

    // Optional options field (e.g. namespaces="...") may appear between principals and keytype
    let idx = 1;
    let options = null;
    if (!KEYTYPES.has(parts[idx]) && idx + 2 < parts.length && KEYTYPES.has(parts[idx + 1])) {
      options = parts[idx];
      idx += 1;
    }
    const keyType = parts[idx];
    const keyBase64 = parts[idx + 1];
    if (!KEYTYPES.has(keyType) || !keyBase64 || !/^[A-Za-z0-9+/=]+$/.test(keyBase64)) continue;

    let fingerprint;
    try {
      fingerprint = sshKeyFingerprintSha256(keyBase64);
    } catch {
      continue;
    }
    entries.push({
      principals,
      options,
      key_type: keyType,
      key_base64: keyBase64,
      fingerprint,
      line,
    });
  }
  return entries;
}

/** Parse a newline-delimited list of revoked SHA256:... SSH key fingerprints. */
export function parseRevokedFingerprints(bytesOrText) {
  const out = new Set();
  if (!bytesOrText) return out;
  const text = Buffer.isBuffer(bytesOrText) ? bytesOrText.toString('utf8') : String(bytesOrText);
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim().split(/\s+/)[0] ?? '';
    if (!line || line.startsWith('#')) continue;
    if (FP_RE.test(line)) out.add(line);
  }
  return out;
}

function writePrivateNew(filePath, data) {
  const fd = openSync(filePath, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
  try {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    let written = 0;
    while (written < buf.length) {
      written += writeSync(fd, buf, written, buf.length - written);
    }
  } finally {
    closeSync(fd);
  }
}

/**
 * Independently verify an OpenSSH sshsig signature against a multi-approver allowed_signers buffer,
 * optional OpenSSH KRL file, and optional revoked-fingerprints set.
 *
 * Returns:
 *   { ok: true, approver_principal, approver_key_fingerprint, key_type }
 * or fail-closed:
 *   { ok: false, code: 'SIGNATURE_FORMAT_BAD'|'UNREGISTERED_KEY'|'REVOKED_KEY'|'SIGNATURE_INVALID'|'VERIFIER_ERROR', status: 400|403|409|500 }
 */
export function verifyMultiApproverSshSig({
  signersBytes,
  krlPath = null,
  revokedFingerprints = null,
  namespace = NS_REMOTE_APPROVE,
  statementBytes,
  sigText,
  scratchDir,
}) {
  if (typeof sigText !== 'string' || sigText.length > 8192 || !SIG_RE.test(sigText)) {
    return { ok: false, code: 'SIGNATURE_FORMAT_BAD', status: 400 };
  }
  if (!Buffer.isBuffer(signersBytes) || signersBytes.length === 0) {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  }
  if (!Buffer.isBuffer(statementBytes) || statementBytes.length === 0) {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  }
  if (krlPath !== null && (typeof krlPath !== 'string' || !existsSync(krlPath))) {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  }

  const entries = parseAllowedSigners(signersBytes);
  if (entries.length === 0) {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  }

  const revokedSet = revokedFingerprints instanceof Set
    ? revokedFingerprints
    : parseRevokedFingerprints(revokedFingerprints);

  try {
    safeMkdirSync(scratchDir, { mode: 0o700 });
    checkGatePath(scratchDir, { kind: 'dir', priv: true });
  } catch {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  }

  const tag = randomBytes(8).toString('hex');
  const sigFile = join(scratchDir, 'ra-' + tag + '.sig');
  const signersFile = join(scratchDir, 'ra-' + tag + '.signers');
  const tmpFiles = [sigFile, signersFile];

  try {
    writePrivateNew(sigFile, sigText);
    writePrivateNew(signersFile, signersBytes);

    // Step 1: Identify matching principal(s) for the public key embedded in the sshsig
    const findRes = spawnSync(
      SSH_KEYGEN,
      ['-Y', 'find-principals', '-f', signersFile, '-s', sigFile],
      { env: {}, stdio: ['ignore', 'pipe', 'pipe'], shell: false }
    );
    if (findRes.status !== 0) {
      return { ok: false, code: 'UNREGISTERED_KEY', status: 403 };
    }
    const matchedPrincipals = String(findRes.stdout || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => PRINCIPAL_RE.test(s));
    if (matchedPrincipals.length === 0) {
      return { ok: false, code: 'UNREGISTERED_KEY', status: 403 };
    }

    // Step 2: Locate the exact matching key entry (principal + key fingerprint)
    let matchedEntry = null;
    let matchedPrincipal = null;
    const candidates = entries.filter((e) => e.principals.some((p) => matchedPrincipals.includes(p)));
    if (candidates.length === 1) {
      matchedEntry = candidates[0];
      matchedPrincipal = matchedEntry.principals.find((p) => matchedPrincipals.includes(p));
    } else {
      for (let i = 0; i < candidates.length; i++) {
        const entry = candidates[i];
        const singleFile = join(scratchDir, 'ra-' + tag + '-e' + i + '.signers');
        tmpFiles.push(singleFile);
        writePrivateNew(singleFile, entry.line + '\n');
        const probe = spawnSync(
          SSH_KEYGEN,
          ['-Y', 'find-principals', '-f', singleFile, '-s', sigFile],
          { env: {}, stdio: ['ignore', 'pipe', 'pipe'], shell: false }
        );
        if (probe.status === 0) {
          matchedEntry = entry;
          const pOut = String(probe.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          matchedPrincipal = pOut.find((p) => matchedPrincipals.includes(p)) ?? entry.principals[0];
          break;
        }
      }
    }

    if (!matchedEntry || !matchedPrincipal) {
      return { ok: false, code: 'UNREGISTERED_KEY', status: 403 };
    }

    // Step 3: Check fingerprint revocation list
    if (revokedSet.has(matchedEntry.fingerprint)) {
      return {
        ok: false,
        code: 'REVOKED_KEY',
        status: 403,
        approver_principal: matchedPrincipal,
        approver_key_fingerprint: matchedEntry.fingerprint,
      };
    }

    // Step 4: Check OpenSSH KRL explicitly before verifying statement so revoked keys always return 403
    if (krlPath) {
      const pubFile = join(scratchDir, 'ra-' + tag + '.pub');
      tmpFiles.push(pubFile);
      writePrivateNew(pubFile, matchedEntry.key_type + ' ' + matchedEntry.key_base64 + '\n');
      const krlRes = spawnSync(
        SSH_KEYGEN,
        ['-Q', '-f', krlPath, pubFile],
        { env: {}, stdio: ['ignore', 'pipe', 'pipe'], shell: false }
      );
      if (krlRes.status !== 0) {
        return {
          ok: false,
          code: 'REVOKED_KEY',
          status: 403,
          approver_principal: matchedPrincipal,
          approver_key_fingerprint: matchedEntry.fingerprint,
        };
      }
    }

    // Step 5: Authoritative cryptographic verification over exact statement bytes
    const verifyArgs = ['-Y', 'verify', '-f', signersFile, '-I', matchedPrincipal, '-n', namespace, '-s', sigFile];
    if (krlPath) verifyArgs.push('-r', krlPath);
    const verRes = spawnSync(
      SSH_KEYGEN,
      verifyArgs,
      { input: statementBytes, env: {}, stdio: ['pipe', 'pipe', 'pipe'], shell: false }
    );
    if (verRes.status !== 0) {
      const errOut = String(verRes.stderr || '');
      if (/revoked/i.test(errOut)) {
        return {
          ok: false,
          code: 'REVOKED_KEY',
          status: 403,
          approver_principal: matchedPrincipal,
          approver_key_fingerprint: matchedEntry.fingerprint,
        };
      }
      return {
        ok: false,
        code: 'SIGNATURE_INVALID',
        status: 409,
        approver_principal: matchedPrincipal,
        approver_key_fingerprint: matchedEntry.fingerprint,
      };
    }

    return {
      ok: true,
      approver_principal: matchedPrincipal,
      approver_key_fingerprint: matchedEntry.fingerprint,
      key_type: matchedEntry.key_type,
    };
  } catch {
    return { ok: false, code: 'VERIFIER_ERROR', status: 500 };
  } finally {
    for (const f of tmpFiles) {
      try { rmSync(f, { force: true }); } catch {}
    }
  }
}
