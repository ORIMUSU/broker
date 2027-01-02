// Execution-side acceptance of remote card approvals (gate.json "remote_approval", off by default).
// The owner signs the whole card, as locally, together with the single-use challenge; the MCP gate and the HTTP surface
// rebuild that statement from the card and verify it against the same owner_signers, principal and namespace as a local card.
import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, normalize } from 'node:path';
import { canon, sha256, checkGatePath, readGateFile, sshVerify, NS_CALL, REVIEW_MAX } from './gate-core.mjs';
import { declaredOperationMatches } from '../security/approval-ux.mjs';
import { parseRevokedFingerprints, verifyMultiApproverSshSig } from '../remote/multi-approver.mjs';

export const REMOTE_CARD_MAGIC = 'IMMUNE-REMOTE-APPROVE-v2\n';
const KEYS = ['enabled', 'krl', 'revoked_fingerprints'];
const pathOk = (p) => typeof p === 'string' && isAbsolute(p) && !p.includes('\0') && normalize(p) === p;
const HEX64 = /^[0-9a-f]{64}$/;

/** null when off, else the setting; throws on a malformed value */
export function checkRemoteApproval(v) {
  if (v === undefined) return null;
  const bad = (d) => Object.assign(new Error('MCP_GATE_CONFIG_BAD: ' + d), { code: 'MCP_GATE_CONFIG_BAD', detail: d });
  if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).some((k) => !KEYS.includes(k)) || typeof v.enabled !== 'boolean') throw bad('remote_approval: {enabled, krl?, revoked_fingerprints?}');
  for (const k of KEYS.slice(1)) if (v[k] !== undefined && !pathOk(v[k])) throw bad('remote_approval.' + k + ' must be an absolute path');
  return v.enabled ? { krl: v.krl ?? null, revoked: v.revoked_fingerprints ?? null } : null;
}
const of = new WeakMap();
export function remoteApprovalOf(cfg) {
  if (!of.has(cfg)) of.set(cfg, checkRemoteApproval(cfg.remote_approval));
  return of.get(cfg);
}

/** what the owner signs for a card that may then execute */
export function remoteCardStatement(card, challenge_nonce, expires_at) {
  const statement = REMOTE_CARD_MAGIC + canon({ v: 2, card, challenge_nonce, expires_at });
  const bytes = Buffer.from(statement, 'utf8');
  return { statement, bytes, statement_sha256: sha256(bytes) };
}

/** why this card cannot be approved remotely: null or a code */
export function remoteCardRefusal(cfg, card) {
  if (typeof card.preview !== 'string' || card.preview.length > REVIEW_MAX) return 'MCP_ARGS_TOO_LARGE_FOR_REVIEW';
  if (sha256(Buffer.from(card.preview, 'utf8')) !== card.args_sha256) return 'MCP_CARD_ARGS_MISMATCH';
  if (!declaredOperationMatches(card.declared_op, cfg.arg_rules?.[card.server + '/' + card.tool] ?? null)) return 'MCP_CARD_OPERATION_MISMATCH';
  return null;
}

/** a revocation file that only this user (or root) can change or replace: the file and every folder above it */
export function checkRevocationFile(p) {
  const st = checkGatePath(p, { kind: 'file' });
  const me = process.getuid();
  const bad = (d) => Object.assign(Error('MCP_CONFIG_BAD_MODE'), { code: 'MCP_CONFIG_BAD_MODE', detail: d });
  if (st.nlink !== 1) throw bad(p + ' has more than one link');
  const real = realpathSync(dirname(p));
  for (let d = dirname(p); ; d = dirname(d)) {
    const s = lstatSync(d);
    if (s.uid !== me && s.uid !== 0) throw bad('the folder ' + d + ' above ' + p + ' belongs to another user');
    if (!s.isSymbolicLink() && (s.mode & 0o022) && !(s.mode & 0o1000)) throw bad('the folder ' + d + ' above ' + p + ' can be changed by others');
    if (d === dirname(d)) break;
  }
  for (let d = real; ; d = dirname(d)) {
    const s = lstatSync(d);
    if ((s.uid !== me && s.uid !== 0) || ((s.mode & 0o022) && !(s.mode & 0o1000))) throw bad('the folder ' + d + ' above ' + p + ' can be changed by others');
    if (d === dirname(d)) break;
  }
  return st;
}

/** the owner's signature over a statement, with the configured revocations; -> verifyMultiApproverSshSig's result */
export function verifyRemoteCardSig(P, cfg, bytes, sigText) {
  const r = remoteApprovalOf(cfg);
  if (!r) return { ok: false, code: 'REMOTE_APPROVAL_OFF', status: 403 };
  let revoked = new Set();
  try {
    if (r.revoked) { checkRevocationFile(r.revoked); revoked = parseRevokedFingerprints(readGateFile(r.revoked, { max: 256 * 1024 })); }
    if (r.krl) checkRevocationFile(r.krl);
  } catch { return { ok: false, code: 'VERIFIER_ERROR', status: 500 }; }
  const v = verifyMultiApproverSshSig({ signersBytes: cfg.owner_signers_bytes, krlPath: r.krl, revokedFingerprints: revoked, namespace: NS_CALL, statementBytes: bytes, sigText, scratchDir: P.scratch });
  if (!v.ok) return v;
  const owner = sshVerify({ signersBytes: cfg.owner_signers_bytes, principal: cfg.principal, ns: NS_CALL, bytes, sigText, scratchDir: P.scratch });
  return owner ? { ...v, approver_principal: cfg.principal } : { ok: false, code: 'UNREGISTERED_KEY', status: 403 };
}

/** null when there is no remote approval for the card, else whether the owner's signature holds */
export function remoteCardApproved(P, cfg, card) {
  if (!remoteApprovalOf(cfg)) return null;
  const rec = join(P.cards, card.card_id + '.remote-approved.json'), sig = join(P.cards, card.card_id + '.remote.sig');
  if (!existsSync(rec) && !existsSync(sig)) return null;
  try {
    if (remoteCardRefusal(cfg, card)) return false;
    const a = JSON.parse(readGateFile(rec, { max: 65536 }).toString('utf8'));
    const nonce = a?.challenge_nonce, exp = a?.challenge_expires_at;
    if (typeof nonce !== 'string' || !HEX64.test(nonce) || typeof exp !== 'string') return false;
    const e = Date.parse(exp);
    if (!(e > 0) || e > Date.parse(card.expires_at)) return false;
    const { bytes, statement_sha256 } = remoteCardStatement(card, nonce, exp);
    if (a.statement_sha256 !== statement_sha256) return false;
    return verifyRemoteCardSig(P, cfg, bytes, readGateFile(sig, { max: 16384 }).toString('utf8')).ok === true;
  } catch { return false; }
}
