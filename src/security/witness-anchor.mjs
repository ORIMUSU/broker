// ORIMUSU Broker Wave 3 + v0.9 Wave 1: Independent External Witness Anchor (HMAC-SHA256)
// Zero external dependencies. Modeled on src/security/kill-switch.mjs witness integrity.
// Detects tail truncation, state rollback, tampering, and primary file deletion fail-closed.
// v0.9 Wave 1: fsynced atomic writes + O_CREAT|O_EXCL race-free witness key initialization.
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
  constants as FS,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { fsyncDirBestEffort, mkdirPrivateTree, withProcessLock } from './process-lock.mjs';

function canon(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  const ks = Object.keys(v).sort();
  return '{' + ks.map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
}

function hmacHex(keyHex, msg) {
  return createHmac('sha256', Buffer.from(keyHex, 'hex')).update(msg).digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function atomicWrite0600(filePath, content) {
  const dir = dirname(filePath);
  mkdirPrivateTree(dir);
  const tmp = join(dir, '.w-tmp-' + process.pid + '-' + randomBytes(6).toString('hex'));
  const fd = openSync(tmp, 'w', 0o600);
  try {
    writeSync(fd, content, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(tmp, 0o600);
  renameSync(tmp, filePath);
  fsyncDirBestEffort(dir);
}

function readStrictFile(filePath, owner = null) {
  let st;
  try {
    st = lstatSync(filePath);
  } catch {
    return { ok: false, missing: true, reason: 'missing file' };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: 'symlink rejected' };
  if (!st.isFile()) return { ok: false, reason: 'not a regular file' };
  if (owner !== null ? st.uid !== owner : typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    return { ok: false, reason: 'file uid mismatch' };
  }
  if ((st.mode & 0o077) !== 0) {
    return { ok: false, reason: 'file permissions too open (expected 0600)' };
  }
  let fd;
  try {
    fd = openSync(filePath, FS.O_RDONLY | (FS.O_NOFOLLOW || 0));
    const fst = fstatSync(fd);
    if (fst.ino !== st.ino || fst.dev !== st.dev) {
      return { ok: false, reason: 'file replaced during read' };
    }
    return { ok: true, raw: readFileSync(fd, 'utf8') };
  } catch (err) {
    return { ok: false, reason: 'unreadable: ' + (err?.message || 'io error') };
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

export function defaultWitnessKeyPath(witnessPath) {
  return witnessPath + '.key';
}

export function ensureWitnessKey(witnessPath, { witnessKeyHex = null, witnessKeyPath = null } = {}) {
  if (typeof witnessKeyHex === 'string' && /^[0-9a-f]{64}$/i.test(witnessKeyHex)) {
    return witnessKeyHex.toLowerCase();
  }
  const kp = witnessKeyPath || defaultWitnessKeyPath(witnessPath);
  if (existsSync(kp)) {
    const r = readStrictFile(kp);
    if (!r.ok) {
      const err = new Error('WITNESS_KEY_CORRUPT: ' + r.reason);
      err.code = 'WITNESS_KEY_CORRUPT';
      throw err;
    }
    const key = r.raw.trim();
    if (!/^[0-9a-f]{64}$/i.test(key)) {
      const err = new Error('WITNESS_KEY_CORRUPT: invalid witness key format');
      err.code = 'WITNESS_KEY_CORRUPT';
      throw err;
    }
    return key.toLowerCase();
  }
  const dir = dirname(kp);
  mkdirPrivateTree(dir);
  const key = randomBytes(32).toString('hex');
  try {
    const fd = openSync(kp, 'wx', 0o600);
    try {
      writeSync(fd, key + '\n', 0, 'utf8');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(kp, 0o600);
    fsyncDirBestEffort(dir);
    return key;
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      const r = readStrictFile(kp);
      if (!r.ok) {
        const e = new Error('WITNESS_KEY_CORRUPT: ' + r.reason);
        e.code = 'WITNESS_KEY_CORRUPT';
        throw e;
      }
      const existing = r.raw.trim();
      if (!/^[0-9a-f]{64}$/i.test(existing)) {
        const e = new Error('WITNESS_KEY_CORRUPT: invalid witness key format');
        e.code = 'WITNESS_KEY_CORRUPT';
        throw e;
      }
      return existing.toLowerCase();
    }
    throw err;
  }
}

export function writeWitnessAnchor(witnessPath, payload, opts = {}) {
  if (!witnessPath || typeof witnessPath !== 'string') return null;
  const keyHex = ensureWitnessKey(witnessPath, opts);
  const body = { v: 1, ...payload, updated_at: new Date().toISOString() };
  const hmac = hmacHex(keyHex, 'ORIMUSU-WITNESS-v1\n' + canon(body));
  const record = { ...body, hmac };
  atomicWrite0600(witnessPath, JSON.stringify(record, null, 2) + '\n');
  return record;
}

export function readWitnessAnchor(witnessPath, opts = {}) {
  if (!witnessPath || typeof witnessPath !== 'string') {
    return { ok: true, missing: true, record: null };
  }
  if (!existsSync(witnessPath)) {
    return { ok: true, missing: true, record: null };
  }
  let keyHex;
  try {
    if (typeof opts.witnessKeyHex === 'string' && /^[0-9a-f]{64}$/i.test(opts.witnessKeyHex)) {
      keyHex = opts.witnessKeyHex.toLowerCase();
    } else {
      const kp = opts.witnessKeyPath || defaultWitnessKeyPath(witnessPath);
      const kr = readStrictFile(kp);
      if (!kr.ok) return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'witness key: ' + kr.reason };
      keyHex = kr.raw.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(keyHex)) {
        return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'invalid witness key' };
      }
    }
  } catch (err) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: err?.message || 'witness key error' };
  }

  const wr = readStrictFile(witnessPath);
  if (!wr.ok) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: wr.reason };
  }
  let parsed;
  try {
    parsed = JSON.parse(wr.raw);
  } catch {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'malformed JSON' };
  }
  if (!parsed || typeof parsed !== 'object' || typeof parsed.hmac !== 'string') {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'missing hmac' };
  }
  const { hmac, ...body } = parsed;
  const expected = hmacHex(keyHex, 'ORIMUSU-WITNESS-v1\n' + canon(body));
  if (!safeEqualHex(hmac, expected)) {
    return { ok: false, missing: false, code: 'WITNESS_CORRUPT', reason: 'hmac mismatch' };
  }
  return { ok: true, missing: false, record: body };
}


// ---- v0.9 Wave 2: Key-Rotation-Spanning Witness & Audit Chain Continuity ----
// Maintains an fsynced epoch keyring (key_v1 -> key_v2 -> key_v3 ...) and a cryptographically
// chained rotation log where every new key fingerprint is authenticated with HMAC-SHA256 by its
// predecessor key. Unlinked key swaps and historical epoch tampering are rejected fail-closed.

const ROTATION_GENESIS_HASH = '0'.repeat(64);
const ROTATED_LOG_GENESIS_HASH = '0'.repeat(64);

function sha256Hex(str) {
  return createHash('sha256').update(str).digest('hex');
}

export function defaultRotationLogPath(keyringPath) {
  return keyringPath + '.rotations.jsonl';
}

function readKeyringStrict(keyringPath, owner = null) {
  const r = readStrictFile(keyringPath, owner);
  if (!r.ok) {
    return { ok: false, code: 'KEYRING_CORRUPT', reason: 'keyring: ' + r.reason };
  }
  let parsed;
  try {
    parsed = JSON.parse(r.raw);
  } catch {
    return { ok: false, code: 'KEYRING_CORRUPT', reason: 'keyring malformed JSON' };
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.keys) || parsed.keys.length === 0) {
    return { ok: false, code: 'KEYRING_CORRUPT', reason: 'keyring has no keys' };
  }
  return { ok: true, keyring: parsed };
}

/**
 * Initialize a new epoch-1 witness keyring and its genesis rotation log entry.
 */
export function initWitnessKeyring(keyringPath, { rotationLogPath = null, keyHex: given = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  return withProcessLock(keyringPath + '.lock', () => {
    const keyHex = given ?? randomBytes(32).toString('hex');
    if (!/^[0-9a-f]{64}$/.test(keyHex)) throw Object.assign(new Error('KEYRING_KEY_BAD'), { code: 'KEYRING_KEY_BAD' });
    const fp = sha256Hex(keyHex);
    const createdAt = new Date().toISOString();
    const keyEntry = {
      epoch: 1,
      key_id: 'key_v1',
      key_hex: keyHex,
      key_fingerprint: fp,
      created_at: createdAt,
    };
    const keyring = {
      v: 1,
      active_epoch: 1,
      active_key_id: 'key_v1',
      keys: [keyEntry],
    };
    const genesisBody = {
      epoch: 1,
      prev_key_id: null,
      new_key_id: 'key_v1',
      new_key_fingerprint: fp,
      prev_rotation_hash: ROTATION_GENESIS_HASH,
      reason: 'genesis',
      rotated_at: createdAt,
    };
    const rotation_hash = sha256Hex(canon(genesisBody));
    const genesisHmac = hmacHex(keyHex, 'ORIMUSU-KEY-ROTATION-v1\n' + rotation_hash);
    const genesisRecord = { ...genesisBody, rotation_hash, prev_key_hmac: genesisHmac };

    atomicWrite0600(keyringPath, JSON.stringify(keyring, null, 2) + '\n');
    atomicWrite0600(rotPath, JSON.stringify(genesisRecord) + '\n');
    return {
      ok: true,
      active_epoch: 1,
      active_key_id: 'key_v1',
      key_fingerprint: fp,
      rotation_hash,
    };
  });
}

/**
 * Rotate witness keyring from key_vN -> key_v(N+1), signing the new key fingerprint with key_vN.
 */
export function rotateWitnessKey(keyringPath, { reason = 'scheduled_rotation', rotationLogPath = null, afterWseq = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  return withProcessLock(keyringPath + '.lock', () => {
    const kr = readKeyringStrict(keyringPath);
    if (!kr.ok) {
      const err = new Error(kr.reason);
      err.code = kr.code;
      throw err;
    }
    const rotRead = readStrictFile(rotPath);
    if (!rotRead.ok) {
      const err = new Error('rotation log unreadable: ' + rotRead.reason);
      err.code = 'KEY_ROTATION_LOG_CORRUPT';
      throw err;
    }
    const rotLines = rotRead.raw.split('\n').filter(Boolean);
    if (rotLines.length === 0) {
      const err = new Error('rotation log empty');
      err.code = 'KEY_ROTATION_LOG_CORRUPT';
      throw err;
    }
    const lastRot = JSON.parse(rotLines[rotLines.length - 1]);
    const prevKey = kr.keyring.keys[kr.keyring.keys.length - 1];
    const nextEpoch = prevKey.epoch + 1;
    const nextKeyId = 'key_v' + nextEpoch;
    const nextKeyHex = randomBytes(32).toString('hex');
    const nextFp = sha256Hex(nextKeyHex);
    const rotatedAt = new Date().toISOString();

    const body = {
      epoch: nextEpoch,
      prev_key_id: prevKey.key_id,
      new_key_id: nextKeyId,
      new_key_fingerprint: nextFp,
      prev_rotation_hash: lastRot.rotation_hash,
      reason: String(reason),
      rotated_at: rotatedAt,
      ...(afterWseq === null ? {} : { after_wseq: afterWseq }),
    };
    const rotation_hash = sha256Hex(canon(body));
    // CRITICAL: authenticate the transition using the PREDECESSOR key (prevKey.key_hex)
    const prev_key_hmac = hmacHex(prevKey.key_hex, 'ORIMUSU-KEY-ROTATION-v1\n' + rotation_hash);
    const rotRecord = { ...body, rotation_hash, prev_key_hmac };

    const nextKeyring = {
      ...kr.keyring,
      active_epoch: nextEpoch,
      active_key_id: nextKeyId,
      keys: [
        ...kr.keyring.keys,
        {
          epoch: nextEpoch,
          key_id: nextKeyId,
          key_hex: nextKeyHex,
          key_fingerprint: nextFp,
          created_at: rotatedAt,
        },
      ],
    };

    atomicWrite0600(keyringPath, JSON.stringify(nextKeyring, null, 2) + '\n');
    atomicWrite0600(rotPath, rotRead.raw + JSON.stringify(rotRecord) + '\n');
    return {
      ok: true,
      prev_key_id: prevKey.key_id,
      active_epoch: nextEpoch,
      active_key_id: nextKeyId,
      key_fingerprint: nextFp,
      rotation_hash,
    };
  });
}

/**
 * Verify the full key rotation chain (key_v1 -> ... -> key_vK) fail-closed.
 * Detects unlinked key swaps (forged new key without predecessor HMAC), tampered fingerprints, or broken links.
 */
export function verifyWitnessKeyringChain(keyringPath, { rotationLogPath = null, owner = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  const kr = readKeyringStrict(keyringPath, owner);
  if (!kr.ok) return kr;

  const rotRead = readStrictFile(rotPath, owner);
  if (!rotRead.ok) {
    return { ok: false, code: 'KEY_ROTATION_LOG_CORRUPT', reason: rotRead.reason };
  }
  const lines = rotRead.raw.split('\n').filter(Boolean);
  if (lines.length === 0) {
    return {
      ok: false,
      code: 'KEYRING_CORRUPT',
      reason: 'rotation log has 0 epochs',
    };
  }
  if (lines.length !== kr.keyring.keys.length) {
    return {
      ok: false,
      code: 'UNLINKED_KEY_ROTATION',
      reason: `rotation log count (${lines.length}) does not match keyring epoch count (${kr.keyring.keys.length})`,
    };
  }

  const keysByEpoch = new Map();
  const rotations = [];
  let prevRotHash = ROTATION_GENESIS_HASH;
  let prevKeyObj = null;

  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return { ok: false, code: 'KEY_ROTATION_LOG_CORRUPT', reason: 'malformed JSON at rotation line ' + (i + 1) };
    }
    const keyObj = kr.keyring.keys[i];
    const expectedEpoch = i + 1;
    const expectedKeyId = 'key_v' + expectedEpoch;
    if (!keyObj || keyObj.epoch !== expectedEpoch || keyObj.key_id !== expectedKeyId || !/^[0-9a-f]{64}$/i.test(keyObj.key_hex || '')) {
      return { ok: false, code: 'KEYRING_CORRUPT', reason: 'invalid key entry at epoch ' + expectedEpoch };
    }
    const actualFp = sha256Hex(keyObj.key_hex);
    if (actualFp !== keyObj.key_fingerprint || actualFp !== rec.new_key_fingerprint) {
      return { ok: false, code: 'UNLINKED_KEY_ROTATION', reason: 'key fingerprint mismatch at epoch ' + expectedEpoch };
    }
    if (rec.epoch !== expectedEpoch || rec.new_key_id !== expectedKeyId || rec.prev_rotation_hash !== prevRotHash) {
      return { ok: false, code: 'UNLINKED_KEY_ROTATION', reason: 'rotation chain link broken at epoch ' + expectedEpoch };
    }
    const { rotation_hash, prev_key_hmac, ...body } = rec;
    if (sha256Hex(canon(body)) !== rotation_hash) {
      return { ok: false, code: 'KEY_ROTATION_LOG_CORRUPT', reason: 'rotation digest tampered at epoch ' + expectedEpoch };
    }
    // Verify HMAC: epoch 1 self-authenticates; epoch N>1 MUST be authenticated by epoch N-1's key!
    const verifierKeyHex = expectedEpoch === 1 ? keyObj.key_hex : prevKeyObj.key_hex;
    const expectedHmac = hmacHex(verifierKeyHex, 'ORIMUSU-KEY-ROTATION-v1\n' + rotation_hash);
    if (!safeEqualHex(prev_key_hmac, expectedHmac)) {
      return {
        ok: false,
        code: 'UNLINKED_KEY_ROTATION',
        reason: `unlinked or forged key rotation at epoch ${expectedEpoch} (predecessor HMAC mismatch)`,
      };
    }

    keysByEpoch.set(expectedEpoch, keyObj);
    rotations.push(rec);
    prevRotHash = rotation_hash;
    prevKeyObj = keyObj;
  }

  // [M-V09-3] Enforce active_epoch and active_key_id point to the latest verified epoch (prevent retired-key downgrade)
  const expectedActiveEpoch = lines.length;
  const expectedActiveKeyId = 'key_v' + expectedActiveEpoch;
  if (
    kr.keyring.active_epoch !== expectedActiveEpoch ||
    kr.keyring.active_key_id !== expectedActiveKeyId ||
    !prevKeyObj ||
    prevKeyObj.epoch !== expectedActiveEpoch ||
    prevKeyObj.key_id !== expectedActiveKeyId
  ) {
    return {
      ok: false,
      code: 'KEYRING_CORRUPT',
      reason: `active key downgrade or mismatch: expected (${expectedActiveEpoch}, ${expectedActiveKeyId}), got (${kr.keyring.active_epoch}, ${kr.keyring.active_key_id})`,
    };
  }

  return {
    ok: true,
    epochs: lines.length,
    active_epoch: kr.keyring.active_epoch,
    active_key_id: kr.keyring.active_key_id,
    head_rotation_hash: prevRotHash,
    keysByEpoch,
    rotations,
  };
}

/**
 * Append an audit/witness entry authenticated with the current active epoch key.
 */
export function appendRotatedWitnessEntry(logPath, keyringPath, payload, { rotationLogPath = null } = {}) {
  return withProcessLock(logPath + '.lock', () => {
    return withProcessLock(keyringPath + '.lock', () => {
    const kChk = verifyWitnessKeyringChain(keyringPath, { rotationLogPath });
    if (!kChk.ok) {
      const err = new Error(kChk.reason);
      err.code = kChk.code;
      throw err;
    }
    const activeKey = kChk.keysByEpoch.get(kChk.active_epoch);
    const prevRaw = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
    const prevLines = prevRaw ? prevRaw.split('\n').filter(Boolean) : [];
    const seq = prevLines.length + 1;
    const prev_hash = prevLines.length > 0 ? JSON.parse(prevLines[prevLines.length - 1]).entry_hash : ROTATED_LOG_GENESIS_HASH;

    const body = {
      seq,
      epoch: activeKey.epoch,
      key_id: activeKey.key_id,
      prev_hash,
      at: new Date().toISOString(),
      payload,
    };
    const entry_hash = sha256Hex(canon(body));
    const entry_hmac = hmacHex(activeKey.key_hex, 'ORIMUSU-ROTATED-WITNESS-v1\n' + entry_hash);
    const full = { ...body, entry_hash, entry_hmac };
    atomicWrite0600(logPath, prevRaw + JSON.stringify(full) + '\n');
    return full;
    });
  });
}

/**
 * Verify an entire rotated audit/witness log across all key epochs (key_v1 -> key_v2 -> key_v3 ...).
 * Fails closed on unlinked key swaps, epoch rollback, hash-chain breaks, or historical entry tampering.
 */
export function verifyRotatedWitnessChain(logPath, keyringPath, { rotationLogPath = null } = {}) {
  const kChk = verifyWitnessKeyringChain(keyringPath, { rotationLogPath });
  if (!kChk.ok) return kChk;

  const logRead = readStrictFile(logPath);
  if (!logRead.ok) {
    return { ok: false, code: 'ROTATED_CHAIN_CORRUPT', reason: 'log unreadable: ' + logRead.reason };
  }
  const lines = logRead.raw.split('\n').filter(Boolean);
  let prevHash = ROTATED_LOG_GENESIS_HASH;
  let lastEpoch = 1;
  const epochsSeen = new Set();

  for (let i = 0; i < lines.length; i++) {
    let entry;
    try {
      entry = JSON.parse(lines[i]);
    } catch {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'malformed JSON at entry ' + (i + 1) };
    }
    if (entry.seq !== i + 1 || entry.prev_hash !== prevHash) {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'hash chain broken at entry ' + (i + 1) };
    }
    if (!Number.isInteger(entry.epoch) || entry.epoch < lastEpoch || !kChk.keysByEpoch.has(entry.epoch)) {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'invalid or regressed epoch at entry ' + (i + 1) };
    }
    const keyObj = kChk.keysByEpoch.get(entry.epoch);
    if (entry.key_id !== keyObj.key_id) {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'key_id mismatch at entry ' + (i + 1) };
    }
    const { entry_hash, entry_hmac, ...body } = entry;
    if (sha256Hex(canon(body)) !== entry_hash) {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'entry digest tampered at entry ' + (i + 1) };
    }
    const expectedHmac = hmacHex(keyObj.key_hex, 'ORIMUSU-ROTATED-WITNESS-v1\n' + entry_hash);
    if (!safeEqualHex(entry_hmac, expectedHmac)) {
      return { ok: false, code: 'ROTATED_CHAIN_TAMPERED', reason: 'entry HMAC tampered at entry ' + (i + 1) };
    }
    epochsSeen.add(entry.epoch);
    lastEpoch = entry.epoch;
    prevHash = entry_hash;
  }

  return {
    ok: true,
    count: lines.length,
    head_hash: prevHash,
    keyring_epochs: kChk.epochs,
    epochs_verified: [...epochsSeen].sort((a, b) => a - b),
  };
}

// ---------------------------------------------------------------------------
// v0.9 Wave 4: Ed25519 Asymmetric Witness Keyring & Offline-Verifiable Chain
// Public keys can be safely exported in offline evidence bundles (zero private
// keys or symmetric secrets exported) while preserving full cryptographic
// verification across key rotations.
// ---------------------------------------------------------------------------

function generateEd25519KeypairPem() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    private_key_pem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function ed25519SignB64(privateKeyPem, msg) {
  return cryptoSign(null, Buffer.from(msg, 'utf8'), privateKeyPem).toString('base64');
}

function ed25519VerifyB64(publicKeyPem, msg, sigB64) {
  if (typeof publicKeyPem !== 'string' || typeof sigB64 !== 'string' || !sigB64) return false;
  try {
    return cryptoVerify(null, Buffer.from(msg, 'utf8'), publicKeyPem, Buffer.from(sigB64, 'base64'));
  } catch {
    return false;
  }
}

/**
 * Strip all secret material (private_key_pem, key_hex) from a keyring object or file.
 */
export function extractPublicWitnessKeyring(keyringOrPath) {
  let obj = keyringOrPath;
  if (typeof keyringOrPath === 'string') {
    const r = readKeyringStrict(keyringOrPath);
    if (!r.ok) {
      const err = new Error(r.reason);
      err.code = r.code;
      throw err;
    }
    obj = r.keyring;
  }
  if (!obj || typeof obj !== 'object' || !Array.isArray(obj.keys)) {
    const err = new Error('invalid keyring object');
    err.code = 'KEYRING_CORRUPT';
    throw err;
  }
  return {
    v: obj.v || 1,
    alg: obj.alg || (obj.keys[0]?.public_key_pem ? 'ed25519' : 'hmac-sha256'),
    active_epoch: obj.active_epoch,
    active_key_id: obj.active_key_id,
    keys: obj.keys.map((k) => {
      const pub = {
        epoch: k.epoch,
        key_id: k.key_id,
        key_fingerprint: k.key_fingerprint,
        created_at: k.created_at,
      };
      if (typeof k.public_key_pem === 'string') {
        pub.public_key_pem = k.public_key_pem;
      }
      return pub;
    }),
  };
}

/**
 * Initialize an epoch-1 Ed25519 witness keyring (private keys stored 0600 locally;
 * public keys safe for offline bundle verification).
 */
export function initSignedWitnessKeyring(keyringPath, { rotationLogPath = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  return withProcessLock(keyringPath + '.lock', () => {
    const { public_key_pem, private_key_pem } = generateEd25519KeypairPem();
    const fp = sha256Hex(public_key_pem);
    const createdAt = new Date().toISOString();
    const keyEntry = {
      epoch: 1,
      key_id: 'key_v1',
      public_key_pem,
      private_key_pem,
      key_fingerprint: fp,
      created_at: createdAt,
    };
    const keyring = {
      v: 1,
      alg: 'ed25519',
      active_epoch: 1,
      active_key_id: 'key_v1',
      keys: [keyEntry],
    };
    const genesisBody = {
      epoch: 1,
      prev_key_id: null,
      new_key_id: 'key_v1',
      new_key_fingerprint: fp,
      prev_rotation_hash: ROTATION_GENESIS_HASH,
      reason: 'genesis',
      rotated_at: createdAt,
    };
    const rotation_hash = sha256Hex(canon(genesisBody));
    const prev_key_sig_b64 = ed25519SignB64(private_key_pem, 'ORIMUSU-SIGNED-KEY-ROTATION-v1\n' + rotation_hash);
    const genesisRecord = { ...genesisBody, rotation_hash, prev_key_sig_b64 };

    atomicWrite0600(keyringPath, JSON.stringify(keyring, null, 2) + '\n');
    atomicWrite0600(rotPath, JSON.stringify(genesisRecord) + '\n');
    return {
      ok: true,
      alg: 'ed25519',
      active_epoch: 1,
      active_key_id: 'key_v1',
      key_fingerprint: fp,
      public_key_pem,
      rotation_hash,
    };
  });
}

/**
 * Rotate an Ed25519 witness keyring from key_vN -> key_v(N+1), signing the new public key
 * fingerprint with key_vN's private key.
 */
export function rotateSignedWitnessKey(keyringPath, { reason = 'scheduled_rotation', rotationLogPath = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  return withProcessLock(keyringPath + '.lock', () => {
    const kr = readKeyringStrict(keyringPath);
    if (!kr.ok || kr.keyring.alg !== 'ed25519') {
      const err = new Error(kr.ok ? 'keyring is not ed25519' : kr.reason);
      err.code = 'KEYRING_CORRUPT';
      throw err;
    }
    const rotRead = readStrictFile(rotPath);
    if (!rotRead.ok) {
      const err = new Error('rotation log unreadable: ' + rotRead.reason);
      err.code = 'KEY_ROTATION_LOG_CORRUPT';
      throw err;
    }
    const rotLines = rotRead.raw.split('\n').filter(Boolean);
    if (rotLines.length === 0) {
      const err = new Error('rotation log empty');
      err.code = 'KEY_ROTATION_LOG_CORRUPT';
      throw err;
    }
    const lastRot = JSON.parse(rotLines[rotLines.length - 1]);
    const prevKey = kr.keyring.keys[kr.keyring.keys.length - 1];
    const nextEpoch = prevKey.epoch + 1;
    const nextKeyId = 'key_v' + nextEpoch;
    const { public_key_pem, private_key_pem } = generateEd25519KeypairPem();
    const nextFp = sha256Hex(public_key_pem);
    const rotatedAt = new Date().toISOString();

    const body = {
      epoch: nextEpoch,
      prev_key_id: prevKey.key_id,
      new_key_id: nextKeyId,
      new_key_fingerprint: nextFp,
      prev_rotation_hash: lastRot.rotation_hash,
      reason: String(reason),
      rotated_at: rotatedAt,
    };
    const rotation_hash = sha256Hex(canon(body));
    const prev_key_sig_b64 = ed25519SignB64(prevKey.private_key_pem, 'ORIMUSU-SIGNED-KEY-ROTATION-v1\n' + rotation_hash);
    const rotRecord = { ...body, rotation_hash, prev_key_sig_b64 };

    const nextKeyring = {
      ...kr.keyring,
      active_epoch: nextEpoch,
      active_key_id: nextKeyId,
      keys: [
        ...kr.keyring.keys,
        {
          epoch: nextEpoch,
          key_id: nextKeyId,
          public_key_pem,
          private_key_pem,
          key_fingerprint: nextFp,
          created_at: rotatedAt,
        },
      ],
    };

    atomicWrite0600(keyringPath, JSON.stringify(nextKeyring, null, 2) + '\n');
    atomicWrite0600(rotPath, rotRead.raw + JSON.stringify(rotRecord) + '\n');
    return {
      ok: true,
      alg: 'ed25519',
      prev_key_id: prevKey.key_id,
      active_epoch: nextEpoch,
      active_key_id: nextKeyId,
      key_fingerprint: nextFp,
      public_key_pem,
      rotation_hash,
    };
  });
}

/**
 * Verify an Ed25519 public witness keyring + rotation log completely offline (public keys only).
 * Enforces active_epoch === lines.length and active_key_id === 'key_v' + lines.length.
 */
export function verifySignedWitnessKeyringChain(publicKeyringObj, rotationLines) {
  if (!publicKeyringObj || typeof publicKeyringObj !== 'object' || !Array.isArray(publicKeyringObj.keys)) {
    return { ok: false, code: 'KEYRING_CORRUPT', reason: 'malformed public keyring object' };
  }
  if (!Array.isArray(rotationLines) || rotationLines.length === 0) {
    return { ok: false, code: 'KEYRING_CORRUPT', reason: 'rotation log has 0 epochs' };
  }
  if (rotationLines.length !== publicKeyringObj.keys.length) {
    return {
      ok: false,
      code: 'UNLINKED_KEY_ROTATION',
      reason: `rotation log count (${rotationLines.length}) does not match keyring epoch count (${publicKeyringObj.keys.length})`,
    };
  }

  const keysByEpoch = new Map();
  let prevRotHash = ROTATION_GENESIS_HASH;
  let prevKeyObj = null;

  for (let i = 0; i < rotationLines.length; i++) {
    let rec;
    try {
      rec = typeof rotationLines[i] === 'string' ? JSON.parse(rotationLines[i]) : rotationLines[i];
    } catch {
      return { ok: false, code: 'KEY_ROTATION_LOG_CORRUPT', reason: 'malformed JSON at rotation line ' + (i + 1) };
    }
    const keyObj = publicKeyringObj.keys[i];
    const expectedEpoch = i + 1;
    const expectedKeyId = 'key_v' + expectedEpoch;
    if (!keyObj || keyObj.epoch !== expectedEpoch || keyObj.key_id !== expectedKeyId || typeof keyObj.public_key_pem !== 'string') {
      return { ok: false, code: 'KEYRING_CORRUPT', reason: 'invalid public key entry at epoch ' + expectedEpoch };
    }
    const actualFp = sha256Hex(keyObj.public_key_pem);
    if (actualFp !== keyObj.key_fingerprint || actualFp !== rec.new_key_fingerprint) {
      return { ok: false, code: 'UNLINKED_KEY_ROTATION', reason: 'public key fingerprint mismatch at epoch ' + expectedEpoch };
    }
    if (rec.epoch !== expectedEpoch || rec.new_key_id !== expectedKeyId || rec.prev_rotation_hash !== prevRotHash) {
      return { ok: false, code: 'UNLINKED_KEY_ROTATION', reason: 'rotation chain link broken at epoch ' + expectedEpoch };
    }
    const { rotation_hash, prev_key_sig_b64, ...body } = rec;
    if (sha256Hex(canon(body)) !== rotation_hash) {
      return { ok: false, code: 'KEY_ROTATION_LOG_CORRUPT', reason: 'rotation digest tampered at epoch ' + expectedEpoch };
    }
    const verifierPub = expectedEpoch === 1 ? keyObj.public_key_pem : prevKeyObj.public_key_pem;
    if (!ed25519VerifyB64(verifierPub, 'ORIMUSU-SIGNED-KEY-ROTATION-v1\n' + rotation_hash, prev_key_sig_b64)) {
      return { ok: false, code: 'UNLINKED_KEY_ROTATION', reason: `unlinked or forged key rotation at epoch ${expectedEpoch}` };
    }
    keysByEpoch.set(expectedEpoch, keyObj);
    prevRotHash = rotation_hash;
    prevKeyObj = keyObj;
  }

  const expectedActiveEpoch = rotationLines.length;
  const expectedActiveKeyId = 'key_v' + expectedActiveEpoch;
  if (publicKeyringObj.active_epoch !== expectedActiveEpoch || publicKeyringObj.active_key_id !== expectedActiveKeyId) {
    return {
      ok: false,
      code: 'KEYRING_CORRUPT',
      reason: `active key downgrade or mismatch: expected (${expectedActiveEpoch}, ${expectedActiveKeyId}), got (${publicKeyringObj.active_epoch}, ${publicKeyringObj.active_key_id})`,
    };
  }

  return {
    ok: true,
    epochs: rotationLines.length,
    active_epoch: publicKeyringObj.active_epoch,
    active_key_id: publicKeyringObj.active_key_id,
    head_rotation_hash: prevRotHash,
    keysByEpoch,
  };
}

/**
 * Append an Ed25519-signed witness entry using the active epoch private key.
 * Lock ordering (logPath.lock -> keyringPath.lock) prevents torn reads during concurrent rotation.
 */
export function appendSignedWitnessEntry(logPath, keyringPath, payload, { rotationLogPath = null } = {}) {
  const rotPath = rotationLogPath || defaultRotationLogPath(keyringPath);
  return withProcessLock(logPath + '.lock', () => {
    return withProcessLock(keyringPath + '.lock', () => {
      const kr = readKeyringStrict(keyringPath);
      if (!kr.ok || kr.keyring.alg !== 'ed25519') {
        const err = new Error(kr.ok ? 'keyring is not ed25519' : kr.reason);
        err.code = 'KEYRING_CORRUPT';
        throw err;
      }
      const rotRead = readStrictFile(rotPath);
      if (!rotRead.ok) {
        const err = new Error('rotation log unreadable: ' + rotRead.reason);
        err.code = 'KEY_ROTATION_LOG_CORRUPT';
        throw err;
      }
      const rotLines = rotRead.raw.split('\n').filter(Boolean);
      const pubChk = verifySignedWitnessKeyringChain(extractPublicWitnessKeyring(kr.keyring), rotLines);
      if (!pubChk.ok) {
        const err = new Error(pubChk.reason);
        err.code = pubChk.code;
        throw err;
      }
      const activeKey = kr.keyring.keys[kr.keyring.active_epoch - 1];
      const prevRaw = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
      const prevLines = prevRaw ? prevRaw.split('\n').filter(Boolean) : [];
      const seq = prevLines.length + 1;
      const prev_hash = prevLines.length > 0 ? JSON.parse(prevLines[prevLines.length - 1]).entry_hash : ROTATED_LOG_GENESIS_HASH;

      const body = {
        seq,
        epoch: activeKey.epoch,
        key_id: activeKey.key_id,
        prev_hash,
        at: new Date().toISOString(),
        payload,
      };
      const entry_hash = sha256Hex(canon(body));
      const entry_sig_b64 = ed25519SignB64(activeKey.private_key_pem, 'ORIMUSU-SIGNED-WITNESS-v1\n' + entry_hash);
      const full = { ...body, entry_hash, entry_sig_b64 };
      atomicWrite0600(logPath, prevRaw + JSON.stringify(full) + '\n');
      return full;
    });
  });
}

/**
 * Verify an entire Ed25519-signed witness log completely offline using ONLY public keys.
 */
export function verifySignedWitnessChainOffline(entryLines, publicKeyringObj, rotationLines) {
  const kChk = verifySignedWitnessKeyringChain(publicKeyringObj, rotationLines);
  if (!kChk.ok) return kChk;

  let prevHash = ROTATED_LOG_GENESIS_HASH;
  let lastEpoch = 1;
  const epochsSeen = new Set();

  for (let i = 0; i < entryLines.length; i++) {
    let entry;
    try {
      entry = typeof entryLines[i] === 'string' ? JSON.parse(entryLines[i]) : entryLines[i];
    } catch {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'malformed JSON at entry ' + (i + 1) };
    }
    if (entry.seq !== i + 1 || entry.prev_hash !== prevHash) {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'hash chain broken at entry ' + (i + 1) };
    }
    if (!Number.isInteger(entry.epoch) || entry.epoch < lastEpoch || !kChk.keysByEpoch.has(entry.epoch)) {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'invalid or regressed epoch at entry ' + (i + 1) };
    }
    const keyObj = kChk.keysByEpoch.get(entry.epoch);
    if (entry.key_id !== keyObj.key_id) {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'key_id mismatch at entry ' + (i + 1) };
    }
    const { entry_hash, entry_sig_b64, ...body } = entry;
    if (sha256Hex(canon(body)) !== entry_hash) {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'entry digest tampered at entry ' + (i + 1) };
    }
    if (!ed25519VerifyB64(keyObj.public_key_pem, 'ORIMUSU-SIGNED-WITNESS-v1\n' + entry_hash, entry_sig_b64)) {
      return { ok: false, code: 'WITNESS_CHAIN_TAMPERED', reason: 'entry Ed25519 signature invalid at entry ' + (i + 1) };
    }
    epochsSeen.add(entry.epoch);
    lastEpoch = entry.epoch;
    prevHash = entry_hash;
  }

  return {
    ok: true,
    count: entryLines.length,
    head_hash: prevHash,
    keyring_epochs: kChk.epochs,
    epochs_verified: [...epochsSeen].sort((a, b) => a - b),
  };
}
