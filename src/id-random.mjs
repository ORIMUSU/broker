// Random identifiers that do not look like payment card numbers to a Luhn check (L-S3R4-01).
import { randomBytes } from 'node:crypto';

function luhn(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0, dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/** true when the value contains a run of 13 to 19 digits, optionally joined by single hyphens, that passes the Luhn checksum */
export function idLooksLikeCard(value) {
  const s = String(value);
  for (const m of s.matchAll(/[0-9]+/g)) {
    const run = m[0];
    if (run.length <= 19) { if (luhn(run)) return true; }
    else {
      for (let len = 13; len <= 19; len++) for (let i = 0; i + len <= run.length; i++) if (luhn(run.slice(i, i + len))) return true;
    }
  }
  for (const m of s.matchAll(/[0-9]+(?:-[0-9]+)+/g)) {
    const digits = m[0].replace(/-/g, '');
    if (luhn(digits)) return true;
  }
  return false;
}

/** regenerate until the identifier is not card-like; the whole value, prefix included, is checked */
export function avoidCardLike(generate) {
  let last;
  for (let i = 0; i < 64; i++) {
    last = generate();
    if (!idLooksLikeCard(last)) return last;
  }
  // very unlikely with random input: fail rather than emit a card-like identifier
  throw Object.assign(new Error('could not generate an identifier that does not look like a card number'), { code: 'ID_GENERATION_FAILED' });
}

export function randomIdHex(bytes) {
  return avoidCardLike(() => randomBytes(bytes).toString('hex'));
}

/** a random hex identifier with a fixed or generated prefix; prefixCheck sees the complete identifier */
export function randomPrefixedId(prefix, bytes) {
  return avoidCardLike(() => prefix + randomBytes(bytes).toString('hex'));
}
/** A session ID is <env>-<time>-<random>. The time comes from the clock and stays as it is; only the random suffix and
 * digit sequences that join the time to that suffix are regenerated when they pass the Luhn checksum. */
export function generateSessionId(env, now, rand) {
  const time = now();
  const t = String(time);
  for (let i = 0; i < 64; i++) {
    const random = rand();
    const id = `${env}-${time}-${random}`;
    if (idLooksLikeCard(random)) continue;
    let joined = false;
    const m = /^[0-9]+(?:-[0-9]+)+/.exec(`${t}-${random}`);
    if (m && /^[0-9]+$/.test(t)) {
      const groups = m[0].split('-');
      let digits = groups[0];
      for (let j = 1; j < groups.length && digits.length <= 19; j++) {
        digits += groups[j];
        if (luhn(digits)) { joined = true; break; }
      }
    }
    if (!joined) return id;
  }
  throw Object.assign(new Error('could not generate an identifier that does not look like a card number'), { code: 'ID_GENERATION_FAILED' });
}
