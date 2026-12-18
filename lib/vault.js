// Password-based vault encryption.
//   v2 (current): Argon2id (RFC 9106, 64 MiB, 3 passes, 1 lane) -> AES-256-GCM, with the KDF parameters and the
//                 wallet address bound as GCM additional data, so edited parameters or a swapped vault fail to decrypt.
//   v1 (legacy) : PBKDF2-HMAC-SHA256 600,000 rounds -> AES-256-GCM (read-only; upgraded on the next successful unlock).
// Every seal draws a fresh random 16-byte salt AND a fresh random 12-byte IV, so a (key, IV) pair is never reused.
// WebCrypto verifies the GCM tag: any modification makes decryption throw and no plaintext is returned.
import { argon2idAsync } from '../vendor/noble-kdf.js';
import { utf8, randomBytes } from './util.js';

export const VAULT_PARAMS = Object.freeze({ kdf: 'argon2id', m: 65536, t: 3, p: 1 });
const LIMITS = { mMin: 19456, mMax: 262144, tMin: 2, tMax: 10, pMax: 4, iterMin: 600000, iterMax: 5_000_000 };
const dec = new TextDecoder();
const FAIL = 'Could not decrypt the vault.';

const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s, len) => { const u = Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); if (len && u.length !== len) throw new Error(FAIL); return u; };

async function aesKey(raw, usage) {
  const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, usage);
  raw.fill(0);
  return k;
}
async function keyV2(pw, salt, { m, t, p }) {
  return aesKey(await argon2idAsync(utf8(String(pw).normalize('NFKC')), salt, { m, t, p, dkLen: 32, maxmem: m * 1024 * 2 }), ['encrypt', 'decrypt']);
}
async function keyV1(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', utf8(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
const aadOf = (b, ctxId) => utf8(['QPouch-vault', b.v, b.kdf, b.m, b.t, b.p, String(ctxId).toLowerCase()].join('|'));

/** Encrypt a JSON-serialisable secret. ctxId (the wallet address) is authenticated, not secret. */
export async function seal(pw, obj, ctxId) {
  const box = { v: 2, ...VAULT_PARAMS, s: '', iv: '', ct: '' };
  const salt = randomBytes(16), iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadOf(box, ctxId) }, await keyV2(pw, salt, box), utf8(JSON.stringify(obj)));
  return { ...box, s: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}

/** Decrypt a v1 or v2 box. Throws the same generic error for every failure (wrong password, tamper, bad parameters). */
export async function unseal(pw, box, ctxId) {
  try {
    if (!box || typeof box !== 'object') throw new Error(FAIL);
    const salt = unb64(box.s, 16), iv = unb64(box.iv, 12), ct = unb64(box.ct);
    if (ct.length < 17) throw new Error(FAIL);
    let key, aad;
    if (box.v === 2) {
      const ok = box.kdf === 'argon2id' && Number.isInteger(box.m) && Number.isInteger(box.t) && Number.isInteger(box.p)
        && box.m >= LIMITS.mMin && box.m <= LIMITS.mMax && box.t >= LIMITS.tMin && box.t <= LIMITS.tMax && box.p >= 1 && box.p <= LIMITS.pMax;
      if (!ok) throw new Error(FAIL);
      key = await keyV2(pw, salt, box); aad = aadOf(box, ctxId);
    } else if (box.v === 1) {
      if (!Number.isInteger(box.i) || box.i < LIMITS.iterMin || box.i > LIMITS.iterMax) throw new Error(FAIL);
      key = await keyV1(pw, salt, box.i);
    } else throw new Error(FAIL);
    const pt = await crypto.subtle.decrypt(aad ? { name: 'AES-GCM', iv, additionalData: aad } : { name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(dec.decode(pt));
  } catch { throw new Error(FAIL); }
}

export const needsMigration = (box) => !box || box.v !== 2 || box.m < VAULT_PARAMS.m || box.t < VAULT_PARAMS.t;

/**
 * Re-encrypt under the current parameters. The new box is decrypted again and compared before it is returned,
 * so a caller can only replace the stored vault with one that is proven to open with the same password.
 */
export async function migrate(pw, box, ctxId) {
  const secret = await unseal(pw, box, ctxId);
  const nb = await seal(pw, secret, ctxId);
  if (JSON.stringify(await unseal(pw, nb, ctxId)) !== JSON.stringify(secret)) throw new Error('Vault migration self-check failed');
  return { box: nb, secret };
}
