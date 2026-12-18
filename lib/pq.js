// Post-quantum signature layer. Wraps the @noble/post-quantum implementations (NOT independently audited upstream; see docs/SECURITY-1.1.md)
// (vendored in vendor/noble-pq.js). No primitive is implemented here: this file only does
// key derivation, domain separation, envelope encoding and algorithm selection.
import * as V from '../vendor/noble-pq.js';
import { utf8, toHex, fromHex, concat, encodeFields, randomBytes, ethersLib } from './util.js';

export const PQ_ALGS = {
  'ML-DSA-44': { id: 1, impl: V.ml_dsa44, standard: 'FIPS 204', note: 'NIST security category 2' },
  'ML-DSA-65': { id: 2, impl: V.ml_dsa65, standard: 'FIPS 204', note: 'NIST security category 3' },
  'ML-DSA-87': { id: 3, impl: V.ml_dsa87, standard: 'FIPS 204', note: 'NIST security category 5' },
  'SLH-DSA-SHAKE-128s': { id: 16, impl: V.slh_dsa_shake_128s, standard: 'FIPS 205', note: 'hash-based, small signatures' },
  'SLH-DSA-SHAKE-128f': { id: 17, impl: V.slh_dsa_shake_128f, standard: 'FIPS 205', note: 'hash-based, fast signing' },
};
// ML-DSA first, per the project requirement. SLH-DSA stays selectable as an alternative.
export const DEFAULT_PQ_ALG = 'ML-DSA-65';

// Message-format versions. Bump when the signed encoding changes.
export const PQ_DOMAIN = 'QPouch-PQ-SIG-v1';
export const PQ_PURPOSES = ['personal_sign', 'typed_data', 'userop', 'multisig_approval', 'self_test'];

const algOf = (name) => {
  const a = PQ_ALGS[name];
  if (!a) throw new Error('Unsupported post-quantum algorithm: ' + name);
  return a;
};
const algById = (id) => Object.entries(PQ_ALGS).find(([, a]) => a.id === id);

export const seedLength = (alg) => {
  const s = algOf(alg).impl.lengths.seed;
  if (!s) throw new Error('Algorithm has no seed length');
  return s;
};

/** HKDF-SHA256 (RFC 5869) via the platform WebCrypto implementation. */
export async function hkdfSha256(ikm, salt, info, length) {
  if (!(ikm instanceof Uint8Array) || ikm.length === 0) throw new Error('HKDF input keying material required (callers enforce its length)');
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}

/** Key purposes. A key derived for one purpose can never be re-derived for another (the purpose is in the HKDF info). */
export const KEY_PURPOSES = ['sign'];            // 'kem' (ML-KEM, FIPS 203) is deliberately absent: no use case yet.
export const DERIVATION_VERSION = 2;

/**
 * v2 derivation (current). IKM is the 32 bytes of entropy of a 24-word BIP-39 phrase, so the seed carries at most
 * 256 bits and is NOT derived from the BIP-32 tree used for ECDSA keys. Context is length-prefixed, never concatenated:
 *   info = fields("QPouch/pq-key/v2", root, "pq", algorithm, purpose, chainScope, index)
 * so changing the algorithm, root phrase, network, purpose or index yields an unrelated key. Output length is the
 * algorithm's own seed length (ML-DSA: 32 bytes xi per FIPS 204 KeyGen; SLH-DSA: 3n bytes per FIPS 205).
 * This is deterministic: its strength is exactly the entropy and secrecy of the phrase, not that of a fresh random key.
 */
export async function deriveSeedV2(entropy, { root, alg, purpose = 'sign', chainScope, index }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 32) throw new Error('A 256-bit entropy input is required');
  if (!['main', 'pq'].includes(root)) throw new Error('Unknown recovery root');
  if (!KEY_PURPOSES.includes(purpose)) throw new Error('Unsupported key purpose: ' + purpose);
  if (!Number.isSafeInteger(chainScope) || chainScope <= 0) throw new Error('chainScope required');
  if (!Number.isInteger(index) || index < 0 || index > 0x7fffffff) throw new Error('Bad account index');
  const info = encodeFields(['QPouch/pq-key/v2', root, 'pq', alg, purpose, String(chainScope), String(index)]);
  return hkdfSha256(entropy, utf8('QPouch/hkdf-salt/v2'), info, seedLength(alg));
}

/**
 * v1 derivation (QPouch 1.0). Kept ONLY so existing accounts still open. IKM was the BIP-39 seed of the main phrase,
 * which for 12-word wallets holds just 128 bits of entropy, and the context lacked network and purpose.
 */
export async function deriveSeedV1(rootSeed, alg, index) {
  if (!(rootSeed instanceof Uint8Array) || rootSeed.length < 32) throw new Error('Root seed too short');
  if (!Number.isInteger(index) || index < 0 || index > 0x7fffffff) throw new Error('Bad account index');
  const n = seedLength(alg);
  const key = await crypto.subtle.importKey('raw', rootSeed, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: utf8('QPouch/pq/v1'), info: utf8(alg + '/' + index) }, key, n * 8));
}

export function newRandomSeed(alg) { return randomBytes(seedLength(alg)); }

export function keygen(alg, seed) {
  const a = algOf(alg);
  const { publicKey, secretKey } = a.impl.keygen(seed);
  return { alg, publicKey, secretKey };
}

/**
 * Account identifier for a PQ key: last 20 bytes of keccak256(domain || algId || publicKey).
 * IMPORTANT: this is a key fingerprint rendered like an address. It is NOT an onchain account
 * and holds no funds: there is no contract that validates this key on any network yet.
 */
export function pqKeyId(alg, publicKey) {
  const E = ethersLib();
  const h = E.utils.keccak256(concat(utf8('QPouch/pq-id/v1'), Uint8Array.of(algOf(alg).id), publicKey));
  return E.utils.getAddress('0x' + h.slice(-40));
}

/** Everything a PQ signature commits to. Context binds purpose; the message binds chain + account. */
export function signedMessage({ purpose, chainId, accountId, payload }) {
  if (!PQ_PURPOSES.includes(purpose)) throw new Error('Unknown signing purpose: ' + purpose);
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('chainId required');
  if (!/^0x[0-9a-fA-F]{40}$/.test(accountId)) throw new Error('accountId required');
  const body = typeof payload === 'string' ? utf8(payload) : payload;
  if (!(body instanceof Uint8Array)) throw new Error('payload must be bytes or string');
  return encodeFields([PQ_DOMAIN, purpose, String(chainId), accountId.toLowerCase(), body]);
}
const ctxOf = (purpose) => utf8('QPouch/v1/' + purpose); // FIPS 204/205 context string (<= 255 bytes)

/** Output: 0x || algId(1 byte) || signature. The algorithm tag is covered by verification. */
export function sign({ alg, secretKey, purpose, chainId, accountId, payload }) {
  const a = algOf(alg);
  const msg = signedMessage({ purpose, chainId, accountId, payload });
  const sig = a.impl.sign(msg, secretKey, { context: ctxOf(purpose) });
  return toHex(concat(Uint8Array.of(a.id), sig));
}

export function verify({ alg, publicKey, signature, purpose, chainId, accountId, payload }) {
  try {
    const a = algOf(alg);
    const raw = fromHex(signature);
    if (raw.length < 2 || raw[0] !== a.id) return false; // wrong/foreign algorithm tag
    const msg = signedMessage({ purpose, chainId, accountId, payload });
    return a.impl.verify(raw.slice(1), msg, publicKey, { context: ctxOf(purpose) }) === true;
  } catch {
    return false; // malformed input is simply "invalid"
  }
}

export function describeAlg(alg) {
  const a = algOf(alg);
  return a.standard + ' · ' + alg + ' (' + a.note + ')';
}
export const algNameFromTag = (sigHex) => { const e = algById(fromHex(sigHex)[0]); return e ? e[0] : null; };
