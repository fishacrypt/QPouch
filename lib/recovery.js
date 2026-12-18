// Recovery material: BIP-39 (English wordlist) mnemonics via ethers, nothing custom.
//   Legacy wallets : 12 words = 128-bit entropy (what ethers v5 Wallet.createRandom() produced).
//   Upgraded wallets: 24 words = 256-bit entropy, generated here from crypto.getRandomValues(32 bytes).
// Account addresses still follow BIP-44 (m/44'/60'/0'/0/i), so every BIP-39 wallet can restore them.
import { ethersLib, randomBytes } from './util.js';

export const PQ_MIN_ENTROPY_BITS = 256;

export const normalizeMnemonic = (s) => String(s).trim().toLowerCase().replace(/\s+/g, ' ');

export function isValidMnemonic(s) {
  try { return ethersLib().utils.isValidMnemonic(normalizeMnemonic(s)); } catch { return false; }
}

/** Entropy bits carried by a valid BIP-39 phrase (12 words = 128, 24 words = 256). 0 if invalid. */
export function entropyBits(mnemonic) {
  if (!isValidMnemonic(mnemonic)) return 0;
  return (ethersLib().utils.mnemonicToEntropy(normalizeMnemonic(mnemonic)).length - 2) * 4;
}

/** Fresh 256-bit BIP-39 phrase. ethers v5 createRandom() only draws 128 bits, so it is not used. */
export function generateMnemonic256() {
  const E = ethersLib();
  const entropy = randomBytes(32);
  const phrase = E.utils.entropyToMnemonic(entropy);
  entropy.fill(0);
  if (phrase.split(' ').length !== 24 || entropyBits(phrase) !== 256) throw new Error('Mnemonic generation self-check failed');
  return phrase;
}

/** 32 raw entropy bytes of a 24-word phrase (the HKDF input for post-quantum keys). Throws below 256 bits. */
export function entropy256(mnemonic) {
  const E = ethersLib();
  if (entropyBits(mnemonic) !== 256) throw new Error('A 24-word (256-bit) recovery phrase is required.');
  return E.utils.arrayify(E.utils.mnemonicToEntropy(normalizeMnemonic(mnemonic)));
}

/**
 * Honest description of what a decrypted vault payload can support. Never reveals secrets.
 *  mainLevel : 'upgraded-256' | 'legacy-128' | 'legacy-other' | 'legacy-key'
 *  pqRoot    : 'main' | 'pq' | null  (which phrase may back post-quantum keys)
 */
export function recoveryInfo(secret) {
  if (!secret) return { mainLevel: 'unknown', mainBits: 0, pqRoot: null, hasPqPhrase: false };
  const hasPq = !!(secret.pq && entropyBits(secret.pq.m) === 256);
  if (secret.k === 'm') {
    const bits = entropyBits(secret.v);
    const mainLevel = bits === 256 ? 'upgraded-256' : bits === 128 ? 'legacy-128' : 'legacy-other';
    return { mainLevel, mainBits: bits, pqRoot: bits === 256 ? 'main' : hasPq ? 'pq' : null, hasPqPhrase: hasPq };
  }
  return { mainLevel: 'legacy-key', mainBits: 0, pqRoot: hasPq ? 'pq' : null, hasPqPhrase: hasPq };
}

export const RECOVERY_TEXT = {
  'upgraded-256': 'Upgraded recovery: 24-word phrase (256-bit entropy).',
  'legacy-128': 'Legacy recovery: 12-word phrase (128-bit entropy). Fine for standard accounts; too weak to back post-quantum keys.',
  'legacy-other': 'Legacy recovery: BIP-39 phrase below 256-bit entropy.',
  'legacy-key': 'Imported private key: no recovery phrase.',
};
