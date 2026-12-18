// Account registry (public metadata only). Secrets never live here: they stay in the encrypted
// vault and in the popup's trusted session. Four account types are modelled explicitly so the UI
// and the signing layer can never confuse them.
import { ethersLib, fromHex, isHexAddress } from './util.js';
import { PQ_ALGS, deriveSeedV1, deriveSeedV2, DERIVATION_VERSION, keygen, pqKeyId } from './pq.js';
import { recoveryInfo, entropy256, normalizeMnemonic } from './recovery.js';

export const ACCOUNT_TYPES = Object.freeze({
  eoa: { badge: 'EVM', label: 'Standard EVM account', quantumSafe: false,
    blurb: 'Classical secp256k1 (ECDSA) key. Works everywhere on EVM networks. Not quantum-resistant at the account level.' },
  pq: { badge: 'PQ', label: 'Post-quantum key', quantumSafe: true,
    blurb: 'NIST post-quantum signing key (ML-DSA / SLH-DSA). It is a key identity, not yet an onchain account: no network here validates it for transactions.' },
  smart: { badge: 'SMART', label: 'Smart account (ERC-4337)', quantumSafe: false,
    blurb: 'Contract account validated by a smart-contract. Awaiting network support: not creatable on QMS Testnet today.' },
  multisig: { badge: 'MULTISIG', label: 'Multisig account', quantumSafe: false,
    blurb: 'Contract account that needs a threshold of owner approvals. Owners sign with their own keys; the contract is chain-bound.' },
});

const area = () => globalThis.chrome.storage.local;
const MNEMONIC_PATH = (i) => "m/44'/60'/0'/0/" + i;

export async function listAccounts() { return (await area().get('accounts')).accounts || []; }
export async function getActiveAccount() {
  const { accounts = [], activeAccount } = await area().get(['accounts', 'activeAccount']);
  return accounts.find((a) => a.id === activeAccount) || accounts[0] || null;
}

/** Called after unlock/creation. Creates the main account once; never rewrites an existing list. */
export async function ensureMainAccount(address, mnemonicBacked) {
  const accounts = await listAccounts();
  if (accounts.some((a) => a.id === 'eoa-0')) {
    if (accounts.find((a) => a.id === 'eoa-0').address !== address) throw new Error('Account registry does not match this wallet.');
    return accounts;
  }
  const fresh = [{ id: 'eoa-0', type: 'eoa', label: 'Account 1', index: 0, address, mnemonicBacked: !!mnemonicBacked }, ...accounts];
  await area().set({ accounts: fresh, activeAccount: 'eoa-0' });
  return fresh;
}

export async function setActiveAccount(id) {
  const accounts = await listAccounts();
  if (!accounts.some((a) => a.id === id)) throw new Error('Unknown account.');
  await area().set({ activeAccount: id });
  await publishDappAccount();
}

/** Sites may only ever see a standard EVM account. Everything else is blocked at the source. */
export async function publishDappAccount() {
  const a = await getActiveAccount();
  await area().set({ addr: a && a.type === 'eoa' ? a.address : '', activeType: a ? a.type : null });
}

function validateRecord(rec) {
  if (!rec || !ACCOUNT_TYPES[rec.type]) throw new Error('Unknown account type.');
  if (typeof rec.label !== 'string' || !rec.label.trim() || rec.label.length > 32) throw new Error('Label must be 1 to 32 characters.');
  if (rec.type === 'eoa' && !isHexAddress(rec.address)) throw new Error('Invalid address.');
  if (rec.type === 'pq') {
    if (!PQ_ALGS[rec.alg]) throw new Error('Unsupported algorithm.');
    const d = rec.derivation ?? 1;
    if (d !== 1 && d !== 2) throw new Error('Unknown key-derivation version.');
    if (d === 2 && (!['main', 'pq'].includes(rec.root) || !Number.isSafeInteger(rec.chainScope) || rec.chainScope < 1)) throw new Error('Incomplete post-quantum key record.');
  }
  if (rec.type === 'multisig') {
    if (!Array.isArray(rec.owners) || rec.owners.length < 1 || rec.owners.length > 20 || !rec.owners.every(isHexAddress)) throw new Error('Invalid owners.');
    if (new Set(rec.owners.map((o) => o.toLowerCase())).size !== rec.owners.length) throw new Error('Duplicate owners.');
    if (!Number.isInteger(rec.threshold) || rec.threshold < 1 || rec.threshold > rec.owners.length) throw new Error('Invalid threshold.');
    if (!Number.isSafeInteger(rec.chainId) || rec.chainId < 1) throw new Error('Invalid chain.');
  }
}

export async function addAccount(rec) {
  validateRecord(rec);
  const accounts = await listAccounts();
  const used = accounts.filter((a) => a.type === rec.type).length;
  const id = rec.id || rec.type + '-' + Date.now().toString(36) + used;
  if (accounts.some((a) => a.id === id)) throw new Error('Account already exists.');
  const full = { ...rec, id, label: rec.label.trim() };
  await area().set({ accounts: [...accounts, full] });
  return full;
}

export async function updateAccount(id, patch) {
  const accounts = await listAccounts();
  const i = accounts.findIndex((a) => a.id === id);
  if (i < 0) throw new Error('Unknown account.');
  const next = { ...accounts[i], ...patch, id, type: accounts[i].type };
  validateRecord(next);
  accounts[i] = next;
  await area().set({ accounts });
  return next;
}

export async function removeAccount(id) {
  if (id === 'eoa-0') throw new Error('The main account cannot be removed. Use "Remove wallet" instead.');
  const accounts = (await listAccounts()).filter((a) => a.id !== id);
  const { activeAccount } = await area().get('activeAccount');
  await area().set({ accounts, activeAccount: activeAccount === id ? 'eoa-0' : activeAccount });
  await publishDappAccount();
}

export const nextIndex = (accounts, type) => accounts.filter((a) => a.type === type).reduce((m, a) => Math.max(m, (a.index ?? -1) + 1), type === 'eoa' ? 1 : 0);

// ---- Secret-dependent derivation (secret = decrypted vault payload {k:'m'|'p', v, pq?:{m}}) ----
export const canDerive = (secret) => secret && secret.k === 'm';
export { recoveryInfo };

export function eoaWallet(secret, index) {
  const E = ethersLib();
  if (secret.k === 'm') return E.Wallet.fromMnemonic(secret.v, MNEMONIC_PATH(index));
  if (index !== 0) throw new Error('A wallet imported from a private key has only one account.');
  return new E.Wallet(secret.v);
}

/** Which 24-word phrase (if any) may back a new post-quantum key. 128-bit phrases are refused outright. */
export function pqRootFor(secret) { return recoveryInfo(secret).pqRoot; }

const entropyFor = (secret, root) => entropy256(root === 'main' ? secret.v : secret.pq && secret.pq.m);

/** Derive (or re-derive) the key pair for a stored PQ account and prove it matches the stored public key. */
export async function pqKeys(secret, account) {
  const E = ethersLib();
  let seed;
  if ((account.derivation ?? 1) === 2) {
    const root = account.root;
    if (recoveryInfo(secret).pqRoot === null || (root === 'main' && recoveryInfo(secret).mainBits !== 256) || (root === 'pq' && !recoveryInfo(secret).hasPqPhrase)) {
      throw new Error('The recovery phrase for this post-quantum key is not available in this wallet.');
    }
    seed = await deriveSeedV2(entropyFor(secret, root), { root, alg: account.alg, purpose: 'sign', chainScope: account.chainScope, index: account.index });
  } else {
    if (!canDerive(secret)) throw new Error('This legacy post-quantum key needs the recovery-phrase wallet it was made from.');
    const rootSeed = fromHex(E.utils.mnemonicToSeed(normalizeMnemonic(secret.v)));
    seed = await deriveSeedV1(rootSeed, account.alg, account.index);
    rootSeed.fill(0);
  }
  const keys = keygen(account.alg, seed);
  seed.fill(0);
  if (E.utils.hexlify(keys.publicKey) !== account.publicKey) { keys.secretKey.fill(0); throw new Error('Derived key does not match the stored account. Refusing to sign.'); }
  return keys;
}

/** Create the public record for a new v2 key. Throws if no 256-bit phrase is available. */
export async function newPqAccountRecord(secret, alg, index, label, chainId) {
  const root = pqRootFor(secret);
  if (!root) throw Object.assign(new Error('Post-quantum keys need a 24-word (256-bit) recovery phrase. This wallet has none yet.'), { code: 'NEEDS_PQ_RECOVERY' });
  const E = ethersLib();
  const seed = await deriveSeedV2(entropyFor(secret, root), { root, alg, purpose: 'sign', chainScope: chainId, index });
  const keys = keygen(alg, seed);
  seed.fill(0); keys.secretKey.fill(0);
  return { type: 'pq', label, alg, index, derivation: DERIVATION_VERSION, root, chainScope: chainId, publicKey: E.utils.hexlify(keys.publicKey), address: pqKeyId(alg, keys.publicKey) };
}

/** Plain-language security note for a PQ account, for the UI. */
export function pqSecurityNote(account, info) {
  if ((account.derivation ?? 1) === 1) {
    return info && info.mainBits === 256
      ? { weak: false, text: 'Older key derivation (v1) from a 256-bit phrase. Works, but create a new key to get network and purpose separation.' }
      : { weak: true, text: 'Legacy key: derived from a 128-bit recovery phrase, weaker than the algorithm. Create a new key under upgraded recovery and stop using this one.' };
  }
  return { weak: false, text: account.root === 'main' ? 'Derived from your 24-word wallet phrase (256-bit entropy). Deterministic: only as strong as that phrase.' : 'Derived from your separate 24-word PQ recovery phrase (256-bit entropy). Deterministic: only as strong as that phrase.' };
}
