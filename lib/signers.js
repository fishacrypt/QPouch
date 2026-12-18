// Account-type-specific signing. There is exactly one code path per (account type, operation).
// A request is never "downgraded" to ECDSA: an account type that cannot perform an operation
// throws UnsupportedAccountOperation instead.
import { ethersLib, utf8 } from './util.js';
import { eoaWallet, pqKeys, ACCOUNT_TYPES } from './accounts.js';
import * as pq from './pq.js';
import { signUserOpPQ } from './aa.js';

export class UnsupportedAccountOperation extends Error {
  constructor(message) { super(message); this.name = 'UnsupportedAccountOperation'; this.code = 4200; }
}

const NO = {
  pq: 'Post-quantum key accounts cannot send transactions or sign for sites yet: no network validates their signatures at the account layer.',
  smart: 'Smart accounts are not available: this network has not published ERC-4337 support (EntryPoint, bundler, post-quantum validator).',
  multisig: 'Multisig accounts act through approvals. Create a proposal in QPouch instead of signing from a site.',
};

/** What an account may do. The UI and the background both read this; do not duplicate the rules elsewhere. */
export function capabilitiesOf(account) {
  if (!account || !ACCOUNT_TYPES[account.type]) return { dapp: false, sendTransaction: false, signMessage: false, reason: 'No account.' };
  switch (account.type) {
    case 'eoa': return { dapp: true, sendTransaction: true, signMessage: true, typedData: true, reason: null };
    case 'pq': return { dapp: false, sendTransaction: false, signMessage: true, typedData: false, reason: NO.pq };
    case 'smart': return { dapp: false, sendTransaction: false, signMessage: false, typedData: false, reason: NO.smart };
    case 'multisig': return { dapp: false, sendTransaction: false, signMessage: false, typedData: false, reason: NO.multisig };
    default: return { dapp: false, sendTransaction: false, signMessage: false, reason: 'Unsupported account type.' };
  }
}

export function assertDappAccount(account) {
  const c = capabilitiesOf(account);
  if (!c.dapp) throw new UnsupportedAccountOperation(c.reason || 'This account cannot be used by sites.');
}

/** Resolve signing material for exactly this account. Returns {wallet} or {pq}. */
export async function resolveKeys(secret, account) {
  if (account.type === 'eoa') {
    const wallet = eoaWallet(secret, account.index ?? 0);
    if (wallet.address.toLowerCase() !== account.address.toLowerCase()) throw new Error('Unlocked key does not match this account.');
    return { wallet };
  }
  if (account.type === 'pq') return { pq: { alg: account.alg, ...(await pqKeys(secret, account)) } };
  throw new UnsupportedAccountOperation(capabilitiesOf(account).reason);
}

/** personal_sign / in-wallet message signing. Result carries the scheme so the UI can state it honestly. */
export async function signMessage(account, keys, message, chainId) {
  const c = capabilitiesOf(account);
  if (!c.signMessage) throw new UnsupportedAccountOperation(c.reason);
  if (account.type === 'eoa') {
    const E = ethersLib();
    const m = E.utils.isHexString(message) ? E.utils.arrayify(message) : message;
    return { scheme: 'ECDSA secp256k1 (EIP-191)', signature: await keys.wallet.signMessage(m) };
  }
  if (account.type === 'pq') {
    if (account.chainScope && account.chainScope !== chainId) throw new UnsupportedAccountOperation('This post-quantum key is scoped to chain ' + account.chainScope + ' and will not sign for chain ' + chainId + '.');
    const E = ethersLib();
    const payload = E.utils.isHexString(message) ? E.utils.arrayify(message) : utf8(message);
    const signature = pq.sign({ alg: account.alg, secretKey: keys.pq.secretKey, purpose: 'personal_sign', chainId, accountId: account.address, payload });
    return { scheme: account.alg + ' (' + pq.PQ_ALGS[account.alg].standard + ')', signature };
  }
  throw new UnsupportedAccountOperation(c.reason);
}

export async function signTypedData(account, keys, td) {
  const c = capabilitiesOf(account);
  if (!c.typedData) throw new UnsupportedAccountOperation(c.reason || 'Typed-data signing is not available for this account type.');
  const types = { ...td.types };
  delete types.EIP712Domain;
  return keys.wallet._signTypedData(td.domain || {}, types, td.message);
}

export async function sendTransaction(account, keys, provider, tx) {
  const c = capabilitiesOf(account);
  if (!c.sendTransaction) throw new UnsupportedAccountOperation(c.reason);
  return keys.wallet.connect(provider).sendTransaction(tx);
}

/**
 * Sign an ERC-4337 UserOperation. Only a smart account whose scheme is post-quantum may do this, only on a network
 * whose probe found the infrastructure, and only for its own sender and chain. There is no ECDSA path here at all:
 * standard and post-quantum KEY accounts are refused rather than "falling back".
 */
export function signUserOp(account, pqKey, op, { entryPoint, chainId, aaStatus }) {
  if (!account || account.type !== 'smart') throw new UnsupportedAccountOperation('Only smart accounts sign UserOperations. ' + (account && account.type === 'pq' ? NO.pq : 'Standard accounts send ordinary transactions.'));
  if (account.scheme !== 'pq') throw new UnsupportedAccountOperation('This smart account is not a post-quantum account; QPouch will not sign it with ECDSA.');
  if (aaStatus !== 'experimental') throw new UnsupportedAccountOperation(NO.smart);
  if (!account.address || !op || String(op.sender).toLowerCase() !== account.address.toLowerCase()) throw new UnsupportedAccountOperation('UserOperation sender does not match this smart account.');
  if (account.chainId !== chainId) throw new UnsupportedAccountOperation('This smart account lives on chain ' + account.chainId + '.');
  if (!pqKey || !pqKey.secretKey || pqKey.alg !== account.alg) throw new UnsupportedAccountOperation('A matching post-quantum key is required.');
  return signUserOpPQ({ alg: account.alg, secretKey: pqKey.secretKey, op, entryPoint, chainId });
}
