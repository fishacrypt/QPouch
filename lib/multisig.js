// Threshold multisig: proposal creation, approval collection/verification, and execution encoding
// for the QPouchMultisig contract (contracts/QPouchMultisig.sol). Approvals are EIP-712 signatures
// bound to chainId + contract address + nonce, so they cannot be replayed elsewhere.
import { ethersLib, isHexAddress, isData } from './util.js';
import { MULTISIG_ABI, MULTISIG_BYTECODE } from './multisig-artifact.js';

export const MULTISIG_TYPES = {
  Execute: [
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'data', type: 'bytes' },
    { name: 'nonce', type: 'uint256' },
  ],
};
export const MAX_OWNERS = 20;

export const domainOf = (ms) => ({ name: 'QPouchMultisig', version: '1', chainId: ms.chainId, verifyingContract: ms.contract });

/** Same invariants the contract enforces, checked up front so users see errors before paying gas. */
export function validateConfig(owners, threshold) {
  const E = ethersLib();
  if (!Array.isArray(owners) || owners.length < 1 || owners.length > MAX_OWNERS) throw new Error('A multisig needs 1 to ' + MAX_OWNERS + ' owners.');
  const norm = owners.map((o) => { try { return E.utils.getAddress(o); } catch { throw new Error('Invalid owner address: ' + o); } });
  if (norm.some((o) => o === E.constants.AddressZero)) throw new Error('The zero address cannot be an owner.');
  if (new Set(norm.map((o) => o.toLowerCase())).size !== norm.length) throw new Error('Owners must be unique.');
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > norm.length) throw new Error('Threshold must be between 1 and the number of owners.');
  return { owners: norm, threshold };
}

export function deployTx(owners, threshold) {
  const E = ethersLib();
  const c = validateConfig(owners, threshold);
  const args = new E.utils.Interface(MULTISIG_ABI).encodeDeploy([c.owners, c.threshold]);
  return { data: MULTISIG_BYTECODE + args.slice(2) };
}

export const predictAddress = (from, nonce) => ethersLib().utils.getContractAddress({ from, nonce });

export const digestOf = (ms, p) => ethersLib().utils._TypedDataEncoder.hash(domainOf(ms), MULTISIG_TYPES, { to: p.to, value: p.value, data: p.data, nonce: p.nonce });

function assertDeployed(ms) { if (!ms.contract || !isHexAddress(ms.contract)) throw new Error('This multisig has not been deployed yet.'); }

export function newProposal(ms, { to, value = '0', data = '0x', nonce, note = '' }) {
  const E = ethersLib();
  assertDeployed(ms);
  if (!isHexAddress(to)) throw new Error('Invalid recipient.');
  if (!isData(data)) throw new Error('Invalid calldata.');
  if (!Number.isSafeInteger(nonce) || nonce < 0) throw new Error('Invalid nonce.');
  const p = { v: 1, to: E.utils.getAddress(to), value: E.BigNumber.from(value).toString(), data, nonce, note: String(note).slice(0, 140), chainId: ms.chainId, contract: ms.contract, approvals: [], createdAt: Date.now() };
  p.id = digestOf(ms, p);
  return p;
}

const sameAddr = (a, b) => a.toLowerCase() === b.toLowerCase();

/** Verify and add one approval. Returns a new proposal; throws on anything unauthorized or duplicate. */
export function addApproval(ms, p, owner, signature) {
  const E = ethersLib();
  assertBound(ms, p);
  if (!ms.owners.some((o) => sameAddr(o, owner))) throw new Error('That address is not an owner of this multisig.');
  let signer;
  try { signer = E.utils.verifyTypedData(domainOf(ms), MULTISIG_TYPES, { to: p.to, value: p.value, data: p.data, nonce: p.nonce }, signature); } catch { throw new Error('Signature is malformed.'); }
  if (!sameAddr(signer, owner)) throw new Error('Signature was not made by ' + owner + '.');
  if (p.approvals.some((a) => sameAddr(a.owner, owner))) throw new Error('This owner has already approved.');
  return { ...p, approvals: [...p.approvals, { owner: E.utils.getAddress(owner), signature }] };
}

export async function signApproval(ms, p, wallet) {
  assertBound(ms, p);
  if (!ms.owners.some((o) => sameAddr(o, wallet.address))) throw new Error('This account is not an owner of the multisig.');
  const sig = await wallet._signTypedData(domainOf(ms), MULTISIG_TYPES, { to: p.to, value: p.value, data: p.data, nonce: p.nonce });
  return addApproval(ms, p, wallet.address, sig);
}

function assertBound(ms, p) {
  assertDeployed(ms);
  if (p.chainId !== ms.chainId || !sameAddr(p.contract, ms.contract)) throw new Error('Proposal belongs to a different chain or contract.');
  if (digestOf(ms, p) !== p.id) throw new Error('Proposal contents do not match its identifier.');
}

/** Progress against the owner set and threshold. Re-verifies every stored approval, never trusts the cache. */
export function approvalStatus(ms, p) {
  const E = ethersLib();
  const valid = [];
  for (const a of p.approvals) {
    try {
      const s = E.utils.verifyTypedData(domainOf(ms), MULTISIG_TYPES, { to: p.to, value: p.value, data: p.data, nonce: p.nonce }, a.signature);
      if (sameAddr(s, a.owner) && ms.owners.some((o) => sameAddr(o, s)) && !valid.some((v) => sameAddr(v.owner, s))) valid.push(a);
    } catch { /* an unverifiable approval simply does not count */ }
  }
  return { approvals: valid, count: valid.length, threshold: ms.threshold, ready: valid.length >= ms.threshold, missing: ms.owners.filter((o) => !valid.some((v) => sameAddr(v.owner, o))) };
}

/** Encode execute(). Refuses below threshold; sorts approvals by numeric owner address as the contract requires. */
export function buildExecute(ms, p) {
  const E = ethersLib();
  assertBound(ms, p);
  const st = approvalStatus(ms, p);
  if (!st.ready) throw new Error('Not enough valid approvals: ' + st.count + ' of ' + ms.threshold + '.');
  const sorted = [...st.approvals].sort((a, b) => (E.BigNumber.from(a.owner).lt(b.owner) ? -1 : 1));
  const data = new E.utils.Interface(MULTISIG_ABI).encodeFunctionData('execute', [p.to, p.value, p.data, sorted.map((a) => [a.owner, a.signature])]);
  return { to: ms.contract, data, value: '0x0' };
}

/** Read the contract's real owner set, threshold and nonce, and check it is the contract we think it is. */
export async function readOnchain(provider, ms) {
  const E = ethersLib();
  assertDeployed(ms);
  const code = await provider.getCode(ms.contract);
  if (!code || code === '0x') throw new Error('No contract found at the multisig address on this network.');
  const c = new E.Contract(ms.contract, MULTISIG_ABI, provider);
  const [owners, threshold, nonce, sep] = await Promise.all([c.owners(), c.threshold(), c.nonce(), c.domainSeparator()]);
  if (sep !== E.utils._TypedDataEncoder.hashDomain(domainOf(ms))) throw new Error('The contract at this address does not use the expected chain-bound signing domain.');
  return { owners: owners.map((o) => E.utils.getAddress(o)), threshold: threshold.toNumber(), nonce: nonce.toNumber() };
}

export function exportProposal(p) { return JSON.stringify({ qpouch: 'multisig-proposal', ...p }); }

/** Import untrusted JSON: structure is validated, identifier recomputed, every signature re-verified. */
export function importProposal(ms, text) {
  let j;
  try { j = JSON.parse(text); } catch { throw new Error('That is not valid proposal data.'); }
  if (!j || j.qpouch !== 'multisig-proposal' || j.v !== 1) throw new Error('Unrecognised proposal format.');
  const base = newProposal(ms, { to: j.to, value: j.value, data: j.data, nonce: j.nonce, note: j.note });
  if (j.chainId !== ms.chainId || !sameAddr(String(j.contract), ms.contract)) throw new Error('Proposal is for a different chain or contract.');
  let p = base;
  for (const a of Array.isArray(j.approvals) ? j.approvals.slice(0, MAX_OWNERS) : []) {
    try { p = addApproval(ms, p, a.owner, a.signature); } catch { /* skip invalid approvals silently: they never count */ }
  }
  return p;
}

export const multisigInterface = () => new (ethersLib().utils.Interface)(MULTISIG_ABI);
