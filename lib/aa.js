// ERC-4337 integration layer. Everything here is network-agnostic and does NOT assume QMS supports
// account abstraction: no EntryPoint, bundler, paymaster, factory or post-quantum validator address
// is hardcoded. The user (or the network's operator) must supply them, and probeAA() checks that
// they actually exist before the UI offers anything.
import { ethersLib, isHexAddress, fromHex, toHex } from './util.js';
import { rpc } from './rpc.js';
import * as pq from './pq.js';

/** v0.7 PackedUserOperation hash: keccak(abi.encode(keccak(abi.encode(packed fields)), entryPoint, chainId)). */
export const SUPPORTED_ENTRYPOINT_VERSION = '0.7';
const U128 = (1n << 128n) - 1n;
function checkOp(op) {
  const E = ethersLib();
  if (!op || !isHexAddress(op.sender)) throw new Error('UserOperation sender must be an address.');
  for (const f of ['nonce', 'verificationGasLimit', 'callGasLimit', 'preVerificationGas', 'maxPriorityFeePerGas', 'maxFeePerGas']) {
    const v = E.BigNumber.from(op[f] ?? 0).toBigInt();
    if (v < 0n || (f !== 'nonce' && f !== 'preVerificationGas' && v > U128)) throw new Error('UserOperation field out of range: ' + f);
  }
  for (const f of ['initCode', 'callData', 'paymasterAndData']) if (!E.utils.isHexString(op[f] ?? '0x')) throw new Error('UserOperation ' + f + ' must be hex.');
}

export function userOpHash(op, entryPoint, chainId, version = SUPPORTED_ENTRYPOINT_VERSION) {
  const E = ethersLib();
  if (version !== SUPPORTED_ENTRYPOINT_VERSION) throw new Error('Only EntryPoint v' + SUPPORTED_ENTRYPOINT_VERSION + ' hashing is implemented (got v' + version + ').');
  if (!isHexAddress(entryPoint)) throw new Error('EntryPoint address required.');
  if (!Number.isSafeInteger(chainId) || chainId <= 0) throw new Error('chainId required.');
  checkOp(op);
  const b16 = (n) => E.utils.hexZeroPad(E.BigNumber.from(n).toHexString(), 16);
  const accountGasLimits = E.utils.hexConcat([b16(op.verificationGasLimit), b16(op.callGasLimit)]);
  const gasFees = E.utils.hexConcat([b16(op.maxPriorityFeePerGas), b16(op.maxFeePerGas)]);
  const k = (x) => E.utils.keccak256(x || '0x');
  const inner = E.utils.keccak256(E.utils.defaultAbiCoder.encode(
    ['address', 'uint256', 'bytes32', 'bytes32', 'bytes32', 'uint256', 'bytes32', 'bytes32'],
    [op.sender, op.nonce, k(op.initCode), k(op.callData), accountGasLimits, op.preVerificationGas, gasFees, k(op.paymasterAndData)]));
  return E.utils.keccak256(E.utils.defaultAbiCoder.encode(['bytes32', 'address', 'uint256'], [inner, entryPoint, chainId]));
}

/**
 * Sign a UserOperation with a post-quantum key. The signature commits to the userOp hash (which
 * already includes EntryPoint + chainId) AND, via the PQ envelope, to chainId + the smart account.
 * Result format: 0x || algId || signature. This is QPouch's own envelope: the on-chain validator
 * that checks it does not exist on any known network yet, so it is experimental.
 */
export function signUserOpPQ({ alg, secretKey, op, entryPoint, chainId }) {
  const hash = userOpHash(op, entryPoint, chainId);
  const signature = pq.sign({ alg, secretKey, purpose: 'userop', chainId, accountId: op.sender, payload: fromHex(hash) });
  return { hash, signature };
}

export function verifyUserOpPQ({ alg, publicKey, op, entryPoint, chainId, signature }) {
  const hash = userOpHash(op, entryPoint, chainId);
  return pq.verify({ alg, publicKey, signature, purpose: 'userop', chainId, accountId: op.sender, payload: fromHex(hash) });
}

export function emptyUserOp(sender, nonce, callData) {
  return { sender, nonce, initCode: '0x', callData, verificationGasLimit: 0, callGasLimit: 0, preVerificationGas: 0, maxPriorityFeePerGas: 0, maxFeePerGas: 0, paymasterAndData: '0x', signature: '0x' };
}

/**
 * Capability probe. Returns what is provably present on the configured network. "ready" requires
 * EntryPoint code, a bundler that lists that EntryPoint, and factory code; even then the post-quantum
 * validator is only "unverified" because bytecode alone cannot prove what a factory deploys.
 */
export async function probeAA(net) {
  const reasons = [];
  const out = { entryPoint: 'not configured', bundler: 'not configured', factory: 'not configured', paymaster: 'not configured', status: 'unavailable', reasons };
  const hasCode = async (addr) => { const c = await rpc(net, 'eth_getCode', [addr, 'latest']); return c !== '0x'; };
  try {
    if (net.entryPoint) out.entryPoint = (await hasCode(net.entryPoint)) ? 'deployed' : 'no code at address';
    else reasons.push('No EntryPoint address is configured for this network.');
    if (net.smartAccountFactory) out.factory = (await hasCode(net.smartAccountFactory)) ? 'deployed' : 'no code at address';
    else reasons.push('No smart-account factory is configured.');
    if (net.bundlerUrl) {
      try {
        const eps = await rpc({ rpc: net.bundlerUrl }, 'eth_supportedEntryPoints', []);
        out.bundler = Array.isArray(eps) && net.entryPoint && eps.some((e) => String(e).toLowerCase() === net.entryPoint.toLowerCase()) ? 'reachable, lists EntryPoint' : 'reachable, EntryPoint not listed';
      } catch (e) { out.bundler = 'unreachable (' + String(e.message).slice(0, 60) + ')'; }
    } else reasons.push('No bundler URL is configured.');
    if (net.paymasterUrl) out.paymaster = 'configured (not verified)';
  } catch (e) { reasons.push('Probe failed: ' + String(e.message).slice(0, 80)); }
  const ok = out.entryPoint === 'deployed' && out.factory === 'deployed' && out.bundler === 'reachable, lists EntryPoint';
  out.status = ok ? 'experimental' : 'unavailable';
  if (ok) reasons.push('Infrastructure found. The post-quantum validator behind the factory is unverified: confirm it with its publisher before use.');
  return out;
}

/** What QPouch will and will not claim, in one place so the UI cannot drift into overclaiming. */
export const AA_STATUS_TEXT = {
  unavailable: 'Awaiting network support. QPouch has the UserOperation and post-quantum signing layer ready, but this network has not published an EntryPoint, bundler and validator.',
  experimental: 'Infrastructure detected. Experimental: the validator contract has not been verified by QPouch.',
};
export { toHex };
