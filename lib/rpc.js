// JSON-RPC client that does not trust the endpoint: bounded time and size, strict response shape,
// chain-ID pinning. Shared by the background worker (dApp reads) and the popup (balances, sends).
import { isQuantity, isData } from './util.js';
import { parseChainId } from './networks.js';

const QUANTITY_METHODS = new Set(['eth_chainId', 'eth_blockNumber', 'eth_getBalance', 'eth_gasPrice', 'eth_estimateGas',
  'eth_getTransactionCount', 'eth_maxPriorityFeePerGas', 'eth_blobBaseFee']);
const DATA_METHODS = new Set(['eth_call', 'eth_getCode', 'eth_getStorageAt', 'eth_sendRawTransaction']);
const MAX_BYTES = 4_000_000;
let nextId = 1;

/** Throw if a result cannot be what the method promises. Unknown methods pass through untouched. */
export function validateResult(method, result) {
  if (QUANTITY_METHODS.has(method)) {
    if (!isQuantity(result)) throw new Error('RPC returned a malformed value for ' + method);
  } else if (DATA_METHODS.has(method)) {
    if (!isData(result) && !(method === 'eth_sendRawTransaction' && /^0x[0-9a-fA-F]{64}$/.test(result))) throw new Error('RPC returned malformed data for ' + method);
    if (method === 'eth_sendRawTransaction' && !/^0x[0-9a-fA-F]{64}$/.test(result)) throw new Error('RPC returned a malformed transaction hash');
  } else if (method === 'eth_getTransactionReceipt' || method === 'eth_getTransactionByHash') {
    if (result !== null && (typeof result !== 'object' || !/^0x[0-9a-fA-F]{64}$/.test(result.transactionHash ?? result.hash ?? ''))) {
      throw new Error('RPC returned a malformed transaction record');
    }
  }
  return result;
}

export async function rpc(net, method, params = [], { timeoutMs = 15000 } = {}) {
  const id = nextId++;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(net.rpc, {
      method: 'POST', headers: { 'content-type': 'application/json' }, signal: ctl.signal,
      credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    });
    if (!res.ok) throw new Error('RPC HTTP ' + res.status);
    const text = await res.text();
    if (text.length > MAX_BYTES) throw new Error('RPC response too large');
    let j;
    try { j = JSON.parse(text); } catch { throw new Error('RPC returned invalid JSON'); }
    if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('RPC returned an unexpected response');
    if (j.id !== id) throw new Error('RPC response id mismatch');
    if (j.error) throw Object.assign(new Error(String(j.error.message ?? 'RPC error').slice(0, 300)), { code: Number.isInteger(j.error.code) ? j.error.code : -32603 });
    if (!('result' in j)) throw new Error('RPC response had no result');
    return validateResult(method, j.result);
  } catch (e) {
    if (e && e.name === 'AbortError') throw new Error('RPC request timed out');
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

const chainOk = new Map(); // `${rpc}|${chainId}` -> verifiedAt
/** Confirm the endpoint really serves the configured chain. Required before anything is signed. */
export async function assertChain(net, { maxAgeMs = 60_000 } = {}) {
  const key = net.rpc + '|' + net.chainId;
  if (Date.now() - (chainOk.get(key) || 0) < maxAgeMs) return;
  const got = parseChainId(await rpc(net, 'eth_chainId'));
  if (got !== net.chainId) throw new Error('The RPC for ' + net.name + ' reports chain ' + got + ', expected ' + net.chainId + '. Signing is blocked.');
  chainOk.set(key, Date.now());
}
export const forgetChainChecks = () => chainOk.clear();
