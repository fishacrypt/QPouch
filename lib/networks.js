// Network registry. Kept separate from account logic on purpose: nothing here knows about keys.
// Built-in networks are code; user-added networks live in chrome.storage.local ("nets").
import { isHexAddress } from './util.js';

export const QMS_TESTNET = Object.freeze({
  chainId: 19480,
  name: 'QMS Testnet',
  symbol: 'QMS',
  decimals: 18,
  rpc: 'https://rpc.testnet.qms.finance',
  explorer: 'https://testnet.qmsscan.io',
  faucet: 'https://faucet.testnet.qms.finance',
  testnet: true,
  builtin: true,
  // Account-abstraction endpoints are NOT preconfigured: QMS has not published any.
  bundlerUrl: null,
  paymasterUrl: null,
  entryPoint: null,
  entryPointVersion: null,
  smartAccountFactory: null,
});
export const DEFAULT_CHAIN_ID = QMS_TESTNET.chainId;
export const BUILTIN_NETWORKS = [QMS_TESTNET];

const MAX_CHAIN_ID = Number.MAX_SAFE_INTEGER - 1; // wallets must be able to represent EIP-155 v values
const isLocalHttp = (u) => u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');

function cleanUrl(value, label, { required = true } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new Error(label + ' is required.');
    return null;
  }
  let u;
  try { u = new URL(String(value).trim()); } catch { throw new Error(label + ' is not a valid URL.'); }
  if (u.protocol !== 'https:' && !isLocalHttp(u)) throw new Error(label + ' must use https (http is allowed only for localhost).');
  if (u.username || u.password) throw new Error(label + ' must not embed credentials.');
  return u.toString().replace(/\/$/, '');
}

export function parseChainId(v) {
  const n = typeof v === 'string' && /^0x[0-9a-fA-F]+$/.test(v) ? parseInt(v, 16)
    : typeof v === 'string' && /^[0-9]+$/.test(v) ? Number(v)
    : typeof v === 'number' ? v : NaN;
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_CHAIN_ID) throw new Error('Invalid chain ID.');
  return n;
}
export const toHexChainId = (n) => '0x' + Number(n).toString(16);

/** Validate and normalise a user-supplied network. Throws a user-readable Error. */
export function validateNetwork(input) {
  if (!input || typeof input !== 'object') throw new Error('Network configuration is missing.');
  const chainId = parseChainId(input.chainId);
  const name = String(input.name ?? '').trim();
  if (name.length < 1 || name.length > 40) throw new Error('Network name must be 1 to 40 characters.');
  const symbol = String(input.symbol ?? '').trim();
  if (!/^[A-Za-z0-9$]{1,11}$/.test(symbol)) throw new Error('Currency symbol must be 1 to 11 letters or digits.');
  const decimals = input.decimals === undefined ? 18 : Number(input.decimals);
  if (decimals !== 18) throw new Error('Only 18-decimal native currencies are supported.');
  const optionalAddr = (v, label) => {
    if (v === undefined || v === null || v === '') return null;
    if (!isHexAddress(v)) throw new Error(label + ' must be a 20-byte hex address.');
    return v;
  };
  return {
    chainId, name, symbol, decimals,
    rpc: cleanUrl(input.rpc, 'RPC URL'),
    explorer: cleanUrl(input.explorer, 'Block explorer URL', { required: false }),
    faucet: cleanUrl(input.faucet, 'Faucet URL', { required: false }),
    testnet: !!input.testnet,
    builtin: false,
    bundlerUrl: cleanUrl(input.bundlerUrl, 'Bundler URL', { required: false }),
    paymasterUrl: cleanUrl(input.paymasterUrl, 'Paymaster URL', { required: false }),
    entryPoint: optionalAddr(input.entryPoint, 'EntryPoint'),
    entryPointVersion: input.entryPoint ? (input.entryPointVersion === undefined || input.entryPointVersion === '' ? '0.7' : (String(input.entryPointVersion) === '0.7' ? '0.7' : (() => { throw new Error('Only EntryPoint v0.7 is supported.'); })())) : null,
    smartAccountFactory: optionalAddr(input.smartAccountFactory, 'Smart-account factory'),
  };
}

const area = () => globalThis.chrome.storage.local;
const customNets = async () => (await area().get('nets')).nets || [];

export async function listNetworks() { return [...BUILTIN_NETWORKS, ...(await customNets())]; }

export async function getNetwork(chainId) {
  const id = parseChainId(chainId);
  return (await listNetworks()).find((n) => n.chainId === id) || null;
}

export async function getActiveNetwork() {
  const { activeChain } = await area().get('activeChain');
  return (await getNetwork(activeChain ?? DEFAULT_CHAIN_ID)) || QMS_TESTNET;
}

/** Add a user network. Built-ins can never be replaced (blocks a look-alike "QMS Testnet" with another RPC). */
export async function addNetwork(input) {
  const n = validateNetwork(input);
  const all = await listNetworks();
  if (all.some((x) => x.chainId === n.chainId)) throw new Error('A network with chain ID ' + n.chainId + ' already exists. Remove it first to change it.');
  await area().set({ nets: [...(await customNets()), n] });
  return n;
}

export async function removeNetwork(chainId) {
  const id = parseChainId(chainId);
  if (BUILTIN_NETWORKS.some((n) => n.chainId === id)) throw new Error('Built-in networks cannot be removed.');
  await area().set({ nets: (await customNets()).filter((n) => n.chainId !== id) });
  const { activeChain } = await area().get('activeChain');
  if (activeChain === id) await area().set({ activeChain: DEFAULT_CHAIN_ID });
}

export async function setActiveNetwork(chainId) {
  const n = await getNetwork(chainId);
  if (!n) throw new Error('Unknown network.');
  await area().set({ activeChain: n.chainId });
  return n;
}

/** Fields a dApp may supply through wallet_addEthereumChain, mapped to our shape. */
export function fromAddChainParams(p) {
  if (!p || typeof p !== 'object') throw new Error('Invalid network parameters.');
  const cur = p.nativeCurrency || {};
  const rpc = Array.isArray(p.rpcUrls) ? p.rpcUrls.find((u) => { try { cleanUrl(u, 'rpc'); return true; } catch { return false; } }) : undefined;
  const ex = Array.isArray(p.blockExplorerUrls) ? p.blockExplorerUrls.find((u) => { try { cleanUrl(u, 'x'); return true; } catch { return false; } }) : undefined;
  return validateNetwork({ chainId: p.chainId, name: p.chainName, symbol: cur.symbol, decimals: cur.decimals, rpc, explorer: ex });
}
