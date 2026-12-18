// QPouch service worker (ES module). Routes dApp JSON-RPC, owns the approval queue and network
// switching. It never holds or sees key material: signing happens only in the popup/approval window.
import { getActiveNetwork, getNetwork, addNetwork, setActiveNetwork, toHexChainId, parseChainId, fromAddChainParams, validateNetwork } from './lib/networks.js';
import { rpc, assertChain } from './lib/rpc.js';
import { capabilitiesOf } from './lib/signers.js';

try { chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }); } catch { /* older Chrome */ }

const pending = new Map();
const APPROVAL_TTL_MS = 5 * 60 * 1000;
const READ = new Set(['eth_blockNumber', 'eth_getBalance', 'eth_call', 'eth_estimateGas', 'eth_gasPrice', 'eth_getTransactionCount', 'eth_getTransactionReceipt', 'eth_getTransactionByHash', 'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getCode', 'eth_getLogs', 'eth_feeHistory', 'eth_maxPriorityFeePerGas', 'eth_getStorageAt', 'eth_sendRawTransaction', 'web3_clientVersion']);
const SIGNING = new Set(['personal_sign', 'eth_signTypedData_v4', 'eth_sendTransaction']);
const err = (code, message) => Object.assign(new Error(message), { code });
const ext = (s) => !!s.url && s.url.startsWith(chrome.runtime.getURL(''));
const sameAddr = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
const okOrigin = (o) => /^https:\/\//.test(o || '') || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o || '');

function approval(origin, method, params, extra = {}) {
  for (const p of pending.values()) if (p.origin === origin) return Promise.reject(err(-32002, 'A request from this site is already pending.'));
  if (pending.size >= 3) return Promise.reject(err(-32002, 'Too many pending requests.'));
  return new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    const rec = { origin, method, params, resolve, reject, t: Date.now(), ...extra };
    pending.set(id, rec);
    chrome.windows.create({ url: chrome.runtime.getURL('popup.html?approve=' + id), type: 'popup', width: 400, height: 720 })
      .then((w) => { const p = pending.get(id); if (p) p.win = w.id; })
      .catch(() => { pending.delete(id); reject(err(-32603, 'Could not open approval window')); });
  });
}

async function state() {
  const { addr = '', sites = [], activeType = 'eoa' } = await chrome.storage.local.get(['addr', 'sites', 'activeType']);
  return { addr, sites, activeType };
}

/** Sites only ever get a standard EVM account. Other account types are refused here, at the source. */
function dappGate(activeType) {
  const caps = capabilitiesOf({ type: activeType });
  if (!caps.dapp) throw err(4100, caps.reason || 'This account cannot be used by sites.');
}

async function handle(origin, method, params = []) {
  if (!okOrigin(origin)) throw err(4100, 'QPouch connects to HTTPS sites only.');
  const net = await getActiveNetwork();
  const { addr, sites, activeType } = await state();
  const connected = !!addr && sites.includes(origin) && activeType === 'eoa';
  switch (method) {
    case 'eth_chainId': return toHexChainId(net.chainId);
    case 'net_version': return String(net.chainId);
    case 'eth_accounts': return connected ? [addr] : [];
    case 'eth_requestAccounts':
      if (!addr && activeType === 'eoa') throw err(4100, 'No wallet set up. Open QPouch first.');
      dappGate(activeType);
      if (connected) return [addr];
      return approval(origin, 'eth_requestAccounts', params, { chainId: net.chainId });
    case 'wallet_switchEthereumChain': {
      let id;
      try { id = parseChainId(params[0] && params[0].chainId); } catch { throw err(-32602, 'Invalid chain ID.'); }
      if (id === net.chainId) return null;
      if (!(await getNetwork(id))) throw err(4902, 'Unrecognized chain ID. Add it with wallet_addEthereumChain first.');
      return approval(origin, 'wallet_switchEthereumChain', [{ chainId: id }], { chainId: net.chainId });
    }
    case 'wallet_addEthereumChain': {
      let n;
      try { n = fromAddChainParams(params[0]); } catch (e) { throw err(-32602, e.message); }
      const known = await getNetwork(n.chainId);
      // An existing network is never overwritten by a site: the request degrades to a plain switch.
      if (known) return n.chainId === net.chainId ? null : approval(origin, 'wallet_switchEthereumChain', [{ chainId: n.chainId }], { chainId: net.chainId });
      return approval(origin, 'wallet_addEthereumChain', [n], { chainId: net.chainId });
    }
    default:
  }
  if (SIGNING.has(method)) {
    if (!connected) throw err(4100, 'Not connected. Call eth_requestAccounts first.');
    dappGate(activeType);
    const first = params[0];
    // The requested signer must be the connected account; never silently sign with a different one.
    const claimed = method === 'eth_sendTransaction' ? first && first.from : method === 'eth_signTypedData_v4' ? first : params.find((x) => typeof x === 'string' && /^0x[0-9a-fA-F]{40}$/.test(x));
    if (claimed !== undefined && claimed !== null && !sameAddr(claimed, addr)) throw err(4100, 'The requested account is not the connected account.');
    if (method === 'eth_sendTransaction') {
      if (!first || typeof first !== 'object') throw err(-32602, 'Invalid transaction.');
      if (first.chainId && parseInt(first.chainId, first.chainId.toString().startsWith('0x') ? 16 : 10) !== net.chainId) throw err(4901, 'Transaction chain does not match the active network (' + net.chainId + ').');
    }
    return approval(origin, method, params, { chainId: net.chainId });
  }
  if (READ.has(method)) { await assertChain(net); return rpc(net, method, params); }
  throw err(4200, 'Unsupported method: ' + method);
}

/** Tell every open tab about the current chain/account, scoped to what each origin may see. */
async function broadcast() {
  const net = await getActiveNetwork();
  const { addr, sites, activeType } = await state();
  const tabs = await chrome.tabs.query({}).catch(() => []);
  for (const t of tabs) {
    let o; try { o = new URL(t.url).origin; } catch { continue; }
    const accounts = addr && activeType === 'eoa' && sites.includes(o) ? [addr] : [];
    chrome.tabs.sendMessage(t.id, { type: 'qp-event', chainId: toHexChainId(net.chainId), networkVersion: String(net.chainId), accounts }).catch(() => {});
  }
}

async function applyApproved(p) {
  if (p.method === 'eth_requestAccounts') {
    const { sites = [] } = await chrome.storage.local.get('sites');
    await chrome.storage.local.set({ sites: [...new Set([...sites, p.origin])] });
    return undefined;
  }
  if (p.method === 'wallet_switchEthereumChain') { await setActiveNetwork(p.params[0].chainId); await broadcast(); return null; }
  if (p.method === 'wallet_addEthereumChain') {
    const n = validateNetwork(p.params[0]);
    await assertChain({ ...n }, { maxAgeMs: 0 });   // the RPC must really serve the chain it claims
    await addNetwork(n); await setActiveNetwork(n.chainId); await broadcast();
    return null;
  }
  return undefined;
}

chrome.runtime.onMessage.addListener((m, s, send) => {
  if (m && m.type === 'rpc') {
    const origin = s.origin || (s.tab && new URL(s.tab.url).origin);
    handle(origin, String(m.method), Array.isArray(m.params) ? m.params : []).then((result) => send({ result }), (e) => send({ error: { code: e.code || -32603, message: e.message } }));
    return true;
  }
  if (!ext(s)) return;
  if (m.type === 'get') { const p = pending.get(m.id); send(p ? { origin: p.origin, method: p.method, params: p.params, chainId: p.chainId } : null); return; }
  if (m.type === 'state-changed') { broadcast().finally(() => send(1)); return true; }
  if (m.type === 'resolve') {
    const p = pending.get(m.id);
    if (!p) { send(1); return; }
    pending.delete(m.id);
    if (m.error) { p.reject(err(m.error.code, m.error.message)); send(1); return; }
    applyApproved(p).then((r) => p.resolve(r === undefined ? m.result : r), (e) => p.reject(err(-32603, e.message))).finally(() => send(1));
    return true;
  }
});

chrome.windows.onRemoved.addListener((id) => { for (const [k, p] of pending) if (p.win === id) { pending.delete(k); p.reject(err(4001, 'User rejected the request')); } });

chrome.alarms.create('idle', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(async () => {
  const { sess } = await chrome.storage.session.get('sess');
  if (sess && Date.now() - sess.t > 3600000) chrome.storage.session.remove('sess');
  for (const [k, p] of pending) if (Date.now() - p.t > APPROVAL_TTL_MS) { // stale approvals expire instead of lingering
    pending.delete(k); p.reject(err(4001, 'Request expired'));
    if (p.win) chrome.windows.remove(p.win).catch(() => {});
  }
});
