// dApp approval window (opened by the background worker). Every signing request is resolved against
// the ACTIVE account's type: only a standard EVM account can sign for sites, and nothing is ever
// rerouted to a different signature scheme.
import { ACCOUNT_TYPES, ensureMainAccount } from '../lib/accounts.js';
import { resolveKeys, signMessage, signTypedData, sendTransaction, capabilitiesOf } from '../lib/signers.js';
import { assertChain, rpc } from '../lib/rpc.js';
import { addActivity } from '../lib/activity.js';
import { parseChainId } from '../lib/networks.js';

export function register(ctx) {
  const { S, A, esc, $, val, setErr, busy, load, STORE, tryOpen, getSess, walletFrom } = ctx;
  const reqId = new URLSearchParams(location.search).get('approve');
  const done = (result, error) => chrome.runtime.sendMessage({ type: 'resolve', id: reqId, result, error }).finally(() => window.close());
  const fmt = (x) => ethers.utils.formatEther(x);
  const acct = () => S.active || { type: 'eoa', index: 0, label: 'Account 1', address: load(STORE).address };

  function accountRow(a) {
    const t = ACCOUNT_TYPES[a.type];
    return `<dl><dt>Account</dt><dd><span class="badge b-${a.type}">${t.badge}</span> ${esc(a.label)} <span class="mono">${esc(a.address || '')}</span></dd></dl>`;
  }

  ctx.views.approve = function approveView(v) {
    const r = S.req, d = load(STORE), NET = ctx.NET, a = acct();
    if (!d) { v.innerHTML = '<div class="card"><h2>No wallet yet</h2><p>Open the QPouch extension, create or import a wallet, then retry from the site.</p><button class="btn ghost" data-act="rej">Close</button></div>'; return; }
    const o = `<div class="note"><b>${esc(r.origin)}</b></div>`, caps = capabilitiesOf(a);
    let t = '', pw = !!S.locked, block = null;
    const netRow = `<dl><dt>Network</dt><dd><b>${esc(NET.name)}</b> (chain ID ${NET.chainId})</dd></dl>`;
    const signing = ['personal_sign', 'eth_signTypedData_v4', 'eth_sendTransaction'].includes(r.method);
    if (signing && r.chainId !== NET.chainId) block = 'The active network changed after this request was made. Reject it and retry from the site.';
    else if (signing && !caps.dapp) block = caps.reason || 'This account type cannot sign for sites.';

    if (r.method === 'eth_requestAccounts') {
      pw = false;
      t = `<h2>Connect to site</h2>${o}${accountRow(a)}${netRow}<p>This site will see your address and can ask you to approve signatures and transactions. It cannot move funds on its own.</p>`;
      if (!caps.dapp) block = caps.reason;
    } else if (r.method === 'wallet_switchEthereumChain') {
      const target = S.nets.find((n) => n.chainId === r.params[0].chainId);
      pw = false;
      t = target ? `<h2>Switch network</h2>${o}<p>This site asks QPouch to switch networks. Your accounts and balances differ per network.</p><dl><dt>From</dt><dd>${esc(NET.name)} (${NET.chainId})</dd><dt>To</dt><dd><b>${esc(target.name)}</b> (${target.chainId})</dd><dt>RPC</dt><dd class="mono">${esc(target.rpc)}</dd></dl>` : '<h2>Unknown network</h2>';
      if (!target) block = 'That network is not configured.';
    } else if (r.method === 'wallet_addEthereumChain') {
      const n = r.params[0]; pw = false;
      t = `<h2>Add network</h2>${o}<div class="note warn">Adding a network lets this RPC endpoint see your address and balance queries, and decide what the wallet displays. Add only networks you trust.</div>
      <dl><dt>Name</dt><dd><b>${esc(n.name)}</b></dd><dt>Chain ID</dt><dd>${n.chainId}</dd><dt>Currency</dt><dd>${esc(n.symbol)}</dd><dt>RPC</dt><dd class="mono">${esc(n.rpc)}</dd>${n.explorer ? `<dt>Explorer</dt><dd class="mono">${esc(n.explorer)}</dd>` : ''}<dt>RPC check</dt><dd id="rpccheck">verifying chain ID…</dd></dl>`;
      block = 'pending-check';
    } else if (r.method === 'personal_sign') {
      const [x, y] = r.params, m = (ethers.utils.isAddress(x) && !ethers.utils.isAddress(y)) ? y : x; let txt;
      try { txt = ethers.utils.isHexString(m) ? ethers.utils.toUtf8String(m) : String(m); } catch (e) { txt = '(binary data) ' + m; }
      S.msg = m;
      t = `<h2>Sign message</h2>${o}${accountRow(a)}${netRow}<dl><dt>Signature</dt><dd>ECDSA secp256k1 (EIP-191)</dd></dl><p>Signing proves you own this address. Only sign text you understand.</p><div class="note mono">${esc(txt.slice(0, 600))}</div>`;
    } else if (r.method === 'eth_signTypedData_v4') {
      let td; try { td = typeof r.params[1] === 'string' ? JSON.parse(r.params[1]) : r.params[1]; ethers.utils._TypedDataEncoder.hash(td.domain || {}, (({ EIP712Domain, ...rest }) => rest)(td.types || {}), td.message); } catch (e) { td = null; }
      if (!td) { block = 'This typed-data request is malformed.'; td = {}; }
      S.td = td;
      const badChain = !td.domain || td.domain.chainId === undefined ? false : Number(td.domain.chainId) !== NET.chainId;
      if (badChain) block = 'This request is for a different chain than ' + NET.name + '. Signing is blocked.';
      const risky = /permit|approv|delegat|order|transfer/i.test(td.primaryType || '');
      t = `<h2>Sign typed data</h2>${o}${accountRow(a)}${netRow}<dl><dt>Signature</dt><dd>ECDSA secp256k1 (EIP-712)</dd></dl>${badChain ? '<div class="note bad">This request is for a different chain than the active network.</div>' : ''}${risky ? '<div class="note warn">This kind of signature (<b>' + esc(td.primaryType) + '</b>) can authorise spending or trades without a transaction. Continue only if you started this action.</div>' : ''}<p>Structured signatures can authorise token spending or orders. Check the content.</p><div class="note mono" style="max-height:180px;overflow:auto">${esc(JSON.stringify(td.message ?? {}, null, 1).slice(0, 1200))}</div>`;
    } else if (r.method === 'eth_sendTransaction') {
      const x = r.params[0] || {}, data = x.data || x.input || '0x'; let val2 = '0', warn = '';
      try { val2 = fmt(ethers.BigNumber.from(x.value || 0)); } catch (e) { block = block || 'The transaction value is invalid.'; }
      if (x.to && !ethers.utils.isAddress(x.to)) block = block || 'The recipient address is invalid.';
      const sel = data.slice(0, 10).toLowerCase();
      try {
        if (sel === '0x095ea7b3' && data.length >= 138) { const amt = ethers.BigNumber.from('0x' + data.slice(74, 138)); warn = `<div class="note bad"><b>Token approval.</b> You are letting <span class="mono">0x${esc(data.slice(34, 74))}</span> spend ${amt.eq(ethers.constants.MaxUint256) ? '<b>UNLIMITED</b> amounts of' : 'up to ' + esc(amt.toString()) + ' units of'} the token at ${esc(x.to)}. Approve only sites you trust.</div>`; }
        else if (sel === '0xa22cb465') warn = '<div class="note bad"><b>Full collection access.</b> This lets the named operator move all your NFTs in this collection.</div>';
      } catch (e) { /* undecodable data is shown as a generic contract call */ }
      t = `<h2>Confirm transaction</h2>${o}${accountRow(a)}${netRow}<dl><dt>To</dt><dd class="mono">${esc(x.to || '(contract creation)')}</dd><dt>Amount</dt><dd><b>${esc(val2)} ${esc(NET.symbol)}</b></dd><dt>Max network fee</dt><dd id="fee">estimating…</dd><dt>Signature</dt><dd>ECDSA secp256k1</dd></dl>
      ${warn}${data !== '0x' && !warn ? `<div class="note warn">Contract interaction (method ${esc(data.slice(0, 10))}, ${(data.length - 2) / 2} bytes of data). Only continue if you trust this site.</div>` : ''}`;
    } else t = `<h2>Unsupported request</h2><p>${esc(r.method)}</p>`, block = 'Unsupported request.';

    const label = r.method === 'eth_requestAccounts' ? 'Connect' : r.method === 'wallet_switchEthereumChain' ? 'Switch' : r.method === 'wallet_addEthereumChain' ? 'Add network' : 'Sign';
    v.innerHTML = `<div class="card">${t}${block && block !== 'pending-check' ? `<div class="note bad">${esc(block)}</div>` : ''}${pw && !block ? '<p>Your wallet is locked. Enter your password to unlock it.</p><label for="pwx">Password</label><input id="pwx" type="password" autocomplete="current-password">' : ''}<div class="err"></div>
    <button class="btn" id="yes" data-act="apprYes" ${block ? 'disabled' : ''}>${label}</button><button class="btn ghost" data-act="rej">Reject</button></div>`;
    if (r.method === 'eth_sendTransaction' && !block) approveFee();
    if (r.method === 'wallet_addEthereumChain') verifyRpc(r.params[0]);
  };

  async function verifyRpc(n) {
    const el = $('#rpccheck'), yes = $('#yes');
    try {
      const got = parseChainId(await rpc(n, 'eth_chainId'));
      if (got !== n.chainId) { el.textContent = 'MISMATCH: the endpoint reports chain ' + got; el.style.color = 'var(--bad)'; return; }
      el.textContent = 'verified: endpoint serves chain ' + got; yes.disabled = false;
    } catch (e) { el.textContent = 'could not reach the endpoint'; }
  }
  async function approveFee() {
    try {
      const x = S.req.params[0], P = ctx.P, from = acct().address;
      const [fd, g] = await Promise.all([P.getFeeData(), x.gas ? ethers.BigNumber.from(x.gas) : P.estimateGas({ from, to: x.to, data: x.data || x.input, value: x.value })]);
      $('#fee').textContent = fmt((fd.maxFeePerGas || fd.gasPrice).mul(g)) + ' ' + ctx.NET.symbol;
    } catch (e) { const f = $('#fee'); if (f) f.textContent = 'unavailable (the transaction may fail)'; }
  }

  A.rej = () => done(undefined, { code: 4001, message: 'User rejected the request' });
  A.apprYes = async (b) => {
    const r = S.req, d = load(STORE), NET = ctx.NET, P = ctx.P;
    if (['eth_requestAccounts', 'wallet_switchEthereumChain', 'wallet_addEthereumChain'].includes(r.method)) {
      if (r.method === 'eth_requestAccounts') return done([acct().address]);
      return done(null);
    }
    if (r.chainId !== NET.chainId) return setErr('The active network changed. Reject and retry.');
    busy(b, true, 'Signing…');
    let keys, ss;
    try {
      ss = await getSess();
      if (!ss) { const s = await ctx.unlockVault(val('pwx')); ss = { s, t: Date.now() }; await chrome.storage.session.set({ sess: ss }); await ensureMainAccount(walletFrom(s).address, s.k === 'm'); await ctx.loadCtx(); }
      keys = await resolveKeys(ss.s, acct());
    } catch (e) { busy(b, false, 'Sign'); return setErr(/attempts|password/i.test(e.message || '') ? e.message : 'Could not unlock the key. Reopen this request.'); }
    try {
      await assertChain(NET, { maxAgeMs: 0 });
      const a = acct(); let res;
      if (r.method === 'personal_sign') res = (await signMessage(a, keys, S.msg, NET.chainId)).signature;
      else if (r.method === 'eth_signTypedData_v4') res = await signTypedData(a, keys, S.td);
      else {
        const x = r.params[0], w = keys.wallet;
        if (x.from && x.from.toLowerCase() !== w.address.toLowerCase()) throw new Error('from-address mismatch');
        const fd = await P.getFeeData(), mf = x.maxFeePerGas ? ethers.BigNumber.from(x.maxFeePerGas) : (fd.maxFeePerGas || fd.gasPrice);
        const t = { to: x.to, data: x.data || x.input || '0x', value: x.value || '0x0', type: 2, chainId: NET.chainId, nonce: await P.getTransactionCount(w.address, 'pending'), maxFeePerGas: mf, maxPriorityFeePerGas: x.maxPriorityFeePerGas ? ethers.BigNumber.from(x.maxPriorityFeePerGas) : (fd.maxPriorityFeePerGas || mf) };
        if (!t.to) delete t.to;
        t.gasLimit = x.gas ? ethers.BigNumber.from(x.gas) : (await P.estimateGas({ from: w.address, to: t.to, data: t.data, value: t.value })).mul(120).div(100);
        const tx = await sendTransaction(a, keys, P, t); res = tx.hash;
        addActivity(NET.chainId, { hash: tx.hash, to: t.to || 'contract', amt: fmt(ethers.BigNumber.from(t.value)), status: 'pending', ts: Date.now() });
      }
      keys = null; ss = null; done(res);
    } catch (e) { keys = null; busy(b, false, 'Sign'); setErr('Failed: ' + (e.reason || e.message || 'unknown').slice(0, 120)); }
  };
}
