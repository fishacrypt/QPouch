// Network selector, add (with RPC chain-ID verification) and remove.
import { addNetwork, removeNetwork, setActiveNetwork, validateNetwork } from '../lib/networks.js';
import { rpc } from '../lib/rpc.js';
import { parseChainId } from '../lib/networks.js';

export function register(ctx) {
  const { S, A, esc, val, setErr, busy, modal, closeModal } = ctx;

  A.netMenu = () => {
    const rows = S.nets.map((n) => `<div class="act"><button class="pill grow" data-act="netPick" data-id="${n.chainId}"><span class="dot ${n.chainId === ctx.NET.chainId ? 'ok' : ''}"></span>${esc(n.name)} <span class="mut">· ${n.chainId}${n.builtin ? ' · primary' : ''}</span></button>${n.builtin ? '' : `<button class="pill" data-act="netRemove" data-id="${n.chainId}" aria-label="Remove ${esc(n.name)}">Remove</button>`}</div>`).join('');
    modal(`<h2>Networks</h2><p>Balances and history are kept separately for each network. Transactions are signed only for the network you see here.</p>${rows}
    <button class="btn ghost" data-act="netAddForm">Add a custom EVM network</button><button class="btn ghost" data-act="close">Close</button>`);
  };
  A.netPick = async (b) => { await setActiveNetwork(Number(b.dataset.id)); closeModal(); await ctx.afterStateChange(); };
  A.netRemove = async (b) => { try { await removeNetwork(Number(b.dataset.id)); await ctx.afterStateChange(); A.netMenu(); } catch (e) { setErr(e.message); } };

  A.netAddForm = () => {
    modal(`<h2>Add network</h2><div class="note warn">A network's RPC server can see your address and balance requests and decides what balances you see. Add only endpoints you trust. QPouch checks that the RPC reports the chain ID you enter.</div>
    <label for="nn">Network name</label><input id="nn" autocomplete="off"><label for="nc">Chain ID</label><input id="nc" inputmode="numeric" autocomplete="off">
    <label for="ns">Currency symbol</label><input id="ns" autocomplete="off"><label for="nr">RPC URL (https)</label><input id="nr" autocomplete="off" spellcheck="false" placeholder="https://…">
    <label for="ne">Block explorer URL (optional)</label><input id="ne" autocomplete="off" spellcheck="false">
    <details><summary>Account abstraction endpoints (optional)</summary><p>Leave empty unless the network publishes them. QPouch will not guess these.</p>
    <label for="nb">Bundler URL</label><input id="nb" autocomplete="off" spellcheck="false"><label for="nm">Paymaster URL</label><input id="nm" autocomplete="off" spellcheck="false">
    <label for="np">EntryPoint address</label><input id="np" autocomplete="off" spellcheck="false"><label for="nf">Smart-account factory address</label><input id="nf" autocomplete="off" spellcheck="false"></details>
    <div class="err"></div><button class="btn" data-act="netAdd">Verify &amp; add</button><button class="btn ghost" data-act="netMenu">Back</button>`);
  };
  A.netAdd = async (b) => {
    let n;
    try { n = validateNetwork({ chainId: val('nc'), name: val('nn'), symbol: val('ns'), rpc: val('nr'), explorer: val('ne'), bundlerUrl: val('nb'), paymasterUrl: val('nm'), entryPoint: val('np'), smartAccountFactory: val('nf') }); } catch (e) { return setErr(e.message); }
    busy(b, true, 'Checking RPC…');
    try {
      const got = parseChainId(await rpc(n, 'eth_chainId'));
      if (got !== n.chainId) { busy(b, false, 'Verify & add'); return setErr('That RPC reports chain ID ' + got + ', not ' + n.chainId + '. Not added.'); }
      await addNetwork(n); await setActiveNetwork(n.chainId); closeModal(); await ctx.afterStateChange();
    } catch (e) { busy(b, false, 'Verify & add'); setErr(String(e.message).slice(0, 140)); }
  };
}
