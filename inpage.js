(() => {
  if (window.__qmsWallet) return; window.__qmsWallet = 1;
  let n = 0; const pend = new Map(), L = {};
  const emit = (ev, data) => (L[ev] || []).slice().forEach((fn) => { try { fn(data); } catch (e) { /* a dApp listener failing must not break us */ } });
  const provider = {
    isQMSWallet: true, isQPouch: true, chainId: null, networkVersion: null, selectedAddress: null,
    isConnected: () => true,
    request(a) {
      if (!a || typeof a.method !== 'string') return Promise.reject(Object.assign(new Error('Invalid request'), { code: -32600 }));
      return new Promise((res, rej) => { const id = ++n; pend.set(id, { res, rej }); postMessage({ target: 'qms-in', id, method: a.method, params: a.params }, '*'); });
    },
    enable() { return provider.request({ method: 'eth_requestAccounts' }); },
    on(ev, fn) { (L[ev] = L[ev] || []).push(fn); return provider; },
    once(ev, fn) { const w = (x) => { provider.removeListener(ev, w); fn(x); }; return provider.on(ev, w); },
    removeListener(ev, fn) { L[ev] = (L[ev] || []).filter((f) => f !== fn); return provider; },
  };
  provider.addListener = provider.on; provider.off = provider.removeListener;
  addEventListener('message', (e) => {
    const d = e.data; if (e.source !== window || !d || d.target !== 'qms-out') return;
    if (d.event) {
      const ev = d.event;
      if (ev.chainId !== provider.chainId) { provider.chainId = ev.chainId; provider.networkVersion = ev.networkVersion; emit('chainChanged', ev.chainId); }
      const sel = ev.accounts[0] || null;
      if (sel !== provider.selectedAddress) { provider.selectedAddress = sel; emit('accountsChanged', ev.accounts); }
      return;
    }
    const p = pend.get(d.id); if (!p) return; pend.delete(d.id);
    d.error ? p.rej(Object.assign(new Error(d.error.message), { code: d.error.code })) : p.res(d.result);
  });
  provider.request({ method: 'eth_chainId' }).then((c) => { provider.chainId = c; provider.networkVersion = String(parseInt(c, 16)); }).catch(() => {});
  const info = { uuid: '6c1f0a52-4f6e-4c3a-9d7e-5a0c1b2e7a11', name: 'QPouch', rdns: 'local.qms-testnet-wallet',
    icon: 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 34 34"><rect width="34" height="34" rx="6" fill="#7b5cff"/><rect x="9" y="9" width="16" height="16" rx="2" fill="#fff"/></svg>') };
  const announce = () => dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }));
  addEventListener('eip6963:requestProvider', announce); announce();
  if (!window.ethereum) window.ethereum = provider;
})();
