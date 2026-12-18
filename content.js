// Relay between the page (inpage.js) and the extension. Carries JSON-RPC requests in and
// wallet events out. It never touches keys: it cannot, they exist only in the popup.
addEventListener('message', async (e) => {
  const d = e.data;
  if (e.source !== window || !d || d.target !== 'qms-in' || typeof d.method !== 'string') return;
  let r;
  try { r = await chrome.runtime.sendMessage({ type: 'rpc', method: d.method, params: d.params }); } catch (x) { r = { error: { code: -32603, message: 'QPouch is unavailable' } }; }
  postMessage({ target: 'qms-out', id: d.id, ...(r || {}) }, '*');
});
chrome.runtime.onMessage.addListener((m) => {
  if (m && m.type === 'qp-event') postMessage({ target: 'qms-out', event: { chainId: m.chainId, networkVersion: m.networkVersion, accounts: m.accounts } }, '*');
});
