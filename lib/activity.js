// Transaction history, kept separately per chain. Popup-only (uses localStorage like the vault).
const KEY = 'qmsw.activity';
const CAP = 50;

function read() {
  try {
    const v = JSON.parse(localStorage.getItem(KEY));
    if (Array.isArray(v)) return { 19480: v }; // v0.2 stored one flat QMS Testnet list
    return v && typeof v === 'object' ? v : {};
  } catch { return {}; }
}
const write = (o) => { try { localStorage.setItem(KEY, JSON.stringify(o)); } catch { /* storage full: history is best-effort */ } };

export const getActivity = (chainId) => read()[chainId] || [];
export function addActivity(chainId, item) {
  const all = read();
  all[chainId] = [item, ...(all[chainId] || [])].slice(0, CAP);
  write(all);
}
export function saveActivity(chainId, list) { const all = read(); all[chainId] = list.slice(0, CAP); write(all); }
export const clearActivity = () => { try { localStorage.removeItem(KEY); } catch { /* ignore */ } };
