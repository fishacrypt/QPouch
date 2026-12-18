// Small, dependency-free helpers shared by the popup and the background worker.
const te = new TextEncoder();

export const utf8 = (s) => te.encode(String(s));

export function toHex(bytes) {
  let s = '0x';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(hex) {
  const h = String(hex).startsWith('0x') ? String(hex).slice(2) : String(hex);
  if (h.length % 2 || /[^0-9a-fA-F]/.test(h)) throw new Error('Invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export const isHexAddress = (s) => typeof s === 'string' && /^0x[0-9a-fA-F]{40}$/.test(s);
export const isQuantity = (s) => typeof s === 'string' && /^0x(0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(s);
export const isData = (s) => typeof s === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(s);

/** Length-prefixed (uint32 BE) concatenation: unambiguous, so fields cannot bleed into each other. */
export function encodeFields(fields) {
  const parts = [];
  for (const f of fields) {
    const b = typeof f === 'string' ? utf8(f) : f;
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length, false);
    parts.push(len, b);
  }
  return concat(...parts);
}

/** Resolve the ethers v5 global (UMD in the popup; injected by tests). */
export function ethersLib() {
  const e = globalThis.ethers;
  if (!e) throw new Error('ethers library is not loaded');
  return e;
}
