// QPouch popup: vault, onboarding, home, send. Feature modules (networks, accounts, multisig,
// approvals) register into the shared context below. Keys exist only here, in this page.
import { QMS_TESTNET, listNetworks, getActiveNetwork, setActiveNetwork } from './lib/networks.js';
import { assertChain, rpc } from './lib/rpc.js';
import { makeProvider } from './lib/provider.js';
import { ACCOUNT_TYPES, listAccounts, getActiveAccount, ensureMainAccount, publishDappAccount } from './lib/accounts.js';
import { resolveKeys, sendTransaction, capabilitiesOf } from './lib/signers.js';
import { getActivity, addActivity, saveActivity, clearActivity } from './lib/activity.js';
import { seal as vSeal, unseal as vUnseal, needsMigration, migrate } from './lib/vault.js';
import { generateMnemonic256, normalizeMnemonic, isValidMnemonic, recoveryInfo } from './lib/recovery.js';
import { register as regNetworks } from './ui/networks.js';
import { register as regAccounts } from './ui/accounts.js';
import { register as regMultisig } from './ui/multisig.js';
import { register as regApprove } from './ui/approve.js';

const STORE = 'qmsw.v1', IDLE_MS = 60 * 60 * 1000;
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (a) => (a ? a.slice(0, 6) + '…' + a.slice(-4) : '');
const load = (k) => { try { return JSON.parse(localStorage.getItem(k)); } catch (e) { return null; } };
const save = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* ignore */ } };

// ---- Vault encryption lives in lib/vault.js (Argon2id v2; PBKDF2 v1 read-only and upgraded at unlock). ----
const walletFrom = (s) => (s.k === 'm' ? ethers.Wallet.fromMnemonic(s.v) : new ethers.Wallet(s.v));
const pwOk = (pw) => pw.length >= 12 && [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length >= 3;

// ---- State ----
let NET = QMS_TESTNET, P = null, idleT, lastT = 0;
const S = { recovery: null, view: 'welcome', addr: null, bal: null, netStatus: 'checking', tmp: null, accounts: [], active: null, nets: [], sites: [] };
const A = {};
const bodies = {};
async function loadCtx() {
  NET = await getActiveNetwork(); P = makeProvider(NET);
  S.nets = await listNetworks(); S.accounts = await listAccounts(); S.active = await getActiveAccount();
  S.sites = (await chrome.storage.local.get('sites')).sites || [];
  S.addr = S.active ? (S.active.type === 'multisig' ? S.active.contract : S.active.address) : null;
}
const balanceAddress = () => { const a = S.active; return !a ? null : a.type === 'eoa' ? a.address : a.type === 'multisig' ? a.contract : null; };

async function failCheck() { const { fails = 0, until = 0 } = await chrome.storage.local.get(['fails', 'until']); if (Date.now() < until) throw new Error('Too many attempts. Try again in ' + Math.ceil((until - Date.now()) / 1000) + 's.'); }
async function failBump() { let { fails = 0 } = await chrome.storage.local.get('fails'); fails++; await chrome.storage.local.set({ fails, until: fails >= 5 ? Date.now() + 30000 * 2 ** Math.min(fails - 5, 8) : 0 }); }
const failReset = () => chrome.storage.local.remove(['fails', 'until']);
const seal = (pw, obj) => vSeal(pw, obj, walletFrom(obj).address);
const tryOpen = async (pw, box) => { await failCheck(); try { const s = await vUnseal(pw, box, load(STORE).address); await failReset(); return s; } catch (x) { await failBump(); throw new Error('Wrong password.'); } };
/** Unlock, then silently upgrade an older vault (PBKDF2 v1) to the current Argon2id format once the password is proven. */
async function unlockVault(pw) {
  const d = load(STORE), s = await tryOpen(pw, d.box);
  if (needsMigration(d.box)) {
    try { const m = await migrate(pw, d.box, d.address); save(STORE, { ...d, box: m.box }); } catch (e) { /* keep the old vault: unlocking still works */ }
  }
  return s;
}
/** Store a separate 24-word phrase that backs post-quantum keys for wallets whose main phrase is too short. */
async function savePqPhrase(pw, phrase) {
  const d = load(STORE), s = await tryOpen(pw, d.box), ns = { ...s, pq: { m: normalizeMnemonic(phrase) } };
  if (!isValidMnemonic(ns.pq.m) || recoveryInfo(ns).hasPqPhrase !== true) throw new Error('That is not a valid 24-word phrase.');
  const box = await seal(pw, ns);
  if (JSON.stringify(await vUnseal(pw, box, d.address)) !== JSON.stringify(ns)) throw new Error('Backup self-check failed. Nothing was saved.');
  save(STORE, { ...d, box }); await chrome.storage.session.set({ sess: { s: ns, t: Date.now() } }); S.recovery = recoveryInfo(ns);
}
async function getSess() { const { sess } = await chrome.storage.session.get('sess'); if (!sess || Date.now() - sess.t > IDLE_MS) { await chrome.storage.session.remove('sess'); return null; } return sess; }
async function touchSess() { const s = await getSess(); if (s) await chrome.storage.session.set({ sess: { ...s, t: Date.now() } }); }
function touch() { clearTimeout(idleT); if (S.addr || S.active) idleT = setTimeout(lock, IDLE_MS); if (Date.now() - lastT > 10000) { lastT = Date.now(); touchSess(); } }
['pointerdown', 'keydown'].forEach((e) => addEventListener(e, touch));
function lock() { chrome.storage.session.remove('sess'); S.tmp = null; closeModal(); S.view = load(STORE) ? 'unlock' : 'welcome'; render(); }
function closeModal() { const m = $('#modal'); m.hidden = true; m.innerHTML = ''; }
function modal(h) { const m = $('#modal'); m.className = 'modal'; m.innerHTML = '<div>' + h + '</div>'; m.hidden = false; }
const busy = (b, on, t) => { b.disabled = on; if (t) b.textContent = t; };
const val = (id) => $('#' + id).value.trim();
const setErr = (m) => { const e = document.querySelector('#modal:not([hidden]) .err') || $('.err'); if (e) e.textContent = m || ''; };

const ctx = { S, A, bodies, views: {}, $, esc, short, val, setErr, busy, modal, closeModal, load, save, STORE, seal, tryOpen, unlockVault, savePqPhrase, getSess, lock, touch, loadCtx, walletFrom, pwOk,
  get NET() { return NET; }, get P() { return P; }, render: () => render(), refresh: () => refresh() };
ctx.afterStateChange = async () => { await loadCtx(); await publishDappAccount(); chrome.runtime.sendMessage({ type: 'state-changed' }).catch(() => {}); S.bal = null; render(); refresh(); };

// ---- Views ----
function render() {
  const v = $('#view');
  if (S.view === 'approve') return ctx.views.approve(v);
  if (S.view === 'welcome') v.innerHTML = `<div class="card"><h2>Your keys, your device</h2><p>A self-custody wallet for QMS and other EVM networks. Keys are generated and encrypted in this page and are never sent anywhere.</p>
  <button class="btn" data-act="toCreate">Create a new wallet</button><button class="btn ghost" data-act="toImport">Import existing wallet</button></div>`;
  if (S.view === 'create') v.innerHTML = `<div class="card"><h2>Set a password</h2><p>It encrypts your wallet on this device. It cannot be recovered, so keep it safe.</p>
  <label for="pw">Password (12+ characters, mixed types)</label><input id="pw" type="password" autocomplete="new-password">
  <label for="pw2">Confirm password</label><input id="pw2" type="password" autocomplete="new-password"><div class="err"></div>
  <button class="btn" data-act="makePhrase">Continue</button><button class="btn ghost" data-act="toWelcome">Back</button></div>`;
  if (S.view === 'phrase') v.innerHTML = `<div class="card"><h2>Your recovery phrase</h2><p>These 24 words (256-bit recovery) are the only way to restore your wallet, including post-quantum key accounts. Write them on paper. Anyone with them controls your funds.</p>
  <div class="words blur" id="words">${S.tmp.phrase.split(' ').map((w, i) => `<div><i>${i + 1}</i>${esc(w)}</div>`).join('')}</div>
  <button class="btn ghost" data-act="reveal">Show words</button><div class="note warn">Never type this phrase into a website, chat, or form. QMS staff will never ask for it.</div>
  <button class="btn" data-act="toConfirm">I've written it down</button></div>`;
  if (S.view === 'confirm') { const q = S.tmp.q; v.innerHTML = `<div class="card"><h2>Confirm your backup</h2><p>Enter the requested words from your phrase.</p>
  ${q.map((n, i) => `<label for="w${i}">Word #${n + 1}</label><input id="w${i}" autocomplete="off" autocapitalize="none" spellcheck="false">`).join('')}<div class="err"></div>
  <button class="btn" data-act="finishCreate">Create wallet</button></div>`; }
  if (S.view === 'import') v.innerHTML = `<div class="card"><h2>Import wallet</h2><p>Paste a 12/24-word recovery phrase or a private key. A private-key import gives one standard account only; post-quantum key accounts need a recovery phrase.</p>
  <label for="sec">Recovery phrase or private key</label><textarea id="sec" autocomplete="off" autocapitalize="none" spellcheck="false"></textarea>
  <label for="pw">New password</label><input id="pw" type="password" autocomplete="new-password"><div class="err"></div>
  <button class="btn" data-act="doImport">Import</button><button class="btn ghost" data-act="toWelcome">Back</button></div>`;
  if (S.view === 'unlock') { const d = load(STORE); v.innerHTML = `<div class="card"><h2>Welcome back</h2><p class="mono">${esc(short(d.address))}</p>
  <label for="pw">Password</label><input id="pw" type="password" autocomplete="current-password"><div class="err"></div>
  <button class="btn" data-act="unlock">Unlock</button></div>`; }
  if (S.view === 'home') home(v);
}

const statusText = () => (S.netStatus === 'ok' ? 'chain verified' : S.netStatus === 'wrong' ? 'WRONG CHAIN' : S.netStatus === 'checking' ? 'checking…' : 'offline');
const netPill = () => `<button class="pill" data-act="netMenu" aria-label="Switch network"><span class="dot ${S.netStatus === 'ok' ? 'ok' : S.netStatus === 'checking' ? '' : 'bad'}"></span>${esc(NET.name)}${S.netStatus === 'wrong' || S.netStatus === 'offline' ? ' · ' + statusText() : ''} ▾</button>`;
const acctChip = () => { const t = ACCOUNT_TYPES[S.active.type]; return `<button class="pill" data-act="acctMenu" aria-label="Switch account">${S.active.type === 'eoa' ? '' : `<span class="badge b-${S.active.type}">${t.badge}</span>`}${esc(S.active.label)} ▾</button>`; };

function eoaBody() {
  return `<p style="margin:14px 0 2px">Balance</p><div class="bal">${S.bal === null ? '…' : esc(S.bal)}<span>${esc(NET.symbol)}</span></div>
  <p class="mono" style="margin:8px 0 0">${esc(S.active.address)}</p>
  ${S.netStatus === 'wrong' ? '<div class="note bad">The RPC reported a different chain ID. Sending is disabled to protect you.</div>' : ''}
  <div class="row" style="margin-top:6px"><button class="btn" data-act="send" ${S.netStatus === 'ok' ? '' : 'disabled'}>Send</button><button class="btn ghost" data-act="receive">Receive</button></div>
  ${NET.faucet ? `<a class="btn ghost" href="${esc(NET.faucet)}" target="_blank" rel="noopener noreferrer">Get test ${esc(NET.symbol)} from faucet</a>` : ''}`;
}
function activityCard() {
  const acts = getActivity(NET.chainId).slice(0, 8);
  const link = (h) => (NET.explorer ? `<a class="mono" style="color:var(--pd)" href="${esc(NET.explorer)}/tx/${esc(h)}" target="_blank" rel="noopener noreferrer">${esc(short(h))}</a>` : `<span class="mono">${esc(short(h))}</span>`);
  return `<div class="card"><h2>Activity · ${esc(NET.name)}</h2>${acts.length ? acts.map((a) => `<div class="act"><div><b>${a.status === 'ok' ? 'Sent' : a.status === 'fail' ? 'Failed' : 'Pending'}</b> · ${esc(short(a.to))}<br>${link(a.hash)}</div><div>−${esc(a.amt)} ${esc(NET.symbol)}</div></div>`).join('') : '<p>No transactions from this wallet on this network yet.</p>'}</div>`;
}
function securityCard() {
  return `<div class="card"><h2>Security</h2>
  <details><summary>Connected sites (${S.sites.length})</summary>${S.sites.map((o) => `<div class="act"><span class="mono">${esc(o)}</span><button class="pill" data-act="disc" data-o="${esc(o)}">Disconnect</button></div>`).join('') || '<dl><dd>No sites connected.</dd></dl>'}${S.sites.length > 1 ? '<button class="btn ghost" data-act="discAll">Disconnect all sites</button>' : ''}</details>
  <details><summary>Network</summary><dl><dt>Name</dt><dd>${esc(NET.name)}</dd><dt>Chain ID</dt><dd>${NET.chainId}</dd><dt>RPC</dt><dd class="mono">${esc(NET.rpc)}</dd>${NET.explorer ? `<dt>Explorer</dt><dd class="mono">${esc(NET.explorer)}</dd>` : ''}</dl></details>
  <button class="btn ghost" data-act="backup">Reveal recovery phrase</button><button class="btn ghost" data-act="lock">Lock now</button></div>`;
}
function home(v) {
  if (!S.active) return;
  const t = ACCOUNT_TYPES[S.active.type];
  const body = (bodies[S.active.type] || eoaBody)();
  v.innerHTML = `<div class="card"><div class="row wrap">${netPill()}${acctChip()}</div>
  ${S.active.type === 'eoa' ? '' : `<p class="typeline"><b>${esc(t.label)}</b></p>`}${body}</div>
  ${S.active.type === 'eoa' || S.active.type === 'multisig' ? activityCard() : ''}${securityCard()}`;
}

// ---- Data refresh ----
async function refresh() {
  S.netStatus = 'checking'; S.sites = (await chrome.storage.local.get('sites')).sites || []; if (S.view === 'home') render();
  const net = NET;
  try {
    const id = parseInt(await rpc(net, 'eth_chainId'), 16);
    if (net !== NET) return;
    if (id !== net.chainId) { S.netStatus = 'wrong'; S.bal = null; } else {
      S.netStatus = 'ok';
      const ba = balanceAddress();
      S.bal = ba ? Number(ethers.utils.formatEther(await P.getBalance(ba))).toLocaleString(undefined, { maximumFractionDigits: 6 }) : null;
      const acts = getActivity(net.chainId); let ch = false;
      for (const a of acts) if (a.status === 'pending') { const r = await P.getTransactionReceipt(a.hash); if (r) { a.status = r.status ? 'ok' : 'fail'; ch = true; } }
      if (ch) saveActivity(net.chainId, acts);
    }
  } catch (e) { if (net === NET) S.netStatus = 'offline'; }
  if (S.view === 'home') render();
  if (ctx.afterRefresh) ctx.afterRefresh();
}
async function enter(secret) {
  const addr = walletFrom(secret).address;
  await ensureMainAccount(addr, secret.k === 'm');
  S.recovery = recoveryInfo(secret);
  await loadCtx(); await publishDappAccount();
  chrome.runtime.sendMessage({ type: 'state-changed' }).catch(() => {});
  S.view = 'home'; S.bal = null; touch(); render(); refresh();
}

// ---- Actions ----
Object.assign(A, {
  toWelcome() { S.view = 'welcome'; render(); }, toCreate() { S.view = 'create'; render(); }, toImport() { S.view = 'import'; render(); },
  async makePhrase() {
    const pw = val('pw'); if (!pwOk(pw)) return setErr('Use 12+ characters with at least 3 of: lowercase, uppercase, digits, symbols.');
    if (pw !== val('pw2')) return setErr('Passwords do not match.');
    S.tmp = { pw, phrase: generateMnemonic256() }; S.view = 'phrase'; render();
  },
  reveal(b) { $('#words').classList.remove('blur'); b.hidden = true; },
  toConfirm() {
    const pool = [...Array(S.tmp.phrase.split(' ').length).keys()], idx = [];
    while (idx.length < 3) idx.push(pool.splice(crypto.getRandomValues(new Uint32Array(1))[0] % pool.length, 1)[0]);
    S.tmp.q = idx.sort((a, b) => a - b); S.view = 'confirm'; render();
  },
  async finishCreate(b) {
    const w = S.tmp.phrase.split(' ');
    if (!S.tmp.q.every((n, i) => val('w' + i).toLowerCase() === w[n])) return setErr('One or more words are wrong. Check your written backup.');
    busy(b, true, 'Encrypting…'); const s = { k: 'm', v: S.tmp.phrase }, wal = walletFrom(s);
    save(STORE, { address: wal.address, box: await vSeal(S.tmp.pw, s, wal.address) }); await chrome.storage.session.set({ sess: { s, t: Date.now() } }); S.tmp = null; await enter(s);
  },
  async doImport(b) {
    const sec = val('sec'), pw = val('pw'); let s;
    try {
      if (/^(0x)?[0-9a-fA-F]{64}$/.test(sec)) s = { k: 'p', v: sec.startsWith('0x') ? sec : '0x' + sec };
      else if (isValidMnemonic(sec)) s = { k: 'm', v: normalizeMnemonic(sec) };
      else return setErr('That is not a valid recovery phrase or private key.');
    } catch (e) { return setErr('Invalid secret.'); }
    if (!pwOk(pw)) return setErr('Use 12+ characters with at least 3 of: lowercase, uppercase, digits, symbols.');
    busy(b, true, 'Encrypting…'); const wal = walletFrom(s);
    save(STORE, { address: wal.address, box: await vSeal(pw, s, wal.address) }); await chrome.storage.session.set({ sess: { s, t: Date.now() } }); await enter(s);
  },
  async unlock(b) {
    const d = load(STORE); busy(b, true, 'Unlocking…');
    try { const s = await unlockVault(val('pw')); await chrome.storage.session.set({ sess: { s, t: Date.now() } }); await enter(s); } catch (e) { busy(b, false, 'Unlock'); setErr(e.message); }
  },
  lock,
  receive() {
    modal(`<h2 class="tc">Receive</h2><p class="mono tc">${esc(S.active.address)}</p><button class="btn" data-act="copy">Copy address</button>
  <div class="note warn">Only send ${esc(NET.name)} assets to this address.</div><button class="btn ghost" data-act="close">Close</button>`);
  },
  async copy(b) { try { await navigator.clipboard.writeText(S.active.address); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Copy failed'; } },
  close: closeModal,
  send() {
    modal(`<h2>Send ${esc(NET.symbol)}</h2><p class="typeline">From ${esc(S.active.label)} on ${esc(NET.name)} (chain ${NET.chainId})</p><label for="to">Recipient address</label><input id="to" autocomplete="off" spellcheck="false" placeholder="0x…">
  <label for="amt">Amount</label><input id="amt" inputmode="decimal" placeholder="0.0"><div class="err"></div>
  <button class="btn" data-act="review">Review</button><button class="btn ghost" data-act="close">Cancel</button>`);
  },
  async review(b) {
    if (!capabilitiesOf(S.active).sendTransaction) return setErr(capabilitiesOf(S.active).reason);
    let to, wei; const me = S.active.address;
    try { to = ethers.utils.getAddress(val('to')); } catch (e) { return setErr('Invalid address or bad checksum. Check every character.'); }
    try { wei = ethers.utils.parseEther(val('amt')); if (wei.lte(0)) throw 0; } catch (e) { return setErr('Enter an amount greater than zero.'); }
    if (to === me) return setErr('You cannot send to your own address.');
    busy(b, true, 'Estimating fee…');
    try {
      await assertChain(NET);
      const [fd, gas, bal] = await Promise.all([P.getFeeData(), P.estimateGas({ from: me, to, value: wei }), P.getBalance(me)]);
      const maxFee = fd.maxFeePerGas || fd.gasPrice, fee = maxFee.mul(gas), total = wei.add(fee);
      if (total.gt(bal)) { busy(b, false, 'Review'); return setErr('Insufficient balance for amount plus network fee.'); }
      S.tmp = { to, wei, gas, maxFee, tip: fd.maxPriorityFeePerGas || maxFee, chainId: NET.chainId, acct: S.active.id };
      const first = !getActivity(NET.chainId).some((a) => a.to === to), f = (x) => ethers.utils.formatEther(x);
      modal(`<h2>Confirm transaction</h2><dl><dt>From</dt><dd>${esc(S.active.label)}</dd><dt>To (verify every character)</dt><dd class="mono">${to}</dd><dt>Amount</dt><dd><b>${f(wei)} ${esc(NET.symbol)}</b></dd><dt>Max network fee</dt><dd>${f(fee)} ${esc(NET.symbol)}</dd><dt>Max total</dt><dd>${f(total)} ${esc(NET.symbol)}</dd><dt>Network</dt><dd>${esc(NET.name)} (chain ID ${NET.chainId})</dd></dl>
      ${first ? '<div class="note warn">First time sending to this address on this network. Confirm it from a trusted source. Scam addresses often mimic the start and end of real ones.</div>' : ''}<div class="err"></div>
      <button class="btn" data-act="sign">Sign &amp; send</button><button class="btn ghost" data-act="close">Cancel</button>`);
    } catch (e) { busy(b, false, 'Review'); setErr('Could not estimate the fee. The recipient or network may be rejecting this transaction.'); }
  },
  async sign(b) {
    const t = S.tmp; busy(b, true, 'Signing…');
    try {
      if (t.chainId !== NET.chainId || t.acct !== S.active.id) throw new Error('The network or account changed. Start again.');
      const ss = await getSess(); if (!ss) { closeModal(); return lock(); }
      await assertChain(NET, { maxAgeMs: 0 });
      const keys = await resolveKeys(ss.s, S.active);
      const tx = await sendTransaction(S.active, keys, P, { to: t.to, value: t.wei, type: 2, chainId: NET.chainId, gasLimit: t.gas, maxFeePerGas: t.maxFee, maxPriorityFeePerGas: t.tip });
      addActivity(NET.chainId, { hash: tx.hash, to: t.to, amt: ethers.utils.formatEther(t.wei), status: 'pending', ts: Date.now() });
      S.tmp = null; closeModal(); render(); tx.wait(1).then(refresh, refresh);
    } catch (e) { busy(b, false, 'Sign & send'); setErr('Transaction was not sent: ' + (e.reason || e.message || 'unknown error').slice(0, 120)); }
  },
  backup() { modal(`<h2>Reveal recovery phrase</h2><div class="note warn">Make sure nobody can see your screen.</div><label for="pwx">Password</label><input id="pwx" type="password"><div class="err"></div><button class="btn" data-act="doBackup">Reveal</button><button class="btn ghost" data-act="close">Cancel</button>`); },
  async doBackup() {
    try {
      const s = await tryOpen(val('pwx'), load(STORE).box);
      if (s.k !== 'm') { modal('<h2>Imported private key</h2><p>This wallet was imported from a private key, so there is no recovery phrase to show.</p><button class="btn ghost" data-act="close">Close</button>'); return; }
      modal(`<h2>Recovery phrase</h2><div class="words">${s.v.split(' ').map((w, i) => `<div><i>${i + 1}</i>${esc(w)}</div>`).join('')}</div>${s.pq ? `<h2 style="margin-top:12px">PQ recovery phrase</h2><div class="words">${s.pq.m.split(' ').map((w, i) => `<div><i>${i + 1}</i>${esc(w)}</div>`).join('')}</div>` : ''}<p>Hides automatically in 30 seconds.</p><button class="btn ghost" data-act="close">Hide now</button>`);
      setTimeout(closeModal, 30000);
    } catch (e) { setErr(e.message); }
  },
  reset() { modal(`<h2>Remove wallet?</h2><div class="note bad">This deletes the encrypted wallet, your accounts list and custom networks from this device. Without your recovery phrase, funds cannot be recovered. Multisig contracts and funds onchain are not affected.</div><label for="rst">Type REMOVE to confirm</label><input id="rst" autocomplete="off"><div class="err"></div><button class="btn danger" data-act="doReset">Remove wallet</button><button class="btn ghost" data-act="close">Cancel</button>`); },
  async doReset() {
    if (val('rst') !== 'REMOVE') return setErr('Type REMOVE exactly.');
    localStorage.removeItem(STORE); clearActivity(); localStorage.removeItem('qmsw.proposals'); await chrome.storage.local.clear(); await chrome.storage.session.remove('sess');
    S.addr = null; S.active = null; S.accounts = []; closeModal(); S.view = 'welcome'; chrome.runtime.sendMessage({ type: 'state-changed' }).catch(() => {}); render();
  },
  async disc(b) { const s = S.sites.filter((o) => o !== b.dataset.o); await chrome.storage.local.set({ sites: s }); S.sites = s; chrome.runtime.sendMessage({ type: 'state-changed' }).catch(() => {}); render(); },
  async discAll() { await chrome.storage.local.set({ sites: [] }); S.sites = []; chrome.runtime.sendMessage({ type: 'state-changed' }).catch(() => {}); render(); },
});
bodies.eoa = eoaBody;
[regNetworks, regAccounts, regMultisig, regApprove].forEach((r) => r(ctx));

document.addEventListener('click', (e) => { const b = e.target.closest('[data-act]'); if (b && A[b.dataset.act]) A[b.dataset.act](b); });
document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.tagName === 'INPUT') { const b = e.target.closest('#modal>div,#view')?.querySelector('.btn:not(.ghost):not(.danger)'); if (b) b.click(); } });

// ---- Boot ----
const reqId = new URLSearchParams(location.search).get('approve');
if (typeof ethers === 'undefined' || ethers.version !== 'ethers/5.7.2') {
  $('#view').innerHTML = '<div class="card"><h2>Crypto library missing or wrong version</h2><p>Place ethers.umd.min.js (version 5.7.2) in the extension folder, then reload the extension. See README.</p></div>';
} else {
  const d = load(STORE);
  loadCtx().then(async () => {
    if (reqId) {
      const r = await chrome.runtime.sendMessage({ type: 'get', id: reqId });
      if (!r) { $('#view').innerHTML = '<div class="card"><h2>Request expired</h2><p>Close this window and retry from the site.</p></div>'; return; }
      S.locked = !(await getSess()); S.req = r; S.view = 'approve'; render(); return;
    }
    const ss = await getSess();
    if (d && ss) await enter(ss.s); else { S.view = d ? 'unlock' : 'welcome'; render(); }
  });
}
